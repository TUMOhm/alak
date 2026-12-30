// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>A published version, as GitHub describes it.</summary>
public sealed record PublishedRelease(string Version, string Url, string Notes, DateTimeOffset? PublishedAtUtc);

/// <summary>How the last update ended. <see cref="Code"/> is one of the codes in <c>scripts/updater.sh</c>.</summary>
public sealed record UpdateResult(string Version, string Code);

/// <summary>What the console shows about updates.</summary>
public sealed record UpdateStatus(string CurrentVersion, bool HelperReady, string? UpdatingTo, UpdateResult? LastResult);

/// <summary>
/// Asks the helper on the host (<c>scripts/updater.sh</c>) to upgrade the appliance. This process has no access to Docker:
/// it leaves an id and a version number in a folder of its own container, and the helper decides for itself whether that
/// version is published and newer. GitHub is contacted only by <see cref="CheckAsync"/>.
/// </summary>
public sealed partial class UpdateService : BackgroundService
{
    public const string HttpClientName = "UpdateCheck";
    private const string LatestRelease = "https://api.github.com/repos/TUMOhm/alak/releases/latest";
    private const int MaxNotesLength = 8000;

    private static readonly TimeSpan HelperTimeout = TimeSpan.FromMinutes(2);

    /// <summary>After this an unanswered request counts as lost and a new one is accepted.</summary>
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromHours(1);

    private readonly IHttpClientFactory _http;
    private readonly ITamperProofLogStorage _ledger;
    private readonly ILogger<UpdateService> _logger;
    private readonly string _folder;
    private readonly string _auditedFile;
    private readonly string _currentVersion;
    private readonly object _lock = new();
    private PublishedRelease? _latest;

    public UpdateService(IHttpClientFactory http, ITamperProofLogStorage ledger, ILogger<UpdateService> logger, string folder, string storageDirectory, string currentVersion)
    {
        _http = http;
        _ledger = ledger;
        _logger = logger;
        _folder = folder;
        _auditedFile = Path.Combine(storageDirectory, "last_update_result.txt");
        _currentVersion = currentVersion;
    }

    public UpdateStatus GetStatus()
    {
        var pending = Read("pending");
        var result = Read("result");
        bool waiting = pending is { } p && p.Id != result?.Id && Age("pending") < RequestTimeout;
        return new UpdateStatus(_currentVersion, Age("helper") < HelperTimeout, waiting ? pending!.Value.Version : null,
            result is { Code.Length: > 0 } r ? new UpdateResult(r.Version, r.Code) : null);
    }

    /// <summary>Asks GitHub for the newest release. Null when this is already the newest version.</summary>
    /// <exception cref="HttpRequestException">GitHub did not give a usable answer.</exception>
    public async Task<PublishedRelease?> CheckAsync(CancellationToken cancellationToken)
    {
        using var client = _http.CreateClient(HttpClientName);
        try
        {
            using var response = await client.GetAsync(LatestRelease, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            var release = json.RootElement;
            string version = (release.GetProperty("tag_name").GetString() ?? string.Empty).TrimStart('v');
            if (!VersionNumber().IsMatch(version))
            {
                throw new HttpRequestException("The newest release has no usable version number.");
            }

            string notes = release.TryGetProperty("body", out var body) ? body.GetString() ?? string.Empty : string.Empty;
            var latest = new PublishedRelease(version, $"https://github.com/TUMOhm/alak/releases/tag/v{version}",
                notes.Length > MaxNotesLength ? notes[..MaxNotesLength] : notes,
                release.TryGetProperty("published_at", out var at) && at.TryGetDateTimeOffset(out var published) ? published : null);
            return _latest = Version.Parse(version) > Version.Parse(_currentVersion) ? latest : null;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or System.Collections.Generic.KeyNotFoundException
            || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            throw new HttpRequestException("GitHub did not give a usable answer.", ex);
        }
    }

    /// <summary>Leaves the request for the helper, after writing it to the ledger.</summary>
    /// <exception cref="InvalidOperationException">There is nothing to update to, no helper, or an update is running.</exception>
    public async Task RequestAsync(string version, string actor, CancellationToken cancellationToken)
    {
        EnsurePossible(version);
        await AuditAsync("SYSTEM.UPDATE_REQUESTED", actor, $"from={_currentVersion} to={version}", cancellationToken).ConfigureAwait(false);
        lock (_lock)
        {
            EnsurePossible(version);
            string line = $"{Guid.NewGuid():N} {version}";
            File.WriteAllText(Path.Combine(_folder, "pending"), line);
            // Moved into place, so the helper never reads half a line.
            string draft = Path.Combine(_folder, "request.new");
            File.WriteAllText(draft, line);
            File.Move(draft, Path.Combine(_folder, "request"), overwrite: true);
        }
    }

    private void EnsurePossible(string version)
    {
        var status = GetStatus();
        if (_latest?.Version != version)
        {
            throw new InvalidOperationException("Check for a new version first.");
        }

        if (!status.HelperReady)
        {
            throw new InvalidOperationException("The update helper is not running on the host.");
        }

        if (status.UpdatingTo != null)
        {
            throw new InvalidOperationException($"An update to {status.UpdatingTo} is already running.");
        }
    }

    /// <summary>Writes how an update ended to the ledger, once, also after the restart that the update causes.</summary>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        try
        {
            do
            {
                try
                {
                    await RecordResultAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "The result of the last update could not be recorded; trying again.");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // The server is stopping.
        }
    }

    internal async Task RecordResultAsync(CancellationToken cancellationToken)
    {
        if (Read("result") is not { Code.Length: > 0 } result || (File.Exists(_auditedFile) && File.ReadAllText(_auditedFile) == result.Id))
        {
            return;
        }

        await AuditAsync("SYSTEM.UPDATE_FINISHED", "alak-updater", $"to={result.Version} result={result.Code} running={_currentVersion}", cancellationToken).ConfigureAwait(false);
        File.WriteAllText(_auditedFile, result.Id);
    }

    private Task AuditAsync(string eventName, string actor, string payload, CancellationToken cancellationToken)
        => _ledger.AppendEntryAsync(new TumLogEntry
        {
            EventName = eventName,
            StandardAction = eventName,
            Category = LogCategory.AuditTrail,
            Severity = "Warning",
            ApplicationName = "ALAK-UPDATE",
            UserId = actor,
            TimestampUtc = DateTimeOffset.UtcNow,
            PayloadSanitized = payload
        }, cancellationToken);

    /// <summary>Reads "id version [code]"; anything else counts as absent.</summary>
    private (string Id, string Version, string Code)? Read(string file)
    {
        try
        {
            string path = Path.Combine(_folder, file);
            var match = File.Exists(path) ? Line().Match(File.ReadAllText(path)) : Match.Empty;
            return match.Success ? (match.Groups[1].Value, match.Groups[2].Value, match.Groups[3].Value) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private TimeSpan Age(string file)
    {
        string path = Path.Combine(_folder, file);
        return File.Exists(path) ? DateTime.UtcNow - File.GetLastWriteTimeUtc(path) : TimeSpan.MaxValue;
    }

    [GeneratedRegex(@"\A\d{1,5}\.\d{1,5}\.\d{1,5}\z", RegexOptions.ECMAScript)]
    private static partial Regex VersionNumber();

    [GeneratedRegex(@"\A([0-9a-f]{32}) (\d{1,5}\.\d{1,5}\.\d{1,5})(?: ([a-z-]{1,30}))?\s*\z", RegexOptions.ECMAScript)]
    private static partial Regex Line();
}
