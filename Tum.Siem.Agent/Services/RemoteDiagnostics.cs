// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Read-only checks that the server may ask for, off by default. The agent fetches a request itself and runs it only when
/// it is signed with the pinned key, names this agent, is fresh, was not seen before and asks for nothing but the checks
/// built in here. Anything else refuses the whole request. No check takes a parameter, changes the host or returns log content.
/// </summary>
public sealed class RemoteDiagnostics : IDisposable
{
    /// <summary>First line of the signed bytes; the server's <c>RemoteDiagnosticsService.SignatureContext</c>.</summary>
    public const string SignatureContext = "tum-remote-diagnostics-v1\n";
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan RunLimit = TimeSpan.FromSeconds(20);
    private const int MaxPayloadLength = 4096;
    private const int MaxFindings = 200;
    private const double NearlyFullPercent = 90;

    private readonly AgentOptions _options;
    private readonly SiemServerClient _client;
    private readonly ECDsa _serverKey;
    private readonly TimeProvider _time;
    private readonly DateTimeOffset _startedUtc;
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);   // request id -> expiry
    private readonly Dictionary<string, Func<IEnumerable<AgentDiagnosticsFinding>>> _checks;
    private string? _lastFetchProblem;
    private Task? _running;

    private RemoteDiagnostics(AgentOptions options, SiemServerClient client, ECDsa serverKey, TimeProvider? time)
    {
        _options = options;
        _client = client;
        _serverKey = serverKey;
        _time = time ?? TimeProvider.System;
        _startedUtc = _time.GetUtcNow();
        _checks = new(StringComparer.Ordinal)
        {
            ["agent-status"] = AgentStatus,
            ["disk"] = Disk,
            ["server-connection"] = ServerConnection,
            ["log-sources"] = LogSources
        };
    }

    /// <summary>Null unless this host's own configuration switched it on.</summary>
    public static RemoteDiagnostics? TryCreate(AgentOptions options, SiemServerClient client, TimeProvider? time = null)
        => options.RemoteDiagnostics && ReadPublicKey(options.RemoteDiagnosticsPublicKey) is { } key ? new RemoteDiagnostics(options, client, key, time) : null;

    /// <summary>A NIST P-256 public key from base64, or null.</summary>
    public static ECDsa? ReadPublicKey(string? base64)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(base64 ?? string.Empty), out _);
            if (key.ExportParameters(false).Curve is { IsNamed: true } curve && (curve.Oid.Value == "1.2.840.10045.3.1.7" || curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256"))
            {
                return key;
            }
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            // Not a key.
        }

        key.Dispose();
        return null;
    }

    /// <summary>Fetches at most one request, runs or refuses it, and answers. Never throws for a bad request or a failed connection.</summary>
    public async Task PollAsync(CancellationToken cancellationToken = default)
    {
        SiemPostResult fetched = await _client.FetchDiagnosticsAsync(cancellationToken).ConfigureAwait(false);
        string? problem = fetched.Success ? null : $"HTTP {fetched.StatusCode}: {fetched.ErrorMessage}";
        if (problem != null && problem != _lastFetchProblem)
        {
            await Console.Error.WriteLineAsync($"[TUM-AGENT] Remote diagnostics could not be fetched: {problem}").ConfigureAwait(false);
        }

        _lastFetchProblem = problem;
        if (problem != null || string.IsNullOrWhiteSpace(fetched.ResponseBody))
        {
            return;
        }

        AgentDiagnosticsEnvelope? envelope = null;
        try
        {
            envelope = JsonSerializer.Deserialize(fetched.ResponseBody, AgentJsonContext.Default.AgentDiagnosticsEnvelope);
        }
        catch (JsonException)
        {
            // Refused below.
        }

        string? refusal = Check(envelope, out AgentDiagnosticsCommand? command);
        // The id outside the signature is only echoed back, so it must at least look like one.
        string? id = command?.RequestId ?? (envelope?.RequestId is { Length: 32 } claimed && claimed.All(char.IsAsciiHexDigitLower) ? claimed : null);
        var answer = refusal != null ? new AgentDiagnosticsResult { Refusal = refusal } : await RunAsync(() => Run(command!.Checks!), RunLimit, cancellationToken).ConfigureAwait(false);
        Console.WriteLine($"[TUM-AGENT] Remote diagnostics {id ?? "(no valid id)"}: {(answer.Refusal is { } why ? "refused, " + why : $"ran {string.Join(", ", command!.Checks!)}")}");
        if (id == null)
        {
            return;
        }

        SiemPostResult sent = await _client.SendDiagnosticsResultAsync(id, answer, cancellationToken).ConfigureAwait(false);
        if (!sent.Success)
        {
            await Console.Error.WriteLineAsync($"[TUM-AGENT] Remote diagnostics answer was not accepted (HTTP {sent.StatusCode}): {sent.ErrorMessage}").ConfigureAwait(false);
        }
    }

    /// <summary>Null when the request may run, otherwise the reason it may not. Accepting it uses its id up.</summary>
    public string? Check(AgentDiagnosticsEnvelope? envelope, out AgentDiagnosticsCommand? command)
    {
        command = null;
        if (envelope?.Payload is not { Length: > 0 and <= MaxPayloadLength } payload || envelope.Signature is not { Length: > 0 and <= 200 } signatureText)
        {
            return "malformed";
        }

        var signature = new byte[200];
        if (!Convert.TryFromBase64String(signatureText, signature, out int length) ||
            !_serverKey.VerifyData(Encoding.UTF8.GetBytes(SignatureContext + payload), signature.AsSpan(0, length), HashAlgorithmName.SHA256))
        {
            return "bad-signature";
        }

        AgentDiagnosticsCommand? read;
        try
        {
            read = JsonSerializer.Deserialize(payload, AgentJsonContext.Default.AgentDiagnosticsCommand);
        }
        catch (JsonException)
        {
            return "malformed";
        }

        if (read is not { RequestId: { Length: > 0 } id, Checks.Count: > 0, IssuedAtUtc: { } issued, ExpiresAtUtc: { } expires })
        {
            return "malformed";
        }

        if (!string.Equals(read.AgentId, _options.AgentId, StringComparison.OrdinalIgnoreCase))
        {
            return "wrong-agent";
        }

        DateTimeOffset now = _time.GetUtcNow();
        if (expires - issued > MaxLifetime)
        {
            return "lifetime-too-long";
        }

        if (now >= expires)
        {
            return "expired";
        }

        if (issued > now + ClockTolerance)
        {
            return "not-yet-valid";
        }

        // Ids are remembered in memory only, so nothing from before this start may run.
        if (issued < _startedUtc)
        {
            return "issued-before-start";
        }

        foreach (string old in _seen.Where(s => s.Value <= now).Select(s => s.Key).ToList())
        {
            _seen.Remove(old);
        }

        if (_seen.ContainsKey(id))
        {
            return "replayed";
        }

        if (read.Checks.Any(c => c == null || !_checks.ContainsKey(c)))
        {
            return "unknown-check";
        }

        _seen[id] = expires;
        command = read;
        return null;
    }

    /// <summary>Runs the checks within the limit. A file system that hangs keeps its thread, so nothing new starts until that one is back.</summary>
    public async Task<AgentDiagnosticsResult> RunAsync(Func<List<AgentDiagnosticsFinding>> checks, TimeSpan limit, CancellationToken cancellationToken = default)
    {
        if (_running is { IsCompleted: false })
        {
            return new AgentDiagnosticsResult { Refusal = "still-running" };
        }

        Task<List<AgentDiagnosticsFinding>> run = Task.Run(checks, cancellationToken);
        _running = run;
        try
        {
            return new AgentDiagnosticsResult { Findings = await run.WaitAsync(limit, cancellationToken).ConfigureAwait(false) };
        }
        catch (TimeoutException)
        {
            return new AgentDiagnosticsResult { Refusal = "timed-out" };
        }
    }

    /// <summary>Runs the named checks, each on its own: one that fails is reported as such.</summary>
    public List<AgentDiagnosticsFinding> Run(IReadOnlyList<string> checks)
    {
        var findings = new List<AgentDiagnosticsFinding>();
        foreach (string check in checks.Distinct(StringComparer.Ordinal))
        {
            try
            {
                findings.AddRange(_checks[check]().Select(f => f with { Check = check }));
            }
            catch (Exception ex)
            {
                findings.Add(new AgentDiagnosticsFinding { Check = check, Status = "unknown", Code = "check-failed", Value = ex.GetType().Name });
            }
        }

        // Problems first, so a long list of healthy files cannot push one out.
        return findings.Count <= MaxFindings ? findings : findings.OrderBy(f => f.Status == "problem" ? 0 : 1).Take(MaxFindings).ToList();
    }

    private static AgentDiagnosticsFinding Finding(string status, string code, string? value = null, string? subject = null)
        => new() { Status = status, Code = code, Value = value, Subject = subject };

    private IEnumerable<AgentDiagnosticsFinding> AgentStatus()
    {
        yield return Finding("ok", "version", AgentCliSupport.GetAgentVersion());
        yield return Finding("ok", "running-since", _startedUtc.ToString("O", CultureInfo.InvariantCulture));
        yield return Finding("ok", "os", RuntimeInformation.OSDescription);
    }

    private static IEnumerable<AgentDiagnosticsFinding> Disk()
    {
        var found = new List<AgentDiagnosticsFinding>();
        foreach (DriveInfo drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed))   // not a network share, which may hang
        {
            try
            {
                if (drive.IsReady && drive.TotalSize > 0)
                {
                    found.Add(DiskFinding(drive.Name, drive.AvailableFreeSpace, drive.TotalSize));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                found.Add(Finding("unknown", "disk-unreadable", subject: drive.Name));
            }
        }

        return found.Count > 0 ? found : [Finding("unknown", "no-disk-found")];
    }

    public static AgentDiagnosticsFinding DiskFinding(string name, long free, long total)
    {
        double freePercent = 100.0 * free / total;
        string value = string.Create(CultureInfo.InvariantCulture, $"{free / 1073741824.0:F1} / {total / 1073741824.0:F1} GB ({freePercent:F0}%)");
        return freePercent <= 100 - NearlyFullPercent ? Finding("problem", "disk-nearly-full", value, name) : Finding("ok", "disk-free", value, name);
    }

    private IEnumerable<AgentDiagnosticsFinding> ServerConnection()
    {
        // This request came over the connection, so it works now; what matters is how it has been.
        var server = new Uri(_options.ServerUrl);
        string address = server.GetLeftPart(UriPartial.Scheme) + server.Authority;   // without a user name or password
        yield return server.Scheme == Uri.UriSchemeHttp && !server.IsLoopback ? Finding("problem", "not-encrypted", address) : Finding("ok", "connected", address);

        yield return _client.EventsUnsentSeconds is > 0 and int seconds
            ? Finding("problem", "events-not-delivered", string.Create(CultureInfo.InvariantCulture, $"{seconds} s"))
            : Finding("ok", "events-delivered");
        if (_client.LastFailure is { } failure)
        {
            yield return Finding("ok", "last-failure", $"{failure.AtUtc:O} {failure.Reason}");
        }
    }

    private IEnumerable<AgentDiagnosticsFinding> LogSources()
    {
        var found = _options.LogFiles.Where(f => !string.IsNullOrWhiteSpace(f)).Select(f => LogFile(f.Trim())).ToList();
        if (_options.FalcoEnabled && !string.IsNullOrWhiteSpace(_options.FalcoAlertFilePath))
        {
            found.Add(LogFile(_options.FalcoAlertFilePath));
        }

        if (_options.EnableWindowsEventLog && OperatingSystem.IsWindows())
        {
            found.AddRange(_options.WindowsEventChannels.Select(channel => WindowsEventLogReader.TryOpen(channel) switch
            {
                0 => Finding("ok", "readable", subject: channel),
                5 => Finding("problem", "no-permission", subject: channel),
                15007 => Finding("problem", "not-found", subject: channel),
                int error => Finding("problem", "not-readable", new Win32Exception(error).Message, channel)
            }));
        }

        if (_options.EnableJournald && OperatingSystem.IsLinux())
        {
            // The journal itself, not whether a chosen unit has written lately.
            found.Add(SystemdJournaldReader.ResolveJournalctlPath() is null ? Finding("problem", "not-found", subject: "journalctl")
                : new SystemdJournaldReader([], null).CanRead() ? Finding("ok", "readable", subject: "journald")
                : Finding("problem", "not-readable", subject: "journald"));
        }

        return found.Count > 0 ? found : [Finding("problem", "no-log-sources")];
    }

    /// <summary>Opens the file the way the tailer does, and closes it without reading.</summary>
    private static AgentDiagnosticsFinding LogFile(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Finding("ok", "readable", subject: path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return Finding("problem", "not-found", subject: path);
        }
        catch (UnauthorizedAccessException)
        {
            return Finding("problem", "no-permission", subject: path);
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return Finding("problem", "not-readable", ex.GetType().Name, path);
        }
    }

    public void Dispose() => _serverKey.Dispose();
}
