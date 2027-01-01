// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <inheritdoc cref="IRemoteDiagnosticsService"/>
/// <remarks>
/// ponytail: requests and pauses are one JSON file rewritten on each change and guarded by one lock; move them to the
/// control-plane store when several servers share a fleet.
/// </remarks>
public sealed partial class RemoteDiagnosticsService : IRemoteDiagnosticsService, IDisposable
{
    /// <summary>First line of the signed bytes, so this key's signatures mean nothing anywhere else.</summary>
    public const string SignatureContext = "tum-remote-diagnostics-v1\n";

    /// <summary>How long an agent has to fetch and accept a request. An agent refuses a longer one.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>An answer may arrive this long after the request expired.</summary>
    private static readonly TimeSpan AnswerGrace = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan LimitWindow = TimeSpan.FromHours(1);
    public const int MinHourlyAgents = 5;
    public const double HourlyFleetShare = 0.05;
    public const int MaxFindings = 200;
    private const int KeptRequests = 200;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly bool _enabled;
    private readonly string _statePath;
    private readonly IAgentFleetService _fleet;
    private readonly ITamperProofLogStorage _ledger;
    private readonly ITenantContext? _tenants;
    private readonly IAlertDispatcher? _alerts;
    private readonly TimeProvider _time;
    private readonly ILogger<RemoteDiagnosticsService> _logger;
    private readonly SoftwareKeyCustody? _key;
    private readonly object _lock = new();
    private readonly SemaphoreSlim _recording = new(1, 1);   // one ledger-then-change at a time; a pause does not wait for it
    private readonly Dictionary<string, DateTimeOffset> _lastFetch = new(StringComparer.OrdinalIgnoreCase);
    private PersistedState _state = new();
    private string? _asking;   // tenant whose request is being recorded; a pause clears it, so a quick resume does not revive the request

    internal sealed class PersistedState
    {
        public List<DiagnosticsRequestDto> Requests { get; set; } = [];
        public Dictionary<string, DiagnosticsPauseDto> Pauses { get; set; } = [];

        /// <summary>By tenant: the hourly limit counts requests after this.</summary>
        public Dictionary<string, DateTimeOffset> ResumedAt { get; set; } = [];
    }

    public RemoteDiagnosticsService(
        IOptions<RemoteDiagnosticsOptions> options,
        IOptions<SiemServerOptions> server,
        IAgentFleetService fleet,
        ITamperProofLogStorage ledger,
        ILogger<RemoteDiagnosticsService> logger,
        ITenantContext? tenants = null,
        IAlertDispatcher? alerts = null,
        TimeProvider? time = null)
    {
        _enabled = options.Value.Enabled;
        _fleet = fleet;
        _ledger = ledger;
        _logger = logger;
        _tenants = tenants;
        _alerts = alerts;
        _time = time ?? TimeProvider.System;
        string storage = Path.Combine(AppContext.BaseDirectory, server.Value.StorageDirectory);   // as AgentFleetService; an absolute path stays
        _statePath = Path.Combine(storage, "remote-diagnostics.json");
        if (!_enabled)
        {
            return;   // no key file until the feature is switched on
        }

        _key = new SoftwareKeyCustody(string.IsNullOrWhiteSpace(options.Value.KeyPath) ? Path.Combine(storage, "keys", "diagnostics-signing.p8") : options.Value.KeyPath);
        try
        {
            if (File.Exists(_statePath))
            {
                _state = AotJson.Deserialize<PersistedState>(File.ReadAllText(_statePath), Json) ?? throw new JsonException("The file is empty.");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // A pause may have been in it: stay stopped until an operator resumes.
            _logger.LogError(ex, "Remote diagnostics state could not be read; diagnostics are paused for every tenant.");
            _state = new PersistedState();
            _state.Pauses[TenantIds.Default] = new DiagnosticsPauseDto { TenantId = TenantIds.Default, AtUtc = _time.GetUtcNow(), Reason = "state-unreadable" };
        }
    }

    private string Caller => TenantIds.Normalize(_tenants?.TenantId);

    private static bool Sees(string caller, string tenant) => caller == TenantIds.Default || caller == tenant;

    public DiagnosticsStatusDto GetStatus()
    {
        if (!_enabled)
        {
            return new DiagnosticsStatusDto();
        }

        string caller = Caller;
        DateTimeOffset now = _time.GetUtcNow();
        lock (_lock)
        {
            return new DiagnosticsStatusDto
            {
                Enabled = true,
                PublicKey = Convert.ToBase64String(_key!.PublicKeySpki),
                Pause = PauseOf(caller),
                TenantPauses = caller == TenantIds.Default ? _state.Pauses.Values.Where(p => p.TenantId != TenantIds.Default).OrderBy(p => p.TenantId, StringComparer.Ordinal).ToList() : [],
                ListeningAgentIds = _lastFetch.Where(f => now - f.Value <= Lifetime && _fleet.GetEnrolledAgent(f.Key) is { } a && Sees(caller, a.TenantId)).Select(f => f.Key).Order(StringComparer.Ordinal).ToList(),
                Requests = _state.Requests.Where(r => Sees(caller, r.TenantId)).OrderByDescending(r => r.RequestedAtUtc).Take(KeptRequests).Select(r => AsOf(r, now)).ToList()
            };
        }
    }

    public async Task<DiagnosticsRequestDto> RequestAsync(string agentId, string actor, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        RequireEnabled();
        string caller = Caller;
        AgentSummaryDto agent = _fleet.GetEnrolledAgent(agentId) is { } found && Sees(caller, found.TenantId)
            ? found
            : throw new KeyNotFoundException("No such agent.");

        await _recording.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            DateTimeOffset now = _time.GetUtcNow();
            int limit = HourlyLimit(agent.TenantId);
            bool tripped;
            lock (_lock)
            {
                RequireNotPaused(agent.TenantId);
                if (!_lastFetch.TryGetValue(agent.AgentId, out var fetched) || now - fetched > Lifetime)
                {
                    throw new InvalidOperationException("The agent does not ask for checks: they are switched off on it, or it is offline.");
                }

                if (_state.Requests.Exists(r => r.AgentId == agent.AgentId && AsOf(r, now).State is DiagnosticsStates.Queued or DiagnosticsStates.Sent))
                {
                    throw new InvalidOperationException("A check of this agent is already under way.");
                }

                DateTimeOffset since = now - LimitWindow;
                if (_state.ResumedAt.TryGetValue(agent.TenantId, out var resumed) && resumed > since)
                {
                    since = resumed;
                }

                tripped = _state.Requests.Where(r => r.TenantId == agent.TenantId && r.RequestedAtUtc > since).Select(r => r.AgentId).Append(agent.AgentId).Distinct().Count() > limit;
                if (tripped)
                {
                    PauseNoLock(new DiagnosticsPauseDto { TenantId = agent.TenantId, AtUtc = now, Reason = "limit" });
                }

                _asking = agent.TenantId;
            }

            if (tripped)
            {
                await ReportTripAsync(agent.TenantId, actor, limit).ConfigureAwait(false);
                throw new InvalidOperationException($"More than {limit} agents within an hour: diagnostics are paused until an operator resumes them.");
            }

            var request = new DiagnosticsRequestDto
            {
                RequestId = RandomNumberGenerator.GetHexString(32, lowercase: true),
                AgentId = agent.AgentId,
                TenantId = agent.TenantId,
                RequestedBy = actor,
                RequestedAtUtc = now,
                ExpiresAtUtc = now + Lifetime
            };
            await RecordAsync(agent.TenantId, "DIAGNOSTICS_REQUESTED", actor,
                $"Remote diagnostics requested. request={request.RequestId} agent={agent.AgentId} checks={string.Join(',', DiagnosticsChecks.All)} expires={request.ExpiresAtUtc:O}", cancellationToken).ConfigureAwait(false);
            lock (_lock)
            {
                if (_asking == null)
                {
                    throw new InvalidOperationException("Remote diagnostics were paused.");   // while the ledger was written
                }

                Save([.. _state.Requests, request]);
            }

            return request;
        }
        finally
        {
            _recording.Release();
        }
    }

    public SignedDiagnosticsCommand? TakeNext(AgentSummaryDto agent)
    {
        if (!_enabled)
        {
            return null;
        }

        DateTimeOffset now = _time.GetUtcNow();
        lock (_lock)
        {
            _lastFetch[agent.AgentId] = now;
            var request = _state.Requests.Find(r => r.AgentId == agent.AgentId && r.TenantId == agent.TenantId && AsOf(r, now).State == DiagnosticsStates.Queued);
            if (request == null || PauseOf(agent.TenantId) != null)
            {
                return null;
            }

            // Stored first: after a restart it must not go out a second time.
            Save(Replace(request, request with { State = DiagnosticsStates.Sent }));
            string payload = AotJson.Serialize(new DiagnosticsCommandPayload
            {
                RequestId = request.RequestId,
                AgentId = request.AgentId,
                TenantId = request.TenantId,
                Checks = DiagnosticsChecks.All,
                IssuedAtUtc = request.RequestedAtUtc,
                ExpiresAtUtc = request.ExpiresAtUtc
            }, Json);
            return new SignedDiagnosticsCommand
            {
                RequestId = request.RequestId,
                Payload = payload,
                Signature = Convert.ToBase64String(_key!.Sign(Encoding.UTF8.GetBytes(SignatureContext + payload)))
            };
        }
    }

    public async Task<bool> CompleteAsync(AgentSummaryDto agent, string requestId, DiagnosticsResultRequest result, CancellationToken cancellationToken = default)
    {
        if (!_enabled)
        {
            return false;
        }

        ArgumentNullException.ThrowIfNull(result);
        var findings = (result.Findings ?? []).Select(Checked).ToList();
        if (findings.Count > MaxFindings || result.Refusal is { } refusal && !Code().IsMatch(refusal) || result.Refusal == null && findings.Count == 0)
        {
            throw new ArgumentException($"An answer needs a refusal code or 1 to {MaxFindings} findings.");
        }

        await _recording.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            DateTimeOffset now = _time.GetUtcNow();
            DiagnosticsRequestDto? request;
            lock (_lock)
            {
                request = _state.Requests.Find(r => r.RequestId == requestId && r.AgentId == agent.AgentId && r.TenantId == agent.TenantId);
            }

            if (request?.CompletedAtUtc != null)
            {
                return true;   // the agent sent its answer again; the first one stands
            }

            if (request == null || AsOf(request, now).State != DiagnosticsStates.Sent)
            {
                return false;
            }

            var completed = request with
            {
                State = result.Refusal == null ? DiagnosticsStates.Done : DiagnosticsStates.Refused,
                CompletedAtUtc = now,
                Refusal = result.Refusal,
                Findings = result.Refusal == null ? findings : []
            };
            string outcome = result.Refusal is { } code ? $"refused={code}" : $"findings={findings.Count} problems={findings.Count(f => f.Status == "problem")}";
            await RecordAsync(agent.TenantId, "DIAGNOSTICS_ANSWERED", $"agent:{agent.AgentId}", $"Remote diagnostics answered. request={request.RequestId} agent={agent.AgentId} {outcome}", cancellationToken).ConfigureAwait(false);
            lock (_lock)
            {
                Save(Replace(request, completed));
            }

            return true;
        }
        finally
        {
            _recording.Release();
        }
    }

    public async Task PauseAsync(string actor, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        RequireEnabled();
        string tenant = Caller;
        lock (_lock)
        {
            PauseNoLock(new DiagnosticsPauseDto { TenantId = tenant, AtUtc = _time.GetUtcNow(), By = actor, Reason = "operator" });
        }

        // Stopped already: a ledger that cannot write must not keep it running.
        await TryRecordAsync(tenant, "DIAGNOSTICS_PAUSED", actor, $"Remote diagnostics paused. tenant={tenant}").ConfigureAwait(false);
    }

    public async Task ResumeAsync(string actor, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        RequireEnabled();
        string tenant = Caller;
        List<DiagnosticsPauseDto> ending;
        lock (_lock)
        {
            if (tenant != TenantIds.Default && _state.Pauses.GetValueOrDefault(TenantIds.Default) is { } platform && Covers(platform, tenant))
            {
                throw new InvalidOperationException("Diagnostics are paused by the platform's operators.");
            }

            ending = _state.Pauses.Values.Where(p => p.TenantId == tenant || tenant == TenantIds.Default && p.Reason == "limit").ToList();
        }

        foreach (var pause in ending)
        {
            await RecordAsync(pause.TenantId, "DIAGNOSTICS_RESUMED", actor, $"Remote diagnostics resumed. tenant={pause.TenantId} paused={pause.AtUtc:O} reason={pause.Reason}", cancellationToken).ConfigureAwait(false);
        }

        lock (_lock)
        {
            DateTimeOffset now = _time.GetUtcNow();
            var pauses = new Dictionary<string, DiagnosticsPauseDto>(_state.Pauses);
            var resumed = new Dictionary<string, DateTimeOffset>(_state.ResumedAt);
            foreach (var pause in ending.Where(p => pauses.GetValueOrDefault(p.TenantId) == p))   // a newer pause stays
            {
                pauses.Remove(pause.TenantId);
                resumed[pause.TenantId] = now;
            }

            Save(_state.Requests, pauses, resumed);
        }
    }

    public void Dispose()
    {
        _key?.Dispose();
        _recording.Dispose();
    }

    private void RequireEnabled()
    {
        if (!_enabled)
        {
            throw new InvalidOperationException("Remote diagnostics are switched off on this server.");
        }
    }

    private void RequireNotPaused(string tenant)
    {
        if (PauseOf(tenant) != null)
        {
            throw new InvalidOperationException("Remote diagnostics are paused.");
        }
    }

    /// <summary>The platform's pause covers every tenant, but the hourly limit only the tenant that reached it.</summary>
    private static bool Covers(DiagnosticsPauseDto pause, string tenant) => pause.TenantId == tenant || pause.TenantId == TenantIds.Default && pause.Reason != "limit";

    /// <summary>Caller holds <see cref="_lock"/>.</summary>
    private DiagnosticsPauseDto? PauseOf(string tenant)
        => _state.Pauses.GetValueOrDefault(TenantIds.Default) is { } platform && Covers(platform, tenant) ? platform : _state.Pauses.GetValueOrDefault(tenant);

    private int HourlyLimit(string tenant)
    {
        using var scope = TenantScope.Use(tenant);
        int fleet = _fleet.GetFleetSummary().Agents.Count(a => a.TenantId == tenant);
        return Math.Max(MinHourlyAgents, (int)Math.Floor(fleet * HourlyFleetShare));
    }

    private static DiagnosticsRequestDto AsOf(DiagnosticsRequestDto request, DateTimeOffset now) => request.State switch
    {
        DiagnosticsStates.Queued when now >= request.ExpiresAtUtc => request with { State = DiagnosticsStates.Expired },
        DiagnosticsStates.Sent when now >= request.ExpiresAtUtc + AnswerGrace => request with { State = DiagnosticsStates.Expired },
        _ => request
    };

    private List<DiagnosticsRequestDto> Replace(DiagnosticsRequestDto old, DiagnosticsRequestDto updated)
        => _state.Requests.Select(r => r.RequestId == old.RequestId ? updated : r).ToList();

    /// <summary>Pauses and withdraws what no agent has fetched; in force even when it cannot be stored. Caller holds <see cref="_lock"/>.</summary>
    private void PauseNoLock(DiagnosticsPauseDto pause)
    {
        var pauses = new Dictionary<string, DiagnosticsPauseDto>(_state.Pauses) { [pause.TenantId] = pause };
        if (_asking is { } asking && Covers(pause, asking))
        {
            _asking = null;
        }

        var requests = _state.Requests.Select(r => r.State == DiagnosticsStates.Queued && Covers(pause, r.TenantId) ? r with { State = DiagnosticsStates.Cancelled } : r).ToList();
        try
        {
            Save(requests, pauses, _state.ResumedAt);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _state = new PersistedState { Requests = requests, Pauses = pauses, ResumedAt = _state.ResumedAt };
            _logger.LogError(ex, "The remote diagnostics pause could not be stored; it holds until this server restarts.");
        }
    }

    private void Save(List<DiagnosticsRequestDto> requests) => Save(requests, _state.Pauses, _state.ResumedAt);

    /// <summary>Stores the state, then makes it live. The last hour is kept whole for the limit. Caller holds <see cref="_lock"/>.</summary>
    private void Save(List<DiagnosticsRequestDto> requests, Dictionary<string, DiagnosticsPauseDto> pauses, Dictionary<string, DateTimeOffset> resumedAt)
    {
        DateTimeOffset since = _time.GetUtcNow() - LimitWindow;
        int old = requests.Count - KeptRequests;
        var next = new PersistedState { Requests = requests.Where((r, i) => i >= old || r.RequestedAtUtc > since).ToList(), Pauses = pauses, ResumedAt = resumedAt };
        string tmp = _statePath + ".tmp";
        File.WriteAllText(tmp, AotJson.Serialize(next, Json));
        File.Move(tmp, _statePath, overwrite: true);
        _state = next;
    }

    /// <summary>The agent's words are untrusted: known check and status, a plain code, and short text without control characters.</summary>
    private static DiagnosticsFindingDto Checked(DiagnosticsFindingDto? finding)
    {
        if (finding == null || !DiagnosticsChecks.All.Contains(finding.Check) || finding.Status is not ("ok" or "problem" or "unknown") || finding.Code == null || !Code().IsMatch(finding.Code))
        {
            throw new ArgumentException("A finding has an unknown check, status or code.");
        }

        return finding with { Subject = Short(finding.Subject), Value = Short(finding.Value) };

        static string? Short(string? text) => text is null ? null : LogText.Sanitize(text.Length > 260 ? text[..260] : text);
    }

    [GeneratedRegex("^[a-z][a-z0-9-]{0,39}\\z")]
    private static partial Regex Code();

    private async Task ReportTripAsync(string tenant, string actor, int limit)
    {
        string text = $"Remote diagnostics paused by the hourly limit. tenant={tenant} limit={limit} agents";
        await TryRecordAsync(tenant, "DIAGNOSTICS_LIMIT_REACHED", actor, text).ConfigureAwait(false);
        try
        {
            if (_alerts != null)
            {
                using var scope = TenantScope.Use(tenant);
                await _alerts.DispatchAlertAsync(new AlertNotification
                {
                    Title = "Remote diagnostics paused",
                    Description = $"{LogText.Sanitize(actor)} asked for checks on more than {limit} agents within an hour. No further checks go out until an operator resumes them.",
                    SeverityBand = RiskSeverityBand.High,
                    RiskScore = 80,
                    ClientIp = "0.0.0.0",
                    StandardAction = "DIAGNOSTICS_LIMIT_REACHED"
                }, CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "The remote diagnostics limit alert could not be sent.");
        }
    }

    private Task RecordAsync(string tenant, string eventName, string actor, string payload, CancellationToken cancellationToken)
        => ((_ledger as ILedgerStorageTargetProvider)?.ResolveStorageForTarget(tenant) ?? _ledger).AppendEntryAsync(new TumLogEntry
        {
            EventName = eventName,
            StandardAction = eventName,
            Category = LogCategory.AuditTrail,
            Severity = "Warning",
            ApplicationName = "TUM-SIEM-DIAGNOSTICS",
            UserId = actor,
            TimestampUtc = _time.GetUtcNow(),
            PayloadSanitized = payload
        }, cancellationToken);

    private async Task TryRecordAsync(string tenant, string eventName, string actor, string payload)
    {
        try
        {
            await RecordAsync(tenant, eventName, actor, payload, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Audit record {Event} could not be written.", eventName);
        }
    }
}
