// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// SOAR containment playbooks. Alerts that match a playbook's trigger create a run; containment steps wait for an
/// analyst's justified approval unless the playbook opts out, and a run left waiting past its SLA is escalated once
/// through the alert channels. Isolate/revoke/block steps are performed by the automation behind the playbook's
/// webhook (EDR, IdP, firewall); every run, decision, step and escalation is written to the WORM ledger.
/// ponytail: playbooks persist to a JSON file; runs are in memory (capped) with the ledger as the durable record.
/// </summary>
public sealed partial class SoarPlaybookService : ISoarPlaybookService
{
    public const string HttpClientName = "soar-webhook";
    public const int MaxRuns = 2_000;
    public const int MinJustificationLength = 10;
    private static readonly Regex IdPattern = new("^[a-z0-9][a-z0-9-]{1,62}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));
    /// <summary>
    /// The body posted to a playbook's automation webhook (camelCase on the wire). <see cref="DeliveryId"/> is the
    /// idempotency key (also in the Idempotency-Key header); <see cref="CallbackPath"/> is where the automation reports
    /// the outcome, signed like the webhook.
    /// </summary>
    internal sealed record WebhookPayload(string RunId, string PlaybookId, string Action, string Target, string? ApprovedBy, string Alert, string Severity,
        string DeliveryId, string CallbackPath)
    {
        /// <summary>When this block ends. An unblock-ip follows, but set it as the rule's own lifetime too where the firewall can.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public DateTimeOffset? ExpiresAtUtc { get; init; }
    }

    /// <summary>Headers of a signed webhook or callback: unix seconds, and "sha256=" + hex HMAC of "{timestamp}.{body}".</summary>
    public const string TimestampHeader = SoarHeaders.Timestamp;
    public const string SignatureHeader = SoarHeaders.Signature;
    public const string DeliveryHeader = SoarHeaders.Delivery;

    /// <summary>A callback whose timestamp is further than this from now is refused (replay window).</summary>
    public const int CallbackMaxAgeSeconds = 300;

    public const int MinSigningKeyLength = 32;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private static readonly JsonSerializerOptions WebhookJson = new(JsonSerializerDefaults.Web);

    private Dictionary<string, SoarPlaybookDto> _playbooks = new(StringComparer.Ordinal);   // replaced only after a successful save
    private readonly HashSet<string> _escalating = new(StringComparer.Ordinal);
    private readonly HashSet<string> _escalationDelivered = new(StringComparer.Ordinal);   // survives run-state restores
    private readonly HashSet<string> _deciding = new(StringComparer.Ordinal);              // the ledger has not answered yet
    private readonly Dictionary<string, SoarRunDto> _runs = new(StringComparer.Ordinal);
    // Webhooks whose step is not stored yet, each with the report that overtook it, if any.
    private readonly Dictionary<(string Run, string Delivery), (string Status, string Detail)?> _sent = [];
    private readonly object _lock = new();
    private readonly string _storePath;
    private readonly ITamperProofLogStorage _ledger;
    private readonly IHttpClientFactory _http;
    private readonly ILogger<SoarPlaybookService> _logger;
    private readonly TimeProvider _time;
    private readonly OtActuationLock _otLock;
    private readonly IAgentFleetService? _agentFleet;
    private readonly ITenantContext? _tenants;
    private readonly IGuardrailService? _guardrails;
    private IAlertDispatcher? _notifier;
    private readonly string? _signingKey;

    public SoarPlaybookService(ITamperProofLogStorage ledger, IHttpClientFactory http, IOptions<SiemServerOptions> options,
        ILogger<SoarPlaybookService> logger, TimeProvider? timeProvider = null, OtActuationLock? otLock = null,
        IAgentFleetService? agentFleet = null, ITenantContext? tenants = null, IGuardrailService? guardrails = null)
    {
        _guardrails = guardrails;
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _otLock = otLock ?? new OtActuationLock();
        _agentFleet = agentFleet;
        _tenants = tenants;
        var opts = options?.Value ?? new SiemServerOptions();
        _signingKey = string.IsNullOrWhiteSpace(opts.SoarWebhookSigningKey) ? null : opts.SoarWebhookSigningKey;
        if (_signingKey is { Length: < MinSigningKeyLength })
        {
            throw new ArgumentException($"Siem:SoarWebhookSigningKey must be at least {MinSigningKeyLength} characters.", nameof(options));
        }

        string dir = Path.IsPathRooted(opts.StorageDirectory) ? opts.StorageDirectory : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        Directory.CreateDirectory(dir);
        _storePath = Path.Combine(dir, "soar_playbooks.json");
        if (File.Exists(_storePath))
        {
            foreach (var p in AotJson.Deserialize<List<SoarPlaybookDto>>(File.ReadAllText(_storePath), Json) ?? [])
            {
                _playbooks[p.Id] = p;
            }
        }

        _blocksPath = Path.Combine(dir, "soar_blocks.json");
        if (File.Exists(_blocksPath))
        {
            _blocks = AotJson.Deserialize<List<StoredBlock>>(File.ReadAllText(_blocksPath), Json) ?? [];
        }
    }

    /// <summary>The channels notify/escalation steps use (the dispatcher below the SOAR trigger, so SOAR alerts don't re-trigger).</summary>
    internal void AttachNotifier(IAlertDispatcher notifier) => _notifier = notifier;

    public IReadOnlyList<SoarPlaybookDto> GetPlaybooks()
    {
        lock (_lock)
        {
            return _playbooks.Values.OrderBy(p => p.Id, StringComparer.Ordinal).ToList();
        }
    }

    public SoarPlaybookDto UpsertPlaybook(SoarPlaybookDto playbook, string actor)
    {
        ArgumentNullException.ThrowIfNull(playbook);
        Validate(playbook);
        ValidateAutoBlock(playbook, canSign: _signingKey != null);
        lock (_lock)
        {
            // Persist first; the live set changes only when the file commit succeeded.
            var candidate = new Dictionary<string, SoarPlaybookDto>(_playbooks, StringComparer.Ordinal) { [playbook.Id] = playbook };
            Save(candidate);
            _playbooks = candidate;
        }

        Audit("SOAR.PLAYBOOK_SAVED", actor, $"playbook={playbook.Id} enabled={playbook.Enabled} requiresApproval={playbook.RequiresApproval} autoBlock={AutoBlockSummary(playbook.AutoBlock)} steps={string.Join(",", playbook.Steps.Select(s => s.Action))}");
        return playbook;
    }

    public bool DeletePlaybook(string id, string actor)
    {
        bool removed;
        lock (_lock)
        {
            removed = _playbooks.ContainsKey(id);
            if (removed)
            {
                var candidate = new Dictionary<string, SoarPlaybookDto>(_playbooks, StringComparer.Ordinal);
                candidate.Remove(id);
                Save(candidate);
                _playbooks = candidate;
            }
        }

        if (removed)
        {
            Audit("SOAR.PLAYBOOK_DELETED", actor, $"playbook={id}");
        }

        return removed;
    }

    public IReadOnlyList<SoarRunDto> GetRuns(string? status = null)
    {
        string? callerTenant = _tenants != null ? TenantIds.Normalize(_tenants.TenantId) : null;
        bool filterTenant = callerTenant != null && callerTenant != TenantIds.Default;
        lock (_lock)
        {
            return _runs.Values
                .Where(r => (status == null || string.Equals(r.Status, status, StringComparison.OrdinalIgnoreCase)) &&
                            (!filterTenant || string.Equals(TenantIds.Normalize(r.TenantId), callerTenant, StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(r => r.CreatedAtUtc).ToList();
        }
    }

    /// <summary>Creates a run for every enabled playbook the alert triggers; auto-runs those that don't require approval.</summary>
    public async Task OnAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        if (alert.StandardAction.StartsWith("SOAR_", StringComparison.OrdinalIgnoreCase))
        {
            return;   // SOAR's own notifications never trigger playbooks
        }

        List<SoarPlaybookDto> matching;
        lock (_lock)
        {
            // Automatic blocks first: nothing that another playbook waits for may hold them up.
            matching = _playbooks.Values.Where(p => p.Enabled && Matches(p.Trigger, alert)).OrderBy(p => p.AutoBlock == null).ToList();
        }

        var pending = new List<Task>();
        string originatingTenant = (_ledger as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default;
        foreach (var playbook in matching)
        {
            DateTimeOffset now = _time.GetUtcNow();
            var run = new SoarRunDto
            {
                Id = Guid.NewGuid().ToString("N"),
                PlaybookId = playbook.Id,
                PlaybookName = playbook.Name,
                AlertTitle = LogText.Sanitize(alert.Title),
                AlertSeverity = alert.SeverityBand.ToString(),
                ClientIp = alert.ClientIp,
                UserId = alert.LogEntry?.UserId,
                Host = ResolveIsolationHost(alert.LogEntry, originatingTenant),
                TenantId = originatingTenant,
                Definition = playbook,
                DefinitionSha256 = DefinitionDigest(playbook),
                Status = playbook.RequiresApproval ? SoarRunStatuses.AwaitingApproval : SoarRunStatuses.Running,
                CreatedAtUtc = now,
                SlaDueUtc = now.AddMinutes(playbook.SlaMinutes)
            };
            bool admitted;
            lock (_lock)
            {
                if (_runs.Count >= MaxRuns)
                {
                    // Only finished runs may be evicted; awaiting and running ones are live work, and a rejection that is
                    // not recorded yet may still be taken back.
                    foreach (var old in _runs.Values.Where(r => r.Status is SoarRunStatuses.Completed or SoarRunStatuses.Failed or SoarRunStatuses.Rejected && !_deciding.Contains(r.Id))
                                 .OrderBy(r => r.CreatedAtUtc).Take(MaxRuns / 10).Select(r => r.Id).ToList())
                    {
                        _runs.Remove(old);
                        _escalationDelivered.Remove(old);   // markers live only as long as their run
                    }
                }

                admitted = _runs.Count < MaxRuns;
                if (admitted)
                {
                    _runs[run.Id] = run;
                }
            }

            if (!admitted)
            {
                // Bounded admission: the backlog of live runs is full. The alert itself goes out all the same.
                Audit("SOAR.RUN_DROPPED", null, $"playbook={playbook.Id} alert=\"{run.AlertTitle}\" reason=run backlog full ({MaxRuns} live runs)");
                continue;
            }

            Audit("SOAR.RUN_CREATED", null, $"run={run.Id} playbook={playbook.Id} definitionSha256={run.DefinitionSha256} alert=\"{run.AlertTitle}\" status={run.Status}");
            if (!playbook.RequiresApproval)
            {
                pending.Add(ExecuteAsync(run, playbook, cancellationToken));   // its notify step may take long; the next playbook does not wait
            }
            else if (playbook.AutoBlock != null)
            {
                lock (_lock)
                {
                    CountDetection(playbook, originatingTenant, alert.ClientIp);
                }

                pending.Add(await TryAutoBlockAsync(run.Id, cancellationToken).ConfigureAwait(false));
            }
        }

        await Task.WhenAll(pending).ConfigureAwait(false);
    }

    public Task<SoarRunDto> ApproveAsync(string runId, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(runId, actor, justification, approve: true, cancellationToken);

    public Task<SoarRunDto> RejectAsync(string runId, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(runId, actor, justification, approve: false, cancellationToken);

    private async Task<SoarRunDto> DecideAsync(string runId, string actor, string justification, bool approve, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            throw new ArgumentException("An authenticated operator is required.");
        }

        string reason = LogText.Sanitize(justification?.Trim());
        if (reason.Length < MinJustificationLength)
        {
            throw new ArgumentException($"A justification of at least {MinJustificationLength} characters is required.");
        }

        SoarRunDto run;
        SoarRunDto previous;
        lock (_lock)
        {
            if (!_runs.TryGetValue(runId, out var current))
            {
                throw new KeyNotFoundException($"SOAR run '{runId}' was not found.");
            }

            if (_tenants != null)
            {
                string callerTenant = TenantIds.Normalize(_tenants.TenantId);
                string runTenant = TenantIds.Normalize(current.TenantId);
                if (callerTenant != TenantIds.Default &&
                    !string.Equals(callerTenant, runTenant, StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException($"SOAR run '{runId}' belongs to another tenant.");
                }
            }

            if (current.Status != SoarRunStatuses.AwaitingApproval)
            {
                throw new InvalidOperationException($"SOAR run '{runId}' is not awaiting approval ({current.Status}).");
            }

            previous = current;
            run = current with
            {
                Status = approve ? SoarRunStatuses.Running : SoarRunStatuses.Rejected,
                DecidedBy = actor,
                Justification = reason
            };
            _runs[runId] = run;
            _deciding.Add(runId);
        }

        // The decision is durable before any step runs. If the ledger refuses it, the run goes back to awaiting approval
        // (nothing executed) so the decision can be retried; a retry after an uncertain write records the attempt again.
        try
        {
            await _ledger.AppendEntryAsync(AuditEntry(approve ? "SOAR.APPROVED" : "SOAR.REJECTED", actor,
                $"run={run.Id} playbook={run.PlaybookId} definitionSha256={run.DefinitionSha256} auto={run.AutoDecision ?? "none"} justification=\"{reason}\""), CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            lock (_lock)
            {
                // Only the decision is taken back: the automatic one may have changed meanwhile.
                _runs[runId] = _runs[runId] with
                {
                    Status = previous.Status,
                    DecidedBy = previous.DecidedBy,
                    Justification = previous.Justification,
                    Escalated = previous.Escalated || _escalationDelivered.Contains(runId)
                };
            }

            throw;
        }
        finally
        {
            lock (_lock)
            {
                _deciding.Remove(runId);
            }
        }

        // Executes the definition the alert triggered and the approver saw, not whatever the playbook says now.
        if (approve)
        {
            return await ExecuteAsync(run, run.Definition, cancellationToken).ConfigureAwait(false);
        }

        lock (_lock)
        {
            return _runs.GetValueOrDefault(runId, run);   // the automatic decision may have changed meanwhile
        }
    }

    private async Task<SoarRunDto> ExecuteAsync(SoarRunDto run, SoarPlaybookDto playbook, CancellationToken cancellationToken)
    {
        string tenantId = string.IsNullOrWhiteSpace(run.TenantId) ? TenantIds.Default : run.TenantId;

        for (int stepIndex = 0; stepIndex < playbook.Steps.Count; stepIndex++)
        {
            var step = playbook.Steps[stepIndex];
            string? target = TargetOf(run, step);

            SoarStepResultDto result;
            if (string.IsNullOrWhiteSpace(target))
            {
                result = new SoarStepResultDto { Action = step.Action, Target = step.Target, Succeeded = false, Detail = $"The alert has no {step.Target} to act on." };
            }
            else if (step.Action == SoarActionKinds.BlockIp && NormalizeIp(target) == null)
            {
                result = new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = false, Detail = IPAddress.TryParse(target.Trim(), out _)
                    ? "This address can be read in more than one way, so it was not sent. Block it by hand."
                    : "This is not a single IP address, so it was not sent." };
            }
            else if (step.Action == SoarActionKinds.Notify)
            {
                using var scope = TenantScope.Use(tenantId);
                int delivered = _notifier == null ? 0 : await _notifier.DispatchAlertAsync(new AlertNotification
                {
                    Title = $"SOAR {playbook.Name}: {run.AlertTitle}",
                    Description = $"Playbook {playbook.Id} run {run.Id} for {target}.",
                    SeverityBand = RiskSeverityBand.High,
                    RiskScore = ScoreOf(RiskSeverityBand.High),
                    ClientIp = run.ClientIp ?? "0.0.0.0",
                    StandardAction = "SOAR_NOTIFY"
                }, cancellationToken).ConfigureAwait(false);
                result = new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = delivered > 0, Detail = $"Delivered to {delivered} channel(s)." };
            }
            else
            {
                ITamperProofLogStorage? targetLedger = null;
                IReadOnlyList<TumLogEntry> recent;
                try
                {
                    targetLedger = (_ledger as ILedgerStorageTargetProvider)?.ResolveStorageForTarget(tenantId) ?? _ledger;
                    recent = await targetLedger.GetRecentEntriesAsync(250, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    string detail = ex is OperationCanceledException
                        ? "OT safety verification cancelled; containment aborted."
                        : $"OT safety verification failed closed: {LogText.Sanitize(ex.Message)}";
                    result = new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = false, Detail = detail };
                    StoreStep(run.Id, result);
                    AuditToLedger(targetLedger ?? _ledger, "SOAR.OT_SAFETY_FAILED", run.DecidedBy, $"run={run.Id} tenant={tenantId} action={step.Action} target={LogText.Sanitize(target)} detail=\"{detail}\"");
                    break;
                }

                if (_otLock.Protects(target, recent, tenantId))
                {
                    result = new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = false, Detail = OtActuationLock.HandoffNotice };
                    StoreStep(run.Id, result);
                    AuditToLedger(targetLedger, "SOAR.OT_SAFETY_LOCKED", run.DecidedBy, $"run={run.Id} tenant={tenantId} action={step.Action} target={LogText.Sanitize(target)} detail=\"{OtActuationLock.HandoffNotice}\"");
                    break;
                }

                bool approvedBlock = step.Action == SoarActionKinds.BlockIp && run.AutoDecision != SoarAutoDecisions.Blocked;
                if (approvedBlock)
                {
                    await EnterAsync(target).ConfigureAwait(false);   // an unblock that is on its way must arrive first
                }

                try
                {
                    Action? undo = null;
                    // After the wait above, so that rules saved meanwhile count. An analyst's approval answers "needs
                    // approval", never a denial.
                    var verdict = await RecordGuardrailAsync(run, step, target, EvaluateGuardrails(run, step, target)).ConfigureAwait(false);
                    bool held = verdict.Denied || (verdict.NeedsAnalyst && run.DecidedBy is null or AutoActor);
                    string? refusal = held ? NotSent + verdict.Reason : null;
                    if (!held && approvedBlock)
                    {
                        (undo, refusal) = ReserveApprovedBlock(run, target, playbook.WebhookUrl ?? string.Empty);
                    }
                    else if (!held && step.Action == SoarActionKinds.BlockIp)
                    {
                        lock (_lock)
                        {
                            refusal = IsLive(run) ? null : PlaybookChanged;   // an administrator may have switched it off meanwhile
                        }
                    }

                    result = refusal != null
                        ? new SoarStepResultDto { Action = step.Action, Target = target, Succeeded = false, Detail = refusal }
                        : await CallWebhookAsync(playbook, run, stepIndex, step.Action, target, cancellationToken).ConfigureAwait(false);
                    if (approvedBlock && result.Succeeded)
                    {
                        RecordApprovedBlock(run, target, playbook.WebhookUrl!);
                    }
                    else if (result.Refused)
                    {
                        undo?.Invoke();   // after a lost answer the block stays, unconfirmed: it may be in force
                    }
                }
                finally
                {
                    if (approvedBlock)
                    {
                        Exit(target);
                    }
                }

                if (result.DeliveryId != null)   // it was ordered
                {
                    string outcome = result.Succeeded ? GuardrailOutcomes.Succeeded : GuardrailOutcomes.Failed;
                    await RecordGuardrailAsync(run, step, target, EvaluateGuardrails(run, step, target, outcome), outcome).ConfigureAwait(false);
                }
            }

            StoreStep(run.Id, result);
            Audit("SOAR.STEP", run.DecidedBy, $"run={run.Id} definitionSha256={run.DefinitionSha256} action={result.Action} target={LogText.Sanitize(result.Target)} ok={result.Succeeded} detail=\"{LogText.Sanitize(result.Detail)}\"");
            if (!result.Succeeded)
            {
                break;   // containment is ordered: a failed step stops the rest
            }
        }

        lock (_lock)
        {
            // The stored record has what happened while the steps ran: their results, reports on them and an escalation.
            var stored = _runs[run.Id];
            run = stored with
            {
                Status = stored.Results.All(r => r.Succeeded) ? SoarRunStatuses.Completed : SoarRunStatuses.Failed,
                Escalated = stored.Escalated || _escalationDelivered.Contains(run.Id)
            };
            _runs[run.Id] = run;
        }

        return run;
    }

    private static string? TargetOf(SoarRunDto run, SoarStepDto step)
    {
        // isolate-host always acts on the agent host, whatever target the step names.
        string? target = step.Action == SoarActionKinds.IsolateHost ? run.Host : step.Target switch
        {
            SoarTargets.User => run.UserId,
            SoarTargets.Host => run.Host,
            _ => run.ClientIp
        };
        // One spelling for the checks, the block and its unblock.
        return step.Action == SoarActionKinds.BlockIp ? NormalizeIp(target)?.ToString() ?? target : target;
    }

    /// <summary>What the run's tenant's own rules say about a containment step. Notify steps are not containment.</summary>
    private GuardrailVerdict EvaluateGuardrails(SoarRunDto run, SoarStepDto step, string? target, string? outcome = null)
        => _guardrails == null || step.Action == SoarActionKinds.Notify
            ? GuardrailVerdict.NoMatch
            : _guardrails.Evaluate(run.TenantId ?? TenantIds.Default, outcome == null ? GuardrailStages.PreAction : GuardrailStages.PostAction, GuardrailFields(run, step, target, outcome));

    private static Dictionary<string, IReadOnlyList<string>> GuardrailFields(SoarRunDto run, SoarStepDto step, string? target, string? outcome)
    {
        var fields = new Dictionary<string, IReadOnlyList<string>> { ["action"] = [step.Action], ["source"] = ["playbook"], ["playbook"] = [run.PlaybookId], ["severity"] = [run.AlertSeverity], ["alert"] = [run.AlertTitle] };
        foreach (var (field, value) in new[] { ("target", target), ("client-ip", run.ClientIp), ("user", run.UserId), ("host", run.Host), ("outcome", outcome) })
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                fields[field] = [value];
            }
        }

        return fields;
    }

    private Task<GuardrailVerdict> RecordGuardrailAsync(SoarRunDto run, SoarStepDto step, string? target, GuardrailVerdict verdict, string? outcome = null)
        => _guardrails == null
            ? Task.FromResult(verdict)
            : _guardrails.RecordAsync(run.TenantId ?? TenantIds.Default, outcome == null ? GuardrailStages.PreAction : GuardrailStages.PostAction, verdict, GuardrailFields(run, step, target, outcome), run.DecidedBy,
                $"run={run.Id} playbook={run.PlaybookId} action={step.Action} target={LogText.Sanitize(target)}");

    /// <summary>
    /// Stores a step as soon as it ends, so the automation can report on it while later steps run, and applies a report that
    /// came before the webhook was answered.
    /// </summary>
    private void StoreStep(string runId, SoarStepResultDto result)
    {
        lock (_lock)
        {
            var run = _runs[runId];   // a running one is never dropped
            _runs[runId] = run with { Results = [.. run.Results, result] };
            if (TakeEarlyReport(runId, result.DeliveryId) is { } early)
            {
                ApplyReport(runId, result.DeliveryId!, early.Status, early.Detail, out _);
            }
        }
    }

    /// <summary>The webhook is answered: from now on a report finds the step itself. Caller holds <see cref="_lock"/>.</summary>
    private (string Status, string Detail)? TakeEarlyReport(string runId, string? deliveryId)
        => deliveryId != null && _sent.Remove((runId, deliveryId), out var early) ? early : null;

    /// <summary>"sha256=" + lowercase hex HMAC-SHA256 of "{timestamp}.{body}" under <paramref name="key"/>.</summary>
    public static string Sign(string key, long timestamp, string body)
        => "sha256=" + Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes($"{timestamp}.{body}"))).ToLowerInvariant();

    private async Task<SoarStepResultDto> CallWebhookAsync(SoarPlaybookDto playbook, SoarRunDto run, int stepIndex, string action, string target, CancellationToken cancellationToken)
    {
        // Same key for every attempt of this step, so the automation can drop a repeat (Idempotency-Key).
        string deliveryId = $"{run.Id}.{stepIndex}";
        if (string.IsNullOrWhiteSpace(playbook.WebhookUrl))
        {
            return new SoarStepResultDto { Action = action, Target = target, DeliveryId = deliveryId, Refused = true, Detail = "No automation webhook is configured for this playbook." };
        }

        bool automatic = run.AutoDecision == SoarAutoDecisions.Blocked;
        DateTimeOffset? expires = null;
        if (automatic)
        {
            lock (_lock)
            {
                expires = _blocks.FirstOrDefault(b => b.Block.RunId == run.Id)?.Block.ExpiresAtUtc;
            }
        }

        var payload = new WebhookPayload(run.Id, playbook.Id, action, target, run.DecidedBy, run.AlertTitle, run.AlertSeverity,
            deliveryId, $"/api/soar/runs/{run.Id}/callback") { ExpiresAtUtc = expires };
        return await SendWebhookAsync(playbook.WebhookUrl, payload, automatic ? AutoWebhookTimeout : null, cancellationToken).ConfigureAwait(false);
    }

    private async Task<SoarStepResultDto> SendWebhookAsync(string url, WebhookPayload payload, TimeSpan? timeout, CancellationToken cancellationToken)
    {
        (string action, string target, string deliveryId) = (payload.Action, payload.Target, payload.DeliveryId);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (timeout is { } t)
        {
            limit.CancelAfter(t);
        }

        lock (_lock)
        {
            _sent[(payload.RunId, deliveryId)] = null;
        }

        try
        {
            string body = AotJson.Serialize(payload, WebhookJson);
            using var request = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
            request.Headers.TryAddWithoutValidation("Idempotency-Key", deliveryId);
            request.Headers.TryAddWithoutValidation(DeliveryHeader, deliveryId);
            if (_signingKey != null)
            {
                long timestamp = _time.GetUtcNow().ToUnixTimeSeconds();
                request.Headers.TryAddWithoutValidation(TimestampHeader, timestamp.ToString(CultureInfo.InvariantCulture));
                request.Headers.TryAddWithoutValidation(SignatureHeader, Sign(_signingKey, timestamp, body));
            }

            using var response = await _http.CreateClient(HttpClientName).SendAsync(request, limit.Token).ConfigureAwait(false);
            return new SoarStepResultDto
            {
                Action = action,
                Target = target,
                DeliveryId = deliveryId,
                Succeeded = response.IsSuccessStatusCode,
                Refused = (int)response.StatusCode is >= 400 and < 500 and not 408,
                Detail = $"Automation answered HTTP {(int)response.StatusCode}."
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _logger.LogWarning(ex, "SOAR webhook for playbook {Playbook} failed.", LogText.Sanitize(payload.PlaybookId));
            return new SoarStepResultDto { Action = action, Target = target, DeliveryId = deliveryId, Refused = ex is HttpRequestException { HttpRequestError: HttpRequestError.NameResolutionError or HttpRequestError.ConnectionError }, Detail = $"Automation unreachable: {LogText.Sanitize(ex.Message)}" };
        }
        catch
        {
            lock (_lock)
            {
                _sent.Remove((payload.RunId, deliveryId));
            }

            throw;
        }
    }

    public async Task<SoarRunDto> RecordCallbackAsync(string runId, string? timestamp, string? signature, string body, CancellationToken cancellationToken = default)
    {
        if (_signingKey == null)
        {
            throw new UnauthorizedAccessException("SOAR callbacks need Siem:SoarWebhookSigningKey; none is configured.");
        }

        if (!long.TryParse(timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out long ts) ||
            Math.Abs(_time.GetUtcNow().ToUnixTimeSeconds() - ts) > CallbackMaxAgeSeconds)
        {
            throw new UnauthorizedAccessException($"Missing or stale {TimestampHeader} (allowed skew {CallbackMaxAgeSeconds} s).");
        }

        byte[] expected = Encoding.ASCII.GetBytes(Sign(_signingKey, ts, body ?? string.Empty));
        if (signature == null || !CryptographicOperations.FixedTimeEquals(expected, Encoding.ASCII.GetBytes(signature.Trim())))
        {
            throw new UnauthorizedAccessException($"Invalid {SignatureHeader}.");
        }

        SoarCallbackRequest? report;
        try
        {
            report = AotJson.Deserialize<SoarCallbackRequest>(body ?? string.Empty, WebhookJson);
        }
        catch (JsonException ex)
        {
            throw new ArgumentException("The callback body is not valid JSON.", ex);
        }

        if (report?.DeliveryId is not { Length: > 0 } deliveryId || report.Status is not ("succeeded" or "failed"))
        {
            throw new ArgumentException("A callback needs deliveryId and status (succeeded or failed).");
        }

        string status = report.Status;
        string detail = LogText.Sanitize((report.Detail ?? string.Empty).Trim());
        if (detail.Length > 500)
        {
            detail = detail[..500];
        }

        lock (_lock)
        {
            if (IsReported(runId, deliveryId, status, out var run))
            {
                return run;   // a redelivered report: already recorded, nothing to do
            }
        }

        // Durable before it changes the run, like every other SOAR decision.
        await _ledger.AppendEntryAsync(AuditEntry("SOAR.CALLBACK", "automation",
            $"run={LogText.Sanitize(runId)} delivery={LogText.Sanitize(deliveryId)} status={status} detail=\"{detail}\""), CancellationToken.None).ConfigureAwait(false);

        SoarRunDto updated;
        StillBlocked? stillBlocked;
        lock (_lock)
        {
            if (IsReported(runId, deliveryId, status, out var current))
            {
                return current;
            }

            if (_sent.ContainsKey((runId, deliveryId)))
            {
                _sent[(runId, deliveryId)] = (status, detail);   // applied when the step is stored
                return current;
            }

            stillBlocked = ApplyReport(runId, deliveryId, status, detail, out updated);
        }

        await NotifyStillBlockedAsync(runId, stillBlocked).ConfigureAwait(false);
        return updated;
    }

    private sealed record StillBlocked(string Tenant, string Ip, string Text, (string Run, string Ip)? Key);

    /// <summary>
    /// Records a report on a stored step. Returns what to tell the operators when it means that an address is still blocked.
    /// </summary>
    private StillBlocked? ApplyReport(string runId, string deliveryId, string status, string detail, out SoarRunDto updated)
    {
        lock (_lock)
        {
            var current = _runs[runId];
            var step = current.Results.First(r => r.DeliveryId == deliveryId);
            var results = current.Results.Select(r => r.DeliveryId == deliveryId
                ? r with { CallbackStatus = status, CallbackDetail = detail, Succeeded = status == "succeeded" }
                : r).ToList();
            bool finished = current.Status is SoarRunStatuses.Completed or SoarRunStatuses.Failed;
            updated = current with
            {
                Results = results,
                Status = finished ? (results.All(r => r.Succeeded) ? SoarRunStatuses.Completed : SoarRunStatuses.Failed) : current.Status
            };
            _runs[runId] = updated;
            if (step.Action == SoarActionKinds.BlockIp)
            {
                if (status == "succeeded" && !step.Succeeded && current.AutoDecision != SoarAutoDecisions.Blocked)
                {
                    RecordApprovedBlock(current, step.Target, current.Definition.WebhookUrl!);   // the answer was lost, the block was not
                }

                if (status == "failed" && current.AutoDecision != SoarAutoDecisions.Blocked && _blocks.Exists(b => b.Key == (runId, step.Target) && b.Block.Unconfirmed))
                {
                    KeepBlocks(_blocks.Where(b => b.Key != (runId, step.Target)).ToList());   // the answer was lost; now it is certain that nothing was blocked
                }

                MarkUnconfirmed(runId, step.Target, status == "failed");
            }

            if (step.Action == SoarActionKinds.UnblockIp && _settling.TryGetValue(step.Target, out var unblock) && unblock.DeliveryId == deliveryId)
            {
                _settling.Remove(step.Target);
                unblock.Done.TrySetResult();
            }

            return status == "failed" && step.Action == SoarActionKinds.UnblockIp && UnblockFailedLater(current, deliveryId, step.Target) is { } notice
                ? new StillBlocked(notice.Tenant, step.Target, notice.Text, notice.Key)
                : null;
        }
    }

    private async Task NotifyStillBlockedAsync(string runId, StillBlocked? notice)
    {
        if (notice != null)
        {
            bool taken = await NotifyAsync(notice.Tenant, "SOAR_RELEASE_FAILED:" + runId, RiskSeverityBand.Critical, notice.Ip, $"{notice.Ip} is still blocked",
                $"The automation accepted the unblock for run {runId} but reported that it failed. {notice.Text}").ConfigureAwait(false);
            if (taken && notice.Key is { } key)
            {
                lock (_lock)
                {
                    _failureNoticed.Add(key);   // only once a channel took it
                }
            }
        }
    }

    /// <summary>
    /// Whether this outcome is recorded already. Throws for an unknown delivery and for one with another outcome. Caller holds
    /// <see cref="_lock"/>.
    /// </summary>
    private bool IsReported(string runId, string deliveryId, string status, out SoarRunDto run)
    {
        if (!_runs.TryGetValue(runId, out run!))
        {
            throw new KeyNotFoundException($"SOAR run '{runId}' was not found.");
        }

        string? known;
        if (_sent.TryGetValue((runId, deliveryId), out var early))
        {
            known = early?.Status;
        }
        else
        {
            var step = run.Results.FirstOrDefault(r => r.DeliveryId == deliveryId)
                ?? throw new KeyNotFoundException($"SOAR run '{runId}' has no delivery '{deliveryId}'.");
            known = step.CallbackStatus;
        }

        return known == null || known == status
            ? known != null
            : throw new InvalidOperationException($"Delivery '{deliveryId}' already reported {known}.");
    }

    /// <summary>Escalates runs still awaiting approval past their SLA, once each; returns how many were escalated.</summary>
    public async Task<int> EscalateOverdueAsync(CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _time.GetUtcNow();
        List<SoarRunDto> overdue;
        lock (_lock)
        {
            overdue = _runs.Values.Where(r => r.Status == SoarRunStatuses.AwaitingApproval && !r.Escalated && now > r.SlaDueUtc && !_escalating.Contains(r.Id) && !_escalationDelivered.Contains(r.Id)).ToList();
            _escalating.UnionWith(overdue.Select(r => r.Id));   // in flight: a concurrent check won't send it twice
        }

        int escalated = 0;
        foreach (var r in overdue)
        {
            int delivered = 0;
            try
            {
                if (_notifier != null)
                {
                    using var scope = TenantScope.Use(r.TenantId ?? TenantIds.Default);
                    delivered = await _notifier.DispatchAlertAsync(new AlertNotification
                    {
                    Title = $"SOAR approval overdue: {r.PlaybookName}",
                    Description = $"Run {r.Id} for '{r.AlertTitle}' has waited past its {r.SlaDueUtc:u} approval deadline.",
                    SeverityBand = RiskSeverityBand.Critical,
                    RiskScore = ScoreOf(RiskSeverityBand.Critical),
                    ClientIp = r.ClientIp ?? "0.0.0.0",
                        StandardAction = "SOAR_SLA_ESCALATION:" + r.Id   // per run, so the storm shield never folds escalations together
                    }, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "SOAR escalation for run {Run} failed; it stays eligible.", r.Id);
            }
            finally
            {
                lock (_lock)
                {
                    _escalating.Remove(r.Id);
                    // Marked only once a channel took it; otherwise the next check tries again.
                    if (delivered > 0)
                    {
                        // Recorded whatever state the run is in now, so a restore after a failed decision keeps it.
                        if (_runs.TryGetValue(r.Id, out var current))   // an evicted run gets no marker
                        {
                            _escalationDelivered.Add(r.Id);
                            _runs[r.Id] = current with { Escalated = true };
                        }
                    }
                }
            }

            if (delivered > 0)
            {
                escalated++;
                Audit("SOAR.ESCALATED", null, $"run={r.Id} playbook={r.PlaybookId} slaDue={r.SlaDueUtc:O}");
            }
        }

        return escalated;
    }

    private static bool Matches(SoarTriggerDto trigger, AlertNotification alert)
    {
        if (trigger.RuleIds.Count > 0 && !alert.MatchedRules.Any(m => trigger.RuleIds.Contains(m.RuleId, StringComparer.OrdinalIgnoreCase)))
        {
            return false;
        }

        if (trigger.StandardActions.Count > 0 && !trigger.StandardActions.Contains(alert.StandardAction, StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        return string.IsNullOrWhiteSpace(trigger.MinSeverity) ||
               (Enum.TryParse<RiskSeverityBand>(trigger.MinSeverity, true, out var min) && alert.SeverityBand >= min);
    }

    private static void Validate(SoarPlaybookDto p)
    {
        if (!IdPattern.IsMatch(p.Id ?? string.Empty))
        {
            throw new ArgumentException("Playbook id must be 2-63 lowercase letters, digits or dashes.");
        }

        if (string.IsNullOrWhiteSpace(p.Name) || p.Name.Length > 120)
        {
            throw new ArgumentException("Playbook name is required (max 120 characters).");
        }

        if (p.Trigger.RuleIds.Count == 0 && p.Trigger.StandardActions.Count == 0 && string.IsNullOrWhiteSpace(p.Trigger.MinSeverity))
        {
            throw new ArgumentException("A trigger needs at least one criterion (rule ids, standard actions or minimum severity).");
        }

        if (!string.IsNullOrWhiteSpace(p.Trigger.MinSeverity) && !Enum.TryParse<RiskSeverityBand>(p.Trigger.MinSeverity, true, out _))
        {
            throw new ArgumentException($"Unknown severity '{p.Trigger.MinSeverity}'.");
        }

        if (p.Steps.Any(s => s.Action == SoarActionKinds.IsolateHost && s.Target != SoarTargets.Host))
        {
            throw new ArgumentException("An isolate-host step must target the host.");
        }

        if (p.Steps.Count is 0 or > 10 || p.Steps.Any(s => !SoarActionKinds.All.Contains(s.Action) || !SoarTargets.All.Contains(s.Target)))
        {
            throw new ArgumentException($"1-10 steps with actions {string.Join("/", SoarActionKinds.All)} and targets {string.Join("/", SoarTargets.All)} are required.");
        }

        if (p.SlaMinutes is < 1 or > 1440)
        {
            throw new ArgumentException("SLA must be 1-1440 minutes.");
        }

        bool needsWebhook = p.Steps.Any(s => s.Action != SoarActionKinds.Notify);
        if (needsWebhook)
        {
            if (!Uri.TryCreate(p.WebhookUrl, UriKind.Absolute, out var uri) ||
                !(uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)) ||
                OutboundHttpSecurity.IsBlockedMetadataOrLinkLocalHost(uri.Host))
            {
                throw new ArgumentException("Containment steps need an https webhook URL (http only on loopback; metadata/link-local hosts are forbidden).");
            }
        }

        if (!p.RequiresApproval && needsWebhook)
        {
            throw new ArgumentException("Playbooks with isolate/revoke/block steps must require analyst approval.");
        }
    }

    private string? ResolveIsolationHost(TumLogEntry? entry, string originatingTenant)
    {
        if (entry?.AuthenticatedAgentId is not { Length: > 0 } agentId)
        {
            return null;
        }

        if (_agentFleet != null)
        {
            var enrolled = _agentFleet.GetEnrolledAgent(agentId, originatingTenant);
            return string.IsNullOrWhiteSpace(enrolled?.Hostname) ? null : enrolled.Hostname.Trim();
        }

        return HostOf(entry);
    }

    /// <summary>
    /// Host identity for isolate-host: only an agent-sourced entry ("agent:{hostname}") names a host. Other sources put
    /// a process or provider name there (sshd, nginx, syslog), which must never become an isolation target.
    /// </summary>
    public static string? HostOf(TumLogEntry? entry)
        => entry?.ApplicationName is { } app && app.StartsWith("agent:", StringComparison.OrdinalIgnoreCase) && app.Length > 6 ? app[6..] : null;

    private static string DefinitionDigest(SoarPlaybookDto p)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(AotJson.Serialize(p, Json)))).ToLowerInvariant();

    private void Save(Dictionary<string, SoarPlaybookDto> playbooks)
    {
        string tmp = _storePath + ".tmp";
        File.WriteAllText(tmp, AotJson.Serialize(playbooks.Values.ToList(), Json));
        File.Move(tmp, _storePath, overwrite: true);
    }

    private TumLogEntry AuditEntry(string eventName, string? actor, string payload) => new()
    {
        EventName = eventName,
        StandardAction = eventName,
        Category = LogCategory.AuditTrail,
        Severity = "Warning",
        ApplicationName = "TUM-SIEM-SOAR",
        UserId = actor,
        TimestampUtc = _time.GetUtcNow(),
        PayloadSanitized = payload
    };

    private void Audit(string eventName, string? actor, string payload)
        => AuditToLedger(_ledger, eventName, actor, payload);

    private void AuditToLedger(ITamperProofLogStorage ledger, string eventName, string? actor, string payload)
    {
        try
        {
            ledger.AppendEntryAsync(AuditEntry(eventName, actor, payload), CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "SOAR audit record {Event} could not be written.", eventName);
        }
    }
}

/// <summary>Passes every alert on and lets matching SOAR playbooks react to it at the same time.</summary>
public sealed class SoarTriggerDispatcher : IAlertDispatcher
{
    private readonly IAlertDispatcher _inner;
    private readonly SoarPlaybookService _soar;
    private readonly ILogger _logger;

    public SoarTriggerDispatcher(IAlertDispatcher inner, SoarPlaybookService soar, ILogger<SoarTriggerDispatcher> logger)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _soar = soar ?? throw new ArgumentNullException(nameof(soar));
        _logger = logger;
        soar.AttachNotifier(inner);
    }

    public void RegisterChannel(AlertChannelConfig channel) => _inner.RegisterChannel(channel);

    public async Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        // Not one after the other: a channel that never answers would hold up a block until its last attempt has timed out.
        var playbooks = RunPlaybooksAsync(alert, cancellationToken);
        try
        {
            return await _inner.DispatchAlertAsync(alert, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await playbooks.ConfigureAwait(false);
        }
    }

    private async Task RunPlaybooksAsync(AlertNotification alert, CancellationToken cancellationToken)
    {
        try
        {
            await _soar.OnAlertAsync(alert, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "SOAR trigger evaluation failed for alert {AlertId}.", LogText.Sanitize(alert.AlertId));
        }
    }

    public void Dispose() => _inner.Dispose();

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}

/// <summary>Checks SOAR approval SLAs and expired blocks every 30 s.</summary>
public sealed class SoarSlaMonitor : BackgroundService
{
    private readonly SoarPlaybookService _soar;
    private readonly ILogger<SoarSlaMonitor> _logger;

    public SoarSlaMonitor(SoarPlaybookService soar, ILogger<SoarSlaMonitor> logger)
    {
        _soar = soar;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    await Task.WhenAll(_soar.ReleaseExpiredAsync(stoppingToken), _soar.EscalateOverdueAsync(stoppingToken)).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "SOAR SLA check failed; retrying at the next tick.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }
}
