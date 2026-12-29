// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Pending AI containment proposals and their analyst decisions. AI output can only create proposals; approval needs an
/// authenticated actor and a justification, runs the configured <see cref="IContainmentExecutor"/> (none: recorded as
/// awaiting an executor), and every decision lands in the WORM ledger with the recommendation digest.
/// ponytail: proposals live in memory (capped, oldest decided first evicted); the WORM entries are the durable record.
/// </summary>
public sealed class ContainmentApprovalService : IContainmentApprovalService
{
    /// <summary>Default serializer settings, as the digest has always used (a stored digest must keep matching).</summary>
    private static readonly System.Text.Json.JsonSerializerOptions DigestJson = new();

    public const int MaxProposals = 2_000;
    public const int MinJustificationLength = 10;
    public const int MaxJustificationLength = 1_000;
    private const int BlastRadiusSample = 2_000;

    /// <summary>Who opened a case at level "assist", in the case and the ledger.</summary>
    public const string CaseActor = "system:ai-assist";
    private static readonly string[] CaseSeverities = ["Critical", "High"];

    private readonly Dictionary<string, ContainmentProposalDto> _proposals = new(StringComparer.Ordinal);
    private readonly List<(string TenantId, TumLogEntry Entry)> _auditBacklog = new();
    private readonly object _lock = new();
    private readonly ITamperProofLogStorage _storage;
    private readonly IContainmentExecutor? _executor;
    private readonly TimeProvider _time;
    private readonly OtActuationLock _otLock;
    private readonly IGuardrailService? _guardrails;
    private readonly IIncidentManagementService? _incidents;

    public ContainmentApprovalService(ITamperProofLogStorage storage, IContainmentExecutor? executor = null, TimeProvider? timeProvider = null, OtActuationLock? otLock = null, IGuardrailService? guardrails = null, IIncidentManagementService? incidents = null)
    {
        _incidents = incidents;
        _guardrails = guardrails;
        _otLock = otLock ?? new OtActuationLock();
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _executor = executor;
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<AiThreatAnalysisResponse> RegisterAsync(AiThreatAnalysisResponse analysis, string? requestedBy, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(analysis);
        string autonomy = _guardrails?.AutonomyOf((_storage as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default) ?? AiAutonomyLevels.Suggest;
        if (autonomy == AiAutonomyLevels.Assist)
        {
            analysis = await OpenCaseAsync(analysis, requestedBy).ConfigureAwait(false);
        }

        if (analysis.ContainmentProposals.Count == 0)
        {
            return analysis;
        }

        string analysisId = analysis.AnalysisId.Length > 0 ? analysis.AnalysisId : Guid.NewGuid().ToString("N");   // a hunt has none
        if (autonomy == AiAutonomyLevels.Observe)
        {
            int withheld = analysis.ContainmentProposals.Count;
            await AppendTrailAsync(analysisId, "CONTAINMENT.WITHHELD", requestedBy, $"proposals={withheld} autonomy={autonomy}").ConfigureAwait(false);
            return analysis with { ContainmentProposals = [], ContainmentWithheld = withheld };
        }

        var recent = await _storage.GetRecentEntriesAsync(BlastRadiusSample, cancellationToken).ConfigureAwait(false);
        string tenantId = (_storage as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default;
        DateTimeOffset now = _time.GetUtcNow();
        var registered = analysis.ContainmentProposals.Select(p =>
        {
            int touched = recent.Count(e => Touches(p.Action, p.Target, e));
            bool otLocked = _otLock.Protects(p.Target, recent, tenantId);
            return p with
            {
                Id = Guid.NewGuid().ToString("N"),
                Status = otLocked ? ContainmentStatuses.OtSafetyLocked : ContainmentStatuses.Pending,
                ProposedBy = "ai",
                RequestedBy = requestedBy,
                TenantId = tenantId,
                ProposedAtUtc = now,
                AnalysisPromptSha256 = analysis.PromptSha256,
                AnalysisId = analysisId,
                // Structured (JSON) input, so field boundaries are unambiguous ("ops|svc" + "review" != "ops" + "svc|review").
                RecommendationDigest = Sha256(AotJson.Serialize(new[] { p.Action, p.Target, p.Reason, analysis.PromptSha256 }, DigestJson)),
                BlastRadiusEventCount = touched,
                BlastRadius = p.Action switch
                {
                    ContainmentActionKinds.IsolateHost => $"{touched} of the last {recent.Count} events came from host '{p.Target}'; isolating it cuts all of its traffic.",
                    ContainmentActionKinds.RevokeSession => $"{touched} of the last {recent.Count} events were by '{p.Target}'; their sessions and tokens end.",
                    _ => $"{touched} of the last {recent.Count} events involve '{p.Target}'; it would be blocked everywhere."
                },
                DecidedBy = null,
                DecidedAtUtc = null,
                Justification = null,
                Outcome = otLocked ? OtActuationLock.HandoffNotice : null
            };
        }).ToList();

        // Durable before anyone can see or decide them; one entry, so either all are proposed or none.
        await AppendTrailAsync(analysisId, "CONTAINMENT.PROPOSED", requestedBy,
            "proposals=" + string.Join(';', registered.Select(p => $"{p.Id}:{p.Action}:{p.Status}:{p.RecommendationDigest}"))).ConfigureAwait(false);

        lock (_lock)
        {
            if (_proposals.Count + registered.Count > MaxProposals)
            {
                foreach (var old in _proposals.Values.OrderBy(p => p.Status == ContainmentStatuses.Pending).ThenBy(p => p.ProposedAtUtc)
                             .Take(_proposals.Count + registered.Count - MaxProposals).Select(p => p.Id).ToList())
                {
                    _proposals.Remove(old);
                }
            }

            foreach (var p in registered)
            {
                _proposals[p.Id] = p;
            }
        }

        return analysis with { ContainmentProposals = registered };
    }

    /// <summary>Seals what followed from an analysis; when the ledger refuses, nothing follows.</summary>
    private async Task AppendTrailAsync(string analysisId, string eventName, string? actor, string detail)
    {
        try
        {
            await _storage.AppendEntryAsync(new TumLogEntry
            {
                EventName = eventName,
                StandardAction = eventName,
                Category = LogCategory.AuditTrail,
                Severity = "Information",
                ApplicationName = "TUM-SIEM-Containment",
                UserId = actor,
                TimestampUtc = _time.GetUtcNow(),
                CorrelationId = AiDecisionTrailDto.CorrelationPrefix + analysisId,
                PayloadSanitized = $"analysis={analysisId} {detail}"
            }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            throw new AiDecisionNotRecordedException(ex);
        }
    }

    /// <summary>
    /// Level "assist": a high or critical analysis whose every claim checks out against the evidence gets a case, unless an
    /// open case already covers one of its events. An analyst can close the case; nothing else happens on its own.
    /// ponytail: two analyses of the same events at the same moment can open two cases; lock per tenant if that shows.
    /// </summary>
    private async Task<AiThreatAnalysisResponse> OpenCaseAsync(AiThreatAnalysisResponse analysis, string? requestedBy)
    {
        string? severity = CaseSeverities.FirstOrDefault(s => string.Equals(s, analysis.SeverityAssessment, StringComparison.OrdinalIgnoreCase));
        var cited = analysis.EvidenceRefs.Where(e => e.Grounded).Select(e => e.LogId).Distinct(StringComparer.Ordinal).ToList();
        if (_incidents == null || analysis.AnalysisId.Length == 0 || severity == null || cited.Count == 0 || analysis.HasUngroundedClaims)
        {
            return analysis;
        }

        if (_incidents.ListIncidents().Items.FirstOrDefault(i => !IncidentWorkflowRules.IsClosingStatus(i.Status) && i.RelatedLogIds.Intersect(cited).Any()) is { } open)
        {
            return analysis with { IncidentId = open.IncidentId };
        }

        await AppendTrailAsync(analysis.AnalysisId, "AI.CASE_OPENING", CaseActor, $"severity={severity} evidence={string.Join(',', cited)}").ConfigureAwait(false);
        try
        {
            var opened = _incidents.CreateIncident(new CreateIncidentRequest
            {
                Title = Clip($"AI: {LogText.Sanitize(analysis.AttackClassification)}", 150),
                Severity = severity,
                Description = Clip($"Opened by AI analysis {analysis.AnalysisId}, asked for by {requestedBy ?? "the system"}. {LogText.Sanitize(analysis.Summary)}", 2_000),
                RelatedLogIds = cited,
                MitreTechniques = analysis.MitreTechniques
            }, CaseActor);
            await AppendTrailAsync(analysis.AnalysisId, "AI.CASE_OPENED", CaseActor, $"incident={opened.IncidentId}").ConfigureAwait(false);
            return analysis with { IncidentId = opened.IncidentId };
        }
        catch (Exception ex) when (ex is not AiDecisionNotRecordedException)
        {
            // The analysis itself is fine and the analyst reads it now; the ledger says that no case came of it.
            await AppendTrailAsync(analysis.AnalysisId, "AI.CASE_FAILED", CaseActor, $"error={ex.GetType().Name}").ConfigureAwait(false);
            return analysis;
        }

        static string Clip(string text, int max) => text.Length <= max ? text : text[..max];
    }

    public IReadOnlyList<ContainmentProposalDto> List(string? status = null)
    {
        lock (_lock)
        {
            return _proposals.Values
                .Where(p => status == null || string.Equals(p.Status, status, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(p => p.ProposedAtUtc)
                .ToList();
        }
    }

    public Task<ContainmentProposalDto> ApproveAsync(string id, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(id, actor, justification, approve: true, cancellationToken);

    public Task<ContainmentProposalDto> RejectAsync(string id, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(id, actor, justification, approve: false, cancellationToken);

    /// <summary>
    /// The rules of the tenant that the proposal came from may deny an action that an analyst approves; "needs approval" is
    /// answered by the approval. Checked in every status: a rejection that is still being recorded may yet be taken back.
    /// </summary>
    private async Task EnforceGuardrailsAsync(string id, string actor)
    {
        ContainmentProposalDto? proposal;
        lock (_lock)
        {
            proposal = _proposals.GetValueOrDefault(id);
        }

        if (_guardrails == null || proposal == null)
        {
            return;   // unknown: the decision itself reports that
        }

        var verdict = await CheckAsync(_guardrails, proposal, GuardrailStages.PreAction, actor).ConfigureAwait(false);
        if (verdict.Denied)
        {
            throw new InvalidOperationException($"Not approved: {verdict.Reason}.");
        }
    }

    private static Task<GuardrailVerdict> CheckAsync(IGuardrailService guardrails, ContainmentProposalDto proposal, string stage, string? actor, string? outcome = null)
    {
        var fields = new Dictionary<string, IReadOnlyList<string>> { ["action"] = [proposal.Action], ["target"] = [proposal.Target], ["source"] = ["ai"] };
        if (outcome != null)
        {
            fields["outcome"] = [outcome];
        }

        return guardrails.RecordAsync(proposal.TenantId, stage, guardrails.Evaluate(proposal.TenantId, stage, fields), fields, actor,
            $"proposal={proposal.Id} action={proposal.Action} target={LogText.Sanitize(proposal.Target)}",
            AiDecisionTrailDto.CorrelationPrefix + proposal.AnalysisId);
    }

    private async Task<ContainmentProposalDto> DecideAsync(string id, string actor, string justification, bool approve, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            throw new ArgumentException("An authenticated operator is required to decide a containment proposal.");
        }

        string reason = LogText.Sanitize(justification?.Trim());
        if (reason.Length < MinJustificationLength || reason.Length > MaxJustificationLength)
        {
            throw new ArgumentException($"A justification of {MinJustificationLength}-{MaxJustificationLength} characters is required.");
        }

        await FlushAuditBacklogAsync().ConfigureAwait(false);

        // OT telemetry that arrived after the proposal can make its target an OT asset: re-read it for an approval.
        var recent = approve ? await _storage.GetRecentEntriesAsync(BlastRadiusSample, cancellationToken).ConfigureAwait(false) : null;
        string tenantId = (_storage as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default;

        if (approve)
        {
            await EnforceGuardrailsAsync(id, actor).ConfigureAwait(false);
        }

        ContainmentProposalDto pending;
        ContainmentProposalDto proposal;
        lock (_lock)
        {
            if (!_proposals.TryGetValue(id, out var current))
            {
                throw new KeyNotFoundException($"Containment proposal '{id}' was not found.");
            }

            // Fail closed: an OT/ICS target is never approved, also when it became protected after the proposal. Only a
            // pending proposal changes state; an executed or interrupted one keeps its outcome (the decided check below).
            if (approve && current.Status == ContainmentStatuses.OtSafetyLocked)
            {
                throw new InvalidOperationException(OtActuationLock.HandoffNotice);
            }

            if (approve && current.Status == ContainmentStatuses.Pending && _otLock.Protects(current.Target, recent, tenantId))
            {
                _proposals[id] = current with { Status = ContainmentStatuses.OtSafetyLocked, Outcome = OtActuationLock.HandoffNotice };
                throw new InvalidOperationException(OtActuationLock.HandoffNotice);
            }

            if (current.Status != ContainmentStatuses.Pending)
            {
                throw new InvalidOperationException($"Containment proposal '{id}' was already decided ({current.Status}).");
            }

            // Claimed under the lock: a concurrent second decision sees it as decided.
            pending = current;
            proposal = current with
            {
                Status = approve ? ContainmentStatuses.ApprovedAwaitingExecutor : ContainmentStatuses.Rejected,
                DecidedBy = actor,
                DecidedAtUtc = _time.GetUtcNow(),
                Justification = reason
            };
            _proposals[id] = proposal;
        }

        // 1. The decision is durable before anything is dispatched. If the ledger refuses it, the claim is released so
        //    the operator can retry; nothing has been executed. Not bound to the request token.
        try
        {
            await LedgerOf(proposal.TenantId).AppendEntryAsync(AuditEntry(proposal, approve ? "CONTAINMENT.APPROVED" : "CONTAINMENT.REJECTED", "decision recorded"), CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            lock (_lock)
            {
                _proposals[id] = pending;
            }

            throw;
        }

        // 2. Execute (approval only). An interrupted execution may have partly run: it is marked for reconciliation,
        //    never re-executed automatically, and the proposal stays decided.
        if (approve)
        {
            if (_executor == null)
            {
                proposal = proposal with { Outcome = "Approved and recorded; no SOAR executor is configured, so the action was not executed." };
            }
            else
            {
                try
                {
                    var result = await _executor.ExecuteAsync(proposal, cancellationToken).ConfigureAwait(false);
                    proposal = proposal with
                    {
                        Status = result.Succeeded ? ContainmentStatuses.Executed : ContainmentStatuses.ExecutionFailed,
                        Outcome = LogText.Sanitize(result.Detail)
                    };
                }
                catch (OperationCanceledException)
                {
                    proposal = proposal with
                    {
                        Status = ContainmentStatuses.ExecutionInterrupted,
                        Outcome = "Execution was interrupted and may have partly run; reconcile with the SOAR backend before acting again."
                    };
                }
                catch (Exception ex)
                {
                    proposal = proposal with { Status = ContainmentStatuses.ExecutionFailed, Outcome = LogText.Sanitize($"Executor error: {ex.Message}") };
                }
            }
        }
        else
        {
            proposal = proposal with { Outcome = "Rejected; no action taken." };
        }

        lock (_lock)
        {
            _proposals[id] = proposal;
        }

        // 3. The outcome. If the ledger refuses it now, it is kept and written on the next decision (no re-execution).
        var outcome = AuditEntry(proposal, "CONTAINMENT.OUTCOME", proposal.Outcome ?? string.Empty);
        try
        {
            await LedgerOf(proposal.TenantId).AppendEntryAsync(outcome, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            lock (_lock)
            {
                _auditBacklog.Add((proposal.TenantId, outcome));
            }
        }

        if (_guardrails != null && approve && _executor != null)
        {
            await CheckAsync(_guardrails, proposal, GuardrailStages.PostAction, actor, OutcomeOf(proposal.Status)).ConfigureAwait(false);
        }

        return proposal;
    }

    /// <summary>Outcome records the ledger refused earlier; retried before each decision.</summary>
    public int PendingAuditRecords
    {
        get
        {
            lock (_lock)
            {
                return _auditBacklog.Count;
            }
        }
    }

    private async Task FlushAuditBacklogAsync()
    {
        List<(string TenantId, TumLogEntry Entry)> backlog;
        lock (_lock)
        {
            backlog = _auditBacklog.ToList();
            _auditBacklog.Clear();
        }

        for (int i = 0; i < backlog.Count; i++)
        {
            try
            {
                await LedgerOf(backlog[i].TenantId).AppendEntryAsync(backlog[i].Entry, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                lock (_lock)
                {
                    _auditBacklog.InsertRange(0, backlog.Skip(i));
                }

                return;
            }
        }
    }

    private static string OutcomeOf(string status) => status switch
    {
        ContainmentStatuses.Executed => GuardrailOutcomes.Succeeded,
        ContainmentStatuses.ExecutionInterrupted => GuardrailOutcomes.Interrupted,
        _ => GuardrailOutcomes.Failed
    };

    /// <summary>The ledger of the tenant a proposal came from, whoever decides on it.</summary>
    private ITamperProofLogStorage LedgerOf(string tenantId) => (_storage as ILedgerStorageTargetProvider)?.ResolveStorageForTarget(tenantId) ?? _storage;

    private TumLogEntry AuditEntry(ContainmentProposalDto p, string eventName, string note) => new()
    {
        EventName = eventName,
        StandardAction = eventName,
        Category = LogCategory.AuditTrail,
        Severity = "Warning",
        ApplicationName = "TUM-SIEM-Containment",
        UserId = p.DecidedBy,
        CorrelationId = AiDecisionTrailDto.CorrelationPrefix + p.AnalysisId,
        TimestampUtc = _time.GetUtcNow(),
        PayloadSanitized =
            $"proposal={p.Id} action={p.Action} target={LogText.Sanitize(p.Target)} status={p.Status} " +
            $"digest={p.RecommendationDigest} analysisPromptSha256={p.AnalysisPromptSha256} " +
            $"justification=\"{p.Justification}\" note=\"{LogText.Sanitize(note)}\""
    };

    private static bool Touches(string action, string target, TumLogEntry e) => action switch
    {
        ContainmentActionKinds.IsolateHost => e.ApplicationName.Contains(target, StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(e.ClientIp, target, StringComparison.OrdinalIgnoreCase),
        ContainmentActionKinds.RevokeSession => string.Equals(e.UserId, target, StringComparison.OrdinalIgnoreCase),
        _ => string.Equals(e.ClientIp, target, StringComparison.OrdinalIgnoreCase) ||
             e.PayloadSanitized.Contains(target, StringComparison.OrdinalIgnoreCase)
    };

    private static string Sha256(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
}
