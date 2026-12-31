// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using Microsoft.Extensions.Logging;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Opt-in automatic, temporary IP blocks (<see cref="SoarAutoBlockDto"/>). A run that passes every check is executed at
/// once and unblocked when it expires; any other run waits for an analyst as always. Blocks are stored on disk before the
/// webhook is called, so an unknown outcome or a restart still ends in an unblock.
/// </summary>
public sealed partial class SoarPlaybookService
{
    /// <summary>Who decided an automatic run, in the run, the webhook and the ledger.</summary>
    public const string AutoActor = "system:auto-block";

    private const int MaxTrackedSources = 10_000;
    private const int MaxApprovedBlocks = 5_000;
    private const int FastRetries = 10;
    private static readonly TimeSpan SlowRetry = TimeSpan.FromMinutes(5);

    /// <summary>IPv6 forms that carry an IPv4 address, which could be a protected one: NAT64, 6to4, Teredo, IPv4-compatible.</summary>
    private static readonly IPNetwork[] EmbedsIpv4 =
        [IPNetwork.Parse("64:ff9b::/96"), IPNetwork.Parse("2002::/16"), IPNetwork.Parse("2001::/32"), IPNetwork.Parse("::/96")];

    private static readonly TimeSpan LimitWindow = TimeSpan.FromHours(1);

    // ponytail: ingestion waits for an automatic block, so its webhook gets 10 s; move it to a queue if that ever shows.
    private static readonly TimeSpan AutoWebhookTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// A block as stored: what the API shows plus where to undo it. A run has one per address. ReleaseId is the delivery id
    /// of its unblock when "{runId}.release" is taken or was used up by an unblock that failed later. Cancelled: an operator
    /// asked for the end.
    /// </summary>
    internal sealed record StoredBlock(SoarBlockDto Block, string TenantId, string WebhookUrl, string? ReleaseId = null, bool Cancelled = false)
    {
        internal (string Run, string Ip) Key => (Block.RunId, Block.Ip);

        internal string ReleaseDelivery => ReleaseId ?? $"{Block.RunId}.release";

        internal bool InForce => Block is { ReleasedAtUtc: null, Trial: false };
    }

    private readonly string _blocksPath;
    private List<StoredBlock> _blocks = [];
    private bool _unsaved;   // the disk refused _blocks: the 30 s check saves it again
    private readonly Dictionary<string, TaskCompletionSource> _sending = new(StringComparer.Ordinal);   // addresses a block or unblock is on its way for: one at a time, in order
    private readonly Dictionary<string, (string DeliveryId, DateTimeOffset Until, TaskCompletionSource Done)> _settling = new(StringComparer.Ordinal);   // addresses whose unblock was just accepted
    private readonly HashSet<(string Run, string Ip)> _failureNoticed = [];
    private readonly Dictionary<(string Run, string Ip), DateTimeOffset> _retryAt = [];
    private readonly Dictionary<(string Playbook, string Tenant, string Ip), Queue<DateTimeOffset>> _detections = new();

    public IReadOnlyList<SoarBlockDto> GetBlocks()
    {
        lock (_lock)
        {
            DateTimeOffset since = _time.GetUtcNow() - LimitWindow;
            return _blocks.Where(b => CallerSees(b.TenantId) && (b.Block.ReleasedAtUtc is not { } released || released > since)).Select(b => Suspended(b) ? b.Block with { ExpiresAtUtc = null } : b.Block).OrderByDescending(b => b.BlockedAtUtc).ToList();
        }
    }

    /// <summary>
    /// How long an analyst's block waits after an accepted unblock of the same address for the report that it is done: an
    /// automation may answer before its firewall has finished, and the unblock must not come last.
    /// </summary>
    internal TimeSpan UnblockSettles { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// An analyst's block of the address is in force, or may be: the end of a temporary one, of whatever tenant or webhook,
    /// would undo it on a shared firewall, so it waits until the analyst's is cancelled. Caller holds <see cref="_lock"/>.
    /// </summary>
    private bool Suspended(StoredBlock block) => block is { InForce: true, Cancelled: false, Block.Automatic: true } &&
        _blocks.Exists(b => b.InForce && !b.Block.Automatic && b.Block.Ip == block.Block.Ip);

    public async Task<SoarBlockDto> ReleaseBlockAsync(string runId, string actor, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            throw new ArgumentException("An authenticated operator is required.");
        }

        List<StoredBlock> due;   // one per address the run blocked
        lock (_lock)
        {
            due = _blocks.Where(b => b.Block.RunId == runId && b.Block.ReleasedAtUtc == null).ToList();
            if (due.Count == 0)
            {
                throw new KeyNotFoundException($"SOAR run '{runId}' has no active block.");
            }

            if (!CallerSees(due[0].TenantId))
            {
                throw new UnauthorizedAccessException($"SOAR run '{runId}' belongs to another tenant.");
            }

            if (due[0].Block.Trial)
            {
                throw new InvalidOperationException("A trial blocks nothing, so there is nothing to release.");
            }

            // The firewall may hold one rule per address, whoever asked for it.
            if (!CallerSees(TenantIds.Default) && due.Any(d => _blocks.Any(b => b.InForce && b.Block.Ip == d.Block.Ip && !CallerSees(b.TenantId))))
            {
                throw new InvalidOperationException("The address is also blocked for someone else, so only the platform's operators can unblock it.");
            }

            // Due from now on: if the webhook fails, the 30 s check keeps trying.
            DateTimeOffset now = _time.GetUtcNow();
            due = due.Select(b => b with { Block = b.Block with { ExpiresAtUtc = now }, Cancelled = true }).ToList();
            KeepBlocks(_blocks.Select(b => due.Find(d => d.Key == b.Key) ?? b).ToList());
            due.ForEach(b => _retryAt.Remove(b.Key));
        }

        var results = new List<SoarBlockDto>();
        foreach (var block in due)
        {
            results.Add(await ReleaseAsync(block, actor, cancellationToken).ConfigureAwait(false));
        }

        return results.Find(b => b.ReleasedAtUtc == null) ?? results[^1];
    }

    /// <summary>Unblocks what has expired; a failed unblock is tried again at the next check. Returns how many were released.</summary>
    public async Task<int> ReleaseExpiredAsync(CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _time.GetUtcNow();
        List<StoredBlock> due;
        lock (_lock)
        {
            foreach (string settled in _settling.Where(s => s.Value.Until <= now).Select(s => s.Key).ToList())
            {
                _settling.Remove(settled);
            }

            if (_unsaved)
            {
                KeepBlocks(_blocks);
            }

            due = _blocks.Where(b => b.Block.ReleasedAtUtc == null && b.Block.ExpiresAtUtc <= now && !Suspended(b) && !(_retryAt.TryGetValue(b.Key, out var at) && at > now)).ToList();
        }

        int released = 0;
        // Side by side, so a webhook that hangs does not hold up the others.
        await Parallel.ForEachAsync(due, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = cancellationToken }, async (block, token) =>
        {
            try
            {
                if ((await ReleaseAsync(block, "expiry", token).ConfigureAwait(false)).ReleasedAtUtc != null)
                {
                    Interlocked.Increment(ref released);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "SOAR block of run {Run} could not be released; retrying at the next check.", block.Block.RunId);
            }
        }).ConfigureAwait(false);

        return released;
    }

    private async Task<SoarBlockDto> ReleaseAsync(StoredBlock block, string by, CancellationToken cancellationToken)
    {
        string runId = block.Block.RunId;
        string url;
        lock (_lock)
        {
            // Released or taken over by an analyst's block since it was read, or a webhook for this address is on its way: an
            // unblock must not overtake a block. The next check tries again.
            var current = _blocks.Find(b => b.Key == block.Key);
            if (current == null || current.Block.ReleasedAtUtc != null || current.Block.ExpiresAtUtc == null || Suspended(current) || !TryEnter(current.Block.Ip))
            {
                return current?.Block ?? block.Block;
            }

            block = current;
            // The webhook may have moved (a new token); the one that made the block is tried first.
            url = block.Block.ReleaseFailures > 0 && _playbooks.TryGetValue(block.Block.PlaybookId, out var live) && !string.IsNullOrWhiteSpace(live.WebhookUrl)
                ? live.WebhookUrl
                : block.WebhookUrl;
        }

        SoarStepResultDto? result = null;
        SoarBlockDto updated;
        StillBlocked? stillBlocked = null;
        bool ok;
        bool notice;
        try
        {
            if (!block.Block.Trial)
            {
                string deliveryId = block.ReleaseDelivery;
                result = await SendWebhookAsync(url, new WebhookPayload(runId, block.Block.PlaybookId, SoarActionKinds.UnblockIp, block.Block.Ip,
                    by, $"Release of the block by run {runId}", nameof(RiskSeverityBand.Low), deliveryId, $"/api/soar/runs/{runId}/callback"), AutoWebhookTimeout, cancellationToken).ConfigureAwait(false);
            }

            ok = result?.Succeeded ?? true;
            lock (_lock)
            {
                updated = _blocks.Find(b => b.Key == block.Key)?.Block ?? block.Block;
                if (updated.ReleasedAtUtc == null)
                {
                    updated = updated with
                    {
                        ReleasedAtUtc = ok ? _time.GetUtcNow() : null,
                        ReleasedBy = ok ? by : null,
                        ReleaseFailures = updated.ReleaseFailures + (ok ? 0 : 1)
                    };
                    KeepBlocks(_blocks.Select(b => b.Key == block.Key ? b with { Block = updated } : b).ToList());
                }

                notice = updated.ReleasedAtUtc == null && !_failureNoticed.Contains(block.Key);
                if (updated.ReleasedAtUtc != null)
                {
                    _retryAt.Remove(block.Key);
                }
                else if (updated.ReleaseFailures >= FastRetries)
                {
                    _retryAt[block.Key] = _time.GetUtcNow() + SlowRetry;
                }

                var early = TakeEarlyReport(runId, result?.DeliveryId);
                if (ok && result != null)
                {
                    _settling[block.Block.Ip] = (result.DeliveryId!, _time.GetUtcNow() + UnblockSettles, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
                    if (_runs.TryGetValue(runId, out var run))   // not after a restart
                    {
                        _runs[runId] = run with { Results = [.. run.Results, result] };   // so the automation can report on it
                        if (early is { } report)
                        {
                            stillBlocked = ApplyReport(runId, result.DeliveryId!, report.Status, report.Detail, out _);
                            updated = _blocks.Find(b => b.Key == block.Key)?.Block ?? updated;
                        }
                    }
                }
            }

        }
        finally
        {
            Exit(block.Block.Ip);
        }

        if (result != null)
        {
            AuditToLedger(LedgerOf(block.TenantId), ok ? "SOAR.RELEASED" : "SOAR.RELEASE_FAILED", by, $"run={runId} playbook={block.Block.PlaybookId} ip={block.Block.Ip} detail=\"{LogText.Sanitize(result.Detail)}\"");
            if (notice && await NotifyAsync(block.TenantId, "SOAR_RELEASE_FAILED:" + runId, RiskSeverityBand.Critical, block.Block.Ip, $"{block.Block.Ip} is still blocked",
                    $"The automation did not accept the unblock for run {runId} ({result.Detail}). It is tried again every 30 s; unblock it by hand if this goes on.").ConfigureAwait(false))
            {
                lock (_lock)
                {
                    _failureNoticed.Add(block.Key);   // only once a channel took it
                }
            }
        }

        await NotifyStillBlockedAsync(runId, stillBlocked).ConfigureAwait(false);
        return updated;
    }

    /// <summary>Reserves an address for one webhook. Caller holds <see cref="_lock"/>.</summary>
    private bool TryEnter(string ip) => _sending.TryAdd(ip, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));

    /// <summary>
    /// Waits for the webhook that is on its way for this address, if any, and for an unblock to be done; each has a time limit.
    /// </summary>
    private async Task EnterAsync(string ip)
    {
        while (true)
        {
            Task ahead;
            lock (_lock)
            {
                if (TryEnter(ip))
                {
                    break;
                }

                ahead = _sending[ip].Task;
            }

            await ahead.ConfigureAwait(false);
        }

        Task done;
        TimeSpan left;
        lock (_lock)
        {
            if (!_settling.TryGetValue(ip, out var unblock) || (left = unblock.Until - _time.GetUtcNow()) <= TimeSpan.Zero)
            {
                return;
            }

            done = unblock.Done.Task;
        }

        await Task.WhenAny(done, Task.Delay(left)).ConfigureAwait(false);
    }

    private void Exit(string ip)
    {
        lock (_lock)
        {
            if (_sending.Remove(ip, out var done))
            {
                done.SetResult();
            }
        }
    }

    /// <summary>
    /// The automation accepted an unblock and reported later that it failed: the block is in force again and is tried again,
    /// unless a newer block of the address replaced it. Returns what to tell the operators, or null for nothing;
    /// Key is the block to mark once a channel took it. Caller holds <see cref="_lock"/>.
    /// </summary>
    private (string Tenant, string Text, (string Run, string Ip)? Key)? UnblockFailedLater(SoarRunDto run, string deliveryId, string ip)
    {
        string tenant = run.TenantId ?? TenantIds.Default;
        var block = _blocks.Find(b => b.ReleaseDelivery == deliveryId && b.Block.RunId == run.Id);
        if (_blocks.Exists(b => b.InForce && b.Block.Ip == ip && b != block))
        {
            return null;   // still blocked, as it should be
        }

        if (block == null)
        {
            return (tenant, "Unblock it by hand.", null);
        }

        DateTimeOffset now = _time.GetUtcNow();
        int failures = block.Block.ReleaseFailures + 1;
        var again = block with
        {
            Block = block.Block with { ReleasedAtUtc = null, ReleasedBy = null, ExpiresAtUtc = now, ReleaseFailures = failures },
            ReleaseId = $"{run.Id}.release.{ip}.{failures}"   // an automation may drop a delivery id that it has seen
        };
        KeepBlocks(_blocks.Select(b => b == block ? again : b).ToList());
        if (failures >= FastRetries)
        {
            _retryAt[block.Key] = now + SlowRetry;
        }

        return _failureNoticed.Contains(block.Key) ? null : (tenant, "It is tried again; unblock it by hand if this goes on.", block.Key);
    }

    /// <summary>
    /// A repeat that deduplication folded into an earlier alert. It creates no run, but it counts as a detection and may
    /// complete the number a waiting run needs.
    /// </summary>
    public async Task OnRepeatedAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        if (alert.StandardAction.StartsWith("SOAR_", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var ready = new List<string>();
        lock (_lock)
        {
            string tenant = CurrentTenant();
            foreach (var playbook in _playbooks.Values.Where(p => p is { Enabled: true, AutoBlock: not null } && Matches(p.Trigger, alert)))
            {
                if (CountDetection(playbook, tenant, alert.ClientIp) < playbook.AutoBlock!.MinDetections)
                {
                    continue;
                }

                string? ip = NormalizeIp(alert.ClientIp)?.ToString();
                ready.AddRange(_runs.Values
                    .Where(r => r.PlaybookId == playbook.Id && r.Status == SoarRunStatuses.AwaitingApproval && r.AutoDecision == null &&
                                (r.TenantId ?? TenantIds.Default) == tenant && NormalizeIp(r.ClientIp)?.ToString() == ip)
                    .OrderByDescending(r => r.CreatedAtUtc).Take(1).Select(r => r.Id));
            }
        }

        var messages = new List<Task>();
        foreach (string runId in ready)
        {
            messages.Add(await TryAutoBlockAsync(runId, cancellationToken).ConfigureAwait(false));
        }

        await Task.WhenAll(messages).ConfigureAwait(false);
    }

    /// <summary><see cref="OnRepeatedAlertAsync"/> for the dispatcher: a failure here must not fail ingestion.</summary>
    internal async Task OnRepeatedAlertSafeAsync(AlertNotification alert, CancellationToken cancellationToken)
    {
        try
        {
            await OnRepeatedAlertAsync(alert, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "SOAR evaluation of repeated alert {AlertId} failed.", LogText.Sanitize(alert.AlertId));
        }
    }

    private static string AutoBlockSummary(SoarAutoBlockDto? auto) => auto == null
        ? "off"
        : $"{auto.Mode}/{auto.Minutes}min/detections={auto.MinDetections}in{auto.WindowMinutes}min/perHour={auto.MaxPerHour}/neverBlock={auto.NeverBlock.Count}";

    /// <summary>Decides a waiting run once its source was detected often enough: block, record a trial, or leave it to an analyst.</summary>
    /// <returns>The message about the block, still on its way: the next playbook does not wait for a slow channel.</returns>
    private async Task<Task> TryAutoBlockAsync(string runId, CancellationToken cancellationToken)
    {
        SoarRunDto run;
        SoarStepDto step;
        GuardrailVerdict verdict;
        bool block;
        lock (_lock)
        {
            if (!_runs.TryGetValue(runId, out var waiting) || waiting.Status != SoarRunStatuses.AwaitingApproval || waiting.AutoDecision != null ||
                waiting.Definition.AutoBlock is not { } auto)
            {
                return Task.CompletedTask;
            }

            string tenant = waiting.TenantId ?? TenantIds.Default;
            IPAddress? ip = NormalizeIp(waiting.ClientIp);
            if (ip != null && (_detections.GetValueOrDefault((waiting.PlaybookId, tenant, ip.ToString()))?.Count ?? 0) < auto.MinDetections)
            {
                return Task.CompletedTask;
            }

            bool trial = auto.Mode == SoarAutoBlockModes.Trial;
            step = waiting.Definition.Steps.First(s => s.Action == SoarActionKinds.BlockIp);   // an automatic block has exactly one
            verdict = EvaluateGuardrails(waiting, step, TargetOf(waiting, step));
            string? hold = HoldReason(waiting, auto, ip, tenant, trial) ?? (verdict.NeedsAnalyst ? verdict.Reason : null);
            if (hold == null)
            {
                DateTimeOffset now = _time.GetUtcNow();
                try
                {
                    SaveBlocks([.. _blocks, new StoredBlock(new SoarBlockDto
                    {
                        RunId = runId, PlaybookId = waiting.PlaybookId, Ip = ip!.ToString(), Automatic = true, Trial = trial,
                        BlockedAtUtc = now, ExpiresAtUtc = now.AddMinutes(auto.Minutes)
                    }, tenant, waiting.Definition.WebhookUrl!)]);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _logger.LogError(ex, "SOAR block register could not be written.");
                    hold = "the block could not be stored, so its end could not be guaranteed";
                }
            }

            block = hold == null && !trial;
            if (block)
            {
                TryEnter(ip!.ToString());   // free: HoldReason checked it
            }

            run = waiting with
            {
                AutoDecision = hold != null ? SoarAutoDecisions.Held : trial ? SoarAutoDecisions.WouldBlock : SoarAutoDecisions.Blocked,
                AutoReason = hold,
                Status = block ? SoarRunStatuses.Running : waiting.Status,
                DecidedBy = block ? AutoActor : null
            };
            _runs[runId] = run;
        }

        if (!block)
        {
            verdict = await RecordGuardrailAsync(run, step, TargetOf(run, step), verdict).ConfigureAwait(false);   // a block records it when it runs
            if (run.AutoDecision == SoarAutoDecisions.WouldBlock && verdict.NeedsAnalyst)
            {
                run = run with { AutoDecision = SoarAutoDecisions.Held, AutoReason = verdict.Reason };   // the ledger refused the verdict
                lock (_lock)
                {
                    // An analyst may have decided the run meanwhile: a block they approved stays, only the trial goes.
                    KeepBlocks(_blocks.Where(b => b.Block.RunId != runId || !b.Block.Trial).ToList());
                    if (_runs.TryGetValue(runId, out var current))
                    {
                        _runs[runId] = current with { AutoDecision = run.AutoDecision, AutoReason = run.AutoReason };
                    }
                }
            }
        }

        SoarRunDto? sent;
        try
        {
            sent = await FinishAutoBlockAsync(run, block, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (block)
            {
                Exit(NormalizeIp(run.ClientIp)!.ToString());
            }
        }

        if (sent == null)
        {
            return Task.CompletedTask;
        }

        var outcome = sent.Results.FirstOrDefault(r => r.Action == SoarActionKinds.BlockIp);
        return NotifyAsync(sent.TenantId, "SOAR_AUTO_BLOCK:" + runId, RiskSeverityBand.High, sent.ClientIp,
            outcome?.Succeeded == true ? $"{sent.ClientIp} was blocked automatically for {sent.Definition.AutoBlock!.Minutes} min" : $"Automatic block of {sent.ClientIp} failed",
            $"Playbook {sent.PlaybookId}, run {runId}: {sent.AlertTitle}. {outcome?.Detail} Cancel with POST /api/soar/blocks/{runId}/release.");
    }

    /// <summary>Records the decision, then blocks if that is what was decided. Returns the executed run, or null.</summary>
    private async Task<SoarRunDto?> FinishAutoBlockAsync(SoarRunDto run, bool block, CancellationToken cancellationToken)
    {
        string runId = run.Id;
        try
        {
            string eventName = run.AutoDecision switch
            {
                SoarAutoDecisions.Blocked => "SOAR.AUTO_BLOCK",
                SoarAutoDecisions.WouldBlock => "SOAR.AUTO_WOULD_BLOCK",
                _ => "SOAR.AUTO_HELD"
            };
            await _ledger.AppendEntryAsync(AuditEntry(eventName, AutoActor,
                $"run={runId} playbook={run.PlaybookId} definitionSha256={run.DefinitionSha256} ip={LogText.Sanitize(run.ClientIp)} minutes={run.Definition.AutoBlock!.Minutes} reason=\"{run.AutoReason}\""), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "SOAR automatic decision for run {Run} could not be recorded.", runId);
            if (block)
            {
                HoldAfterAll(run, "the audit ledger refused the decision");   // like an analyst's decision, it does not count without its record
            }

            return null;
        }

        if (!block)
        {
            return null;
        }

        run = await ExecuteAsync(run, run.Definition, cancellationToken).ConfigureAwait(false);
        var step = run.Results.FirstOrDefault(r => r.Action == SoarActionKinds.BlockIp);
        string? hold = step is not { DeliveryId: null } ? null
            : step.Detail == PlaybookChanged ? PlaybookChanged
            : step.Detail.StartsWith(NotSent, StringComparison.Ordinal) ? step.Detail[NotSent.Length..] : null;   // the policy service, or a rule saved after the first check
        if (hold != null)
        {
            HoldAfterAll(run with { Results = [] }, hold);
            AuditToLedger(LedgerOf(run.TenantId ?? TenantIds.Default), "SOAR.AUTO_HELD", AutoActor, $"run={runId} playbook={run.PlaybookId} ip={LogText.Sanitize(run.ClientIp)} reason=\"{hold}; no block was sent\"");
            return null;
        }

        if (step?.DeliveryId == null)
        {
            DropBlock(runId);   // stopped before the webhook, so there is nothing to undo
        }
        else if (!step.Succeeded)
        {
            MarkUnconfirmed(runId, step.Target, true);   // the unblock is still sent: the outcome is not certain
        }

        return run;
    }

    private const string PlaybookChanged = "the playbook changed after the alert";
    private const string NotSent = "Not sent: ";   // starts the detail of a step that a guardrail rule held back

    /// <summary>Takes back an automatic block of which nothing was sent; the run waits for an analyst.</summary>
    private void HoldAfterAll(SoarRunDto run, string reason)
    {
        lock (_lock)
        {
            DropBlock(run.Id);
            _runs[run.Id] = run with
            {
                Status = SoarRunStatuses.AwaitingApproval, DecidedBy = null, AutoDecision = SoarAutoDecisions.Held,
                AutoReason = reason, Escalated = run.Escalated || _escalationDelivered.Contains(run.Id)
            };
        }
    }

    /// <summary>
    /// The run holds a snapshot; an administrator who switched the playbook off or changed it must win at once. Caller holds
    /// <see cref="_lock"/>.
    /// </summary>
    private bool IsLive(SoarRunDto run) => _playbooks.TryGetValue(run.PlaybookId, out var live) && DefinitionDigest(live) == run.DefinitionSha256;

    /// <summary>Why a run must wait for an analyst, or null when it may be blocked automatically. Caller holds <see cref="_lock"/>.</summary>
    private string? HoldReason(SoarRunDto run, SoarAutoBlockDto auto, IPAddress? ip, string tenant, bool trial)
    {
        if (ip == null || !AutonomousHuntService.IsGloballyReachable(ip) || EmbedsIpv4.Any(n => n.Contains(ip)))
        {
            return "the source is not a public IP address";
        }

        if (auto.NeverBlock.Any(n => ParseNetwork(n) is { } network && network.Contains(ip)))
        {
            return "the source is on the never-block list";
        }

        if (_otLock.Protects(ip.ToString(), null, tenant))
        {
            return "the source is a protected OT asset";
        }

        if (!IsLive(run))
        {
            return PlaybookChanged;
        }

        if (!trial && _signingKey == null)
        {
            return "webhooks are not signed (Siem:SoarWebhookSigningKey)";
        }

        string address = ip.ToString();
        // Whatever the webhook: two of them can lead to one firewall, where the end of one block would end the other.
        var existing = _blocks.Where(b => b.Block.ReleasedAtUtc == null && (trial || !b.Block.Trial) && b.Block.Ip == address).ToList();
        if (existing.Count > 0)
        {
            return existing.All(b => b.Block.Unconfirmed)
                ? "a block was attempted but the automation did not confirm it"
                : "the source is already blocked";
        }

        if (!trial && _sending.ContainsKey(address))
        {
            return "another block or unblock of the source is on its way";
        }

        DateTimeOffset since = _time.GetUtcNow() - LimitWindow;
        return _blocks.Count(b => b.Block.Automatic && b.Block.Trial == trial && b.Block.PlaybookId == run.PlaybookId && b.TenantId == tenant && b.Block.BlockedAtUtc > since) >= auto.MaxPerHour
            ? $"the limit of {auto.MaxPerHour} automatic blocks per hour is reached"
            : null;
    }

    /// <summary>
    /// An analyst's block has no end. It replaces what the same tenant blocked behind the same webhook; any other temporary
    /// block of the address waits (<see cref="Suspended"/>) and stays listed, so its owner can still cancel it.
    /// </summary>
    private void RecordApprovedBlock(SoarRunDto run, string target, string webhookUrl)
    {
        if (NormalizeIp(target)?.ToString() is not { } ip)
        {
            return;
        }

        lock (_lock)
        {
            var block = ApprovedBlock(run, ip, webhookUrl);
            KeepBlocks(_blocks
                .Where(b => b.Key != block.Key)
                .Select(b => b.InForce && b.Block.Ip == ip && b.WebhookUrl == webhookUrl && b.TenantId == block.TenantId
                    ? b with { Block = b.Block with { ReleasedAtUtc = block.Block.BlockedAtUtc, ReleasedBy = $"replaced by run {run.Id}" } }
                    : b)
                .Append(block)
                .ToList());
        }
    }

    /// <summary>Caller holds <see cref="_lock"/>.</summary>
    private StoredBlock ApprovedBlock(SoarRunDto run, string ip, string webhookUrl)
    {
        var own = _blocks.Find(b => b.Key == (run.Id, ip) && b.InForce);
        return new StoredBlock(
            // An analyst may have cancelled it while it was on its way.
            new SoarBlockDto { RunId = run.Id, PlaybookId = run.PlaybookId, Ip = ip, BlockedAtUtc = _time.GetUtcNow(), ExpiresAtUtc = own?.Block.ExpiresAtUtc },
            run.TenantId ?? TenantIds.Default, webhookUrl,
            own?.ReleaseId ?? (_blocks.Exists(b => b.Block.RunId == run.Id && b.Block.Ip != ip) ? $"{run.Id}.release.{ip}" : null), own?.Cancelled ?? false);
    }

    /// <summary>
    /// Stores an analyst's block, unconfirmed, before it is sent: after a restart the end of a temporary block must not undo
    /// it. Returns how to take that back, or why the block cannot be sent.
    /// </summary>
    private (Action? Undo, string? Refusal) ReserveApprovedBlock(SoarRunDto run, string target, string webhookUrl)
    {
        if (NormalizeIp(target)?.ToString() is not { } ip)
        {
            return (null, null);
        }

        string tenant = run.TenantId ?? TenantIds.Default;
        lock (_lock)
        {
            var before = _blocks.Find(b => b.Key == (run.Id, ip));
            if (before is { InForce: true })
            {
                return (null, null);   // an earlier step of this run blocked it
            }

            if (_blocks.Count(b => b.InForce && !b.Block.Automatic && b.TenantId == tenant) >= MaxApprovedBlocks)
            {
                return (null, $"{MaxApprovedBlocks} blocks without an end are in force, so this one was not sent. Cancel some first.");
            }

            var pending = ApprovedBlock(run, ip, webhookUrl);
            // A cancellation from before this block, whose unblock has not worked yet, must not end it: it is taken back.
            var cancelled = _blocks.Where(b => b is { InForce: true, Cancelled: true } && b.Block.Ip == ip && b.Key != pending.Key).ToList();
            try
            {
                SaveBlocks([
                    .. _blocks.Where(b => b.Key != pending.Key).Select(b => cancelled.Contains(b)
                        ? b with { Cancelled = false, Block = b.Block with { ExpiresAtUtc = b.Block.Automatic ? b.Block.ExpiresAtUtc : null } }
                        : b),
                    pending with { Block = pending.Block with { Unconfirmed = true } }
                ]);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogError(ex, "SOAR block register could not be written.");
                return (null, "The block could not be stored, so after a restart nothing would protect it from the end of a temporary block. It was not sent; block the address by hand.");
            }

            return (() =>
            {
                lock (_lock)
                {
                    // A trial that was dropped meanwhile, because the ledger refused its verdict, does not come back.
                    bool dropped = before is { Block.Trial: true } && _runs.TryGetValue(run.Id, out var now) && now.AutoDecision == SoarAutoDecisions.Held;
                    KeepBlocks([.. _blocks.Where(b => b.Key != pending.Key).Select(b => b is { InForce: true, Cancelled: false } && cancelled.Find(c => c.Key == b.Key) is { } was
                        ? b with { Cancelled = true, Block = b.Block with { ExpiresAtUtc = was.Block.ExpiresAtUtc } }
                        : b), .. before == null || dropped ? Array.Empty<StoredBlock>() : [before]]);
                }
            }, null);
        }
    }

    private void MarkUnconfirmed(string runId, string ip, bool unconfirmed)
    {
        lock (_lock)
        {
            if (_blocks.Any(b => b.Key == (runId, ip) && b.Block.Unconfirmed != unconfirmed))
            {
                KeepBlocks(_blocks.Select(b => b.Key == (runId, ip) ? b with { Block = b.Block with { Unconfirmed = unconfirmed } } : b).ToList());
            }
        }
    }

    /// <summary>Counts one detection and returns how many fall in the playbook's window. Caller holds <see cref="_lock"/>.</summary>
    private int CountDetection(SoarPlaybookDto playbook, string tenant, string? clientIp)
    {
        if (playbook.AutoBlock is not { } auto || NormalizeIp(clientIp) is not { } ip)
        {
            return 0;
        }

        DateTimeOffset now = _time.GetUtcNow();
        var key = (playbook.Id, tenant, ip.ToString());
        if (!_detections.TryGetValue(key, out var seen))
        {
            if (_detections.Count >= MaxTrackedSources)
            {
                foreach (var old in _detections.Where(d => d.Value.Count == 0 || now - d.Value.Last() > TimeSpan.FromMinutes(SoarAutoBlockDto.MaxMinutes)).Select(d => d.Key).ToList())
                {
                    _detections.Remove(old);
                }

                if (_detections.Count >= MaxTrackedSources)
                {
                    return 0;   // too many sources to track: this one stays with the analyst
                }
            }

            _detections[key] = seen = new Queue<DateTimeOffset>();
        }

        seen.Enqueue(now);
        while (seen.Count > auto.MinDetections || (seen.TryPeek(out var first) && now - first > TimeSpan.FromMinutes(auto.WindowMinutes)))
        {
            seen.Dequeue();
        }

        return seen.Count;
    }

    private static void ValidateAutoBlock(SoarPlaybookDto p, bool canSign)
    {
        if (p.AutoBlock is not { } auto)
        {
            return;
        }

        if (!SoarAutoBlockModes.All.Contains(auto.Mode))
        {
            throw new ArgumentException($"autoBlock.mode must be one of {string.Join("/", SoarAutoBlockModes.All)}.");
        }

        if (p.Steps.Count(s => s.Action == SoarActionKinds.BlockIp) != 1 ||
            p.Steps.Any(s => s.Action != SoarActionKinds.Notify && (s.Action != SoarActionKinds.BlockIp || s.Target != SoarTargets.ClientIp)))
        {
            throw new ArgumentException("autoBlock needs exactly one block-ip step on client-ip and otherwise only notify steps; other actions always need an analyst.");
        }

        if (p.Trigger.RuleIds.Count == 0)
        {
            throw new ArgumentException("autoBlock needs a trigger with named rule ids, not only a severity or an action.");
        }

        if (auto.Minutes is < 1 or > SoarAutoBlockDto.MaxMinutes || auto.WindowMinutes is < 1 or > SoarAutoBlockDto.MaxMinutes ||
            auto.MinDetections is < 1 or > 100 || auto.MaxPerHour is < 1 or > 100)
        {
            throw new ArgumentException($"autoBlock: minutes and windowMinutes must be 1-{SoarAutoBlockDto.MaxMinutes}, minDetections and maxPerHour 1-100.");
        }

        if (auto.NeverBlock is not { Count: <= 500 } || auto.NeverBlock.Any(n => ParseNetwork(n) == null))
        {
            throw new ArgumentException("autoBlock.neverBlock takes at most 500 IP addresses or CIDR ranges (e.g. 198.51.100.7 or 198.51.100.0/24).");
        }

        if (auto.Mode == SoarAutoBlockModes.On)
        {
            if (auto.NeverBlock.Count == 0)
            {
                throw new ArgumentException("autoBlock mode 'on' needs a neverBlock list: at least your own offices, proxies and partners.");
            }

            if (!canSign)
            {
                throw new ArgumentException("autoBlock mode 'on' needs signed webhooks: set Siem:SoarWebhookSigningKey.");
            }
        }
    }

    private bool CallerSees(string? tenantId)
    {
        string caller = _tenants != null ? TenantIds.Normalize(_tenants.TenantId) : TenantIds.Default;
        return caller == TenantIds.Default || string.Equals(caller, TenantIds.Normalize(tenantId), StringComparison.OrdinalIgnoreCase);
    }

    private string CurrentTenant() => (_ledger as ILedgerStorageTargetProvider)?.CurrentTargetKey ?? TenantIds.Default;

    private ITamperProofLogStorage LedgerOf(string tenantId) => (_ledger as ILedgerStorageTargetProvider)?.ResolveStorageForTarget(tenantId) ?? _ledger;

    /// <summary>Channels drop alerts below their own minimum (70 by default), so SOAR's messages need a score.</summary>
    private static double ScoreOf(RiskSeverityBand severity) => severity == RiskSeverityBand.Critical ? 100 : 80;

    /// <summary>Tells the block's own tenant, also outside its requests. Returns whether at least one channel took it.</summary>
    private async Task<bool> NotifyAsync(string? tenantId, string standardAction, RiskSeverityBand severity, string? ip, string title, string description)
    {
        try
        {
            if (_notifier != null)
            {
                using var scope = TenantScope.Use(tenantId ?? TenantIds.Default);
                return await _notifier.DispatchAlertAsync(new AlertNotification
                {
                    Title = "SOAR: " + title, Description = description, SeverityBand = severity, RiskScore = ScoreOf(severity), ClientIp = ip ?? "0.0.0.0", StandardAction = standardAction
                }, CancellationToken.None).ConfigureAwait(false) > 0;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SOAR notification {Action} could not be sent.", LogText.Sanitize(standardAction));
        }

        return false;
    }

    private void DropBlock(string runId)
    {
        lock (_lock)
        {
            KeepBlocks(_blocks.Where(b => b.Block.RunId != runId).ToList());
        }
    }

    /// <summary>
    /// <see cref="SaveBlocks"/> for what already happened: if the disk refuses, it holds in memory and the 30 s check saves it
    /// again. A restart before that at worst sends an unblock once more or shows a refused block as unconfirmed. Caller holds <see cref="_lock"/>.
    /// </summary>
    private void KeepBlocks(List<StoredBlock> blocks)
    {
        try
        {
            SaveBlocks(blocks);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _blocks = blocks;
            _unsaved = true;
            _logger.LogError(ex, "SOAR block register could not be written.");
        }
    }

    /// <summary>Stores the blocks, then makes them live. Released ones stay for the hourly limit. Caller holds <see cref="_lock"/>.</summary>
    private void SaveBlocks(List<StoredBlock> blocks)
    {
        DateTimeOffset since = _time.GetUtcNow() - LimitWindow;
        var kept = blocks.Where(b => b.Block.ReleasedAtUtc is not { } released || released > since || b.Block.BlockedAtUtc > since).ToList();
        string tmp = _blocksPath + ".tmp";
        File.WriteAllText(tmp, AotJson.Serialize(kept, Json));
        File.Move(tmp, _blocksPath, overwrite: true);
        _blocks = kept;
        _unsaved = false;
    }

    /// <summary>
    /// The address, or null if it is none or could be read as another one: 010.1.2.3 is 8.1.2.3 here and 10.1.2.3 elsewhere,
    /// 198.51.100 is 198.51.0.100, and an IPv6 zone (%1) makes one address look like many.
    /// </summary>
    private static IPAddress? NormalizeIp(string? text)
    {
        string t = text?.Trim() ?? string.Empty;
        if (t.Contains('%', StringComparison.Ordinal) || !IPAddress.TryParse(t, out var ip))
        {
            return null;
        }

        ip = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        bool writtenAsIpv4 = t.Contains('.', StringComparison.Ordinal) || !t.Contains(':', StringComparison.Ordinal);
        return writtenAsIpv4 && t[(t.LastIndexOf(':') + 1)..] != ip.ToString() ? null : ip;
    }

    private static IPNetwork? ParseNetwork(string? text)
    {
        if (NormalizeIp(text) is { } single)
        {
            return new IPNetwork(single, single.GetAddressBytes().Length * 8);
        }

        return NormalizeIp(text?.Split('/')[0]) != null && IPNetwork.TryParse(text?.Trim(), out var network) ? OtActuationLock.Normalize(network) : null;
    }
}
