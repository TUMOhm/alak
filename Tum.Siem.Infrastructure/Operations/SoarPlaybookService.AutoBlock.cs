// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using Microsoft.Extensions.Logging;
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

    /// <summary>A block as stored: what the API shows plus where to undo it.</summary>
    internal sealed record StoredBlock(SoarBlockDto Block, string TenantId, string WebhookUrl);

    private readonly string _blocksPath;
    private List<StoredBlock> _blocks = [];   // replaced only after a successful save
    private readonly HashSet<string> _busy = new(StringComparer.Ordinal);   // runs whose block or unblock is on its way: one at a time, in order
    private readonly List<string> _approving = [];                          // addresses an analyst's block is on its way for
    private readonly HashSet<string> _failureNoticed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _retryAt = new(StringComparer.Ordinal);
    private readonly Dictionary<(string Playbook, string Tenant, string Ip), Queue<DateTimeOffset>> _detections = new();

    public IReadOnlyList<SoarBlockDto> GetBlocks()
    {
        lock (_lock)
        {
            return _blocks.Where(b => CallerSees(b.TenantId)).Select(b => b.Block).OrderByDescending(b => b.BlockedAtUtc).ToList();
        }
    }

    public async Task<SoarBlockDto> ReleaseBlockAsync(string runId, string actor, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            throw new ArgumentException("An authenticated operator is required.");
        }

        StoredBlock block;
        lock (_lock)
        {
            block = _blocks.FirstOrDefault(b => b.Block.RunId == runId && b.Block.ReleasedAtUtc == null)
                ?? throw new KeyNotFoundException($"SOAR run '{runId}' has no active block.");
            if (!CallerSees(block.TenantId))
            {
                throw new UnauthorizedAccessException($"SOAR run '{runId}' belongs to another tenant.");
            }

            if (block.Block.Trial)
            {
                throw new InvalidOperationException("A trial blocks nothing, so there is nothing to release.");
            }

            // Due from now on: if the webhook fails, the 30 s check keeps trying.
            var due = block with { Block = block.Block with { ExpiresAtUtc = _time.GetUtcNow() } };
            KeepBlocks(_blocks.Select(b => ReferenceEquals(b, block) ? due : b).ToList());
            _retryAt.Remove(runId);
            block = due;
        }

        return await ReleaseAsync(block, actor, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Unblocks what has expired; a failed unblock is tried again at the next check. Returns how many were released.</summary>
    public async Task<int> ReleaseExpiredAsync(CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _time.GetUtcNow();
        List<StoredBlock> due;
        lock (_lock)
        {
            due = _blocks.Where(b => b.Block.ReleasedAtUtc == null && b.Block.ExpiresAtUtc <= now && !(_retryAt.TryGetValue(b.Block.RunId, out var at) && at > now)).ToList();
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
            // Released or taken over by an analyst's block since it was read, or a webhook for this run or address is on its
            // way: an unblock must not overtake a block. The next check tries again.
            var current = _blocks.FirstOrDefault(b => b.Block.RunId == runId);
            if (current == null || current.Block.ReleasedAtUtc != null || current.Block.ExpiresAtUtc == null || _approving.Contains(current.Block.Ip) || !_busy.Add(runId))
            {
                return current?.Block ?? block.Block;
            }

            block = current;
            // The webhook may have moved (a new token); the one that made the block is tried first.
            url = block.Block.ReleaseFailures > 0 && _playbooks.TryGetValue(block.Block.PlaybookId, out var live) && !string.IsNullOrWhiteSpace(live.WebhookUrl)
                ? live.WebhookUrl
                : block.WebhookUrl;
        }

        try
        {
            SoarStepResultDto? result = null;
            if (!block.Block.Trial)
            {
                string deliveryId = $"{runId}.release";
                result = await SendWebhookAsync(url, new WebhookPayload(runId, block.Block.PlaybookId, SoarActionKinds.UnblockIp, block.Block.Ip,
                    by, $"Release of the block by run {runId}", nameof(RiskSeverityBand.Low), deliveryId, $"/api/soar/runs/{runId}/callback"), AutoWebhookTimeout, cancellationToken).ConfigureAwait(false);
            }

            bool ok = result?.Succeeded ?? true;
            SoarBlockDto updated;
            bool notice;
            lock (_lock)
            {
                // Read again: an analyst's block may have taken this one over while the webhook was on its way.
                updated = _blocks.FirstOrDefault(b => b.Block.RunId == runId)?.Block ?? block.Block;
                if (updated.ReleasedAtUtc == null)
                {
                    updated = updated with
                    {
                        ReleasedAtUtc = ok ? _time.GetUtcNow() : null,
                        ReleasedBy = ok ? by : null,
                        ReleaseFailures = updated.ReleaseFailures + (ok ? 0 : 1)
                    };
                    KeepBlocks(_blocks.Select(b => b.Block.RunId == runId ? b with { Block = updated } : b).ToList());
                }

                notice = updated is { ReleasedAtUtc: null, ExpiresAtUtc: not null } && !_failureNoticed.Contains(runId);
                if (updated.ReleasedAtUtc != null)
                {
                    _retryAt.Remove(runId);
                    _failureNoticed.Remove(runId);
                }
                else if (updated.ReleaseFailures >= FastRetries)
                {
                    _retryAt[runId] = _time.GetUtcNow() + SlowRetry;
                }

                if (ok && result != null && _runs.TryGetValue(runId, out var run))
                {
                    _runs[runId] = run with { Results = [.. run.Results, result] };   // so the automation can report on it
                }
            }

            if (result != null)
            {
                AuditToLedger(LedgerOf(block.TenantId), ok ? "SOAR.RELEASED" : "SOAR.RELEASE_FAILED", by, $"run={runId} playbook={block.Block.PlaybookId} ip={block.Block.Ip} detail=\"{LogText.Sanitize(result.Detail)}\"");
                if (notice && await NotifyAsync("SOAR_RELEASE_FAILED:" + runId, RiskSeverityBand.Critical, block.Block.Ip, $"{block.Block.Ip} is still blocked",
                        $"The automation did not accept the unblock for run {runId} ({result.Detail}). It is tried again every 30 s; unblock it by hand if this goes on.").ConfigureAwait(false))
                {
                    lock (_lock)
                    {
                        _failureNoticed.Add(runId);   // only once a channel took it
                    }
                }
            }

            return updated;
        }
        finally
        {
            lock (_lock)
            {
                _busy.Remove(runId);
            }
        }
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

        foreach (string runId in ready)
        {
            await TryAutoBlockAsync(runId, cancellationToken).ConfigureAwait(false);
        }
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
    private async Task TryAutoBlockAsync(string runId, CancellationToken cancellationToken)
    {
        SoarRunDto run;
        bool block;
        lock (_lock)
        {
            if (!_runs.TryGetValue(runId, out var waiting) || waiting.Status != SoarRunStatuses.AwaitingApproval || waiting.AutoDecision != null ||
                waiting.Definition.AutoBlock is not { } auto)
            {
                return;
            }

            string tenant = waiting.TenantId ?? TenantIds.Default;
            IPAddress? ip = NormalizeIp(waiting.ClientIp);
            if (ip != null && (_detections.GetValueOrDefault((waiting.PlaybookId, tenant, ip.ToString()))?.Count ?? 0) < auto.MinDetections)
            {
                return;
            }

            bool trial = auto.Mode == SoarAutoBlockModes.Trial;
            string? hold = HoldReason(waiting, auto, ip, tenant, trial);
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
                _busy.Add(runId);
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

        try
        {
            await FinishAutoBlockAsync(run, block, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (block)
            {
                lock (_lock)
                {
                    _busy.Remove(runId);
                }
            }
        }
    }

    /// <summary>Records the decision, then blocks if that is what was decided.</summary>
    private async Task FinishAutoBlockAsync(SoarRunDto run, bool block, CancellationToken cancellationToken)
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
                // Nothing was sent: like an analyst's decision, it does not count without its record.
                DropBlock(runId);
                lock (_lock)
                {
                    _runs[runId] = run with
                    {
                        Status = SoarRunStatuses.AwaitingApproval, DecidedBy = null, AutoDecision = SoarAutoDecisions.Held,
                        AutoReason = "the audit ledger refused the decision", Escalated = run.Escalated || _escalationDelivered.Contains(runId)
                    };
                }
            }

            return;
        }

        if (!block)
        {
            return;
        }

        run = await ExecuteAsync(run, run.Definition, cancellationToken).ConfigureAwait(false);
        var step = run.Results.FirstOrDefault(r => r.Action == SoarActionKinds.BlockIp);
        if (step?.DeliveryId == null)
        {
            DropBlock(runId);   // stopped before the webhook, so there is nothing to undo
        }
        else if (!step.Succeeded)
        {
            MarkUnconfirmed(runId, true);   // the unblock is still sent: the outcome is not certain
        }

        int minutes = run.Definition.AutoBlock!.Minutes;
        await NotifyAsync("SOAR_AUTO_BLOCK:" + runId, RiskSeverityBand.High, run.ClientIp,
            step?.Succeeded == true ? $"{run.ClientIp} was blocked automatically for {minutes} min" : $"Automatic block of {run.ClientIp} failed",
            $"Playbook {run.PlaybookId}, run {runId}: {run.AlertTitle}. {step?.Detail} Cancel with POST /api/soar/blocks/{runId}/release.").ConfigureAwait(false);
    }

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

        // The run holds a snapshot; an administrator who switched the playbook off or changed it must win at once.
        if (!_playbooks.TryGetValue(run.PlaybookId, out var live) || DefinitionDigest(live) != run.DefinitionSha256)
        {
            return "the playbook changed after the alert";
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

        DateTimeOffset since = _time.GetUtcNow() - LimitWindow;
        return _blocks.Count(b => b.Block.Automatic && b.Block.Trial == trial && b.Block.PlaybookId == run.PlaybookId && b.TenantId == tenant && b.Block.BlockedAtUtc > since) >= auto.MaxPerHour
            ? $"the limit of {auto.MaxPerHour} automatic blocks per hour is reached"
            : null;
    }

    /// <summary>
    /// An analyst's block has no end, so it takes over any temporary block of the same address: the expiry must not undo
    /// it, and automation must not put an end to it later. A block behind another webhook or of another tenant loses its end
    /// but stays listed, so its owner can still cancel it.
    /// ponytail: an unblock already on the wire when the analyst approves can still arrive last.
    /// </summary>
    private void RecordApprovedBlock(SoarRunDto run, string target, string webhookUrl)
    {
        if (NormalizeIp(target)?.ToString() is not { } ip)
        {
            return;
        }

        string tenant = run.TenantId ?? TenantIds.Default;
        lock (_lock)
        {
            DateTimeOffset now = _time.GetUtcNow();
            KeepBlocks(_blocks
                .Where(b => b.Block.RunId != run.Id)
                .Select(b => b.Block is not { ReleasedAtUtc: null, Trial: false } || b.Block.Ip != ip ? b
                    : b.WebhookUrl == webhookUrl && b.TenantId == tenant ? b with { Block = b.Block with { ReleasedAtUtc = now, ReleasedBy = $"replaced by run {run.Id}" } }
                    : b with { Block = b.Block with { ExpiresAtUtc = null } })
                .Append(new StoredBlock(new SoarBlockDto { RunId = run.Id, PlaybookId = run.PlaybookId, Ip = ip, BlockedAtUtc = now }, tenant, webhookUrl))
                .ToList());
        }
    }

    private void MarkUnconfirmed(string runId, bool unconfirmed)
    {
        lock (_lock)
        {
            if (_blocks.Any(b => b.Block.RunId == runId && b.Block.Unconfirmed != unconfirmed))
            {
                KeepBlocks(_blocks.Select(b => b.Block.RunId == runId ? b with { Block = b.Block with { Unconfirmed = unconfirmed } } : b).ToList());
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

    /// <summary>Whether at least one channel took it.</summary>
    private async Task<bool> NotifyAsync(string standardAction, RiskSeverityBand severity, string? ip, string title, string description)
    {
        try
        {
            if (_notifier != null)
            {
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
    /// <see cref="SaveBlocks"/> for what already happened: if the disk refuses, it still holds until a restart, which at
    /// worst sends an unblock once more. Caller holds <see cref="_lock"/>.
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
            _logger.LogError(ex, "SOAR block register could not be written.");
        }
    }

    /// <summary>Stores the blocks, then makes them live. Released ones stay for the hourly limit. Caller holds <see cref="_lock"/>.</summary>
    private void SaveBlocks(List<StoredBlock> blocks)
    {
        DateTimeOffset since = _time.GetUtcNow() - LimitWindow;
        var kept = blocks.Where(b => b.Block.ReleasedAtUtc == null || b.Block.BlockedAtUtc > since).ToList();
        int excess = kept.Count(b => b.Block.ExpiresAtUtc == null && b.Block.ReleasedAtUtc == null) - MaxApprovedBlocks;
        if (excess > 0)
        {
            kept = kept.Where(b => b.Block.ExpiresAtUtc != null || b.Block.ReleasedAtUtc != null || excess-- <= 0).ToList();   // oldest first
        }

        string tmp = _blocksPath + ".tmp";
        File.WriteAllText(tmp, AotJson.Serialize(kept, Json));
        File.Move(tmp, _blocksPath, overwrite: true);
        _blocks = kept;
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
