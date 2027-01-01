// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Sockets;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Carries out an approved AI proposal as a run of one step, through the webhook of an enabled playbook that has the same
/// action. So it gets what every run gets: the OT lock, the list of blocks with its unblock, signed callbacks and the ledger.
/// </summary>
public sealed partial class SoarPlaybookService
{
    private const int MaxAlertTitle = 200;

    public string? Via(ContainmentProposalDto proposal) => Route(proposal)?.Name;

    /// <summary>
    /// The playbook whose automation does this action, or null: then an approval is only recorded. With several, the first by id.
    /// A domain or a file hash has none, as block-ip takes one address.
    /// </summary>
    private SoarPlaybookDto? Route(ContainmentProposalDto proposal)
    {
        if (StepFor(proposal) is not { } step)
        {
            return null;
        }

        lock (_lock)
        {
            return _playbooks.Values
                .Where(p => p.Enabled && !string.IsNullOrWhiteSpace(p.WebhookUrl) && p.Steps.Any(s => s.Action == step.Action))
                .MinBy(p => p.Id, StringComparer.Ordinal);
        }
    }

    private static SoarStepDto? StepFor(ContainmentProposalDto proposal) => proposal.Action switch
    {
        ContainmentActionKinds.BlockIndicator when NormalizeIp(proposal.Target) != null => new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.ClientIp },
        ContainmentActionKinds.RevokeSession => new SoarStepDto { Action = SoarActionKinds.RevokeSessions, Target = SoarTargets.User },
        ContainmentActionKinds.IsolateHost => new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.Host },
        _ => null
    };

    public async Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(proposal);
        if (StepFor(proposal) is not { } step || Route(proposal) is not { } playbook)
        {
            return new ContainmentExecutionResult(false, "No enabled playbook can do this; nothing was sent.");
        }

        string tenant = CurrentTenant();
        if (Refusal(proposal, step, tenant) is { } refusal)
        {
            return new ContainmentExecutionResult(false, refusal + " Nothing was sent.");
        }

        string title = "AI: " + LogText.Sanitize(proposal.Reason);
        DateTimeOffset now = _time.GetUtcNow();
        var definition = playbook with { Steps = [step], AutoBlock = null };
        var run = new SoarRunDto
        {
            Id = Guid.NewGuid().ToString("N"),
            PlaybookId = playbook.Id,
            PlaybookName = playbook.Name,
            AlertTitle = title.Length > MaxAlertTitle ? title[..MaxAlertTitle] : title,
            AlertSeverity = nameof(RiskSeverityBand.High),
            ClientIp = step.Action == SoarActionKinds.BlockIp ? proposal.Target.Trim() : null,
            UserId = step.Action == SoarActionKinds.RevokeSessions ? proposal.Target.Trim() : null,
            Host = step.Action == SoarActionKinds.IsolateHost ? EnrolledHost(proposal.Target, tenant) : null,
            TenantId = tenant,
            Definition = definition,
            DefinitionSha256 = DefinitionDigest(definition),
            Status = SoarRunStatuses.Running,   // the proposal's approval is the run's
            DecidedBy = proposal.DecidedBy,
            Justification = proposal.Justification,
            CreatedAtUtc = now,
            SlaDueUtc = now
        };
        if (!TryAdmit(run))
        {
            return new ContainmentExecutionResult(false, $"{MaxRuns} runs are waiting or running, so this one was not started. Decide some first.");
        }

        Audit("SOAR.RUN_CREATED", run.DecidedBy, $"run={run.Id} playbook={playbook.Id} definitionSha256={run.DefinitionSha256} proposal={proposal.Id} status={run.Status}");

        // Not the request's token: closing the browser must not leave an approved order half sent.
        run = await ExecuteAsync(run, definition, CancellationToken.None).ConfigureAwait(false);
        var result = run.Results[^1];
        string lost = result is { Succeeded: false, Refused: false, DeliveryId: not null } ? " It may have been carried out all the same: check your automation." : string.Empty;
        return new ContainmentExecutionResult(result.Succeeded, $"{playbook.Name}: {result.Detail}{lost}");
    }

    /// <summary>
    /// The target comes from a model that reads what attackers write into logs, so it must not be one that no rule would have named.
    /// </summary>
    private string? Refusal(ContainmentProposalDto proposal, SoarStepDto step, string tenant)
    {
        if (step.Action == SoarActionKinds.IsolateHost)
        {
            return EnrolledHost(proposal.Target, tenant) == null ? "No enrolled agent has this host name." : null;
        }

        if (step.Action != SoarActionKinds.BlockIp || NormalizeIp(proposal.Target) is not { } ip)
        {
            return null;
        }

        // 0.0.0.0 is "everything" on many firewalls.
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.Broadcast) || ip.IsIPv6Multicast ||
            (ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] is 0 or >= 224))
        {
            return "This address is not one computer.";
        }

        lock (_lock)
        {
            return _playbooks.Values.Any(p => p.AutoBlock?.NeverBlock.Any(n => ParseNetwork(n) is { } network && network.Contains(ip)) == true)
                ? "The address is on a never-block list."
                : null;
        }
    }

    private string? EnrolledHost(string hostname, string tenant)
    {
        string? id = _agentFleet?.GetFleetSummary().Agents.FirstOrDefault(a =>
            string.Equals(a.Hostname, hostname.Trim(), StringComparison.OrdinalIgnoreCase) && _agentFleet.GetEnrolledAgent(a.AgentId, tenant) != null)?.AgentId;
        return id == null ? null : _agentFleet!.GetEnrolledAgent(id, tenant)?.Hostname.Trim();
    }
}
