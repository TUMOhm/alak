// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Endpoint;

/// <summary>
/// Read-only checks on agents. An agent fetches them; the server never connects to it. Every request is signed, names one
/// agent, expires, and is on the WORM ledger before the agent can fetch it.
/// </summary>
public interface IRemoteDiagnosticsService
{
    /// <summary>What the caller's tenant may see.</summary>
    DiagnosticsStatusDto GetStatus();

    /// <exception cref="KeyNotFoundException">No such agent for this caller.</exception>
    /// <exception cref="InvalidOperationException">Off, paused, already waiting, the agent does not ask for checks, or the hourly limit was reached (which pauses).</exception>
    Task<DiagnosticsRequestDto> RequestAsync(string agentId, string actor, CancellationToken cancellationToken = default);

    /// <summary>The request waiting for an authenticated agent, handed out once; null when there is none.</summary>
    SignedDiagnosticsCommand? TakeNext(AgentSummaryDto agent);

    /// <summary>Records an authenticated agent's answer. False when it has no such request open.</summary>
    /// <exception cref="ArgumentException">Malformed answer.</exception>
    Task<bool> CompleteAsync(AgentSummaryDto agent, string requestId, DiagnosticsResultRequest result, CancellationToken cancellationToken = default);

    /// <summary>Stops requests for the caller's tenant (for all of them when the caller is the platform's operator) and withdraws those not fetched yet.</summary>
    Task PauseAsync(string actor, CancellationToken cancellationToken = default);

    /// <summary>Ends the caller's own pause; a platform operator also ends pauses that the hourly limit caused.</summary>
    Task ResumeAsync(string actor, CancellationToken cancellationToken = default);
}
