// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Endpoint;

/// <summary>Updates agents from the console.</summary>
public interface IAgentUpdateService
{
    /// <summary>A file of the release for an agent: the manifest, its signature, or the program for a runtime. Null when there is none.</summary>
    string? FindFile(string name);

    /// <summary>Notes what an agent reported and says whether it should update now.</summary>
    AgentUpdateOffer? OnHeartbeat(AgentSummaryDto agent, AgentHeartbeatRequest heartbeat);

    /// <summary>Starts, or after a stop starts again.</summary>
    /// <exception cref="InvalidOperationException">There is nothing to update.</exception>
    void Start(string actor);

    void Stop(string actor);

    void SetAutomatic(bool on);

    AgentUpdateStatus GetStatus();
}
