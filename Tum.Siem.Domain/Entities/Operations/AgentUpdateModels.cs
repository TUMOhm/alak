// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>Asks one agent to install a version. The agent checks the signature of the release itself.</summary>
public sealed record AgentUpdateOffer(string RolloutId, string Version);

public static class AgentUpdateStates
{
    public const string Current = "current";
    public const string Outdated = "outdated";

    /// <summary>It cannot be updated from here: an agent of 2.x, or one that was not installed as a service.</summary>
    public const string ByHand = "by-hand";
    public const string Updating = "updating";
    public const string Failed = "failed";
}

public sealed record AgentUpdateItem(string AgentId, string Hostname, string? Version, string State, string? Error);

public sealed record AgentRolloutStatus(
    string Version, string StartedBy, DateTimeOffset StartedAtUtc, int FirstComputers, bool OpenToAll, string? StoppedReason);

/// <param name="Version">The agent version that this server carries; null when it carries none.</param>
public sealed record AgentUpdateStatus(
    string? Version, bool Automatic, AgentRolloutStatus? Rollout, IReadOnlyList<AgentUpdateItem> Agents, string? LinuxCommand, string? WindowsCommand);
