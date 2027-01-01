// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Endpoint;

public static class DiagnosticsStates
{
    /// <summary>Waiting for the agent to fetch it.</summary>
    public const string Queued = "queued";

    /// <summary>Fetched; the result has not arrived.</summary>
    public const string Sent = "sent";
    public const string Done = "done";

    /// <summary>The agent did not accept it; see <see cref="DiagnosticsRequestDto.Refusal"/>.</summary>
    public const string Refused = "refused";

    /// <summary>Withdrawn by a pause before the agent fetched it.</summary>
    public const string Cancelled = "cancelled";
    public const string Expired = "expired";
}

/// <summary>What the agent may be asked. Read-only and without parameters; the agent has the same list built in.</summary>
public static class DiagnosticsChecks
{
    public const string AgentStatus = "agent-status";
    public const string Disk = "disk";
    public const string ServerConnection = "server-connection";
    public const string LogSources = "log-sources";

    public static readonly IReadOnlyList<string> All = [AgentStatus, Disk, ServerConnection, LogSources];
}

/// <summary>One thing a check found. <see cref="Code"/> says what (e.g. <c>not-found</c>), <see cref="Subject"/> about which file or drive.</summary>
public sealed record DiagnosticsFindingDto
{
    public string Check { get; set; } = string.Empty;

    /// <summary><c>ok</c>, <c>problem</c> or <c>unknown</c>.</summary>
    public string Status { get; set; } = string.Empty;
    public string Code { get; set; } = string.Empty;
    public string? Subject { get; set; }
    public string? Value { get; set; }
}

public sealed record DiagnosticsRequestDto
{
    public string RequestId { get; set; } = string.Empty;
    public string AgentId { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
    public string State { get; set; } = DiagnosticsStates.Queued;
    public string RequestedBy { get; set; } = string.Empty;
    public DateTimeOffset RequestedAtUtc { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }

    /// <summary>Why the agent did not accept it, e.g. <c>expired</c>.</summary>
    public string? Refusal { get; set; }
    public List<DiagnosticsFindingDto> Findings { get; set; } = [];
}

/// <summary>Diagnostics stopped for a tenant, or for every tenant when it is the platform's.</summary>
public sealed record DiagnosticsPauseDto
{
    public string TenantId { get; set; } = string.Empty;
    public DateTimeOffset AtUtc { get; set; }

    /// <summary>The operator; null when it paused by itself.</summary>
    public string? By { get; set; }

    /// <summary><c>operator</c>, <c>limit</c> (too many agents in an hour) or <c>state-unreadable</c>.</summary>
    public string Reason { get; set; } = string.Empty;
}

public sealed record DiagnosticsStatusDto
{
    public bool Enabled { get; init; }

    /// <summary>Base64 of the public key an agent needs in <c>remoteDiagnosticsPublicKey</c>.</summary>
    public string? PublicKey { get; init; }

    /// <summary>The pause in force for the caller, if any.</summary>
    public DiagnosticsPauseDto? Pause { get; init; }

    /// <summary>Tenants that are paused, for the platform's operators.</summary>
    public IReadOnlyList<DiagnosticsPauseDto> TenantPauses { get; init; } = [];

    /// <summary>Agents that asked for work lately, so a request would reach them.</summary>
    public IReadOnlyList<string> ListeningAgentIds { get; init; } = [];

    /// <summary>The latest requests, newest first.</summary>
    public IReadOnlyList<DiagnosticsRequestDto> Requests { get; init; } = [];
}

/// <summary>
/// What the agent fetches. The signature (ECDSA P-256 / SHA-256, base64) covers <see cref="Payload"/> exactly as sent;
/// <see cref="RequestId"/> is outside it and only lets an agent say which request it refused.
/// </summary>
public sealed record SignedDiagnosticsCommand
{
    public string RequestId { get; init; } = string.Empty;
    public string Payload { get; init; } = string.Empty;
    public string Signature { get; init; } = string.Empty;
}

/// <summary>The signed text. The request id is also the nonce: an agent accepts it once.</summary>
public sealed record DiagnosticsCommandPayload
{
    public string RequestId { get; set; } = string.Empty;
    public string AgentId { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
    public IReadOnlyList<string> Checks { get; set; } = [];
    public DateTimeOffset IssuedAtUtc { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
}

public sealed record DiagnosticsResultRequest
{
    public string? Refusal { get; init; }
    public IReadOnlyList<DiagnosticsFindingDto>? Findings { get; init; }
}
