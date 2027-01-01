// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Operations;

// =========================================================================
// 1. Sigma Rule Toggle & Live Log Sandbox Tester Models
// =========================================================================

public sealed record ToggleSigmaRuleRequest
{
    public bool Enabled { get; init; }
}

public sealed record ToggleSigmaRuleResponse
{
    public string RuleId { get; set; } = string.Empty;
    public bool Enabled { get; init; }
    public int ActiveRuleCount { get; init; }
    public int TotalRuleCount { get; init; }
}

public sealed record TestSigmaRulesRequest
{
    public string? RawLog { get; init; }
    public string? EventName { get; init; }
    public string? ClientIp { get; init; }
    public string? HttpMethod { get; init; }
    public string? RequestPath { get; init; }
    public string? Severity { get; init; }
}

public sealed record TestSigmaRuleMatchDto
{
    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Level { get; set; } = string.Empty;
    public IReadOnlyList<string> MitreTechniques { get; set; } = Array.Empty<string>();
    public string Condition { get; set; } = string.Empty;
}

public sealed record TestSigmaRulesResponse
{
    public string SanitizedPayload { get; set; } = string.Empty;
    public int PiiRedactedCount { get; init; }
    public double RiskScore { get; init; }
    public string SeverityBand { get; set; } = "Informational";
    public int MatchedCount { get; init; }
    public IReadOnlyList<TestSigmaRuleMatchDto> Matches { get; set; } = Array.Empty<TestSigmaRuleMatchDto>();
}

// =========================================================================
// 2. Endpoint Agent Fleet Models
// =========================================================================

public static class AgentStatusValues
{
    public const string Pending = "pending";
    public const string Active = "active";
    public const string Disconnected = "disconnected";
}

public sealed record EnrollAgentRequest
{
    public string Hostname { get; set; } = string.Empty;
    public string? AgentGroup { get; init; }
    public string? OsPlatform { get; init; }
}

public sealed record AgentHeartbeatRequest
{
    public string? IpAddress { get; init; }
    public string? OsVersion { get; init; }
    public double? CpuUsagePercent { get; init; }
    public double? MemoryUsagePercent { get; init; }
    public double? DiskUsagePercent { get; init; }
    public int? InstalledPackagesCount { get; init; }

    /// <summary>State of each collector; null from an agent that does not report it (or not yet), which changes nothing.</summary>
    public IReadOnlyList<AgentCollectorStatusDto>? Collectors { get; init; }

    /// <summary>Null from an agent of 2.x.</summary>
    public string? AgentVersion { get; init; }

    /// <summary>The program it needs for an update ("linux-x64"); null when it cannot update itself.</summary>
    public string? UpdateRuntime { get; init; }

    /// <summary>The update that failed on the computer, and why.</summary>
    public string? UpdateRollout { get; init; }
    public string? UpdateError { get; init; }
}

public static class AgentCollectorStates
{
    public const string Running = "running";
    public const string Stopped = "stopped";
    public const string Unavailable = "unavailable";
    public const string Off = "off";
}

/// <summary>One collector inside an agent (Windows Event Log reader, file integrity, ...), as the agent last reported it.</summary>
public sealed record AgentCollectorStatusDto
{
    public string? Name { get; init; }

    /// <summary>One of <see cref="AgentCollectorStates"/>.</summary>
    public string? State { get; init; }

    /// <summary>Why it is not running, or what it cannot read; null when there is nothing to say.</summary>
    public string? Reason { get; init; }

    /// <summary>Events lost since the agent started.</summary>
    public long LostEvents { get; init; }

    /// <summary>Since when it is running, not running or off. Set by the server; ignored in a heartbeat.</summary>
    public DateTimeOffset? SinceUtc { get; init; }
}

/// <summary>A collector that stopped working and has not been alerted yet.</summary>
public sealed record AgentCollectorAlert(AgentSummaryDto Agent, string Collector, string Detail);

public sealed record AgentSummaryDto
{
    public string AgentId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string AgentGroup { get; set; } = "default";
    public string OsPlatform { get; set; } = "linux";
    public string? OsVersion { get; init; }
    public string? IpAddress { get; init; }
    public string Status { get; set; } = AgentStatusValues.Pending;
    public double? CpuUsagePercent { get; init; }
    public double? MemoryUsagePercent { get; init; }
    public double? DiskUsagePercent { get; init; }
    public int? InstalledPackagesCount { get; init; }
    public DateTimeOffset EnrolledAtUtc { get; init; }
    public DateTimeOffset? LastHeartbeatUtc { get; init; }

    /// <summary>State of each collector; null when the agent never reported it.</summary>
    public IReadOnlyList<AgentCollectorStatusDto>? Collectors { get; init; }

    /// <summary>Only in the answer to a heartbeat: the agent should install this version.</summary>
    public AgentUpdateOffer? Update { get; init; }

    /// <summary>The tenant that enrolled the agent; its events go to that tenant's stores.</summary>
    public string TenantId { get; init; } = Tum.Siem.Domain.Entities.Identity.TenantIds.Default;
}

public sealed record AgentFleetSummaryResponse
{
    public int TotalAgents { get; init; }
    public int ActiveAgents { get; init; }
    public int DisconnectedAgents { get; init; }
    public int PendingAgents { get; init; }
    public IReadOnlyList<AgentSummaryDto> Agents { get; set; } = Array.Empty<AgentSummaryDto>();
}

public sealed record EnrollAgentResponse
{
    public AgentSummaryDto Agent { get; set; } = new();
    public string EnrollmentToken { get; set; } = string.Empty;
    public string HeartbeatEndpoint { get; set; } = string.Empty;
    public string CurlCommand { get; set; } = string.Empty;
    public string PowerShellCommand { get; set; } = string.Empty;
    public string LinuxInstallCommand { get; set; } = string.Empty;
    public string WindowsInstallCommand { get; set; } = string.Empty;
    public DateTimeOffset? BootstrapExpiresAtUtc { get; init; }
}

public sealed record DeleteAgentResponse
{
    public bool Deleted { get; init; }
    public string AgentId { get; set; } = string.Empty;
}

// =========================================================================
// 3. Security Incident Triage Models
// =========================================================================

public static class IncidentTaxonomy
{
    public static readonly IReadOnlySet<string> AllowedStatuses = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "open",
        "investigating",
        "contained",
        "resolved",
        "false_positive"
    };

    public static readonly IReadOnlyDictionary<string, string> CanonicalSeverities =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Critical"] = "Critical",
            ["High"] = "High",
            ["Medium"] = "Medium",
            ["Low"] = "Low"
        };

    public static bool TryNormalizeStatus(string? status, out string normalized)
    {
        if (!string.IsNullOrWhiteSpace(status))
        {
            string trimmed = status.Trim().ToLowerInvariant();
            if (trimmed == "new")
            {
                normalized = "open";
                return true;
            }

            if (trimmed is "falsepositive" or "false-positive")
            {
                normalized = "false_positive";
                return true;
            }

            if (AllowedStatuses.Contains(trimmed))
            {
                normalized = trimmed;
                return true;
            }
        }

        normalized = string.Empty;
        return false;
    }

    public static bool TryNormalizeSeverity(string? severity, out string normalized)
    {
        if (!string.IsNullOrWhiteSpace(severity) &&
            CanonicalSeverities.TryGetValue(severity.Trim(), out string? canonical))
        {
            normalized = canonical;
            return true;
        }

        normalized = string.Empty;
        return false;
    }
}

public sealed record IncidentNoteDto
{
    public string NoteId { get; set; } = string.Empty;
    public string Author { get; set; } = string.Empty;
    public string Content { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; init; }
}

public sealed record SecurityIncidentDto
{
    public string IncidentId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Severity { get; set; } = "Medium";
    public string Status { get; set; } = "open";
    public string? Category { get; set; }
    public string Description { get; set; } = string.Empty;
    public string? AssignedTo { get; init; }
    public string? AssignedTier { get; init; }
    public string CreatedBy { get; set; } = "system";
    public string? SourceIp { get; init; }
    public string? ResolutionReasonCode { get; init; }
    public DateTimeOffset? AcknowledgedAtUtc { get; init; }
    public DateTimeOffset? ResolvedAtUtc { get; init; }
    public string? ResolvedBy { get; init; }
    public IReadOnlyList<string> AllowedNextStatuses { get; set; } = Array.Empty<string>();
    public IncidentSlaDto? Sla { get; init; }
    public IReadOnlyList<string> RelatedLogIds { get; set; } = Array.Empty<string>();
    public IReadOnlyList<string> MitreTechniques { get; set; } = Array.Empty<string>();
    public IReadOnlyList<IncidentNoteDto> Notes { get; set; } = Array.Empty<IncidentNoteDto>();
    public IReadOnlyList<IncidentAssignmentAuditDto> AssignmentHistory { get; set; } = Array.Empty<IncidentAssignmentAuditDto>();
    public IReadOnlyList<IncidentTransitionAuditDto> TransitionHistory { get; set; } = Array.Empty<IncidentTransitionAuditDto>();
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record IncidentListResponse
{
    public int TotalCount { get; init; }
    public int OpenCount { get; init; }
    public int InvestigatingCount { get; init; }
    public int ContainedCount { get; init; }
    public int ResolvedCount { get; init; }
    public int FalsePositiveCount { get; init; }
    public int SlaOkCount { get; init; }
    public int SlaAtRiskCount { get; init; }
    public int SlaBreachedCount { get; init; }
    public IReadOnlyList<string> ResolutionReasonCodes { get; set; } = Array.Empty<string>();
    public IReadOnlyList<SecurityIncidentDto> Items { get; set; } = Array.Empty<SecurityIncidentDto>();
}

public sealed record CreateIncidentRequest
{
    public string Title { get; set; } = string.Empty;
    public string Severity { get; set; } = "Medium";
    public string? Category { get; init; }
    public string? Description { get; init; }
    public string? AssignedTo { get; init; }
    public string? AssignedTier { get; init; }
    public IReadOnlyList<string>? RelatedLogIds { get; init; }
    public IReadOnlyList<string>? MitreTechniques { get; init; }
    public string? SourceIp { get; init; }
}

public sealed record UpdateIncidentRequest
{
    public string? Status { get; init; }
    public string? AssignedTo { get; init; }
    public string? AssignedTier { get; init; }
    public string? AssignmentReason { get; init; }
    public string? ResolutionReasonCode { get; init; }
    public string? AppendNote { get; init; }
    public string? Severity { get; init; }
}

public sealed record DeleteIncidentResponse
{
    public bool Deleted { get; init; }
    public string IncidentId { get; set; } = string.Empty;
}
