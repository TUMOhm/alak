// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>
/// Supported model-agnostic BYOM AI provider identifiers.
/// </summary>
public static class AiProviders
{
    public const string Ollama = "ollama";
    public const string OpenAiCompatible = "openai-compatible";
    public const string Gemini = "gemini";
    public const string Anthropic = "anthropic";

    public static readonly IReadOnlySet<string> Allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        Ollama,
        OpenAiCompatible,
        Gemini,
        Anthropic
    };

    public static string? GetDefaultBaseUrl(string provider) => provider.ToLowerInvariant() switch
    {
        Ollama => "http://localhost:11434",
        Gemini => "https://generativelanguage.googleapis.com",
        Anthropic => "https://api.anthropic.com",
        _ => null
    };
}

/// <summary>
/// Sanitized AI provider configuration returned to clients (never exposes raw API keys).
/// </summary>
public sealed record AiProviderConfigResponse
{
    public bool Enabled { get; init; }
    public string Provider { get; init; } = AiProviders.Ollama;
    public string BaseUrl { get; init; } = "http://localhost:11434";
    public string Model { get; init; } = string.Empty;
    public bool HasApiKey { get; init; }
    public string? ApiKeyMasked { get; init; }
    public int TimeoutSeconds { get; init; } = 60;
    public double Temperature { get; init; } = 0.2;
    public int MaxTokens { get; init; } = 1500;
    public bool IsConfigured { get; init; }
    public bool IsLocalEndpoint { get; init; }
    public DateTimeOffset? UpdatedAtUtc { get; init; }

    /// <summary>IP addresses, user principal names / accounts and known host names are replaced by tokens before sending.</summary>
    public bool PseudonymizeIdentifiers { get; init; } = true;

    /// <summary>The recorded PDPA section 28/29 basis for sending data to a non-local (possibly cross-border) provider.</summary>
    public string? CrossBorderBasis { get; init; }
    public string? CrossBorderAttestedBy { get; init; }
    public DateTimeOffset? CrossBorderAttestedAtUtc { get; init; }
}

/// <summary>
/// Admin request payload for updating or testing BYOM AI provider settings.
/// </summary>
public sealed record UpdateAiProviderConfigRequest
{
    public bool Enabled { get; init; }
    public string Provider { get; init; } = AiProviders.Ollama;
    public string BaseUrl { get; init; } = string.Empty;
    public string Model { get; init; } = string.Empty;
    public string? ApiKey { get; init; }
    public bool ClearApiKey { get; init; }

    /// <summary>Null keeps the current setting.</summary>
    public bool? PseudonymizeIdentifiers { get; init; }

    /// <summary>
    /// PDPA section 28/29 basis for a non-local provider (adequacy, appropriate safeguards / BCR, contract or consent
    /// exception, with a reference). Null keeps the recorded basis; an empty string clears it. Recording one notes who
    /// and when.
    /// </summary>
    public string? CrossBorderBasis { get; init; }
    public int? TimeoutSeconds { get; init; }
    public double? Temperature { get; init; }
    public int? MaxTokens { get; init; }
}

/// <summary>
/// Result of a live connectivity check against the configured or submitted AI provider endpoint.
/// </summary>
public sealed record AiConnectionTestResponse
{
    public bool Success { get; init; }
    public string Provider { get; init; } = string.Empty;
    public string Model { get; init; } = string.Empty;
    public string Endpoint { get; init; } = string.Empty;
    public bool IsLocalEndpoint { get; init; }
    public long LatencyMs { get; init; }
    public string Message { get; init; } = string.Empty;
    public DateTimeOffset TestedAtUtc { get; init; }
}

/// <summary>
/// Inline security event DTO accepted directly by the threat analysis endpoint.
/// </summary>
public sealed record AnalyzeInlineEventDto
{
    public string? EventName { get; init; }
    public string? Severity { get; init; }
    public string? ClientIp { get; init; }
    public string? HttpMethod { get; init; }
    public string? RequestPath { get; init; }
    public string? PayloadSanitized { get; init; }
    public DateTimeOffset? TimestampUtc { get; init; }
    public string? Category { get; init; }
    public string? TamperProofHash { get; init; }
}

/// <summary>
/// Request payload for AI-assisted attack triage and threat analysis.
/// </summary>
public sealed record AnalyzeAttackRequest
{
    public string Mode { get; init; } = "batch";
    public string? LogId { get; init; }
    public AnalyzeInlineEventDto? Event { get; init; }
    public IReadOnlyList<AnalyzeInlineEventDto>? Events { get; init; }
    public int RecentLimit { get; init; } = 15;
    public string Language { get; init; } = "th";
    public string? CustomQuestion { get; init; }
}

/// <summary>
/// Structured AI threat analysis result returned by POST /api/ai/analyze.
/// </summary>
public sealed record AiThreatAnalysisResponse
{
    /// <summary>Finds this analysis and what followed from it in the ledger: GET /api/ai/decisions/{id}.</summary>
    public string AnalysisId { get; init; } = string.Empty;
    public string Provider { get; init; } = string.Empty;
    public string Model { get; init; } = string.Empty;
    public bool IsLocalEndpoint { get; init; }
    public bool PiiSanitizedBeforeSend { get; init; } = true;

    /// <summary>SHA-256 (hex) of the exact prompt sent (system + user), for audit evidence without storing its content.</summary>
    public string PromptSha256 { get; init; } = string.Empty;
    public int EventsAnalyzedCount { get; init; }
    public long LatencyMs { get; init; }
    public DateTimeOffset AnalyzedAtUtc { get; init; }

    /// <summary>How many distinct identifiers (IPs, accounts, hosts) were sent as tokens and restored in this answer.</summary>
    public int PseudonymizedIdentifierCount { get; init; }
    public string Summary { get; init; } = string.Empty;
    public string AttackClassification { get; init; } = "Unknown";
    public string SeverityAssessment { get; init; } = "Unknown";
    public string Confidence { get; init; } = "Low";
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> IndicatorsOfCompromise { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> RecommendedActions { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Structured containment the model recommends, as pending proposals. Never executed from model output: an analyst
    /// approves each one (POST /api/containment/proposals/{id}/approve) before anything is dispatched.
    /// </summary>
    public IReadOnlyList<ContainmentProposalDto> ContainmentProposals { get; init; } = Array.Empty<ContainmentProposalDto>();
    /// <summary>How many recommended containment steps were withheld because the tenant's AI autonomy level is "observe".</summary>
    public int ContainmentWithheld { get; init; }

    /// <summary>The incident case this analysis opened, or the open case that already covers its events (level "assist").</summary>
    public string? IncidentId { get; init; }
    public string? SuggestedRuleYaml { get; init; }
    public string RawModelOutput { get; init; } = string.Empty;

    /// <summary>
    /// Telemetry fields withheld from the model as possible indirect prompt injection, as "logId:field (rules)".
    /// Only the prompt copy is replaced; the sealed WORM/ClickHouse record is unchanged.
    /// </summary>
    public IReadOnlyList<string> QuarantinedFields { get; init; } = Array.Empty<string>();
    /// <summary>Events the model cited for its claims, each checked against the evidence actually sent.</summary>
    public IReadOnlyList<AiEvidenceReference> EvidenceRefs { get; init; } = Array.Empty<AiEvidenceReference>();

    /// <summary>Indicators the model reported that do not occur in the evidence (removed from <see cref="IndicatorsOfCompromise"/>).</summary>
    public IReadOnlyList<string> UngroundedIndicators { get; init; } = Array.Empty<string>();

    /// <summary>The model returned more citations than are verified (the rest were not checked): treated as ungrounded.</summary>
    public bool EvidenceRefsTruncated { get; init; }

    /// <summary>Events with ids were analyzed but the model cited none of them.</summary>
    public bool EvidenceRefsMissing { get; init; }

    /// <summary>Share of cited events and indicators that check out (null when there was nothing to check).</summary>
    public double? GroundingRatio { get; init; }

    /// <summary>True when any citation or indicator is not backed by the evidence, or citations are missing.</summary>
    public bool HasUngroundedClaims { get; init; }

    /// <summary>What the triage agent read to get here; null for an ordinary analysis.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public AiTriageDto? Triage { get; init; }
}

/// <summary>Asks the read-only triage agent to investigate one stored event.</summary>
public sealed record AiTriageRequest
{
    public string? LogId { get; init; }
    public string Language { get; init; } = "th";
}

public sealed record AiTriageDto
{
    /// <summary>In the order they ran.</summary>
    public IReadOnlyList<AiTriageStepDto> Steps { get; init; } = Array.Empty<AiTriageStepDto>();

    /// <summary>One of the enabled playbooks, or null. It is not started.</summary>
    public AiRecommendedPlaybookDto? RecommendedPlaybook { get; init; }
}

public sealed record AiTriageStepDto
{
    public string Tool { get; set; } = string.Empty;

    /// <summary>What the model asked for, as JSON, redacted.</summary>
    public string Argument { get; set; } = string.Empty;

    /// <summary>One of <see cref="AiTriageOutcomes"/>.</summary>
    public string Outcome { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
    public int EventsAdded { get; set; }
}

public static class AiTriageOutcomes
{
    public const string Ok = "ok";

    /// <summary>The tenant's rules or policy service said no.</summary>
    public const string Refused = "refused";

    /// <summary>The model asked for something the tool does not do.</summary>
    public const string Invalid = "invalid";
    public const string Failed = "failed";
}

public sealed record AiRecommendedPlaybookDto
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
}

/// <summary>A model citation: the event it relies on, optionally its timestamp, and the claim it supports.</summary>
public sealed record AiEvidenceReference
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset? TimestampUtc { get; init; }
    public string Claim { get; init; } = string.Empty;

    /// <summary>The model supplied a timestamp that is not a valid date (an omitted one is fine): never grounded.</summary>
    public bool TimestampInvalid { get; init; }

    /// <summary>Set by the server: the cited event was in the evidence batch (at the cited time, if one was given).</summary>
    public bool Grounded { get; init; }
}

/// <summary>One analysis and what followed from it, or the guardrail history, as sealed in the caller's tenant's ledger.</summary>
public sealed record AiDecisionTrailDto
{
    /// <summary>
    /// Marks the ledger entries of one analysis: their correlation id is this and the analysis id. Only the server writes it;
    /// ingestion takes it off incoming events.
    /// </summary>
    public const string CorrelationPrefix = "ai-decision-";

    /// <summary>The correlation id of guardrail entries that belong to no analysis, such as a playbook's verdicts and rule changes.</summary>
    public const string RulesCorrelation = CorrelationPrefix + "rules";

    public string AnalysisId { get; init; } = string.Empty;

    /// <summary>Whether the whole ledger verified in the same pass that read these entries.</summary>
    public bool ChainIntact { get; init; }

    /// <summary>Oldest first; the guardrail history newest first.</summary>
    public IReadOnlyList<AiDecisionEntryDto> Entries { get; init; } = Array.Empty<AiDecisionEntryDto>();
}

public sealed record AiDecisionEntryDto
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string EventName { get; init; } = string.Empty;
    public string? Actor { get; init; }
    public string Detail { get; init; } = string.Empty;
    public string TamperProofHash { get; init; } = string.Empty;
    public string PreviousEntryHash { get; init; } = string.Empty;
}

/// <summary>Thrown when the ledger refuses the record of an analysis: the answer is withheld and nothing is proposed.</summary>
public sealed class AiDecisionNotRecordedException : InvalidOperationException
{
    public AiDecisionNotRecordedException(Exception innerException)
        : base("The ledger refused the record of this analysis, so its answer is withheld and nothing was proposed. Try again.", innerException)
    {
    }
}

/// <summary>
/// Thrown when an AI analysis request is attempted while no active AI provider is configured (fail-closed).
/// </summary>
public sealed class AiProviderUnconfiguredException : InvalidOperationException
{
    public AiProviderUnconfiguredException(string message) : base(message)
    {
    }
}

/// <summary>
/// Thrown when AI provider configuration or analysis request validation fails.
/// </summary>
public sealed class AiProviderValidationException : ArgumentException
{
    public AiProviderValidationException(string message) : base(message)
    {
    }
}

/// <summary>
/// Thrown when a requested LogId cannot be located in recent storage.
/// </summary>
public sealed class AiEventNotFoundException : KeyNotFoundException
{
    public AiEventNotFoundException(string message) : base(message)
    {
    }
}

/// <summary>
/// Thrown when the upstream AI provider returns an error, invalid payload, or times out.
/// </summary>
public sealed class AiProviderUpstreamException : Exception
{
    public int StatusCode { get; }

    /// <summary>A server-side abuse limit (concurrency or response size), not a provider failure: connectivity tests
    /// report it with its HTTP status instead of as a failed probe.</summary>
    public bool IsLimit { get; }

    public AiProviderUpstreamException(int statusCode, string message, Exception? innerException = null, bool isLimit = false)
        : base(message, innerException)
    {
        StatusCode = statusCode;
        IsLimit = isLimit;
    }
}
