// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json.Serialization;

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>Where a guardrail rule is checked.</summary>
public static class GuardrailStages
{
    /// <summary>Before evidence or a question goes to the AI provider.</summary>
    public const string PreLlm = "pre-llm";

    /// <summary>Before a containment step (isolate, revoke, block) is ordered. An unblock is never held back.</summary>
    public const string PreAction = "pre-action";

    /// <summary>Before the triage agent uses one of its reading tools.</summary>
    public const string PreTool = "pre-tool";

    /// <summary>After a containment step was ordered, with its outcome. It can only be recorded: nothing is left to stop.</summary>
    public const string PostAction = "post-action";
}

/// <summary>The values of the field <c>outcome</c> at <see cref="GuardrailStages.PostAction"/>.</summary>
public static class GuardrailOutcomes
{
    public const string Succeeded = "succeeded";
    public const string Failed = "failed";
    public const string Interrupted = "interrupted";
}

/// <summary>What a matching rule does. There is no "allow": a rule can only add to the built-in checks.</summary>
public static class GuardrailEffects
{
    public const string None = "none";

    /// <summary>Recorded in the ledger; the call goes on.</summary>
    public const string Warn = "warn";

    /// <summary>An analyst must approve first. Only at <see cref="GuardrailStages.PreAction"/>: an AI call has no approval step.</summary>
    public const string RequireApproval = "require_approval";

    public const string Deny = "deny";
}

/// <summary>
/// What the AI may set in motion on its own. Isolating, revoking and blocking are not on this list: they always need an
/// analyst, at every level.
/// </summary>
public static class AiAutonomyLevels
{
    /// <summary>L0: the AI analyses and cites; the containment it recommends is withheld.</summary>
    public const string Observe = "observe";

    /// <summary>L1: recommended containment becomes proposals that wait for an analyst.</summary>
    public const string Suggest = "suggest";

    /// <summary>L2: as L1, and a serious analysis whose citations check out opens an incident case.</summary>
    public const string Assist = "assist";

    /// <summary>From the least to the most the AI may do.</summary>
    public static readonly IReadOnlyList<string> All = [Observe, Suggest, Assist];
}

/// <summary>One rule. Every field of <see cref="Match"/> must match for the rule to apply.</summary>
/// <remarks>An unknown property is refused, so a misspelt one cannot leave a rule weaker than its author thinks.</remarks>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record GuardrailRuleDto
{
    public string Id { get; set; } = string.Empty;
    public string Stage { get; set; } = string.Empty;
    public string Effect { get; set; } = string.Empty;
    public string? Description { get; set; }

    /// <summary>Field name to regular expression (case-insensitive, found anywhere in the value).</summary>
    public Dictionary<string, string> Match { get; set; } = [];
}

/// <summary>
/// The tenant's own policy service (OPA or similar), asked after the rules. Its answer can only tighten what the rules said.
/// </summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record GuardrailWebhookDto
{
    /// <summary>An absolute https address.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>The <see cref="GuardrailStages"/> it is asked at.</summary>
    public List<string> Stages { get; set; } = [];

    /// <summary><c>deny</c> or <c>allow</c>: what counts when no valid answer comes in time.</summary>
    public string OnError { get; set; } = GuardrailEffects.Deny;

    public int TimeoutMs { get; set; } = 3_000;
}

/// <summary>A tenant's rules, replaced as a whole.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class GuardrailRulesChangedException() : Exception("Someone else changed the rules since they were read; nothing was saved.");

public sealed record GuardrailPackDto
{
    public List<GuardrailRuleDto> Rules { get; set; } = [];

    /// <summary>One of <see cref="AiAutonomyLevels"/>.</summary>
    public string Autonomy { get; set; } = AiAutonomyLevels.Suggest;

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public GuardrailWebhookDto? Webhook { get; set; }

    /// <summary>
    /// Why the change is needed. Only required when it loosens what is saved, then sealed in the ledger; never stored with
    /// the rules.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Justification { get; set; }
}

/// <summary>A sample to try rules on. Nothing is saved, sent or ordered.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record GuardrailDryRunRequest
{
    /// <summary>The rules to try; null tries the saved ones.</summary>
    public GuardrailPackDto? Pack { get; set; }

    public string Stage { get; set; } = string.Empty;
    public Dictionary<string, string> Fields { get; set; } = [];
}

/// <summary>The strictest effect of the rules that applied, which rules those were, and why in one sentence.</summary>
public sealed record GuardrailVerdict(string Effect, IReadOnlyList<string> RuleIds, string? Reason)
{
    public static readonly GuardrailVerdict NoMatch = new(GuardrailEffects.None, [], null);

    [JsonIgnore]
    public bool Denied => Effect == GuardrailEffects.Deny;

    [JsonIgnore]
    public bool NeedsAnalyst => Effect is GuardrailEffects.Deny or GuardrailEffects.RequireApproval;
}

/// <summary>A change that loosens a tenant's guardrails or lets the AI do more, sent without a written reason.</summary>
public sealed class GovernanceConflictException(IReadOnlyList<string> conflicts)
    : InvalidOperationException("This change loosens the saved guardrails. Send it again with a justification to go ahead: " + string.Join(" ", conflicts))
{
    public IReadOnlyList<string> Conflicts { get; } = conflicts;
}
