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

/// <summary>A tenant's rules, replaced as a whole.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class GuardrailRulesChangedException() : Exception("Someone else changed the rules since they were read; nothing was saved.");

public sealed record GuardrailPackDto
{
    public List<GuardrailRuleDto> Rules { get; set; } = [];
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
