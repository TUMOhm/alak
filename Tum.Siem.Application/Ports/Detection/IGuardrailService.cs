// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Rules a tenant writes for itself, checked before data goes to the AI provider and before a containment step is ordered.
/// They only add to the built-in checks.
/// </summary>
public interface IGuardrailService
{
    GuardrailPackDto GetPack(string tenantId);

    /// <summary>Names the content of saved rules; null stands for rules that cannot be read.</summary>
    string VersionOf(GuardrailPackDto? pack);

    /// <summary>Checks and replaces the tenant's rules; the change is in the ledger before it takes effect.</summary>
    /// <param name="expectedVersion">When given, the <see cref="VersionOf"/> of the rules that the change was made from.</param>
    /// <exception cref="ArgumentException">An invalid rule; nothing was changed.</exception>
    /// <exception cref="GovernanceConflictException">The change loosens what is saved and gives no reason; nothing was changed.</exception>
    /// <exception cref="GuardrailRulesChangedException">Someone else saved since <paramref name="expectedVersion"/>; nothing was changed.</exception>
    Task<GuardrailPackDto> SavePackAsync(string tenantId, GuardrailPackDto pack, string actor, CancellationToken cancellationToken = default, string? expectedVersion = null);

    /// <summary>What the AI may set in motion on its own, one of <see cref="AiAutonomyLevels"/>. The least when the file cannot be read.</summary>
    string AutonomyOf(string tenantId);

    /// <summary>What the rules would decide about a sample. Records nothing.</summary>
    /// <exception cref="ArgumentException">An invalid rule, stage or field.</exception>
    GuardrailVerdict DryRun(string tenantId, GuardrailDryRunRequest request);

    /// <summary>The verdict without a ledger entry. A rule that cannot be evaluated denies.</summary>
    GuardrailVerdict Evaluate(string tenantId, string stage, IReadOnlyDictionary<string, IReadOnlyList<string>> fields);

    /// <summary>Whether the tenant's own policy service is asked at this stage.</summary>
    bool AsksPolicyService(string tenantId, string stage);

    /// <summary>
    /// Asks the tenant's own policy service, if it has one for this stage, whose answer can only tighten the verdict. Then writes a verdict other than "no match" to the tenant's ledger and returns it; when the ledger refuses the entry, the
    /// result is a denial. <paramref name="context"/> must not quote events or questions.
    /// <paramref name="correlationId"/> ties the entry to the analysis it belongs to.
    /// </summary>
    Task<GuardrailVerdict> RecordAsync(string tenantId, string stage, GuardrailVerdict verdict, IReadOnlyDictionary<string, IReadOnlyList<string>> fields, string? actor, string context, string? correlationId = null);
}
