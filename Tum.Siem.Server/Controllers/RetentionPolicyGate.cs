// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Shared awaitable gate serializing WORM retention policy updates across
/// <see cref="ComplianceController"/> and <see cref="SettingsController"/>.
/// </summary>
internal static class RetentionPolicyGate
{
    public static readonly SemaphoreSlim Gate = new(1, 1);

    /// <summary>
    /// The warning for a retention below the advisory minimum or below what an installed jurisdiction pack requires; null
    /// when neither applies. The built-in Thai pack is left out: the advisory minimum already defaults to its 90 days, and
    /// an operator outside Thailand may have lowered it.
    /// </summary>
    public static string? Warning(int retentionDays, int advisoryMin, string policyName, IEnumerable<IJurisdictionPack>? packs)
    {
        var warnings = new List<string>();
        if (advisoryMin > 0 && retentionDays < advisoryMin)
        {
            warnings.Add($"Warning: WORM retention ({retentionDays}d) is below advisory minimum ({advisoryMin}d) for policy '{policyName}'.");
        }

        warnings.AddRange((packs ?? []).Where(p => p is not ThailandJurisdictionPack && retentionDays < p.MinRetentionDays)
            .Select(p => $"Warning: WORM retention ({retentionDays}d) is below the {p.MinRetentionDays}d minimum of jurisdiction pack '{p.Name}' ({p.Code})."));
        return warnings.Count == 0 ? null : string.Join(" ", warnings);
    }

    /// <summary>
    /// A confirmation names the decrease it was given for. Null when it matches (or names none, for older clients);
    /// otherwise the reason it no longer applies: the target was edited, or the policy changed since the form loaded.
    /// </summary>
    public static string? StaleShorteningConsent(int previousDays, int newDays, int? confirmedFrom, int? confirmedTo)
    {
        if (confirmedFrom is null && confirmedTo is null)
        {
            return null;
        }

        return confirmedFrom == previousDays && confirmedTo == newDays
            ? null
            : $"The shortening confirmation was given for {confirmedFrom?.ToString() ?? "?"} -> {confirmedTo?.ToString() ?? "?"} days, but this update lowers {previousDays} -> {newDays} days. Reload and confirm again.";
    }
}
