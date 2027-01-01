// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Core.Models.Alerts
{
    /// <summary>What an alert is about, for someone who wants to silence exactly that and nothing more.</summary>
    public static class AlertScope
    {
        /// <summary>The computer that the event is from: the agent's name, or the host that the log line names.</summary>
        public static string? Host(TumLogEntry? entry)
        {
            if (entry?.ApplicationName is { Length: > 6 } app && app.StartsWith("agent:", StringComparison.OrdinalIgnoreCase))
            {
                return app.Substring(6);
            }

            return entry == null ? null : TumLogAttributes.Get(entry, TumLogAttributes.Hostname);
        }

        /// <summary>The program that the event is about, as its full path when the log has it.</summary>
        public static string? Program(TumLogEntry? entry) =>
            entry == null ? null : TumLogAttributes.Get(entry, TumLogAttributes.Image);

        /// <summary>
        /// The matches that an alert rests on: all of them from High up or, without one, the gravest. Silencing some of
        /// them does not silence the alert, so a second sign of an attack on the same event is still reported.
        /// </summary>
        public static IEnumerable<SigmaMatchResult> Deciding(IReadOnlyCollection<SigmaMatchResult> matches)
        {
            if (matches.Count == 0) return matches;
            var top = matches.Max(m => m.Level);
            var least = top < SigmaRuleLevel.High ? top : SigmaRuleLevel.High;
            return matches.Where(m => m.Level >= least);
        }
    }
}
