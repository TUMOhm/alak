// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Interfaces.Logging
{
    /// <summary>
    /// The rules one country adds: log retention, breach notification time and national identifiers. Every pack
    /// registered in the service collection is active, for all tenants. The Thai pack is built in.
    /// </summary>
    public interface IJurisdictionPack
    {
        /// <summary>ISO 3166-1 alpha-2 code, such as <c>TH</c>.</summary>
        string Code { get; }

        /// <summary>Display name.</summary>
        string Name { get; }

        /// <summary>
        /// Fewest days logs must be kept. A shorter configured retention is reported as a warning in the retention
        /// policy; it is not raised automatically.
        /// </summary>
        int MinRetentionDays { get; }

        /// <summary>
        /// Hours allowed to notify the regulator of a breach, or null when the law sets no hour count. Informational:
        /// the built-in notification drafts cover Thailand only.
        /// </summary>
        int? BreachNotificationHours { get; }

        /// <summary>Detectors for this country's identifiers, run in addition to the built-in ones.</summary>
        IReadOnlyList<IPiiDetector> PiiDetectors { get; }
    }
}
