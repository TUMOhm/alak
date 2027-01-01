// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>Experimental, off by default: read-only checks that agents fetch and run (<c>Siem:RemoteDiagnostics</c>).</summary>
public sealed class RemoteDiagnosticsOptions
{
    public const string SectionName = "Siem:RemoteDiagnostics";

    public bool Enabled { get; set; }

    /// <summary>The key that signs requests, used for nothing else. Default: <c>keys/diagnostics-signing.p8</c> in the storage directory.</summary>
    public string? KeyPath { get; set; }
}
