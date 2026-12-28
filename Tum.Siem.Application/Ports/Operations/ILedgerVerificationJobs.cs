// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>Runs ledger verifications outside the request that asked for them, one at a time per tenant.</summary>
public interface ILedgerVerificationJobs
{
    /// <summary>How long the starting request waits before it answers with the job instead of the verdict.</summary>
    TimeSpan InlineWait { get; }

    /// <summary>The current tenant's running verification, or a new one.</summary>
    LedgerVerificationJob StartOrJoin(ITamperProofLogStorage storage);

    /// <summary>The current tenant's latest verification if it has this id. Another tenant's is not found.</summary>
    LedgerVerificationJob? Find(ITamperProofLogStorage storage, string id);
}
