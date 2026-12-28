// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Siem.Application.Contracts.Operations;

/// <summary>What a finished verification found.</summary>
public sealed record LedgerVerificationOutcome(bool ChainIntact, long CheckedEntries, string HeadHash, string MerkleRoot, DateTimeOffset VerifiedAtUtc);

/// <summary>One verification of a whole ledger, running or finished.</summary>
public sealed class LedgerVerificationJob : IProgress<LedgerVerificationProgress>
{
    private volatile LedgerVerificationProgress _progress = new(0, 0, 0, 0, 0);

    public LedgerVerificationJob(Func<LedgerVerificationJob, Task<LedgerVerificationOutcome>> run) => Completion = run(this);

    public string Id { get; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset StartedAtUtc { get; } = DateTimeOffset.UtcNow;
    public LedgerVerificationProgress Progress => _progress;
    public Task<LedgerVerificationOutcome> Completion { get; }

    void IProgress<LedgerVerificationProgress>.Report(LedgerVerificationProgress value) => _progress = value;
}
