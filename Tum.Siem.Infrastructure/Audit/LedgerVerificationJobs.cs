// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Audit;

/// <summary>
/// Runs ledger verifications outside the request that asked for them, one at a time per tenant. Every run reads the whole
/// ledger: a file verified earlier is never skipped, or a later change in it would go unseen.
/// ponytail: only each tenant's latest run is kept, in memory; a restart forgets it and the operator starts another.
/// </summary>
public sealed class LedgerVerificationJobs : ILedgerVerificationJobs, IDisposable
{
    private readonly ILogger<LedgerVerificationJobs>? _logger;
    private readonly CancellationTokenSource _stopping = new();
    private readonly Dictionary<string, LedgerVerificationJob> _latest = new(StringComparer.Ordinal);

    public LedgerVerificationJobs(ILogger<LedgerVerificationJobs>? logger = null) => _logger = logger;

    /// <inheritdoc />
    public TimeSpan InlineWait { get; init; } = TimeSpan.FromSeconds(10);

    /// <inheritdoc />
    public LedgerVerificationJob StartOrJoin(ITamperProofLogStorage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        string tenant = TenantOf(storage);
        lock (_latest)
        {
            if (_latest.TryGetValue(tenant, out var running) && !running.Completion.IsCompleted)
            {
                return running;
            }

            var ledger = storage is ILedgerStorageTargetProvider routed ? routed.ResolveStorageForTarget(tenant) : storage;   // resolved here: the job has no request
            var stopping = _stopping.Token;
            var job = new LedgerVerificationJob(run => Task.Run(() => RunAsync(ledger, run, stopping), stopping));
            _latest[tenant] = job;
            return job;
        }
    }

    /// <inheritdoc />
    public LedgerVerificationJob? Find(ITamperProofLogStorage storage, string id)
    {
        ArgumentNullException.ThrowIfNull(storage);
        lock (_latest)
        {
            return _latest.TryGetValue(TenantOf(storage), out var job) && string.Equals(job.Id, id, StringComparison.Ordinal) ? job : null;
        }
    }

    public void Dispose()
    {
        _stopping.Cancel();
        _stopping.Dispose();
    }

    private static string TenantOf(ITamperProofLogStorage storage)
        => storage is ILedgerStorageTargetProvider routed ? routed.CurrentTargetKey : string.Empty;

    private async Task<LedgerVerificationOutcome> RunAsync(ITamperProofLogStorage ledger, LedgerVerificationJob job, CancellationToken stopping)
    {
        try
        {
            // One storage operation: the head hash and Merkle root belong to the ledger state the verdict describes.
            var snapshot = await ledger.VerifyChainWithRecentEntriesAsync(500, job, stopping).ConfigureAwait(false);
            var head = snapshot.RecentEntries.Count > 0 ? snapshot.RecentEntries[0] : null;
            long total = snapshot.TotalEntryCount
                ?? (ledger is ILedgerEntryCountProvider counter ? counter.TotalEntryCount : snapshot.RecentEntries.Count);
            return new LedgerVerificationOutcome(snapshot.ChainIntact, total, head?.TamperProofHash ?? "GENESIS_LEGAL_SEAL", head?.MerkleRoot ?? "GENESIS_MERKLE_ROOT", DateTimeOffset.UtcNow);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogError(ex, "Ledger verification {JobId} could not finish.", job.Id);
            throw;
        }
    }
}
