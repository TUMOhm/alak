// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Infrastructure.Audit;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>A long ledger verification goes on after its request, and still reads everything.</summary>
public sealed class LedgerVerificationJobsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("ledger_verify_jobs").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    /// <summary>A ledger per tenant whose verification ends when the test says so.</summary>
    private sealed class GatedLedger : ITamperProofLogStorage, ILedgerStorageTargetProvider
    {
        public TaskCompletionSource<bool> Verdict { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Scans;
        public string CurrentTargetKey { get; set; } = "default";
        public Action? OnResolve { get; init; }
        public ITamperProofLogStorage ResolveStorageForTarget(string targetKey)
        {
            OnResolve?.Invoke();
            return this;
        }

        public void Reset() => Verdict = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<LedgerVerificationSnapshot> VerifyChainWithRecentEntriesAsync(int recentCount, IProgress<LedgerVerificationProgress>? progress, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Scans);
            progress!.Report(new LedgerVerificationProgress(40, 100, 1, 3, 12));
            Started.TrySetResult();
            return new LedgerVerificationSnapshot(await Verdict.Task.WaitAsync(cancellationToken), [], 30);
        }

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private static ComplianceController Controller(ITamperProofLogStorage ledger, LedgerVerificationJobs jobs)
        => new(new TumLogOptions(), new TumPiiSanitizer(), ledger, jobs);

    private static WormVerifyJobResponse Poll(ComplianceController controller, string id)
        => Assert.IsType<WormVerifyJobResponse>(Assert.IsType<OkObjectResult>(controller.GetWormVerification(id)).Value);

    [Fact]
    public async Task A_Long_Verification_Is_Polled_Joined_And_Hidden_From_Other_Tenants()
    {
        var ledger = new GatedLedger();
        using var jobs = new LedgerVerificationJobs { InlineWait = TimeSpan.Zero };
        var controller = Controller(ledger, jobs);

        var accepted = Assert.IsType<AcceptedResult>(await controller.VerifyWormChain("respond-async", CancellationToken.None));
        string id = Assert.IsType<WormVerifyJobResponse>(accepted.Value).JobId;
        Assert.Equal($"/api/compliance/worm/verify/{id}", accepted.Location);
        await ledger.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));

        var running = Poll(controller, id);
        Assert.Equal(("running", 40, 1, 3, 12L), (running.State, running.PercentComplete, running.FilesChecked, running.FilesTotal, running.EntriesChecked));
        Assert.Null(running.Result);

        var joined = Assert.IsType<AcceptedResult>(await controller.VerifyWormChain("wait=10, Respond-Async; x=1", CancellationToken.None));
        Assert.Equal(id, Assert.IsType<WormVerifyJobResponse>(joined.Value).JobId);
        Assert.Equal(1, ledger.Scans);

        ledger.CurrentTargetKey = "other";
        Assert.IsType<NotFoundObjectResult>(controller.GetWormVerification(id));
        ledger.CurrentTargetKey = "default";

        ledger.Verdict.SetResult(false);
        await jobs.Find(ledger, id)!.Completion;
        var done = Poll(controller, id);
        Assert.Equal(("completed", 100, false, 30), (done.State, done.PercentComplete, done.Result!.ChainIntact, done.Result.CheckedEntries));

        ledger.Reset();
        Assert.NotEqual(id, jobs.StartOrJoin(ledger).Id);   // a finished run is never reused as an answer
        Assert.False(Poll(controller, id).Result!.ChainIntact);   // but whoever still polls it gets its verdict
        Assert.Equal(accepted.Value is WormVerifyJobResponse first ? first.StartedAtUtc : default, done.Result.StartedAtUtc);
    }

    [Fact]
    public async Task A_Verification_Outlives_Its_Request_But_Not_The_Server()
    {
        var ledger = new GatedLedger();
        var jobs = new LedgerVerificationJobs();
        var controller = Controller(ledger, jobs);
        using var request = new CancellationTokenSource();

        var call = controller.VerifyWormChain(null, request.Token);
        await ledger.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await request.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);

        var job = jobs.StartOrJoin(ledger);
        Assert.False(job.Completion.IsCompleted);
        Assert.Equal(1, ledger.Scans);

        jobs.Dispose();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => job.Completion.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal("failed", Poll(controller, job.Id).State);
    }

    [Fact]
    public async Task A_Verification_That_Cannot_Finish_Gives_No_Verdict()
    {
        var ledger = new GatedLedger();
        using var jobs = new LedgerVerificationJobs();
        var controller = Controller(ledger, jobs);

        var call = controller.VerifyWormChain(null, CancellationToken.None);
        string id = jobs.StartOrJoin(ledger).Id;
        ledger.Verdict.SetException(new IOException("disk"));

        await Assert.ThrowsAsync<IOException>(() => call);
        var failed = Poll(controller, id);
        Assert.Equal("failed", failed.State);
        Assert.Null(failed.Result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("x-respond-async, wait=10")]
    public async Task A_Client_That_Did_Not_Ask_For_A_Job_Waits_For_The_Verdict(string? prefer)
    {
        var ledger = new GatedLedger();
        using var jobs = new LedgerVerificationJobs { InlineWait = TimeSpan.Zero };

        var call = Controller(ledger, jobs).VerifyWormChain(prefer, CancellationToken.None);
        await ledger.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False(call.IsCompleted);
        ledger.Verdict.SetResult(true);

        Assert.True(Assert.IsType<WormVerifyResponse>(Assert.IsType<OkObjectResult>(await call).Value).ChainIntact);
    }

    [Fact]
    public async Task Opening_A_Slow_Ledger_Blocks_Neither_The_Caller_Nor_Other_Tenants()
    {
        using var opened = new ManualResetEventSlim();
        var ledger = new GatedLedger { OnResolve = () => opened.Wait(TimeSpan.FromSeconds(30)) };
        using var jobs = new LedgerVerificationJobs();
        try
        {
            var job = await Task.Run(() => jobs.StartOrJoin(ledger)).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Same(job, await Task.Run(() => jobs.Find(ledger, job.Id)).WaitAsync(TimeSpan.FromSeconds(10)));
            Assert.False(job.Completion.IsCompleted);
        }
        finally
        {
            opened.Set();
        }
    }

    [Fact]
    public async Task Every_Run_Reads_The_Whole_Ledger_So_A_Later_Change_Is_Found()
    {
        var options = new TumLogOptions { StorageDirectory = _dir };
        var chain = new TamperProofLogChain(options);
        await Task.WhenAll(chain.AppendEntries(Enumerable.Range(0, 9000)
            .Select(i => new TumLogEntry { EventName = "JOB.TEST", Category = LogCategory.AuditTrail, PayloadSanitized = $"entry {i}" }).ToList()));
        using var jobs = new LedgerVerificationJobs { InlineWait = TimeSpan.FromMinutes(1) };
        var controller = new ComplianceController(options, new TumPiiSanitizer(), chain, jobs);

        var first = jobs.StartOrJoin(chain);
        Assert.True((await first.Completion).ChainIntact);
        long bytes = Directory.GetFiles(_dir, "tumlog_*.jsonl").Sum(f => new FileInfo(f).Length);
        Assert.Equal((bytes, bytes, 9000L), (first.Progress.BytesRead, first.Progress.BytesTotal, first.Progress.EntriesChecked));

        string file = Directory.GetFiles(_dir, "tumlog_*.jsonl").Order(StringComparer.Ordinal).First();
        using (var stream = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
        {
            var head = new byte[64 * 1024];
            int read = await stream.ReadAsync(head);
            int at = Encoding.UTF8.GetString(head, 0, read).IndexOf("entry 3", StringComparison.Ordinal);
            Assert.True(at > 0);
            stream.Position = at + "entry ".Length;
            stream.WriteByte((byte)'4');
        }

        var verdict = Assert.IsType<WormVerifyResponse>(Assert.IsType<OkObjectResult>(await controller.VerifyWormChain("respond-async", CancellationToken.None)).Value);
        Assert.False(verdict.ChainIntact);
        var seen = new Recorder();
        await chain.VerifyChainWithRecentEntriesAsync(1, seen, CancellationToken.None);
        Assert.Equal(3, seen.Reports[^1].EntriesChecked);   // the entries before the changed one
        Assert.True(seen.Reports[^1].BytesRead > 0);
    }

    [Fact]
    public async Task Progress_Only_Moves_Forward_While_A_File_Is_Read()
    {
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        await Task.WhenAll(chain.AppendEntries(Enumerable.Range(0, 9000)
            .Select(i => new TumLogEntry { EventName = "JOB.TEST", Category = LogCategory.AuditTrail, PayloadSanitized = $"entry {i}" }).ToList()));
        var seen = new Recorder();

        await chain.VerifyChainWithRecentEntriesAsync(1, seen, CancellationToken.None);

        Assert.Contains(seen.Reports, p => p.BytesRead > 0 && p.BytesRead < p.BytesTotal);
        Assert.Equal(seen.Reports.Select(p => p.BytesRead).Order(), seen.Reports.Select(p => p.BytesRead));
        Assert.All(seen.Reports, p => Assert.True(p.BytesRead <= p.BytesTotal));
    }

    private sealed class Recorder : IProgress<LedgerVerificationProgress>
    {
        public List<LedgerVerificationProgress> Reports { get; } = [];
        public void Report(LedgerVerificationProgress value) => Reports.Add(value);
    }

    [Theory]
    [InlineData(nameof(ComplianceController.VerifyWormChain))]
    [InlineData(nameof(ComplianceController.GetWormVerification))]
    public void Starting_And_Polling_Need_The_Same_Permission(string action)
        => Assert.Equal(SiemPermissions.ComplianceRead, typeof(ComplianceController).GetMethod(action)!.GetCustomAttribute<AuthorizeAttribute>()!.Policy);
}
