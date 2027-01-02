// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Query;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Following one event through the history, with the real query and rule engines.</summary>
public class AttackTraceTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.UtcNow.AddHours(-5);
    private readonly List<TumLogEntry> _events = [];

    private sealed class Store(List<TumLogEntry> events, string backend) : ILogQueryStore
    {
        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            var result = new EventQueryEngine().ExecuteQuery(events, request);
            result.Backend = backend;
            return Task.FromResult(result);
        }
    }

    private sealed class Ledger(List<TumLogEntry> events) : ITamperProofLogStorage
    {
        public long TotalEntryCount => events.Count;
        public IEnumerable<TumLogEntry> ReadSealedEntries() => events;
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private string Add(int minute, string name, string? host = null, string? user = null, string? from = null, string? to = null, bool agent = false)
    {
        var a = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (host is not null) a[TumLogAttributes.Hostname] = host;
        if (to is not null) a[TumLogAttributes.DestinationIp] = to;
        if (agent) a["agent_id"] = "agt-" + host;
        var entry = new TumLogEntry { LogId = "log-" + _events.Count, TimestampUtc = Start.AddMinutes(minute), EventName = name, UserId = user, ClientIp = from ?? "", Attributes = a };
        _events.Add(entry);
        return entry.LogId;
    }

    private Task<AttackTrace?> Trace(string logId, string backend = "ClickHouse")
    {
        var rules = new SigmaRuleEngine();
        rules.RegisterRules(SigmaRuleParser.ParseYamlDocuments("""
            title: Bad Thing
            id: 6d0d1e5c-3a53-4a37-9c64-0f0a5a4c1b11
            status: stable
            level: medium
            detection:
                selection:
                    EventName: 'BAD'
                condition: selection
            """));
        return new AttackTraceService(new Store(_events, backend), new Ledger(_events), rules).TraceAsync(logId, 24);
    }

    [Theory]
    [InlineData("ClickHouse")]
    [InlineData(LogQueryBackends.InMemoryRecent)]   // no columnar store: the ledger is read instead
    public async Task One_Event_Leads_Along_The_Account_And_The_Address_To_The_Other_Computers(string backend)
    {
        Add(0, "AUTH.LOGIN", "vpn1", "somchai", "203.0.113.9");
        Add(10, "BAD", "pc7", "somchai", "10.0.0.7", agent: true);
        Add(20, "AUTH.LOGIN", "server1", "backup7", "10.0.0.7");     // another account, from the address of pc7
        string last = Add(30, "BAD", "server1", "backup7");
        Add(31, "PROCESS.START", "server1", "backup7");               // ordinary work is no step
        Add(32, "BAD", "pc99", "somebody", "10.9.9.9", agent: true);  // has nothing to do with it

        var trace = await Trace(last, backend);

        Assert.NotNull(trace);
        Assert.Equal(["vpn1", "pc7", "server1"], trace.Computers);
        Assert.Equal(["AUTH.LOGIN", "BAD", "AUTH.LOGIN", "BAD"], trace.Steps.Select(s => s.EventName));
        Assert.Equal("Bad Thing", trace.Steps[1].Rule);
        Assert.False(trace.Steps[^1].Likely);
        Assert.False(trace.Incomplete);
    }

    [Fact]
    public async Task A_Name_Written_Differently_Is_Followed_As_Likely()
    {
        string first = Add(0, "BAD", "pc7", @"CORP\somchai");
        Add(5, "BAD", "srv2", "somchai@corp.example");
        Add(6, "BAD", "srv3", "somchainoi");   // somebody else
        Add(7, "BAD", "pc8");
        _events[^1].Attributes!["User"] = @"CORP\somchai";   // Sysmon

        var trace = await Trace(first);

        Assert.Equal(["pc7", "srv2", "pc8"], trace!.Computers);
        Assert.Equal([false, true, false], trace.Steps.Select(s => s.Likely));
    }

    [Theory]
    [InlineData("ClickHouse")]
    [InlineData(LogQueryBackends.InMemoryRecent)]
    public async Task A_Masked_Name_Is_Followed_Through_The_Alert_That_Joined_It(string backend)
    {
        string mail = Add(0, "BAD", "mail", "s***i@corp.example");
        string pc = Add(5, "BAD", "pc7", "somchai", "::ffff:10.0.0.7");   // as Windows writes an address
        Add(6, "BAD", "srv2", "backup7", "10.0.0.7");
        string alert = Add(7, AttackPathTracker.EventName, "pc7", "somchai");
        _events[^1].Attributes![AttackPathTracker.EventsAttribute] = mail + "," + pc;

        Assert.Equal(["mail", "pc7", "srv2"], (await Trace(mail, backend))!.Computers);
        Assert.Equal(["mail", "pc7", "srv2"], (await Trace(alert, backend))!.Computers);
    }

    [Fact]
    public async Task An_Address_That_Many_People_Use_Is_Named_And_Not_Followed()
    {
        for (int i = 0; i < 8; i++)
        {
            Add(i, "BAD", "srv" + i, "person" + i, "198.51.100.1");
        }

        var trace = await Trace("log-3");

        Assert.NotNull(trace);
        Assert.Equal(["198.51.100.1"], trace.Shared);
        Assert.Equal(["srv3"], trace.Computers);
    }

    [Fact]
    public async Task A_Server_That_Many_People_Use_Does_Not_Join_Them()
    {
        for (int i = 0; i < 8; i++)
        {
            Add(i, "BAD", "db1", "person" + i);
            Add(10 + i, "BAD", "pc" + i, "person" + i);
        }

        var trace = await Trace("log-4");   // person2 on db1

        Assert.Equal(["db1", "pc2"], trace!.Computers);
        Assert.Equal(["db1"], trace.Shared);
        Assert.All(trace.Steps, s => Assert.False(s.Likely));
    }

    [Fact]
    public async Task What_Somebody_Else_On_The_Same_Computer_Did_Elsewhere_Is_Only_Likely()
    {
        string first = Add(0, "BAD", "srv1", "somchai");
        Add(1, "BAD", "srv1", "backup7");
        Add(2, "BAD", "srv2", "backup7");

        Assert.Equal([false, false, true], (await Trace(first))!.Steps.Select(s => s.Likely));
    }

    [Fact]
    public async Task Repeats_Are_One_Step_And_An_Unknown_Event_Is_None()
    {
        for (int i = 0; i < 50; i++)
        {
            Add(i, "BAD", "pc7", "somchai");
        }

        Assert.Single((await Trace("log-20"))!.Steps);
        Assert.Null(await Trace("no-such-log"));
    }

    [Fact]
    public async Task A_Name_With_Quotes_Or_Stars_Finds_Only_Itself()
    {
        Add(0, "BAD", "pc1", "other");
        string odd = Add(1, "BAD", "*", "a\" OR user:\"other");

        Assert.Equal(["*"], (await Trace(odd))!.Computers);
    }
}
