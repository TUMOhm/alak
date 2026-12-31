// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>What the agent says about itself in a heartbeat reaches the fleet list.</summary>
public sealed class AgentHealthHeartbeatTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("tum-agent-health-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private sealed class Capture : HttpMessageHandler
    {
        public string Body { get; private set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Body = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        }
    }

    private sealed class ClockAhead(TimeSpan by) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow + by;
    }

    private AgentFleetService Fleet(TimeProvider clock)
        => new(Options.Create(new SiemServerOptions { StorageDirectory = _directory }), NullLogger<AgentFleetService>.Instance, clock);

    [Fact]
    public async Task A_Heartbeat_Carries_Version_Clock_And_Undelivered_Events()
    {
        using var wire = new Capture();
        using var client = new SiemServerClient(new AgentOptions { ServerUrl = "http://localhost:1", AgentId = "a", AgentToken = "t" }, wire);
        async Task<AgentHeartbeatRequest> SendAsync()
        {
            Assert.True((await client.SendHeartbeatAsync(new AgentHeartbeatPayload { DiskUsagePercent = 50 })).Success);
            return JsonSerializer.Deserialize<AgentHeartbeatRequest>(wire.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        }

        Assert.Equal(0, (await SendAsync()).EventsUnsentSeconds);
        client.NoteEventDelivery(delivered: false);
        await Task.Delay(1100);
        client.NoteEventDelivery(delivered: false);   // keeps the first failure's time
        AgentHeartbeatRequest failing = await SendAsync();
        Assert.True(failing.EventsUnsentSeconds >= 1);
        client.NoteEventDelivery(delivered: true);
        Assert.Equal(0, (await SendAsync()).EventsUnsentSeconds);

        AgentFleetService fleet = Fleet(new ClockAhead(TimeSpan.FromMinutes(5)));
        EnrollAgentResponse enrolled = fleet.EnrollAgent(new EnrollAgentRequest { Hostname = "WEB-1" });
        AgentSummaryDto seen = fleet.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, failing)!;
        Assert.Equal(AgentCliSupport.GetAgentVersion(), seen.AgentVersion);
        Assert.InRange(seen.ClockOffsetSeconds!.Value, -330, -295);
        Assert.Equal(failing.EventsUnsentSeconds, seen.EventsUnsentSeconds);

        // An event upload is a sign of life, not a report: the values and their time stay.
        AgentSummaryDto upload = fleet.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, new AgentHeartbeatRequest())!;
        Assert.True(upload.LastHeartbeatUtc >= seen.LastHeartbeatUtc);
        Assert.Equal(seen with { LastHeartbeatUtc = upload.LastHeartbeatUtc }, upload);

        // Every report counts, also one that no monitoring pass sees; a value that it leaves out is shown but not reported again.
        AgentSummaryDto partial = fleet.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, new AgentHeartbeatRequest { CpuUsagePercent = 97 })!;
        Assert.Equal(50, partial.DiskUsagePercent);
        Assert.Equal(new (double?, double?)[] { (97, null), (null, 50) }, partial.RecentHealth.Select(r => (r.CpuPercent, r.DiskPercent)));

        // Sent again because the answer was lost: one reading, so one report.
        var measured = new AgentHeartbeatRequest { CpuUsagePercent = 98, CollectedAtUtc = DateTimeOffset.UtcNow };
        fleet.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, measured);
        AgentSummaryDto repeated = fleet.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, measured)!;
        Assert.Equal(new double?[] { 98, 97, null }, repeated.RecentHealth.Select(r => r.CpuPercent));

        // An older agent does not report them: unknown, not the last value.
        AgentSummaryDto older = fleet.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken, new AgentHeartbeatRequest { CpuUsagePercent = 5 })!;
        Assert.Equal((null, null, null), (older.AgentVersion, older.ClockOffsetSeconds, older.EventsUnsentSeconds));
    }

    private sealed class FailsOnce : HttpMessageHandler
    {
        public List<DateTimeOffset> Sent { get; } = [];
        public List<DateTimeOffset> Collected { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using JsonDocument body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
            Sent.Add(body.RootElement.GetProperty("sentAtUtc").GetDateTimeOffset());
            Collected.Add(body.RootElement.GetProperty("collectedAtUtc").GetDateTimeOffset());
            return new HttpResponseMessage(Sent.Count == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK) { Content = new StringContent("{}") };
        }
    }

    [Fact]
    public async Task A_Retried_Heartbeat_Carries_The_Time_Of_The_Retry()
    {
        using var wire = new FailsOnce();
        using var client = new SiemServerClient(new AgentOptions { ServerUrl = "http://localhost:1", AgentId = "a", AgentToken = "t" }, wire);
        Assert.True((await client.SendHeartbeatAsync(new AgentHeartbeatPayload())).Success);
        Assert.Equal(2, wire.Sent.Count);
        Assert.True(wire.Sent[1] > wire.Sent[0]);
        Assert.Equal(wire.Collected[0], wire.Collected[1]);
    }

    [Theory]
    [InlineData("2.1.2\nforged line", null)]
    [InlineData("<b>2</b>", null)]
    [InlineData(null, -1)]
    public void A_Malformed_Heartbeat_Is_Refused(string? version, int? unsent)
    {
        AgentFleetService fleet = Fleet(TimeProvider.System);
        EnrollAgentResponse enrolled = fleet.EnrollAgent(new EnrollAgentRequest { Hostname = "WEB-1" });
        Assert.Throws<ArgumentException>(() => fleet.RecordHeartbeat(enrolled.Agent.AgentId, enrolled.EnrollmentToken,
            new AgentHeartbeatRequest { AgentVersion = version, EventsUnsentSeconds = unsent }));
    }
}
