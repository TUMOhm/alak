// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>An agent says how each of its collectors is doing; one that stops while the agent goes on raises one alert.</summary>
public sealed class AgentCollectorStatusTests : IDisposable
{
    private const string Journal = "systemd journal";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "tum_collectors_" + Guid.NewGuid().ToString("N"));
    private readonly Channels _alerts = new();
    private readonly Clock _clock = new();
    private AgentFleetService _fleet;
    private SensorSilenceMonitor _monitor;
    private readonly EnrollAgentResponse _agent;

    public AgentCollectorStatusTests()
    {
        Directory.CreateDirectory(_dir);
        (_fleet, _monitor) = StartServer();
        _agent = _fleet.EnrollAgent(new EnrollAgentRequest { Hostname = "web-01" });
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Channels : IAlertDispatcher
    {
        public List<(AlertNotification Alert, string? Tenant)> Sent { get; } = [];
        public int Result { get; set; } = 1;

        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Sent.Add((alert, TenantScope.Current));
            return Task.FromResult(Result);
        }

        public void RegisterChannel(AlertChannelConfig config) { }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private (AgentFleetService, SensorSilenceMonitor) StartServer()
    {
        var fleet = new AgentFleetService(Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<AgentFleetService>.Instance, timeProvider: _clock);
        return (fleet, new SensorSilenceMonitor(fleet, _alerts, new ConfigurationBuilder().Build(), NullLogger<SensorSilenceMonitor>.Instance, _clock));
    }

    private void RestartServer() => (_fleet, _monitor) = StartServer();

    private TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(1);

    private async Task<AgentSummaryDto> HeartbeatAsync(params AgentCollectorStatusDto[]? collectors)
    {
        _clock.Now += Interval;
        AgentSummaryDto? agent = _fleet.RecordHeartbeat(_agent.Agent.AgentId, _agent.EnrollmentToken, new AgentHeartbeatRequest { Collectors = collectors });
        await _monitor.CheckCollectorsAsync();
        Assert.NotNull(agent);
        return agent;
    }

    private static AgentCollectorStatusDto State(string state, string? reason = null) => new() { Name = Journal, State = state, Reason = reason };

    [Fact]
    public async Task A_Collector_That_Stops_Raises_One_Alert_Until_It_Has_Run_Again()
    {
        await HeartbeatAsync(State("running"));
        await HeartbeatAsync(State("stopped"));
        await HeartbeatAsync(State("running"));
        await HeartbeatAsync(State("stopped", "journalctl fails (exit code 1)."));
        Assert.Empty(_alerts.Sent);                                      // never twice in a row

        await HeartbeatAsync(State("unavailable", "journalctl is gone."));
        AlertNotification alert = Assert.Single(_alerts.Sent).Alert;
        Assert.Equal("SENSOR_COLLECTOR_STOPPED", alert.StandardAction);
        Assert.Contains(Journal, alert.Title, StringComparison.Ordinal);
        Assert.Contains("web-01", alert.Title, StringComparison.Ordinal);
        Assert.Contains("journalctl is gone.", alert.Description, StringComparison.Ordinal);

        await HeartbeatAsync(State("stopped"));
        await HeartbeatAsync(State("stopped"));
        Assert.Single(_alerts.Sent);

        await HeartbeatAsync(State("running"));
        await HeartbeatAsync(State("stopped"));
        await HeartbeatAsync(State("stopped"));
        Assert.Equal(2, _alerts.Sent.Count);
    }

    [Fact]
    public async Task Off_Or_Never_Worked_Raises_No_Alert()
    {
        for (int i = 0; i < 3; i++)
        {
            await HeartbeatAsync(State("unavailable"));                  // never ran on this computer
        }

        await HeartbeatAsync(State("running"));
        for (int i = 0; i < 3; i++)
        {
            await HeartbeatAsync(State("off"));                          // an administrator turned it off and restarted the agent
        }

        for (int i = 0; i < 3; i++)
        {
            await HeartbeatAsync(State("unavailable"));                  // turned on again, but it does not work (yet)
        }

        Assert.Empty(_alerts.Sent);
    }

    [Fact]
    public async Task Requests_Without_Collector_States_Change_Nothing()
    {
        await HeartbeatAsync(State("running"));
        await HeartbeatAsync(State("stopped"));
        AgentSummaryDto agent = await HeartbeatAsync(null);              // events, inventory, an agent that just started
        Assert.Equal("stopped", Assert.Single(agent.Collectors!).State);
        Assert.Empty(_alerts.Sent);

        await HeartbeatAsync(State("stopped"));
        Assert.Single(_alerts.Sent);
    }

    [Fact]
    public async Task A_Server_Restart_Neither_Loses_Nor_Repeats_The_Alert()
    {
        await HeartbeatAsync(State("running"));
        await HeartbeatAsync(State("stopped"));
        RestartServer();
        _alerts.Result = 0;                                              // the channel is down
        await HeartbeatAsync(State("stopped"));
        Assert.Single(_alerts.Sent);

        RestartServer();                                                 // not delivered yet, so still due
        _alerts.Result = 1;
        await _monitor.CheckCollectorsAsync();
        Assert.Equal(2, _alerts.Sent.Count);

        RestartServer();
        await HeartbeatAsync(State("stopped"));
        await HeartbeatAsync(State("stopped"));
        Assert.Equal(2, _alerts.Sent.Count);
        Assert.Equal("stopped", Assert.Single(_fleet.GetFleetSummary().Agents.Single().Collectors!).State);
    }

    [Fact]
    public async Task An_Alert_That_Reaches_No_Channel_Is_Given_Up_After_The_Attempt_Cap()
    {
        _alerts.Result = 0;
        await HeartbeatAsync(State("running"));
        for (int i = 0; i < 30; i++)
        {
            await HeartbeatAsync(State("stopped"));
        }

        Assert.Equal(SensorSilenceMonitor.MaxDeliveryAttempts, _alerts.Sent.Count);
    }

    /// <summary>The next attempt waits until the dispatcher no longer folds it as a repeat.</summary>
    [Fact]
    public async Task A_Second_Attempt_Leaves_After_The_Five_Minutes_In_Which_Repeats_Are_Folded()
    {
        await HeartbeatAsync(State("running"));
        _alerts.Result = 0;
        await HeartbeatAsync(State("stopped"));
        await HeartbeatAsync(State("stopped"));
        DateTimeOffset first = _clock.Now;
        _alerts.Result = 1;
        while (_alerts.Sent.Count < 2 && _clock.Now < first.AddHours(1))
        {
            await HeartbeatAsync(State("stopped"));
        }

        Assert.InRange(_clock.Now - first, TimeSpan.FromMinutes(5.1), TimeSpan.FromMinutes(7));
    }

    /// <summary>bpftrace needs up to half a minute to start, and an agent may report every five seconds.</summary>
    [Fact]
    public async Task A_Collector_That_Needs_Half_A_Minute_To_Start_Again_Raises_No_Alert()
    {
        Interval = TimeSpan.FromSeconds(5);
        await HeartbeatAsync(State("running"));
        for (int i = 0; i < 7; i++)
        {
            await HeartbeatAsync(State("unavailable"));
        }

        await HeartbeatAsync(State("running"));
        for (int i = 0; i < 7; i++)
        {
            await HeartbeatAsync(State("unavailable"));
        }

        Assert.Empty(_alerts.Sent);
    }

    [Fact]
    public async Task The_Alert_Is_Sent_In_The_Tenant_Of_The_Agent()
    {
        var fleet = new AgentFleetService(Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_dir, "t") }),
            NullLogger<AgentFleetService>.Instance, timeProvider: _clock, tenants: new Tenant("acme"));
        EnrollAgentResponse agent = fleet.EnrollAgent(new EnrollAgentRequest { Hostname = "acme-01" });
        foreach (string state in new[] { "running", "stopped", "stopped" })
        {
            _clock.Now += Interval;
            fleet.RecordHeartbeat(agent.Agent.AgentId, agent.EnrollmentToken, new AgentHeartbeatRequest { Collectors = [State(state)] });
        }

        await new SensorSilenceMonitor(fleet, _alerts, new ConfigurationBuilder().Build(), NullLogger<SensorSilenceMonitor>.Instance).CheckCollectorsAsync();
        Assert.Equal("acme", Assert.Single(_alerts.Sent).Tenant);
        Assert.Null(TenantScope.Current);
    }

    private sealed class Tenant(string id) : Tum.Siem.Application.Ports.Identity.ITenantContext
    {
        public string TenantId => id;
    }

    [Fact]
    public async Task Collector_States_Are_Cut_Cleaned_And_Checked()
    {
        AgentSummaryDto agent = await HeartbeatAsync(
        [
            null!,
            new() { State = "running" },
            new() { Name = "odd", State = "exploded" },
            new() { Name = "a\r\nb\u202Ec\uD800", State = " Running ", Reason = new string('x', 5000), LostEvents = -4 },
            new() { Name = "ABC", State = "stopped" },                   // the same name again
            .. Enumerable.Range(0, 100).Select(i => new AgentCollectorStatusDto { Name = "c" + i, State = "off" }),
        ]);

        Assert.InRange(agent.Collectors!.Count, 2, 32);
        AgentCollectorStatusDto first = agent.Collectors[0];
        Assert.Equal(("abc", "running", 300, 0L), (first.Name, first.State, first.Reason!.Length, first.LostEvents));
        Assert.Single(agent.Collectors, c => string.Equals(c.Name, "abc", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void The_Agents_Json_Is_What_The_Server_Reads()
    {
        string json = JsonSerializer.Serialize(
            new AgentHeartbeatPayload { Collectors = [AgentCollectorStatus.Stopped(Journal, "why", 7)] }, AgentJsonContext.Default.AgentHeartbeatPayload);
        Assert.Equal("""{"collectors":[{"name":"systemd journal","state":"stopped","reason":"why","lostEvents":7}]}""", json);
        AgentCollectorStatusDto read = Assert.Single(JsonSerializer.Deserialize<AgentHeartbeatRequest>(json, JsonSerializerOptions.Web)!.Collectors!);
        Assert.Equal(new AgentCollectorStatusDto { Name = Journal, State = "stopped", Reason = "why", LostEvents = 7 }, read);

        Assert.DoesNotContain("collectors", JsonSerializer.Serialize(new AgentHeartbeatPayload(), AgentJsonContext.Default.AgentHeartbeatPayload), StringComparison.Ordinal);
    }

    [Fact]
    public void The_Journal_Reader_Reports_A_Failing_Journalctl()
    {
        int exitCode = 0;
        var reader = new SystemdJournaldReader(runJournalctl: (_, _, _) => ([], exitCode));
        reader.PollNewEvents();
        Assert.Equal("running", reader.GetStatus().State);

        exitCode = 1;
        reader.PollNewEvents();
        Assert.Equal("stopped", reader.GetStatus().State);
    }

    [Fact]
    public void The_Log_Tailer_Is_Down_Only_When_No_File_Can_Be_Read()
    {
        string a = Path.Combine(_dir, "a.log"), b = Path.Combine(_dir, "b.log");
        File.WriteAllText(a, "x\n");
        var tailer = new LogFileTailer([a, b], maxPendingRetryEvents: 1);
        tailer.PollNewLines();
        AgentCollectorStatus status = tailer.GetStatus();
        Assert.Equal("running", status.State);
        Assert.Contains("1 of 2", status.Reason, StringComparison.Ordinal);

        File.Delete(a);
        tailer.PollNewLines();
        tailer.RestoreEvents([new AgentEventDto(), new AgentEventDto(), new AgentEventDto()]);
        status = tailer.GetStatus();
        Assert.Equal(("unavailable", 2L), (status.State, status.LostEvents));

        File.WriteAllText(a, "y\n");
        tailer.PollNewLines();
        Assert.Equal("running", tailer.GetStatus().State);
        Assert.Equal("off", new LogFileTailer([]).GetStatus().State);
    }

    [Fact]
    public async Task File_Integrity_Is_Down_When_Its_Folder_Is_Missing_Or_Was_Deleted()
    {
        string folder = Path.Combine(_dir, "watched");
        using (var missing = new FileIntegrityMonitor([folder]))
        {
            missing.Start();
            Assert.Equal("unavailable", missing.GetStatus().State);
        }

        Directory.CreateDirectory(folder);
        using var fim = new FileIntegrityMonitor([folder]);
        fim.Start();
        Assert.Equal("running", fim.GetStatus().State);

        Directory.Delete(folder);
        for (int i = 0; i < 100 && Directory.Exists(folder); i++)
        {
            await Task.Delay(50);                                        // Windows removes it once the watcher lets go
        }

        Assert.Equal("unavailable", fim.GetStatus().State);
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(folder);                           // back, but the watcher is gone, as soon as Windows has told it
            for (int i = 0; i < 100 && fim.GetStatus().State == "running"; i++)
            {
                await Task.Delay(50);
            }

            Assert.Equal("stopped", fim.GetStatus().State);
        }

        string file = Path.Combine(_dir, "one.conf");
        File.WriteAllText(file, "x");
        using var single = new FileIntegrityMonitor([file, folder + "-missing"]);
        single.Start();
        Assert.Equal("running", single.GetStatus().State);
        Assert.Contains("1 of 2", single.GetStatus().Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Yara_Without_Its_Program_Or_Rules_Is_Never_Reported_As_Running()
    {
        string rules = Path.Combine(_dir, "r.yar");
        using var scanner = new YaraFimScanner(Path.Combine(_dir, "no-yara"), rules, 1024, TimeSpan.FromSeconds(1), new YaraProcessRunner(), _ => { });
        scanner.Start();
        Assert.Contains("Rules", scanner.GetStatus().Reason, StringComparison.Ordinal);
        File.WriteAllText(rules, "");
        Assert.Equal("unavailable", scanner.GetStatus().State);

        string file = Path.Combine(_dir, "f.txt");
        File.WriteAllText(file, "x");
        await scanner.ScanAsync(new FimChangeEvent { ChangeType = FimChangeType.Created, FilePath = file, NewHash = "h", SizeBytes = 1 }, CancellationToken.None);
        Assert.Equal("stopped", scanner.GetStatus().State);              // it gave up, and stays off until the agent restarts
    }

    [Fact]
    public void One_Failed_Socket_Poll_After_A_Good_One_Is_Not_A_Stop()
    {
        DateTimeOffset now = DateTimeOffset.UnixEpoch;
        bool fails = true;
        var collector = new SocketConnectionCollector(TimeSpan.FromSeconds(5), clock: () => now,
            collectFunc: _ => new SocketCorrelationSnapshot { PlatformSupported = true, Warnings = fails ? ["/proc/net/tcp: no permission"] : [] });
        string Poll(bool fail)
        {
            fails = fail;
            now = now.AddSeconds(5);
            collector.PollNewEvents(10);
            return collector.GetStatus().State;
        }

        collector.SeedBaseline();
        Assert.Equal("unavailable", collector.GetStatus().State);        // never worked
        Assert.Equal("unavailable", Poll(fail: true));
        Assert.Equal("running", Poll(fail: false));
        Assert.Equal("running", Poll(fail: true));
        Assert.Equal("stopped", Poll(fail: true));
        Assert.Equal("running", Poll(fail: false));
    }

    [Fact]
    public void A_Windows_Channel_That_Was_Read_Before_And_Is_Gone_Means_Stopped()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        const string gone = "No-Such-Channel/Operational";
        var reader = new WindowsEventLogReader([gone], _dir);
        reader.PollNewEvents();
        Assert.Equal("unavailable", reader.GetStatus().State);

        reader = new WindowsEventLogReader(["Application", gone], _dir);
        reader.PollNewEvents(1);
        reader.PollNewEvents(1);                                         // one event a poll: the channels take turns
        Assert.Equal("running", reader.GetStatus().State);
        Assert.Contains(gone, reader.GetStatus().Reason, StringComparison.Ordinal);

        File.WriteAllText(Path.Combine(_dir, $"winevt_{WindowsEventLogReader.ChannelKey(gone)}.cursor"), "42");
        reader = new WindowsEventLogReader(["Application", gone], _dir);
        reader.PollNewEvents(1);
        reader.PollNewEvents(1);
        Assert.Equal("stopped", reader.GetStatus().State);
    }
}
