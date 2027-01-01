// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Reflection;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Xunit;

namespace Tum.Log.Tests;

public sealed class AgentUpdateRolloutTests : IDisposable
{
    private const string New = "3.1.0";
    private readonly string _dir = Directory.CreateTempSubdirectory("alak-rollout-").FullName;
    private readonly Clock _clock = new();
    private readonly IAgentFleetService _fleet;
    private readonly Dictionary<string, AgentSummaryDto> _agents = [];
    private AgentUpdateService _service;

    public AgentUpdateRolloutTests()
    {
        string hash = new('a', 64);
        File.WriteAllText(Path.Combine(_dir, "agent-manifest.json"),
            $$"""{"version":"{{New}}","artifacts":{"linux-x64":{"url":"https://x/alak-agent-linux","sha256":"{{hash}}","size":1} } }""");
        File.WriteAllText(Path.Combine(_dir, "agent-manifest.json.sig"), "sig");
        File.WriteAllText(Path.Combine(_dir, "alak-agent-linux"), "program");
        _fleet = DispatchProxy.Create<IAgentFleetService, Fleet>();
        ((Fleet)_fleet).Agents = _agents;
        _service = Create();
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private AgentUpdateService Create() => new(_dir, _dir, _fleet, NullLogger<AgentUpdateService>.Instance, _clock);

    public class Fleet : DispatchProxy
    {
        internal Dictionary<string, AgentSummaryDto> Agents { get; set; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod!.Name switch
        {
            nameof(IAgentFleetService.GetEnrolledAgent) => Agents.GetValueOrDefault((string)args![0]!),
            nameof(IAgentFleetService.GetFleetSummary) => new AgentFleetSummaryResponse { Agents = [.. Agents.Values] },
            _ => throw new NotSupportedException(targetMethod.Name)
        };
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private AgentUpdateOffer? Beat(int agent, string? version = "3.0.0", string? error = null, string? rollout = null, string? runtime = "linux-x64")
    {
        string id = "agt-" + agent;
        _agents.TryAdd(id, new AgentSummaryDto { AgentId = id, Hostname = "pc" + agent, Status = AgentStatusValues.Active });
        return _service.OnHeartbeat(_agents[id], new AgentHeartbeatRequest { AgentVersion = version, UpdateRuntime = runtime, UpdateError = error, UpdateRollout = rollout });
    }

    private string StateOf(int agent) => _service.GetStatus().Agents.Single(a => a.AgentId == "agt-" + agent).State;

    private void Twenty()
    {
        for (int i = 0; i < 20; i++)
        {
            Assert.Null(Beat(i));   // nothing happens before somebody asks
        }
    }

    [Fact]
    public void Two_Of_Twenty_Go_First_And_The_Others_Follow_After_Ten_Good_Minutes()
    {
        Twenty();
        _service.Start("admin");
        Assert.Equal(New, Beat(0)!.Version);
        Assert.NotNull(Beat(1));
        Assert.Null(Beat(2));

        Beat(0, New);
        Beat(1, New);
        _clock.Now += TimeSpan.FromMinutes(9);
        Assert.Null(Beat(2));
        _clock.Now += TimeSpan.FromMinutes(2);
        Assert.NotNull(Beat(2));
        Assert.Equal((AgentUpdateStates.Current, AgentUpdateStates.Updating), (StateOf(0), StateOf(2)));
        Assert.True(_service.GetStatus().Rollout!.OpenToAll);
    }

    [Fact]
    public void One_Failure_Among_The_First_Stops_It_And_It_Can_Be_Started_Again()
    {
        Twenty();
        _service.Start("admin");
        string rollout = Beat(0)!.RolloutId;
        Assert.Null(Beat(0, error: "It did not reach the server.", rollout: rollout));
        Assert.Null(Beat(1));
        Assert.Equal("pc0: It did not reach the server.", _service.GetStatus().Rollout!.StoppedReason);
        Assert.Equal(AgentUpdateStates.Failed, StateOf(0));

        _service = Create();   // a restart of the server forgets nothing
        Assert.NotNull(_service.GetStatus().Rollout!.StoppedReason);
        _service.Start("admin");
        Assert.NotEqual(rollout, Beat(0)!.RolloutId);
    }

    [Fact]
    public void A_Computer_That_Never_Reports_The_New_Version_Stops_It()
    {
        Twenty();
        _service.Start("admin");
        Assert.NotNull(Beat(0));
        _clock.Now += TimeSpan.FromMinutes(31);
        Assert.Null(Beat(1));
        Assert.Contains("30 minutes", _service.GetStatus().Rollout!.StoppedReason, StringComparison.Ordinal);
    }

    [Fact]
    public void A_Deleted_Computer_Does_Not_Stop_It()
    {
        Twenty();
        _service.Start("admin");
        Assert.NotNull(Beat(0));
        _agents.Remove("agt-0");
        _clock.Now += TimeSpan.FromMinutes(31);
        Assert.NotNull(Beat(1));
        Assert.Null(_service.GetStatus().Rollout!.StoppedReason);
    }

    [Fact]
    public void Agents_That_Cannot_Update_Themselves_Are_Listed_And_Not_Asked()
    {
        Assert.Null(Beat(0, version: null, runtime: null));
        Assert.Null(Beat(1, runtime: null));
        Assert.Throws<InvalidOperationException>(() => _service.Start("admin"));
        Assert.Equal((AgentUpdateStates.ByHand, AgentUpdateStates.ByHand), (StateOf(0), StateOf(1)));
        Assert.Null(Beat(2, "3.2.0"));
        Assert.Equal(AgentUpdateStates.Current, StateOf(2));
        Assert.Throws<InvalidOperationException>(() => _service.Start("admin"));   // never to an older version
    }

    [Fact]
    public void Automatic_Starts_By_Itself_And_A_Stop_Lasts()
    {
        Assert.False(_service.GetStatus().Automatic);
        Twenty();
        _service.SetAutomatic(true);
        Assert.NotNull(Beat(0));
        _service.Stop("admin");
        Assert.Null(Beat(0));
        Assert.Null(Beat(1));
    }

    [Fact]
    public void Only_The_Files_Of_The_Release_Are_Handed_Out()
    {
        Assert.NotNull(_service.FindFile("agent-manifest.json"));
        Assert.NotNull(_service.FindFile("agent-manifest.json.sig"));
        Assert.EndsWith("alak-agent-linux", _service.FindFile("linux-x64"), StringComparison.Ordinal);
        foreach (string name in new[] { "win-x64", "agent_updates.json", "../agent_updates.json", "alak-agent-linux", "" })
        {
            Assert.Null(_service.FindFile(name));
        }
    }

    [Theory]
    [InlineData("3.0.1", "3.0.0", true)]
    [InlineData("3.10.0", "3.9.0", true)]
    [InlineData("3.0.0", "3.0.0-rc.1", true)]
    [InlineData("3.0.0-rc.10", "3.0.0-rc.9", true)]
    [InlineData("3.0.0", "3.0.0", false)]
    [InlineData("3.0.0-rc.1", "3.0.0", false)]
    [InlineData("2.9.9", "3.0.0", false)]
    [InlineData("new", "3.0.0", false)]
    [InlineData("3.0.0", null, false)]
    public void Versions_Are_Compared_As_Versions(string a, string? b, bool newer) => Assert.Equal(newer, AgentInstallLayout.IsNewer(a, b));
}
