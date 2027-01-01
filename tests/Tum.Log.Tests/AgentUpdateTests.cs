// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Keys, signatures and files are real; the server and the start of the exchange are not.</summary>
public sealed class AgentUpdateTests : IDisposable
{
    private static readonly string Runtime = OperatingSystem.IsWindows() ? "win-x64" : "linux-x64";
    private readonly string _dir = Directory.CreateTempSubdirectory("alak-update-").FullName;
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly Dictionary<string, byte[]> _server = [];
    private readonly List<string> _commands = [];
    private readonly AgentPlace _place;
    private bool _online = true;

    public AgentUpdateTests()
    {
        _place = new AgentPlace(Path.Combine(_dir, "alak-agent.exe"), _dir, "alak-agent", Path.Combine(_dir, "contact"));
        Publish("3.1.0");
    }

    public void Dispose()
    {
        _key.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private string Folder => AgentUpdate.FolderOf(_place);

    private void Publish(string version, ECDsa? signer = null)
    {
        byte[] program = Encoding.UTF8.GetBytes("program " + version);
        string hash = Convert.ToHexString(SHA256.HashData(program)).ToLowerInvariant();
        byte[] manifest = Encoding.UTF8.GetBytes($$"""{"version":"{{version}}","artifacts":{"{{Runtime}}":{"url":"https://x/a","sha256":"{{hash}}","size":{{program.Length}} } } }""");
        _server["agent-manifest.json"] = manifest;
        _server["agent-manifest.json.sig"] = (signer ?? _key).SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        _server[Runtime] = program;
    }

    private AgentUpdate Agent(string version = "3.0.0") => new(_place, version, Runtime, [Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo())],
        (name, path, _, _) => _online ? File.WriteAllBytesAsync(path, _server[name]) : throw new HttpRequestException("offline"),
        (program, arguments) =>
        {
            _commands.Add(program + " " + arguments);
            return Task.FromResult((0, string.Empty));
        });

    private static Task Offer(AgentUpdate agent, string rollout = "r1", string version = "3.1.0") => agent.OnHeartbeatAsync(new AgentUpdateOffer(rollout, version), default);

    private bool Started => _commands.Any(c => c.Contains("--upgrade", StringComparison.Ordinal));

    [Fact]
    public async Task A_Signed_Newer_Release_Is_Started_Once_And_Cleaned_Up_By_The_New_Agent()
    {
        AgentUpdate agent = Agent();
        await Offer(agent);
        await Offer(agent);

        Assert.Single(_commands, c => c.Contains("--upgrade", StringComparison.Ordinal));
        Assert.Equal("program 3.1.0", await File.ReadAllTextAsync(Path.Combine(Folder, "alak-agent.exe")));
        Assert.Null(agent.AddTo(new AgentHeartbeatPayload()).UpdateError);   // still under way

        AgentUpdate after = Agent("3.1.0");
        Assert.Null(after.AddTo(new AgentHeartbeatPayload()).UpdateError);
        await after.OnHeartbeatAsync(null, default);
        Assert.False(Directory.Exists(Folder));
    }

    [Theory]
    [InlineData("other key")]
    [InlineData("changed manifest")]
    [InlineData("changed program")]
    [InlineData("not the offered version")]
    public async Task Anything_Else_Is_Refused_Reported_And_Not_Tried_Again(string what)
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Publish(what == "not the offered version" ? "3.2.0" : "3.1.0", what == "other key" ? other : null);
        if (what == "changed manifest")
        {
            _server["agent-manifest.json"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(_server["agent-manifest.json"]).Replace("3.1.0", "3.1.1", StringComparison.Ordinal));
        }
        else if (what == "changed program")
        {
            _server[Runtime] = Encoding.UTF8.GetBytes("program 3.1.X");
        }

        AgentUpdate agent = Agent();
        await Offer(agent);

        Assert.False(Started);
        AgentHeartbeatPayload report = agent.AddTo(new AgentHeartbeatPayload());
        Assert.Equal("r1", report.UpdateRollout);
        Assert.NotNull(report.UpdateError);

        Publish("3.1.0");
        await Offer(agent);
        Assert.False(Started);
        await Offer(agent, "r2");   // somebody started the update again
        Assert.True(Started);
    }

    [Theory]
    [InlineData("2.9.0")]
    [InlineData("3.0.0")]
    public async Task An_Older_Or_The_Same_Version_Is_Not_Even_Downloaded(string version)
    {
        Publish(version);
        await Offer(Agent(), version: version);
        Assert.False(Started);
        Assert.False(Directory.Exists(Folder));
    }

    [Fact]
    public async Task When_The_Old_Agent_Comes_Back_It_Says_Why_And_Does_Not_Try_Again()
    {
        await Offer(Agent());
        await File.WriteAllTextAsync(Path.Combine(Folder, "log"), "Waiting for the new agent to reach the server.\n[ERROR] It did not reach the server.\nPutting the agent back that ran before.\n");
        _commands.Clear();

        AgentUpdate back = Agent();
        AgentHeartbeatPayload report = back.AddTo(new AgentHeartbeatPayload());
        Assert.Equal(("3.0.0", "r1", "It did not reach the server."), (report.AgentVersion, report.UpdateRollout, report.UpdateError));
        await Offer(back);
        Assert.False(Started);
        Assert.False(File.Exists(Path.Combine(Folder, "alak-agent.exe")));
    }

    [Fact]
    public async Task A_Lost_Connection_Is_Tried_Again()
    {
        AgentUpdate agent = Agent();
        _online = false;
        await Offer(agent);
        Assert.Null(agent.AddTo(new AgentHeartbeatPayload()).UpdateError);
        _online = true;
        await Offer(agent);
        Assert.True(Started);
    }

    [Fact]
    public void The_Release_Keys_Of_This_Build_Can_Be_Read()
    {
        Assert.NotEmpty(AgentUpdate.ReleaseKeys);
        Assert.All(AgentUpdate.ReleaseKeys, key =>
        {
            using var ecdsa = System.Security.Cryptography.ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(key), out _);
            Assert.Equal(256, ecdsa.KeySize);
        });
    }
}
