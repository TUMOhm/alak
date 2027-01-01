// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>The files are real (in a temporary folder); systemctl, schtasks and PowerShell are not called.</summary>
public sealed class AgentUpgradeTests : IDisposable
{
    private const string Version = "3.0.0";
    private readonly string _dir = Directory.CreateTempSubdirectory("alak-upgrade-").FullName;
    private readonly List<string> _commands = [];
    private readonly StringWriter _log = new();
    private readonly AgentPlace _old;
    private readonly AgentPlace _new;
    private readonly string _self;
    private bool _reachesServer = true;

    public AgentUpgradeTests()
    {
        _old = Place("old-bin", "tum-siem-agent");
        _new = Place("new-bin", "alak-agent");
        _self = Path.Combine(_dir, "download");
        File.WriteAllText(_self, "new program");
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private AgentPlace Place(string folder, string name) =>
        new(Path.Combine(_dir, folder, name + ".exe"), Path.Combine(_dir, "etc-" + name), name, Path.Combine(_dir, name + ".contact"), Path.Combine(_dir, "units"));

    private void Install(AgentPlace place)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(place.Binary)!);
        Directory.CreateDirectory(place.ConfigDir);
        Directory.CreateDirectory(place.Unit + ".d");
        File.WriteAllText(place.Binary, "old program");
        File.WriteAllText(place.ConfigFile, Settings(place));
        File.WriteAllText(Path.Combine(place.ConfigDir, "process-log.previous"), "audit=0");
        File.WriteAllText(place.Unit, $"Description=TUM-OpenSIEM Endpoint Agent\nExecStart={place.Binary} --config {place.ConfigFile}\n");
        File.WriteAllText(Path.Combine(place.Unit + ".d", "proxy.conf"), $"EnvironmentFile={place.ConfigDir}/proxy\n");
    }

    private static string Settings(AgentPlace place) =>
        $$"""{"AgentId":"agt-1","AgentToken":"secret","LogFiles":["{{place.ConfigDir.Replace(@"\", @"\\", StringComparison.Ordinal)}}/own.log"]}""";

    private Task<int> UpgradeAsync(bool waitForServer = true) =>
        new AgentUpgrade(_old, _new, _self, Version, _log, (program, arguments) =>
        {
            _commands.Add(program + " " + arguments);
            bool starts = arguments.StartsWith("restart alak-agent", StringComparison.Ordinal) || arguments.StartsWith("/Run /TN \"alak-agent\"", StringComparison.Ordinal);
            if (starts && _reachesServer)
            {
                File.WriteAllText(_new.ContactFile, Version);
            }

            return Task.FromResult((0, string.Empty));
        }, TimeSpan.FromSeconds(1)).RunAsync(waitForServer);

    [Fact]
    public async Task An_Agent_Of_2x_Moves_And_Keeps_Its_Settings_And_Identity()
    {
        Install(_old);

        Assert.True(await UpgradeAsync() == 0, _log.ToString());

        Assert.Equal("new program", await File.ReadAllTextAsync(_new.Binary));
        Assert.Equal(Settings(_new), await File.ReadAllTextAsync(_new.ConfigFile));
        Assert.True(File.Exists(Path.Combine(_new.ConfigDir, "process-log.previous")));
        Assert.False(File.Exists(_old.Binary));
        Assert.False(Directory.Exists(_old.ConfigDir));
        Assert.False(File.Exists(_new.Binary + ".old"));
        Assert.False(File.Exists(_new.Binary + ".new"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal($"Description=ALAK Endpoint Agent\nExecStart={_new.Binary} --config {_new.ConfigFile}\n", await File.ReadAllTextAsync(_new.Unit));
            Assert.Equal($"EnvironmentFile={_new.ConfigDir}/proxy\n", await File.ReadAllTextAsync(Path.Combine(_new.Unit + ".d", "proxy.conf")));
            Assert.False(File.Exists(_old.Unit));
            Assert.False(Directory.Exists(_old.Unit + ".d"));
        }
    }

    [Fact]
    public async Task An_Agent_Of_2x_Comes_Back_When_The_New_One_Does_Not_Reach_The_Server()
    {
        Install(_old);
        string unit = await File.ReadAllTextAsync(_old.Unit);
        _reachesServer = false;

        Assert.Equal(1, await UpgradeAsync());

        Assert.Equal("old program", await File.ReadAllTextAsync(_old.Binary));
        Assert.Equal(Settings(_old), await File.ReadAllTextAsync(_old.ConfigFile));
        Assert.Equal(unit, await File.ReadAllTextAsync(_old.Unit));
        Assert.True(File.Exists(Path.Combine(_old.Unit + ".d", "proxy.conf")));
        Assert.False(File.Exists(_new.Binary));
        Assert.True(!OperatingSystem.IsWindows() || !Directory.Exists(Path.GetDirectoryName(_new.Binary)));
        Assert.False(Directory.Exists(_new.ConfigDir));
        Assert.False(File.Exists(_new.Unit));
        string lastStart = _commands.Last(c => c.Contains("restart", StringComparison.Ordinal) || c.Contains("/Run", StringComparison.Ordinal));
        Assert.Contains("tum-siem-agent", lastStart, StringComparison.Ordinal);
        Assert.Contains("did not reach the server", _log.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret", _log.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, 0, "new program")]
    [InlineData(false, 1, "old program")]
    public async Task An_Agent_Of_3x_Is_Replaced_In_Place(bool reachesServer, int exitCode, string program)
    {
        Install(_new);
        _reachesServer = reachesServer;
        // Left by an earlier start: it must not count as the new agent's.
        await File.WriteAllTextAsync(_new.ContactFile, Version);
        File.SetLastWriteTimeUtc(_new.ContactFile, DateTime.UtcNow.AddHours(-1));

        Assert.Equal(exitCode, await UpgradeAsync());

        Assert.Equal(program, await File.ReadAllTextAsync(_new.Binary));
        Assert.Equal(Settings(_new), await File.ReadAllTextAsync(_new.ConfigFile));
        Assert.True(File.Exists(_new.Unit));
        Assert.False(File.Exists(_new.Binary + ".old"));
        Assert.False(File.Exists(_new.Binary + ".new"));
    }

    [Fact]
    public async Task Nothing_Installed_Changes_Nothing()
    {
        Assert.Equal(1, await UpgradeAsync());
        Assert.Empty(_commands);
        Assert.Equal([_self], Directory.GetFileSystemEntries(_dir));
    }
}
