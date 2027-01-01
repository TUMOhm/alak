// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Agent.Services;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>The files are real (in a temporary folder); systemctl, schtasks and PowerShell are not called, so both systems are tested on every computer.</summary>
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
    private string? _failing;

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

    private static void Install(AgentPlace place)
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

    private Task<int> UpgradeAsync(bool windows, bool waitForServer = true) =>
        new AgentUpgrade(_old, _new, _self, Version, _log, (program, arguments) =>
        {
            _commands.Add(program + " " + arguments);
            bool starts = arguments.StartsWith("restart alak-agent", StringComparison.Ordinal) || arguments.StartsWith("/Run /TN \"alak-agent\"", StringComparison.Ordinal);
            if (starts && _reachesServer)
            {
                File.WriteAllText(_new.ContactFile, Version);
            }

            return Task.FromResult(_failing != null && arguments.Contains(_failing, StringComparison.Ordinal) ? (5, "Access denied") : (0, string.Empty));
        }, TimeSpan.FromSeconds(1), windows).RunAsync(waitForServer);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_Agent_Of_2x_Moves_And_Keeps_Its_Settings_And_Identity(bool windows)
    {
        Install(_old);

        Assert.True(await UpgradeAsync(windows) == 0, _log.ToString());

        Assert.Equal("new program", await File.ReadAllTextAsync(_new.Binary));
        Assert.Equal(Settings(_new), await File.ReadAllTextAsync(_new.ConfigFile));
        Assert.True(File.Exists(Path.Combine(_new.ConfigDir, "process-log.previous")));
        Assert.False(File.Exists(_old.Binary));
        Assert.False(Directory.Exists(_old.ConfigDir));
        Assert.False(File.Exists(_new.Binary + ".old"));
        Assert.False(File.Exists(_new.Binary + ".new"));
        Assert.Equal(!windows, Directory.Exists(Path.GetDirectoryName(_old.Binary)));
        if (!windows)
        {
            Assert.Equal($"Description=ALAK Endpoint Agent\nExecStart={_new.Binary} --config {_new.ConfigFile}\n", await File.ReadAllTextAsync(_new.Unit));
            Assert.Equal($"EnvironmentFile={_new.ConfigDir}/proxy\n", await File.ReadAllTextAsync(Path.Combine(_new.Unit + ".d", "proxy.conf")));
            Assert.False(File.Exists(_old.Unit));
            Assert.False(Directory.Exists(_old.Unit + ".d"));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_Agent_Of_2x_Comes_Back_When_The_New_One_Does_Not_Reach_The_Server(bool windows)
    {
        Install(_old);
        string unit = await File.ReadAllTextAsync(_old.Unit);
        _reachesServer = false;

        Assert.Equal(1, await UpgradeAsync(windows));

        Assert.Equal("old program", await File.ReadAllTextAsync(_old.Binary));
        Assert.Equal(Settings(_old), await File.ReadAllTextAsync(_old.ConfigFile));
        Assert.Equal(unit, await File.ReadAllTextAsync(_old.Unit));
        Assert.True(File.Exists(Path.Combine(_old.Unit + ".d", "proxy.conf")));
        Assert.False(File.Exists(_new.Binary));
        Assert.Equal(!windows, Directory.Exists(Path.GetDirectoryName(_new.Binary)));
        Assert.False(Directory.Exists(_new.ConfigDir));
        Assert.False(File.Exists(_new.Unit));
        string lastStart = _commands.Last(c => c.Contains("restart", StringComparison.Ordinal) || c.Contains("/Run", StringComparison.Ordinal));
        Assert.Contains("tum-siem-agent", lastStart, StringComparison.Ordinal);
        Assert.Contains("did not reach the server", _log.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret", _log.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, true, 0, "new program")]
    [InlineData(true, false, 1, "old program")]
    [InlineData(false, true, 0, "new program")]
    [InlineData(false, false, 1, "old program")]
    public async Task An_Agent_Of_3x_Is_Replaced_In_Place(bool windows, bool reachesServer, int exitCode, string program)
    {
        Install(_new);
        _reachesServer = reachesServer;
        // Left by an earlier start: it must not count as the new agent's.
        await File.WriteAllTextAsync(_new.ContactFile, Version);
        File.SetLastWriteTimeUtc(_new.ContactFile, DateTime.UtcNow.AddHours(-1));

        Assert.Equal(exitCode, await UpgradeAsync(windows));

        Assert.Equal(program, await File.ReadAllTextAsync(_new.Binary));
        Assert.Equal(Settings(_new), await File.ReadAllTextAsync(_new.ConfigFile));
        Assert.True(File.Exists(_new.Unit));
        Assert.False(File.Exists(_new.Binary + ".old"));
        Assert.False(File.Exists(_new.Binary + ".new"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Nothing_Installed_Changes_Nothing(bool windows)
    {
        Assert.Equal(1, await UpgradeAsync(windows));
        Assert.Empty(_commands);
        Assert.Equal([_self], Directory.GetFileSystemEntries(_dir));
    }

    /// <summary>The installer does not wait for the server: there, the new agent only has to keep running.</summary>
    [Theory]
    [InlineData(null, 0, "new program")]
    [InlineData("is-active", 1, "old program")]
    public async Task Without_Waiting_For_The_Server_The_New_Agent_Must_Keep_Running(string? failing, int exitCode, string program)
    {
        Install(_new);
        _reachesServer = false;
        _failing = failing;

        Assert.Equal(exitCode, await UpgradeAsync(windows: false, waitForServer: false));

        Assert.Equal(program, await File.ReadAllTextAsync(_new.Binary));
        Assert.Equal(exitCode != 0, _log.ToString().Contains("does not keep running", StringComparison.Ordinal));
    }

    /// <summary>On Windows a process with the path of the new program is looked for, and here there is none.</summary>
    [Fact]
    public async Task On_Windows_A_New_Agent_That_Is_Not_Among_The_Processes_Goes_Away_Again()
    {
        Install(_old);

        Assert.Equal(1, await UpgradeAsync(windows: true, waitForServer: false));

        Assert.Equal("old program", await File.ReadAllTextAsync(_old.Binary));
        Assert.Equal(Settings(_old), await File.ReadAllTextAsync(_old.ConfigFile));
    }

    [Theory]
    [InlineData(true, "/Run /TN \"alak-agent\"")]
    [InlineData(false, "restart alak-agent")]
    public async Task A_New_Agent_That_Cannot_Be_Started_Goes_Away_Again(bool windows, string failing)
    {
        Install(_old);
        _reachesServer = false;
        _failing = failing;

        Assert.Equal(1, await UpgradeAsync(windows));

        Assert.Equal("old program", await File.ReadAllTextAsync(_old.Binary));
        Assert.Contains("failed with exit code 5: Access denied", _log.ToString(), StringComparison.Ordinal);
        Assert.Contains("runs again", _log.ToString(), StringComparison.Ordinal);
    }

    /// <summary>Nothing can be started any more: the administrator has to know where everything is.</summary>
    [Theory]
    [InlineData(true, "/Run")]
    [InlineData(false, "restart")]
    public async Task When_The_Old_Agent_Cannot_Be_Started_Either_The_Places_Are_Named(bool windows, string failing)
    {
        Install(_old);
        _reachesServer = false;
        _failing = failing;

        Assert.Equal(1, await UpgradeAsync(windows));

        Assert.Equal("old program", await File.ReadAllTextAsync(_old.Binary));
        Assert.Contains("could not be put back", _log.ToString(), StringComparison.Ordinal);
        Assert.Contains(_old.Binary, _log.ToString(), StringComparison.Ordinal);
        Assert.Contains(_old.ConfigDir, _log.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Settings_Of_A_Try_That_Did_Not_Finish_Are_Set_Aside(bool windows)
    {
        Install(_old);
        Directory.CreateDirectory(_new.ConfigDir);
        await File.WriteAllTextAsync(_new.ConfigFile, "unfinished");

        Assert.True(await UpgradeAsync(windows) == 0, _log.ToString());

        Assert.Equal(Settings(_new), await File.ReadAllTextAsync(_new.ConfigFile));
        string aside = Assert.Single(Directory.GetDirectories(_dir, Path.GetFileName(_new.ConfigDir) + ".before-*"));
        Assert.Equal("unfinished", await File.ReadAllTextAsync(Path.Combine(aside, Path.GetFileName(_new.ConfigFile))));
    }
}
