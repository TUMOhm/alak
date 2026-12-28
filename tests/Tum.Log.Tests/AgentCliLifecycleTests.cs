// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Tum.Siem.Agent.Services;
using Xunit;
using AgentProgram = Tum.Siem.Agent.Program;

namespace Tum.Log.Tests;

public sealed class AgentCliLifecycleTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"agent_cli_{Guid.NewGuid():N}");

    public AgentCliLifecycleTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private sealed class FakeAgentHostEnvironment : IAgentHostEnvironment
    {
        public bool IsWindows { get; set; }
        public bool IsLinux { get; set; }
        public string PlatformDescription { get; set; } = "Windows (X64)";
        public string? CurrentProcessPath { get; set; }
        public bool IsAdmin { get; set; }
        public int[] OtherPids { get; set; } = Array.Empty<int>();
        public Dictionary<int, string?> ProcessPaths { get; } = new();
        public HashSet<string> Directories { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<int> KilledPids { get; } = new();
        public List<string> DeletedDirectories { get; } = new();
        public List<string> DeletedFiles { get; } = new();
        public List<(string FileName, string Arguments)> Commands { get; } = new();
        public Func<string, string, (int ExitCode, string Output)>? CommandHandler { get; set; }
        public Func<int, Exception?>? KillException { get; set; }
        public Func<string, Exception?>? DeleteDirException { get; set; }
        public Func<string, Exception?>? DeleteFileException { get; set; }

        public bool IsWindowsAdministrator() => IsAdmin;
        public int[] GetOtherAgentPids(string processName) => OtherPids;
        public string? GetProcessExecutablePath(int pid) => ProcessPaths.TryGetValue(pid, out string? p) ? p : null;

        public void KillProcess(int pid)
        {
            if (KillException?.Invoke(pid) is { } ex) throw ex;
            KilledPids.Add(pid);
        }

        public bool DirectoryExists(string path) => Directories.Contains(path);
        public bool FileExists(string path) => Files.Contains(path);

        public void DeleteDirectory(string path)
        {
            if (DeleteDirException?.Invoke(path) is { } ex) throw ex;
            Directories.Remove(path);
            DeletedDirectories.Add(path);
        }

        public void DeleteFile(string path)
        {
            if (DeleteFileException?.Invoke(path) is { } ex) throw ex;
            Files.Remove(path);
            DeletedFiles.Add(path);
        }

        public Task<(int ExitCode, string Output)> RunCommandAsync(string fileName, string arguments)
        {
            Commands.Add((fileName, arguments));
            if (CommandHandler is not null)
            {
                return Task.FromResult(CommandHandler(fileName, arguments));
            }
            return Task.FromResult((0, string.Empty));
        }
    }

    [Fact]
    public void GetAgentVersion_And_HasConfiguredCredentials_HandleAllStates()
    {
        string version = AgentCliSupport.GetAgentVersion();
        Assert.False(string.IsNullOrWhiteSpace(version));

        string? origId = Environment.GetEnvironmentVariable("TUM_AGENT_ID");
        string? origToken = Environment.GetEnvironmentVariable("TUM_AGENT_TOKEN");
        try
        {
            Environment.SetEnvironmentVariable("TUM_AGENT_ID", null);
            Environment.SetEnvironmentVariable("TUM_AGENT_TOKEN", null);

            Assert.False(AgentCliSupport.HasConfiguredCredentials(_tempDir));

            string cfgPath = Path.Combine(_tempDir, "appsettings.json");
            File.WriteAllText(cfgPath, "{ invalid json");
            Assert.False(AgentCliSupport.HasConfiguredCredentials(_tempDir));

            File.WriteAllText(cfgPath, """{"ServerUrl":"https://siem.local","AgentId":"","AgentToken":""}""");
            Assert.False(AgentCliSupport.HasConfiguredCredentials(_tempDir));

            File.WriteAllText(cfgPath, """{"ServerUrl":"https://siem.local","AgentId":"agt-1","AgentToken":"tok-1"}""");
            Assert.True(AgentCliSupport.HasConfiguredCredentials(_tempDir));
        }
        finally
        {
            Environment.SetEnvironmentVariable("TUM_AGENT_ID", origId);
            Environment.SetEnvironmentVariable("TUM_AGENT_TOKEN", origToken);
        }
    }

    [Fact]
    public void FormatInteractiveBanner_StatesNoChangesMade_AndListsNextSteps()
    {
        string banner = AgentCliSupport.FormatInteractiveBanner("2.1.1");

        Assert.Contains("TUM-OpenSIEM Endpoint Agent v2.1.1", banner, StringComparison.Ordinal);
        Assert.Contains("Nothing was installed or modified on your computer.", banner, StringComparison.Ordinal);
        Assert.Contains("--status", banner, StringComparison.Ordinal);
        Assert.Contains("--posture-once", banner, StringComparison.Ordinal);
        Assert.Contains("--uninstall", banner, StringComparison.Ordinal);
        Assert.Contains("--help", banner, StringComparison.Ordinal);
        Assert.Contains(".msi", banner, StringComparison.Ordinal);
    }

    [Fact]
    public void RunInteractiveNoArgBanner_PrintsBannerAndHandlesEnterOrIOException()
    {
        using var sw = new StringWriter();
        bool readLineCalled = false;

        int exitCode = AgentCliSupport.RunInteractiveNoArgBanner(sw, () =>
        {
            readLineCalled = true;
            return string.Empty;
        });

        Assert.Equal(0, exitCode);
        Assert.True(readLineCalled);
        string output = sw.ToString();
        Assert.Contains("Nothing was installed or modified on your computer.", output, StringComparison.Ordinal);
        Assert.Contains("Press Enter to exit...", output, StringComparison.Ordinal);

        using var sw2 = new StringWriter();
        int ioExCode = AgentCliSupport.RunInteractiveNoArgBanner(sw2, () => throw new IOException("closed"));
        Assert.Equal(0, ioExCode);
    }

    [Fact]
    public async Task RunStatusAsync_FormatsWindowsLinuxAndMacOsSnapshots()
    {
        var winHost = new FakeAgentHostEnvironment
        {
            IsWindows = true,
            PlatformDescription = "Windows (X64)",
            OtherPids = [4242],
            CommandHandler = (_, _) => (0, "TaskName: TumSiemAgent\nStatus: Ready")
        };
        winHost.Directories.Add(AgentCliSupport.WindowsProgramFilesMsiDir);
        winHost.Directories.Add(AgentCliSupport.WindowsProgramFilesLegacyDir);
        winHost.Directories.Add(AgentCliSupport.WindowsProgramDataDir);
        winHost.Files.Add(Path.Combine(AgentCliSupport.WindowsProgramDataDir, "appsettings.json"));

        using var winSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunStatusAsync(winSw, winHost));
        string winText = winSw.ToString();
        Assert.Contains("Running (PID 4242)", winText, StringComparison.Ordinal);
        Assert.Contains("Registered (Ready)", winText, StringComparison.Ordinal);
        Assert.Contains(AgentCliSupport.WindowsProgramFilesMsiDir, winText, StringComparison.Ordinal);
        Assert.Contains("appsettings.json (exists)", winText, StringComparison.Ordinal);

        var linuxHost = new FakeAgentHostEnvironment
        {
            IsLinux = true,
            PlatformDescription = "Linux (X64)",
            CommandHandler = (_, _) => (0, "active")
        };
        linuxHost.Files.Add(AgentCliSupport.LinuxBinaryPath);
        linuxHost.Files.Add(AgentCliSupport.LinuxServicePath);
        linuxHost.Directories.Add(AgentCliSupport.LinuxConfigDir);
        linuxHost.Files.Add(Path.Combine(AgentCliSupport.LinuxConfigDir, "appsettings.json"));

        using var linuxSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunStatusAsync(linuxSw, linuxHost));
        string linuxText = linuxSw.ToString();
        Assert.Contains("Installed (active)", linuxText, StringComparison.Ordinal);
        Assert.Contains(AgentCliSupport.LinuxBinaryPath, linuxText, StringComparison.Ordinal);

        var macHost = new FakeAgentHostEnvironment
        {
            PlatformDescription = "macOS (Arm64)"
        };
        using var macSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunStatusAsync(macSw, macHost));
        Assert.Contains("Manual launch (no system service)", macSw.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunUninstallAsync_Windows_HandlesNotInstalledNonAdminAndAdmin()
    {
        var emptyWin = new FakeAgentHostEnvironment
        {
            IsWindows = true,
            CommandHandler = (_, _) => (1, "ERROR: The system cannot find the file specified.")
        };
        using var emptySw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunUninstallAsync(emptySw, emptyWin));
        Assert.Contains("Nothing to uninstall", emptySw.ToString(), StringComparison.Ordinal);

        var nonAdminWin = new FakeAgentHostEnvironment
        {
            IsWindows = true,
            IsAdmin = false,
            OtherPids = [999],
            CommandHandler = (_, _) => (0, "Status: Running")
        };
        nonAdminWin.Directories.Add(AgentCliSupport.WindowsProgramFilesMsiDir);
        nonAdminWin.Directories.Add(AgentCliSupport.WindowsProgramFilesLegacyDir);
        nonAdminWin.Directories.Add(AgentCliSupport.WindowsProgramDataDir);

        using var nonAdminSw = new StringWriter();
        Assert.Equal(1, await AgentCliSupport.RunUninstallAsync(nonAdminSw, nonAdminWin));
        string nonAdminOut = nonAdminSw.ToString();
        Assert.Contains("Administrator privileges are required", nonAdminOut, StringComparison.Ordinal);
        Assert.Contains("Installed Apps -> Uninstall", nonAdminOut, StringComparison.Ordinal);

        var adminWin = new FakeAgentHostEnvironment
        {
            IsWindows = true,
            IsAdmin = true,
            OtherPids = [1001, 1002],
            CurrentProcessPath = @"C:\Temp\Tum.Siem.Agent.exe",
            CommandHandler = (_, _) => (0, "Registered")
        };
        adminWin.ProcessPaths[1001] = Path.Combine(AgentCliSupport.WindowsProgramFilesLegacyDir, "Tum.Siem.Agent.exe");
        adminWin.ProcessPaths[1002] = @"C:\Downloads\Tum.Siem.Agent.exe";
        adminWin.Directories.Add(AgentCliSupport.WindowsProgramFilesMsiDir);
        adminWin.Directories.Add(AgentCliSupport.WindowsProgramFilesLegacyDir);
        adminWin.Directories.Add(AgentCliSupport.WindowsProgramDataDir);

        using var adminSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunUninstallAsync(adminSw, adminWin));
        string adminOut = adminSw.ToString();
        Assert.Contains("[OK] Removed Scheduled Task", adminOut, StringComparison.Ordinal);
        Assert.Contains("[OK] Stopped running agent process (PID 1001)", adminOut, StringComparison.Ordinal);
        Assert.Contains("Skipping agent process (PID 1002", adminOut, StringComparison.Ordinal);
        Assert.DoesNotContain(1002, adminWin.KilledPids);
        Assert.Contains("[OK] Removed", adminOut, StringComparison.Ordinal);
        Assert.Contains("MSI installation folder detected", adminOut, StringComparison.Ordinal);

        // Skipping legacy dir containing running executable must return 1 (not 0).
        var selfDirWin = new FakeAgentHostEnvironment
        {
            IsWindows = true,
            IsAdmin = true,
            CurrentProcessPath = Path.Combine(AgentCliSupport.WindowsProgramFilesLegacyDir, "Tum.Siem.Agent.exe"),
            CommandHandler = (_, _) => (1, "ERROR: The system cannot find the file specified.")
        };
        selfDirWin.Directories.Add(AgentCliSupport.WindowsProgramFilesLegacyDir);
        using var selfDirSw = new StringWriter();
        Assert.Equal(1, await AgentCliSupport.RunUninstallAsync(selfDirSw, selfDirWin));
        Assert.Contains("Skipping", selfDirSw.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunUninstallAsync_Windows_ReportsWarningsOnFailuresAndUnknownTaskQuery()
    {
        var failingWin = new FakeAgentHostEnvironment
        {
            IsWindows = true,
            IsAdmin = true,
            OtherPids = [2002],
            CommandHandler = (_, args) => args.Contains("/Delete", StringComparison.Ordinal) ? (5, "Access denied") : (0, "Registered"),
            KillException = _ => new InvalidOperationException("process locked"),
            DeleteDirException = _ => new IOException("in use")
        };
        failingWin.ProcessPaths[2002] = Path.Combine(AgentCliSupport.WindowsProgramFilesLegacyDir, "Tum.Siem.Agent.exe");
        failingWin.Directories.Add(AgentCliSupport.WindowsProgramFilesLegacyDir);
        failingWin.Directories.Add(AgentCliSupport.WindowsProgramDataDir);

        using var sw = new StringWriter();
        Assert.Equal(1, await AgentCliSupport.RunUninstallAsync(sw, failingWin));
        string output = sw.ToString();
        Assert.Contains("[WARN] Could not remove Scheduled Task", output, StringComparison.Ordinal);
        Assert.Contains("[WARN] Failed to stop agent process", output, StringComparison.Ordinal);
        Assert.Contains("[WARN] Failed to remove", output, StringComparison.Ordinal);

        var unknownQueryWin = new FakeAgentHostEnvironment
        {
            IsWindows = true,
            IsAdmin = true,
            CommandHandler = (_, _) => (-1, "schtasks launch failed")
        };
        using var unknownSw = new StringWriter();
        Assert.Equal(1, await AgentCliSupport.RunUninstallAsync(unknownSw, unknownQueryWin));
        Assert.Contains("Unknown (schtasks exited -1", unknownSw.ToString(), StringComparison.Ordinal);

        using var statusSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunStatusAsync(statusSw, unknownQueryWin));
        Assert.Contains("Unknown (schtasks exited -1", statusSw.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunUninstallAsync_LinuxAndMacOs_HandleSuccessAndFailures()
    {
        var emptyLinux = new FakeAgentHostEnvironment { IsLinux = true };
        using var emptySw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunUninstallAsync(emptySw, emptyLinux));
        Assert.Contains("Nothing to uninstall", emptySw.ToString(), StringComparison.Ordinal);

        // Manually launched Linux daemon (no systemd unit) + running executable unlinked cleanly.
        var okLinux = new FakeAgentHostEnvironment
        {
            IsLinux = true,
            OtherPids = [3001, 3002],
            CurrentProcessPath = Path.GetFullPath(AgentCliSupport.LinuxBinaryPath),
            CommandHandler = (_, _) => (0, string.Empty)
        };
        okLinux.ProcessPaths[3001] = Path.GetFullPath(AgentCliSupport.LinuxBinaryPath);
        okLinux.ProcessPaths[3002] = "/tmp/other/Tum.Siem.Agent";
        okLinux.Files.Add(AgentCliSupport.LinuxServicePath);
        okLinux.Files.Add(AgentCliSupport.LinuxBinaryPath);
        okLinux.Directories.Add(AgentCliSupport.LinuxConfigDir);

        using var okSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunUninstallAsync(okSw, okLinux));
        string okOut = okSw.ToString();
        Assert.Contains("Stopped and disabled systemd service", okOut, StringComparison.Ordinal);
        Assert.Contains("[OK] Stopped running agent process (PID 3001)", okOut, StringComparison.Ordinal);
        Assert.Contains("Skipping agent process (PID 3002", okOut, StringComparison.Ordinal);
        Assert.Contains($"[OK] Removed '{AgentCliSupport.LinuxBinaryPath}'", okOut, StringComparison.Ordinal);
        Assert.Contains(AgentCliSupport.LinuxConfigDir, okOut, StringComparison.Ordinal);

        var failLinux = new FakeAgentHostEnvironment
        {
            IsLinux = true,
            OtherPids = [4001],
            CurrentProcessPath = Path.GetFullPath(AgentCliSupport.LinuxBinaryPath),
            CommandHandler = (_, _) => (1, "permission denied"),
            KillException = _ => new UnauthorizedAccessException("denied"),
            DeleteFileException = _ => new UnauthorizedAccessException("denied"),
            DeleteDirException = _ => new UnauthorizedAccessException("denied")
        };
        failLinux.ProcessPaths[4001] = Path.GetFullPath(AgentCliSupport.LinuxBinaryPath);
        failLinux.Files.Add(AgentCliSupport.LinuxServicePath);
        failLinux.Files.Add(AgentCliSupport.LinuxBinaryPath);
        failLinux.Directories.Add(AgentCliSupport.LinuxConfigDir);

        using var failSw = new StringWriter();
        Assert.Equal(1, await AgentCliSupport.RunUninstallAsync(failSw, failLinux));
        string failOut = failSw.ToString();
        Assert.Contains("[WARN] systemctl disable --now failed", failOut, StringComparison.Ordinal);
        Assert.Contains("[WARN] Failed to stop agent process (PID 4001)", failOut, StringComparison.Ordinal);
        Assert.Contains($"[WARN] Failed to remove '{AgentCliSupport.LinuxBinaryPath}'", failOut, StringComparison.Ordinal);

        var macHost = new FakeAgentHostEnvironment { PlatformDescription = "macOS (Arm64)" };
        using var macSw = new StringWriter();
        Assert.Equal(1, await AgentCliSupport.RunUninstallAsync(macSw, macHost));
        Assert.Contains("not supported", macSw.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProgramMain_HandlesHelpStatusAndUnknownFlagsFailClosed()
    {
        Assert.Equal(0, await AgentProgram.Main(["--help"]));
        Assert.Equal(0, await AgentProgram.Main(["-h"]));
        Assert.Equal(0, await AgentProgram.Main(["--status"]));
        Assert.Equal(2, await AgentProgram.Main(["--unknown-flag-xyz"]));
        Assert.Equal(2, await AgentProgram.Main(["--status", "--unknown-flag-xyz"]));
        Assert.Equal(2, await AgentProgram.Main(["--uninstall", "--unknown-flag-xyz"]));
    }
}
