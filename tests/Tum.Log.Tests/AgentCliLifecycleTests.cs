// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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
        public Dictionary<string, string> Contents { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<int> KilledPids { get; } = new();
        public List<string> DeletedDirectories { get; } = new();
        public List<string> DeletedFiles { get; } = new();
        public List<(string FileName, string Arguments)> Commands { get; } = new();
        public Func<string, string, (int ExitCode, string Output)>? CommandHandler { get; set; }
        public Exception? WriteException { get; set; }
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
        public string ReadFile(string path) => Contents.TryGetValue(path, out string? text) ? text : throw new FileNotFoundException(path);

        public void WriteFile(string path, string content)
        {
            if (WriteException is not null) throw WriteException;
            Files.Add(path);
            Contents[path] = content;
        }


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

        string? origId = Environment.GetEnvironmentVariable("ALAK_AGENT_ID");
        string? origToken = Environment.GetEnvironmentVariable("ALAK_AGENT_TOKEN");
        try
        {
            Environment.SetEnvironmentVariable("ALAK_AGENT_ID", null);
            Environment.SetEnvironmentVariable("ALAK_AGENT_TOKEN", null);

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
            Environment.SetEnvironmentVariable("ALAK_AGENT_ID", origId);
            Environment.SetEnvironmentVariable("ALAK_AGENT_TOKEN", origToken);
        }
    }

    [Fact]
    public void FormatInteractiveBanner_StatesNoChangesMade_AndListsNextSteps()
    {
        string banner = AgentCliSupport.FormatInteractiveBanner("2.1.1");

        Assert.Contains("ALAK Endpoint Agent v2.1.1", banner, StringComparison.Ordinal);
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

    /// <summary>A pretend Windows: auditpol, reg and wevtutil work on these fields. Nothing real is called.</summary>
    private sealed class FakeWindowsSettings
    {
        // German, as auditpol translates everything but the GUID and the number.
        private const string AuditLine = "PC1,System,Prozesserstellung,{0cce922b-69ae-11d9-bed3-505054503030},Erfolg,,";

        public int Audit { get; set; }
        public int? CommandLine { get; set; }
        public bool SysmonInstalled { get; set; }
        public bool SysmonRecords { get; set; }
        public bool AuditUnreadable { get; set; }
        public bool AuditIgnoresChanges { get; set; }
        public bool ChangesFail { get; set; }
        public FakeAgentHostEnvironment Host { get; }

        public FakeWindowsSettings()
        {
            Host = new FakeAgentHostEnvironment { IsWindows = true, IsAdmin = true, CommandHandler = Run };
            Host.Directories.Add(AgentCliSupport.WindowsProgramDataDir);
        }

        public IEnumerable<string> Changes => Host.Commands
            .Where(c => c.Arguments.StartsWith("/set", StringComparison.Ordinal) || c.Arguments.StartsWith("add", StringComparison.Ordinal) || c.Arguments.StartsWith("delete", StringComparison.Ordinal))
            .Select(c => $"{c.FileName} {c.Arguments}");

        public static string AuditCsv(int value) => "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
            "PC1,System,Anmelden,{0cce9215-69ae-11d9-bed3-505054503030},Erfolg und Fehler,,3\r\n" + AuditLine + value + "\r\n";

        private (int ExitCode, string Output) Run(string fileName, string arguments)
        {
            if (ChangesFail && (arguments.StartsWith("/set", StringComparison.Ordinal) || arguments.StartsWith("add", StringComparison.Ordinal) || arguments.StartsWith("delete", StringComparison.Ordinal)))
            {
                return (5, "Access denied");
            }

            switch (fileName)
            {
                case "auditpol" when arguments.StartsWith("/backup", StringComparison.Ordinal):
                    if (AuditUnreadable) return (1, "error");
                    Host.WriteFile(arguments.Split('"')[1], AuditCsv(Audit));
                    return (0, "");
                case "auditpol" when arguments == "/set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable":
                    if (!AuditIgnoresChanges) Audit |= 1;
                    return (0, "");
                case "auditpol" when arguments == "/set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:disable":
                    Audit &= ~1;
                    return (0, "");
                case "reg" when arguments.Contains(@"\Policies\System\Audit"" /v ProcessCreationIncludeCmdLine_Enabled", StringComparison.Ordinal):
                    if (arguments.StartsWith("query", StringComparison.Ordinal))
                    {
                        return CommandLine is null ? (1, "ERROR") : (0, $"    ProcessCreationIncludeCmdLine_Enabled    REG_DWORD    0x{CommandLine:x}");
                    }

                    CommandLine = arguments.StartsWith("delete", StringComparison.Ordinal) ? null : int.Parse(arguments.Split("/d ")[1].Split(' ')[0]);
                    return (0, "");
                case "wevtutil" when !SysmonInstalled:
                    return (15007, "The specified channel could not be found.");
                case "wevtutil":
                    return (0, arguments.StartsWith("qe", StringComparison.Ordinal) && SysmonRecords ? "<Event xmlns='x'/>" : "");
                case "schtasks":
                    return (1, "ERROR: The system cannot find the file specified.");
                default:
                    throw new InvalidOperationException($"Unexpected command: {fileName} {arguments}");
            }
        }
    }

    private static async Task<(int Code, string Text)> ProcessLog(string choice, FakeAgentHostEnvironment host)
    {
        using var sw = new StringWriter();
        return (await AgentCliSupport.RunProcessLogAsync(choice, sw, host), sw.ToString());
    }

    private static async Task<string> Status(FakeAgentHostEnvironment host)
    {
        using var sw = new StringWriter();
        await AgentCliSupport.RunStatusAsync(sw, host);
        return sw.ToString();
    }

    [Theory]
    [InlineData(0, null)]   // nothing set before
    [InlineData(2, 0)]      // failures were recorded, command lines switched off on purpose
    [InlineData(1, null)]   // the administrator had the log on already, without command lines
    [InlineData(3, 1)]      // everything was on already
    public async Task ProcessLog_Windows_TurnsOnBothSettings_AndUninstallPutsBackOnlyThose(int audit, int? commandLine)
    {
        var pc = new FakeWindowsSettings { Audit = audit, CommandLine = commandLine };

        (int code, string text) = await ProcessLog("windows", pc.Host);

        Assert.Equal(0, code);
        Assert.Equal((audit | 1, 1), (pc.Audit, pc.CommandLine));
        Assert.Equal(((audit & 1) == 0 ? 1 : 0) + (commandLine == 1 ? 0 : 1), pc.Changes.Count());
        Assert.Contains("can contain passwords", text, StringComparison.Ordinal);
        Assert.Contains("Security log grows", text, StringComparison.Ordinal);
        Assert.Equal(commandLine == 0, text.Contains("switched off on purpose", StringComparison.Ordinal));
        Assert.DoesNotContain("Group Policy manages", text, StringComparison.Ordinal);
        Assert.Contains("Visible through Windows process log (event 4688, with command lines)", await Status(pc.Host), StringComparison.Ordinal);

        // A second run (re-enrollment) must not take our own values for the earlier ones.
        await ProcessLog("windows", pc.Host);

        using var sw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunUninstallAsync(sw, pc.Host));
        Assert.Equal((audit, commandLine), (pc.Audit, pc.CommandLine));
        Assert.Contains(AgentCliSupport.WindowsProgramDataDir, pc.Host.DeletedDirectories);
    }

    [Fact]
    public async Task ProcessLog_SecondRunAfterAnInterruptedOne_KeepsTheFirstEarlierValues()
    {
        var pc = new FakeWindowsSettings { Audit = 0, CommandLine = 0 };
        await ProcessLog("windows", pc.Host);
        string first = pc.Host.Contents[WindowsProcessLog.PreviousValuesPath];

        pc.CommandLine = null;   // removed by somebody
        await ProcessLog("windows", pc.Host);

        Assert.Equal("audit=0\ncommandline=0\n", first);
        Assert.Equal(first, pc.Host.Contents[WindowsProcessLog.PreviousValuesPath]);
    }

    [Theory]
    [InlineData("none", 0)]
    [InlineData("sysmon", 0)]
    [InlineData("yes", 2)]
    public async Task ProcessLog_OtherChoices_ChangeNothing(string choice, int expectedCode)
    {
        var pc = new FakeWindowsSettings();
        (int code, string text) = await ProcessLog(choice, pc.Host);

        Assert.Equal(expectedCode, code);
        Assert.Empty(pc.Changes);
        Assert.DoesNotContain(WindowsProcessLog.PreviousValuesPath, pc.Host.Files);
        Assert.Equal(choice == "sysmon", text.Contains("Microsoft Sysinternals", StringComparison.Ordinal));
        Assert.Contains("NOT visible", await Status(pc.Host), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProcessLog_Sysmon_SaysWhetherItReallyRecords()
    {
        var pc = new FakeWindowsSettings { SysmonInstalled = true };
        Assert.Contains("recorded no program start", (await ProcessLog("sysmon", pc.Host)).Text, StringComparison.Ordinal);
        Assert.Contains("NOT visible", await Status(pc.Host), StringComparison.Ordinal);

        pc.SysmonRecords = true;
        Assert.Contains("[OK] Sysmon records", (await ProcessLog("sysmon", pc.Host)).Text, StringComparison.Ordinal);
        Assert.Contains("Visible through Sysmon", await Status(pc.Host), StringComparison.Ordinal);

        pc.Audit = 1;
        Assert.Contains("4688, WITHOUT command lines) and Sysmon", await Status(pc.Host), StringComparison.Ordinal);
        Assert.Empty(pc.Changes);
    }

    [Fact]
    public async Task ProcessLog_ChangesNothing_WithoutAdministrator_OffWindows_OrWhenTheEarlierValuesCannotBeKept()
    {
        var user = new FakeWindowsSettings();
        user.Host.IsAdmin = false;
        Assert.Equal(1, (await ProcessLog("windows", user.Host)).Code);
        Assert.Contains("Unknown (run --status as Administrator)", await Status(user.Host), StringComparison.Ordinal);

        var linux = new FakeWindowsSettings();
        linux.Host.IsWindows = false;
        linux.Host.IsLinux = true;
        Assert.Equal(1, (await ProcessLog("windows", linux.Host)).Code);

        var unreadable = new FakeWindowsSettings { AuditUnreadable = true };
        Assert.Equal(1, (await ProcessLog("windows", unreadable.Host)).Code);
        Assert.Contains("Unknown (could not read", await Status(unreadable.Host), StringComparison.Ordinal);

        // The settings can be read, but the file with the earlier values cannot be written.
        var full = new FakeWindowsSettings();
        Func<string, string, (int, string)> run = full.Host.CommandHandler!;
        full.Host.CommandHandler = (file, args) =>
        {
            full.Host.WriteException = null;
            (int, string) result = run(file, args);
            full.Host.WriteException = new IOException("disk full");
            return result;
        };
        (int code, string text) = await ProcessLog("windows", full.Host);
        Assert.Equal(1, code);
        Assert.Contains("disk full", text, StringComparison.Ordinal);

        Assert.All(new[] { user, linux, unreadable, full }, pc => Assert.Empty(pc.Changes));
    }

    [Fact]
    public async Task ProcessLog_SaysSo_WhenGroupPolicyHoldsTheSetting()
    {
        var held = new FakeWindowsSettings { AuditIgnoresChanges = true };
        (int code, string text) = await ProcessLog("windows", held.Host);
        Assert.Equal(1, code);
        Assert.Contains("not fully on after the change. Group Policy", text, StringComparison.Ordinal);
        Assert.Contains("Group Policy or someone turned it off", await Status(held.Host), StringComparison.Ordinal);

        foreach ((string policy, bool warns) in new[] { (FakeWindowsSettings.AuditCsv(0), true), (FakeWindowsSettings.AuditCsv(1), false), ("other,lines\r\n", true) })
        {
            var managed = new FakeWindowsSettings();
            managed.Host.WriteFile(WindowsProcessLog.PolicyAuditPath, policy);
            (code, text) = await ProcessLog("windows", managed.Host);
            Assert.Equal(0, code);
            Assert.Equal(warns, text.Contains("next policy refresh can turn it off again", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Uninstall_ReportsWhatItCouldNotPutBack_AndLeavesAValueSomebodyElseChanged()
    {
        var failing = new FakeWindowsSettings();
        await ProcessLog("windows", failing.Host);
        failing.ChangesFail = true;
        using var sw = new StringWriter();
        Assert.Equal(1, await AgentCliSupport.RunUninstallAsync(sw, failing.Host));
        Assert.Contains("Run this as Administrator: auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:disable", sw.ToString(), StringComparison.Ordinal);
        Assert.Contains("Run this as Administrator: reg delete", sw.ToString(), StringComparison.Ordinal);

        var changed = new FakeWindowsSettings();
        await ProcessLog("windows", changed.Host);
        changed.CommandLine = 0;
        using var changedSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunUninstallAsync(changedSw, changed.Host));
        Assert.Equal((0, 0), (changed.Audit, changed.CommandLine));

        // Never touched by us: nothing to put back.
        var untouched = new FakeWindowsSettings { Audit = 1, CommandLine = 1 };
        using var untouchedSw = new StringWriter();
        Assert.Equal(0, await AgentCliSupport.RunUninstallAsync(untouchedSw, untouched.Host));
        Assert.Empty(untouched.Changes);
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
