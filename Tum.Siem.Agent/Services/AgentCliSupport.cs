// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Endpoint;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Host OS, process, and filesystem operations used by <see cref="AgentCliSupport"/>.
/// </summary>
public interface IAgentHostEnvironment
{
    bool IsWindows { get; }
    bool IsLinux { get; }
    string PlatformDescription { get; }
    string? CurrentProcessPath { get; }
    bool IsWindowsAdministrator();
    int[] GetOtherAgentPids(string processName);
    string? GetProcessExecutablePath(int pid);
    void KillProcess(int pid);
    bool DirectoryExists(string path);
    bool FileExists(string path);
    string ReadFile(string path);
    void WriteFile(string path, string content);
    void DeleteDirectory(string path);
    void DeleteFile(string path);
    Task<(int ExitCode, string Output)> RunCommandAsync(string fileName, string arguments);
}

/// <summary>
/// Interactive no-arg banner, <c>--status</c>, and <c>--uninstall</c> lifecycle commands
/// for the standalone ALAK endpoint agent.
/// </summary>
public static class AgentCliSupport
{
    public const string WindowsProgramFilesMsiDir = @"C:\Program Files\ALAK Agent";
    public const string WindowsInstallDir = AgentInstallLayout.WindowsBinDir;
    public const string WindowsProgramDataDir = AgentInstallLayout.WindowsConfigDir;
    public const string WindowsTaskName = AgentInstallLayout.WindowsTaskName;
    public const string AgentProcessName = AgentInstallLayout.WindowsProcessName;

    public const string LinuxBinaryPath = AgentInstallLayout.LinuxBinaryPath;
    public const string LinuxConfigDir = AgentInstallLayout.LinuxConfigDir;
    public const string LinuxServiceName = AgentInstallLayout.LinuxServiceName;
    public const string LinuxServicePath = AgentInstallLayout.LinuxServicePath;

    internal static readonly IAgentHostEnvironment DefaultHost = new SystemAgentHostEnvironment();

    /// <summary>The release version, without the "+commit" part. The build always writes the attribute.</summary>
    public static string GetAgentVersion()
        => typeof(AgentCliSupport).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    public static bool HasConfiguredCredentials(string? workingDirectory = null)
    {
        string? envId = AlakSettings.Env("ALAK_AGENT_ID");
        string? envToken = AlakSettings.Env("ALAK_AGENT_TOKEN");
        if (!string.IsNullOrWhiteSpace(envId) && !string.IsNullOrWhiteSpace(envToken))
        {
            return true;
        }

        string baseDir = string.IsNullOrWhiteSpace(workingDirectory) ? Environment.CurrentDirectory : workingDirectory;
        string localConfig = Path.Combine(baseDir, "appsettings.json");
        if (!File.Exists(localConfig))
        {
            return false;
        }

        try
        {
            AgentOptions options = AgentOptions.Load(localConfig);
            return !string.IsNullOrWhiteSpace(options.AgentId) && !string.IsNullOrWhiteSpace(options.AgentToken);
        }
        catch
        {
            return false;
        }
    }

    public static string FormatInteractiveBanner(string version)
    {
        var sb = new StringBuilder();
        sb.AppendLine("============================================================");
        sb.AppendLine($"  ALAK Endpoint Agent v{version}");
        sb.AppendLine("============================================================");
        sb.AppendLine();
        sb.AppendLine("Nothing was installed or modified on your computer.");
        sb.AppendLine();
        sb.AppendLine("This is a command-line security telemetry agent. To install");
        sb.AppendLine("and enroll it as a background agent, use one of these options:");
        sb.AppendLine();
        sb.AppendLine("  1. Recommended (Windows): Download and run the .msi installer");
        sb.AppendLine("     (registers in Windows Installed Apps with 1-click Uninstall),");
        sb.AppendLine("     then complete enrollment in the ALAK Web Console.");
        sb.AppendLine("  2. Web Console One-Liner: Open ALAK -> Endpoints ->");
        sb.AppendLine("     Deploy Agent and run the enrollment command as Administrator.");
        sb.AppendLine();
        sb.AppendLine("Useful commands (run in Terminal / PowerShell):");
        sb.AppendLine("  alak-agent --status         Show installation and service status");
        sb.AppendLine("  alak-agent --posture-once   Run a one-shot OS posture check");
        sb.AppendLine("  alak-agent --once           Run a one-shot telemetry and FIM check");
        sb.AppendLine("  alak-agent --process-log    Choose how program starts are recorded (Windows)");
        sb.AppendLine("  alak-agent --upgrade        Take the place of the agent installed here (settings are kept)");
        sb.AppendLine("  alak-agent --uninstall      Stop and remove installed agent files");
        sb.AppendLine("  alak-agent --help           Show all CLI flags and env variables");
        return sb.ToString();
    }

    public static int RunInteractiveNoArgBanner(TextWriter? output = null, Func<string?>? readLine = null)
    {
        TextWriter writer = output ?? Console.Out;
        writer.WriteLine(FormatInteractiveBanner(GetAgentVersion()));
        writer.Write("Press Enter to exit...");
        writer.Flush();

        try
        {
            _ = (readLine ?? Console.ReadLine).Invoke();
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
            // Ignore console handle errors when closing.
        }

        return 0;
    }

    public sealed record AgentStatusSnapshot(
        string Version,
        string PlatformLabel,
        int[] RunningOtherPids,
        string ServiceOrTaskLabel,
        string ServiceOrTaskState,
        string[] ExistingInstallDirs,
        string ConfigDir,
        bool ConfigDirExists,
        string ConfigFilePath,
        bool ConfigFileExists,
        string? ProgramStarts = null);

    public static string FormatStatusReport(AgentStatusSnapshot snapshot)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"ALAK Endpoint Agent v{snapshot.Version}");
        sb.AppendLine($"  Platform       : {snapshot.PlatformLabel}");
        sb.AppendLine(snapshot.RunningOtherPids.Length > 0
            ? $"  Process State  : Running (PID {string.Join(", ", snapshot.RunningOtherPids)})"
            : "  Process State  : Not running");
        sb.AppendLine($"  {snapshot.ServiceOrTaskLabel,-15}: {snapshot.ServiceOrTaskState}");
        sb.AppendLine(snapshot.ExistingInstallDirs.Length > 0
            ? $"  Install Path   : {string.Join("; ", snapshot.ExistingInstallDirs)}"
            : "  Install Path   : Not installed");
        sb.AppendLine($"  Data Directory : {snapshot.ConfigDir} ({(snapshot.ConfigDirExists ? "exists" : "not found")})");
        sb.Append($"  Configuration  : {snapshot.ConfigFilePath} ({(snapshot.ConfigFileExists ? "exists" : "not found")})");
        if (snapshot.ProgramStarts is not null)
        {
            sb.AppendLine().Append($"  Program Starts : {snapshot.ProgramStarts}");
        }

        return sb.ToString();
    }

    public static async Task<int> RunStatusAsync(TextWriter? output = null, IAgentHostEnvironment? host = null)
    {
        TextWriter writer = output ?? Console.Out;
        AgentStatusSnapshot snapshot = await CollectStatusSnapshotAsync(host ?? DefaultHost).ConfigureAwait(false);
        await writer.WriteLineAsync(FormatStatusReport(snapshot)).ConfigureAwait(false);
        if (OldInstallation(host ?? DefaultHost) is { } oldProgram)
        {
            await writer.WriteLineAsync($"  Earlier version: an agent of 2.x is installed ({oldProgram}). --upgrade moves it to this version and keeps its settings.").ConfigureAwait(false);
        }

        return 0;
    }

    /// <summary>The program of an agent of 2.x that has not been moved yet, or null.</summary>
    private static string? OldInstallation(IAgentHostEnvironment host)
    {
        string path = host.IsWindows ? AgentInstallLayout.OldWindowsBinaryPath : AgentInstallLayout.OldLinuxBinaryPath;
        return (host.IsWindows || host.IsLinux) && host.FileExists(path) ? path : null;
    }

    public static async Task<AgentStatusSnapshot> CollectStatusSnapshotAsync(IAgentHostEnvironment host)
    {
        string version = GetAgentVersion();
        int[] otherPids = host.GetOtherAgentPids(AgentProcessName);

        if (host.IsWindows)
        {
            string taskState = await QueryWindowsScheduledTaskStateAsync(host).ConfigureAwait(false);
            var dirs = new List<string>();
            if (host.DirectoryExists(WindowsProgramFilesMsiDir))
            {
                dirs.Add(WindowsProgramFilesMsiDir);
            }
            if (host.DirectoryExists(WindowsInstallDir))
            {
                dirs.Add(WindowsInstallDir);
            }

            string configFile = Path.Combine(WindowsProgramDataDir, "appsettings.json");
            return new AgentStatusSnapshot(
                version,
                host.PlatformDescription,
                otherPids,
                "Scheduled Task",
                taskState,
                dirs.ToArray(),
                WindowsProgramDataDir,
                host.DirectoryExists(WindowsProgramDataDir),
                configFile,
                host.FileExists(configFile),
                await WindowsProcessLog.DescribeAsync(host).ConfigureAwait(false));
        }

        if (host.IsLinux)
        {
            string serviceState = await QueryLinuxSystemdStateAsync(host).ConfigureAwait(false);
            var dirs = new List<string>();
            if (host.FileExists(LinuxBinaryPath))
            {
                dirs.Add(LinuxBinaryPath);
            }

            string configFile = Path.Combine(LinuxConfigDir, "appsettings.json");
            return new AgentStatusSnapshot(
                version,
                host.PlatformDescription,
                otherPids,
                "Systemd Unit",
                serviceState,
                dirs.ToArray(),
                LinuxConfigDir,
                host.DirectoryExists(LinuxConfigDir),
                configFile,
                host.FileExists(configFile));
        }

        string unixConfigFile = Path.Combine(LinuxConfigDir, "appsettings.json");
        var macDirs = host.FileExists(LinuxBinaryPath) ? new[] { LinuxBinaryPath } : Array.Empty<string>();
        return new AgentStatusSnapshot(
            version,
            host.PlatformDescription,
            otherPids,
            "Service",
            "Manual launch (no system service)",
            macDirs,
            LinuxConfigDir,
            host.DirectoryExists(LinuxConfigDir),
            unixConfigFile,
            host.FileExists(unixConfigFile));
    }

    public static Task<int> RunProcessLogAsync(string choice, TextWriter? output = null, IAgentHostEnvironment? host = null)
        => WindowsProcessLog.RunAsync(choice, output ?? Console.Out, host ?? DefaultHost);

    public static async Task<int> RunUninstallAsync(TextWriter? output = null, IAgentHostEnvironment? host = null)
    {
        TextWriter writer = output ?? Console.Out;
        IAgentHostEnvironment env = host ?? DefaultHost;
        if (OldInstallation(env) is { } oldProgram)
        {
            await writer.WriteLineAsync($"An agent of 2.x is installed here. Remove it with its own program: \"{oldProgram}\" --uninstall").ConfigureAwait(false);
            return 1;
        }

        if (env.IsWindows)
        {
            return await UninstallWindowsAsync(writer, env).ConfigureAwait(false);
        }

        if (env.IsLinux)
        {
            return await UninstallLinuxAsync(writer, env).ConfigureAwait(false);
        }

        await writer.WriteLineAsync(
            $"Automatic --uninstall is not supported on {env.PlatformDescription}. Remove {LinuxBinaryPath} and {LinuxConfigDir} manually if present.")
            .ConfigureAwait(false);
        return 1;
    }

    private static async Task<int> UninstallWindowsAsync(TextWriter writer, IAgentHostEnvironment host)
    {
        string taskState = await QueryWindowsScheduledTaskStateAsync(host).ConfigureAwait(false);
        bool taskQueryFailed = taskState.StartsWith("Unknown", StringComparison.Ordinal);
        bool taskExists = !taskQueryFailed && !taskState.StartsWith("Not registered", StringComparison.Ordinal);
        bool msiDirExists = host.DirectoryExists(WindowsProgramFilesMsiDir);
        bool installDirExists = host.DirectoryExists(WindowsInstallDir);
        bool dataDirExists = host.DirectoryExists(WindowsProgramDataDir);
        int[] otherPids = host.GetOtherAgentPids(AgentProcessName);

        if (!taskQueryFailed && !taskExists && !msiDirExists && !installDirExists && !dataDirExists && otherPids.Length == 0)
        {
            await writer.WriteLineAsync("Nothing to uninstall: ALAK Endpoint Agent is not installed on this machine.").ConfigureAwait(false);
            return 0;
        }

        if (!host.IsWindowsAdministrator())
        {
            await writer.WriteLineAsync("Administrator privileges are required to uninstall ALAK Endpoint Agent.").ConfigureAwait(false);
            await writer.WriteLineAsync("Detected installation artifacts:").ConfigureAwait(false);
            if (taskExists || taskQueryFailed) await writer.WriteLineAsync($"  - Scheduled Task : {WindowsTaskName} ({taskState})").ConfigureAwait(false);
            if (msiDirExists) await writer.WriteLineAsync($"  - MSI Folder     : {WindowsProgramFilesMsiDir}").ConfigureAwait(false);
            if (installDirExists) await writer.WriteLineAsync($"  - Install Folder : {WindowsInstallDir}").ConfigureAwait(false);
            if (dataDirExists) await writer.WriteLineAsync($"  - Data Folder    : {WindowsProgramDataDir}").ConfigureAwait(false);
            if (otherPids.Length > 0) await writer.WriteLineAsync($"  - Running PIDs   : {string.Join(", ", otherPids)}").ConfigureAwait(false);
            await writer.WriteLineAsync().ConfigureAwait(false);
            await writer.WriteLineAsync("Next steps:").ConfigureAwait(false);
            if (msiDirExists)
            {
                await writer.WriteLineAsync("  - If installed via .msi: use Windows Settings -> Apps -> Installed Apps -> Uninstall.").ConfigureAwait(false);
            }
            await writer.WriteLineAsync("  - Or open PowerShell / Terminal as Administrator and run: Tum.Siem.Agent.exe --uninstall").ConfigureAwait(false);
            return 1;
        }

        bool allClean = true;

        if (taskQueryFailed)
        {
            allClean = false;
            await writer.WriteLineAsync($"[WARN] Could not query Scheduled Task '{WindowsTaskName}': {taskState}").ConfigureAwait(false);
        }
        else if (taskExists)
        {
            _ = await host.RunCommandAsync("schtasks", $"/End /TN \"{WindowsTaskName}\"").ConfigureAwait(false);
            var (delCode, delOut) = await host.RunCommandAsync("schtasks", $"/Delete /TN \"{WindowsTaskName}\" /F").ConfigureAwait(false);
            if (delCode == 0)
            {
                await writer.WriteLineAsync($"[OK] Removed Scheduled Task '{WindowsTaskName}'.").ConfigureAwait(false);
            }
            else
            {
                allClean = false;
                await writer.WriteLineAsync($"[WARN] Could not remove Scheduled Task '{WindowsTaskName}': {delOut}").ConfigureAwait(false);
            }
        }

        string msiExePath = Path.GetFullPath(Path.Combine(WindowsProgramFilesMsiDir, "Tum.Siem.Agent.exe"));
        string installedExePath = Path.GetFullPath(Path.Combine(WindowsInstallDir, AgentInstallLayout.WindowsBinaryName));

        foreach (int pid in host.GetOtherAgentPids(AgentProcessName))
        {
            string? procPath = host.GetProcessExecutablePath(pid);
            bool matchesInstall = !string.IsNullOrWhiteSpace(procPath) &&
                (string.Equals(Path.GetFullPath(procPath), msiExePath, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(Path.GetFullPath(procPath), installedExePath, StringComparison.OrdinalIgnoreCase));

            if (!matchesInstall)
            {
                await writer.WriteLineAsync($"[INFO] Skipping agent process (PID {pid}, path={procPath ?? "unknown"}) outside installation directories.").ConfigureAwait(false);
                continue;
            }

            try
            {
                host.KillProcess(pid);
                await writer.WriteLineAsync($"[OK] Stopped running agent process (PID {pid}).").ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                allClean = false;
                await writer.WriteLineAsync($"[WARN] Failed to stop agent process (PID {pid}): {ex.Message}").ConfigureAwait(false);
            }
        }

        // Before the data folder goes: it holds the earlier values.
        bool restored = await WindowsProcessLog.RestoreAsync(writer, host).ConfigureAwait(false);
        allClean &= restored;

        string? currentExeDir = Path.GetDirectoryName(host.CurrentProcessPath);
        if (installDirExists)
        {
            allClean &= await TryDeleteDirectoryAsync(WindowsInstallDir, currentExeDir, writer, host).ConfigureAwait(false);
        }

        if (dataDirExists && !restored)
        {
            await writer.WriteLineAsync($"[WARN] Kept '{WindowsProgramDataDir}': it holds the earlier Windows settings. Run --uninstall again, or put them back by hand and delete the folder.").ConfigureAwait(false);
        }
        else if (dataDirExists)
        {
            allClean &= await TryDeleteDirectoryAsync(WindowsProgramDataDir, currentExeDir, writer, host).ConfigureAwait(false);
        }

        if (msiDirExists)
        {
            await writer.WriteLineAsync($"[INFO] MSI installation folder detected at '{WindowsProgramFilesMsiDir}'. Use Windows Settings -> Apps -> Installed Apps to remove the MSI package cleanly.").ConfigureAwait(false);
        }

        return allClean ? 0 : 1;
    }

    private static async Task<int> UninstallLinuxAsync(TextWriter writer, IAgentHostEnvironment host)
    {
        bool serviceExists = host.FileExists(LinuxServicePath);
        bool binaryExists = host.FileExists(LinuxBinaryPath);
        bool configExists = host.DirectoryExists(LinuxConfigDir);
        int[] initialPids = host.GetOtherAgentPids(AgentProcessName);

        if (!serviceExists && !binaryExists && !configExists && initialPids.Length == 0)
        {
            await writer.WriteLineAsync("Nothing to uninstall: ALAK Endpoint Agent is not installed on this machine.").ConfigureAwait(false);
            return 0;
        }

        bool allClean = true;

        if (serviceExists)
        {
            var (stopCode, stopOut) = await host.RunCommandAsync("systemctl", $"disable --now {LinuxServiceName}").ConfigureAwait(false);
            if (stopCode == 0)
            {
                await writer.WriteLineAsync($"[OK] Stopped and disabled systemd service '{LinuxServiceName}'.").ConfigureAwait(false);
            }
            else
            {
                allClean = false;
                await writer.WriteLineAsync($"[WARN] systemctl disable --now failed (are you root?): {stopOut}").ConfigureAwait(false);
            }

            try
            {
                host.DeleteFile(LinuxServicePath);
                _ = await host.RunCommandAsync("systemctl", "daemon-reload").ConfigureAwait(false);
                await writer.WriteLineAsync($"[OK] Removed '{LinuxServicePath}'.").ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                allClean = false;
                await writer.WriteLineAsync($"[WARN] Failed to remove '{LinuxServicePath}': {ex.Message}").ConfigureAwait(false);
            }
        }

        string canonicalLinuxBin = Path.GetFullPath(LinuxBinaryPath);
        foreach (int pid in host.GetOtherAgentPids(AgentProcessName))
        {
            string? procPath = host.GetProcessExecutablePath(pid);
            if (string.IsNullOrWhiteSpace(procPath) ||
                !string.Equals(Path.GetFullPath(procPath), canonicalLinuxBin, StringComparison.Ordinal))
            {
                await writer.WriteLineAsync($"[INFO] Skipping agent process (PID {pid}, path={procPath ?? "unknown"}) outside '{LinuxBinaryPath}'.").ConfigureAwait(false);
                continue;
            }

            try
            {
                host.KillProcess(pid);
                await writer.WriteLineAsync($"[OK] Stopped running agent process (PID {pid}).").ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                allClean = false;
                await writer.WriteLineAsync($"[WARN] Failed to stop agent process (PID {pid}): {ex.Message}").ConfigureAwait(false);
            }
        }

        if (binaryExists)
        {
            try
            {
                host.DeleteFile(LinuxBinaryPath);
                await writer.WriteLineAsync($"[OK] Removed '{LinuxBinaryPath}'.").ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                allClean = false;
                await writer.WriteLineAsync($"[WARN] Failed to remove '{LinuxBinaryPath}': {ex.Message}").ConfigureAwait(false);
            }
        }

        if (configExists)
        {
            allClean &= await TryDeleteDirectoryAsync(LinuxConfigDir, currentExeDir: null, writer, host).ConfigureAwait(false);
        }

        return allClean ? 0 : 1;
    }

    private static async Task<bool> TryDeleteDirectoryAsync(
        string path,
        string? currentExeDir,
        TextWriter writer,
        IAgentHostEnvironment host)
    {
        if (!string.IsNullOrWhiteSpace(currentExeDir) &&
            string.Equals(Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetFullPath(currentExeDir).TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase))
        {
            await writer.WriteLineAsync($"[INFO] Skipping '{path}' because the currently running executable is inside it. Delete it manually after exiting.").ConfigureAwait(false);
            return false;
        }

        try
        {
            host.DeleteDirectory(path);
            await writer.WriteLineAsync($"[OK] Removed '{path}'.").ConfigureAwait(false);
            return true;
        }
        catch (Exception ex)
        {
            await writer.WriteLineAsync($"[WARN] Failed to remove '{path}': {ex.Message}").ConfigureAwait(false);
            return false;
        }
    }

    private static async Task<string> QueryWindowsScheduledTaskStateAsync(IAgentHostEnvironment host)
    {
        var (exitCode, output) = await host.RunCommandAsync("schtasks", $"/Query /TN \"{WindowsTaskName}\" /FO LIST").ConfigureAwait(false);
        if (exitCode != 0)
        {
            if (exitCode > 0 &&
                (output.Contains("cannot find", StringComparison.OrdinalIgnoreCase) ||
                 output.Contains("does not exist", StringComparison.OrdinalIgnoreCase) ||
                 output.Contains("not found", StringComparison.OrdinalIgnoreCase)))
            {
                return "Not registered";
            }

            return string.IsNullOrWhiteSpace(output)
                ? $"Unknown (schtasks exited {exitCode})"
                : $"Unknown (schtasks exited {exitCode}: {output})";
        }

        foreach (string line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (line.StartsWith("Status:", StringComparison.OrdinalIgnoreCase))
            {
                return $"Registered ({line["Status:".Length..].Trim()})";
            }
        }

        return "Registered";
    }

    private static async Task<string> QueryLinuxSystemdStateAsync(IAgentHostEnvironment host)
    {
        if (!host.FileExists(LinuxServicePath))
        {
            return "Not installed";
        }

        var (_, output) = await host.RunCommandAsync("systemctl", $"is-active {LinuxServiceName}").ConfigureAwait(false);
        string state = output.Trim();
        return string.IsNullOrEmpty(state) ? "Installed (state unknown)" : $"Installed ({state})";
    }

    private sealed class SystemAgentHostEnvironment : IAgentHostEnvironment
    {
        public bool IsWindows => OperatingSystem.IsWindows();
        public bool IsLinux => OperatingSystem.IsLinux();

        public string PlatformDescription => OperatingSystem.IsWindows()
            ? $"Windows ({RuntimeInformation.OSArchitecture})"
            : OperatingSystem.IsLinux()
                ? $"Linux ({RuntimeInformation.OSArchitecture})"
                : $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})";

        public string? CurrentProcessPath => Environment.ProcessPath;

        public bool IsWindowsAdministrator()
        {
            if (!OperatingSystem.IsWindows())
            {
                return false;
            }

            return IsWindowsAdministratorCore();
        }

        [SupportedOSPlatform("windows")]
        private static bool IsWindowsAdministratorCore()
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        public int[] GetOtherAgentPids(string processName)
        {
            int currentPid = Environment.ProcessId;
            return Process.GetProcessesByName(processName)
                .Select(p =>
                {
                    try { return p.Id; }
                    finally { p.Dispose(); }
                })
                .Where(id => id != currentPid)
                .OrderBy(id => id)
                .ToArray();
        }

        public string? GetProcessExecutablePath(int pid)
        {
            try
            {
                using Process proc = Process.GetProcessById(pid);
                return proc.MainModule?.FileName;
            }
            catch
            {
                return null;
            }
        }

        public void KillProcess(int pid)
        {
            try
            {
                using Process proc = Process.GetProcessById(pid);
                if (proc.HasExited)
                {
                    return;
                }

                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(3000);
            }
            catch (ArgumentException)
            {
                // Process has already exited.
            }
            catch (InvalidOperationException)
            {
                // Process exited before/during Kill().
            }
        }

        public bool DirectoryExists(string path) => Directory.Exists(path);
        public bool FileExists(string path) => File.Exists(path);
        public string ReadFile(string path) => File.ReadAllText(path);

        public void WriteFile(string path, string content)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content);
        }

        public void DeleteDirectory(string path) => Directory.Delete(path, recursive: true);
        public void DeleteFile(string path) => File.Delete(path);

        /// <summary>Windows looks in the agent's own folder first, where anybody may have put a reg.exe (Downloads).</summary>
        private static string SystemProgram(string name)
        {
            string path = Path.Combine(Environment.SystemDirectory, name + ".exe");
            return OperatingSystem.IsWindows() && File.Exists(path) ? path : name;
        }

        public async Task<(int ExitCode, string Output)> RunCommandAsync(string fileName, string arguments)
        {
            try
            {
                using var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = SystemProgram(fileName),
                        Arguments = arguments,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };

                process.Start();
                string stdout = await process.StandardOutput.ReadToEndAsync().ConfigureAwait(false);
                string stderr = await process.StandardError.ReadToEndAsync().ConfigureAwait(false);
                await process.WaitForExitAsync().ConfigureAwait(false);
                string combined = string.IsNullOrWhiteSpace(stdout) ? stderr.Trim() : stdout.Trim();
                return (process.ExitCode, combined);
            }
            catch (Exception ex)
            {
                return (-1, ex.Message);
            }
        }
    }
}
