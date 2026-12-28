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

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Interactive no-arg banner, <c>--status</c>, and <c>--uninstall</c> lifecycle commands
/// for the standalone TUM-OpenSIEM endpoint agent.
/// </summary>
public static class AgentCliSupport
{
    public const string WindowsProgramFilesMsiDir = @"C:\Program Files\TUM-OpenSIEM Agent";
    public const string WindowsProgramFilesLegacyDir = @"C:\Program Files\TumSiemAgent";
    public const string WindowsProgramDataDir = @"C:\ProgramData\TumSiemAgent";
    public const string WindowsTaskName = "TumSiemAgent";
    public const string WindowsProcessName = "Tum.Siem.Agent";

    public const string LinuxBinaryPath = "/usr/local/bin/Tum.Siem.Agent";
    public const string LinuxConfigDir = "/etc/tum-siem-agent";
    public const string LinuxServiceName = "tum-siem-agent";
    public const string LinuxServicePath = "/etc/systemd/system/tum-siem-agent.service";

    public static string GetAgentVersion()
    {
        Assembly assembly = typeof(AgentCliSupport).Assembly;
        string? infoVersion = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVersion))
        {
            int plusIndex = infoVersion.IndexOf('+');
            return plusIndex > 0 ? infoVersion[..plusIndex] : infoVersion;
        }

        Version? ver = assembly.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "2.1.1";
    }

    public static bool HasConfiguredCredentials()
    {
        string? envId = Environment.GetEnvironmentVariable("TUM_AGENT_ID");
        string? envToken = Environment.GetEnvironmentVariable("TUM_AGENT_TOKEN");
        if (!string.IsNullOrWhiteSpace(envId) && !string.IsNullOrWhiteSpace(envToken))
        {
            return true;
        }

        string localConfig = Path.Combine(Environment.CurrentDirectory, "appsettings.json");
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
        sb.AppendLine($"  TUM-OpenSIEM Endpoint Agent v{version}");
        sb.AppendLine("============================================================");
        sb.AppendLine();
        sb.AppendLine("Nothing was installed or modified on your computer.");
        sb.AppendLine();
        sb.AppendLine("This is a command-line security telemetry agent. To install");
        sb.AppendLine("and enroll it as a background agent, use one of these options:");
        sb.AppendLine();
        sb.AppendLine("  1. Recommended (Windows): Download and run the .msi installer");
        sb.AppendLine("     (registers in Windows Installed Apps with 1-click Uninstall).");
        sb.AppendLine("  2. Web Console One-Liner: Open TUM-OpenSIEM -> Endpoints ->");
        sb.AppendLine("     Deploy Agent and run the enrollment command as Administrator.");
        sb.AppendLine();
        sb.AppendLine("Useful commands (run in Terminal / PowerShell):");
        sb.AppendLine("  Tum.Siem.Agent --status         Show installation and service status");
        sb.AppendLine("  Tum.Siem.Agent --posture-once   Run a one-shot OS posture check");
        sb.AppendLine("  Tum.Siem.Agent --once           Run a one-shot telemetry and FIM check");
        sb.AppendLine("  Tum.Siem.Agent --uninstall      Stop and remove installed agent files");
        sb.AppendLine("  Tum.Siem.Agent --help           Show all CLI flags and env variables");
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
        bool ConfigFileExists);

    public static string FormatStatusReport(AgentStatusSnapshot snapshot)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"TUM-OpenSIEM Endpoint Agent v{snapshot.Version}");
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
        return sb.ToString();
    }

    public static async Task<int> RunStatusAsync(TextWriter? output = null)
    {
        TextWriter writer = output ?? Console.Out;
        AgentStatusSnapshot snapshot = await CollectStatusSnapshotAsync().ConfigureAwait(false);
        writer.WriteLine(FormatStatusReport(snapshot));
        return 0;
    }

    private static async Task<AgentStatusSnapshot> CollectStatusSnapshotAsync()
    {
        string version = GetAgentVersion();
        int currentPid = Environment.ProcessId;
        int[] otherPids = Process.GetProcessesByName(WindowsProcessName)
            .Select(p =>
            {
                try { return p.Id; }
                finally { p.Dispose(); }
            })
            .Where(id => id != currentPid)
            .OrderBy(id => id)
            .ToArray();

        if (OperatingSystem.IsWindows())
        {
            string taskState = await QueryWindowsScheduledTaskStateAsync().ConfigureAwait(false);
            var dirs = new List<string>();
            if (Directory.Exists(WindowsProgramFilesMsiDir))
            {
                dirs.Add(WindowsProgramFilesMsiDir);
            }
            if (Directory.Exists(WindowsProgramFilesLegacyDir))
            {
                dirs.Add(WindowsProgramFilesLegacyDir);
            }

            string configFile = Path.Combine(WindowsProgramDataDir, "appsettings.json");
            return new AgentStatusSnapshot(
                version,
                $"Windows ({RuntimeInformation.OSArchitecture})",
                otherPids,
                "Scheduled Task",
                taskState,
                dirs.ToArray(),
                WindowsProgramDataDir,
                Directory.Exists(WindowsProgramDataDir),
                configFile,
                File.Exists(configFile));
        }

        if (OperatingSystem.IsLinux())
        {
            string serviceState = await QueryLinuxSystemdStateAsync().ConfigureAwait(false);
            var dirs = new List<string>();
            if (File.Exists(LinuxBinaryPath))
            {
                dirs.Add(LinuxBinaryPath);
            }

            string configFile = Path.Combine(LinuxConfigDir, "appsettings.json");
            return new AgentStatusSnapshot(
                version,
                $"Linux ({RuntimeInformation.OSArchitecture})",
                otherPids,
                "Systemd Unit",
                serviceState,
                dirs.ToArray(),
                LinuxConfigDir,
                Directory.Exists(LinuxConfigDir),
                configFile,
                File.Exists(configFile));
        }

        string unixConfigFile = Path.Combine(LinuxConfigDir, "appsettings.json");
        var macDirs = File.Exists(LinuxBinaryPath) ? new[] { LinuxBinaryPath } : Array.Empty<string>();
        return new AgentStatusSnapshot(
            version,
            $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})",
            otherPids,
            "Service",
            "Manual launch (no system service)",
            macDirs,
            LinuxConfigDir,
            Directory.Exists(LinuxConfigDir),
            unixConfigFile,
            File.Exists(unixConfigFile));
    }

    public static async Task<int> RunUninstallAsync(TextWriter? output = null)
    {
        TextWriter writer = output ?? Console.Out;

        if (OperatingSystem.IsWindows())
        {
            return await UninstallWindowsAsync(writer).ConfigureAwait(false);
        }

        if (OperatingSystem.IsLinux())
        {
            return await UninstallLinuxAsync(writer).ConfigureAwait(false);
        }

        writer.WriteLine($"Automatic --uninstall is not supported on {RuntimeInformation.OSDescription}. Remove {LinuxBinaryPath} and {LinuxConfigDir} manually if present.");
        return 1;
    }

    [SupportedOSPlatform("windows")]
    private static async Task<int> UninstallWindowsAsync(TextWriter writer)
    {
        string taskState = await QueryWindowsScheduledTaskStateAsync().ConfigureAwait(false);
        bool taskExists = !taskState.StartsWith("Not registered", StringComparison.Ordinal);
        bool msiDirExists = Directory.Exists(WindowsProgramFilesMsiDir);
        bool legacyDirExists = Directory.Exists(WindowsProgramFilesLegacyDir);
        bool dataDirExists = Directory.Exists(WindowsProgramDataDir);
        int currentPid = Environment.ProcessId;
        Process[] otherProcesses = Process.GetProcessesByName(WindowsProcessName)
            .Where(p => p.Id != currentPid)
            .ToArray();

        try
        {
            if (!taskExists && !msiDirExists && !legacyDirExists && !dataDirExists && otherProcesses.Length == 0)
            {
                writer.WriteLine("Nothing to uninstall: TUM-OpenSIEM Endpoint Agent is not installed on this machine.");
                return 0;
            }

            if (!IsWindowsAdministrator())
            {
                writer.WriteLine("Administrator privileges are required to uninstall TUM-OpenSIEM Endpoint Agent.");
                writer.WriteLine("Detected installation artifacts:");
                if (taskExists) writer.WriteLine($"  - Scheduled Task : {WindowsTaskName} ({taskState})");
                if (msiDirExists) writer.WriteLine($"  - MSI Folder     : {WindowsProgramFilesMsiDir}");
                if (legacyDirExists) writer.WriteLine($"  - Install Folder : {WindowsProgramFilesLegacyDir}");
                if (dataDirExists) writer.WriteLine($"  - Data Folder    : {WindowsProgramDataDir}");
                if (otherProcesses.Length > 0) writer.WriteLine($"  - Running PIDs   : {string.Join(", ", otherProcesses.Select(p => p.Id))}");
                writer.WriteLine();
                writer.WriteLine("Next steps:");
                if (msiDirExists)
                {
                    writer.WriteLine("  - If installed via .msi: use Windows Settings -> Apps -> Installed Apps -> Uninstall.");
                }
                writer.WriteLine("  - Or open PowerShell / Terminal as Administrator and run: Tum.Siem.Agent.exe --uninstall");
                return 1;
            }

            bool allClean = true;

            if (taskExists)
            {
                _ = await RunProcessCaptureAsync("schtasks", $"/End /TN \"{WindowsTaskName}\"").ConfigureAwait(false);
                var (delCode, delOut) = await RunProcessCaptureAsync("schtasks", $"/Delete /TN \"{WindowsTaskName}\" /F").ConfigureAwait(false);
                if (delCode == 0)
                {
                    writer.WriteLine($"[OK] Removed Scheduled Task '{WindowsTaskName}'.");
                }
                else
                {
                    allClean = false;
                    writer.WriteLine($"[WARN] Could not remove Scheduled Task '{WindowsTaskName}': {delOut}");
                }
            }

            foreach (Process proc in otherProcesses)
            {
                try
                {
                    int pid = proc.Id;
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(3000);
                    writer.WriteLine($"[OK] Stopped running agent process (PID {pid}).");
                }
                catch (Exception ex)
                {
                    allClean = false;
                    writer.WriteLine($"[WARN] Failed to stop agent process: {ex.Message}");
                }
            }

            string? currentExeDir = Path.GetDirectoryName(Environment.ProcessPath);
            if (legacyDirExists)
            {
                allClean &= TryDeleteDirectory(WindowsProgramFilesLegacyDir, currentExeDir, writer);
            }

            if (dataDirExists)
            {
                allClean &= TryDeleteDirectory(WindowsProgramDataDir, currentExeDir, writer);
            }

            if (msiDirExists)
            {
                writer.WriteLine($"[INFO] MSI installation folder detected at '{WindowsProgramFilesMsiDir}'. Use Windows Settings -> Apps -> Installed Apps to remove the MSI package cleanly.");
            }

            return allClean ? 0 : 1;
        }
        finally
        {
            foreach (Process p in otherProcesses)
            {
                p.Dispose();
            }
        }
    }

    private static async Task<int> UninstallLinuxAsync(TextWriter writer)
    {
        bool serviceExists = File.Exists(LinuxServicePath);
        bool binaryExists = File.Exists(LinuxBinaryPath);
        bool configExists = Directory.Exists(LinuxConfigDir);

        if (!serviceExists && !binaryExists && !configExists)
        {
            writer.WriteLine("Nothing to uninstall: TUM-OpenSIEM Endpoint Agent is not installed on this machine.");
            return 0;
        }

        bool allClean = true;

        if (serviceExists)
        {
            var (stopCode, stopOut) = await RunProcessCaptureAsync("systemctl", $"disable --now {LinuxServiceName}").ConfigureAwait(false);
            if (stopCode == 0)
            {
                writer.WriteLine($"[OK] Stopped and disabled systemd service '{LinuxServiceName}'.");
            }
            else
            {
                allClean = false;
                writer.WriteLine($"[WARN] systemctl disable --now failed (are you root?): {stopOut}");
            }

            try
            {
                File.Delete(LinuxServicePath);
                _ = await RunProcessCaptureAsync("systemctl", "daemon-reload").ConfigureAwait(false);
                writer.WriteLine($"[OK] Removed '{LinuxServicePath}'.");
            }
            catch (Exception ex)
            {
                allClean = false;
                writer.WriteLine($"[WARN] Failed to remove '{LinuxServicePath}': {ex.Message}");
            }
        }

        if (binaryExists)
        {
            if (string.Equals(Path.GetFullPath(LinuxBinaryPath), Environment.ProcessPath, StringComparison.Ordinal))
            {
                writer.WriteLine($"[INFO] Skipping currently running binary '{LinuxBinaryPath}'; remove it with: sudo rm -f {LinuxBinaryPath}");
            }
            else
            {
                try
                {
                    File.Delete(LinuxBinaryPath);
                    writer.WriteLine($"[OK] Removed '{LinuxBinaryPath}'.");
                }
                catch (Exception ex)
                {
                    allClean = false;
                    writer.WriteLine($"[WARN] Failed to remove '{LinuxBinaryPath}': {ex.Message}");
                }
            }
        }

        if (configExists)
        {
            allClean &= TryDeleteDirectory(LinuxConfigDir, currentExeDir: null, writer);
        }

        return allClean ? 0 : 1;
    }

    private static bool TryDeleteDirectory(string path, string? currentExeDir, TextWriter writer)
    {
        if (!string.IsNullOrWhiteSpace(currentExeDir) &&
            string.Equals(Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetFullPath(currentExeDir).TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase))
        {
            writer.WriteLine($"[INFO] Skipping '{path}' because the currently running executable is inside it. Delete it manually after exiting.");
            return true;
        }

        try
        {
            Directory.Delete(path, recursive: true);
            writer.WriteLine($"[OK] Removed '{path}'.");
            return true;
        }
        catch (Exception ex)
        {
            writer.WriteLine($"[WARN] Failed to remove '{path}': {ex.Message}");
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsWindowsAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static async Task<string> QueryWindowsScheduledTaskStateAsync()
    {
        var (exitCode, output) = await RunProcessCaptureAsync("schtasks", $"/Query /TN \"{WindowsTaskName}\" /FO LIST").ConfigureAwait(false);
        if (exitCode != 0)
        {
            return "Not registered";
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

    private static async Task<string> QueryLinuxSystemdStateAsync()
    {
        if (!File.Exists(LinuxServicePath))
        {
            return "Not installed";
        }

        var (_, output) = await RunProcessCaptureAsync("systemctl", $"is-active {LinuxServiceName}").ConfigureAwait(false);
        string state = output.Trim();
        return string.IsNullOrEmpty(state) ? "Installed (state unknown)" : $"Installed ({state})";
    }

    private static async Task<(int ExitCode, string Output)> RunProcessCaptureAsync(string fileName, string arguments)
    {
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = fileName,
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
