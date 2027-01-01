// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using Tum.Siem.Infrastructure.Endpoint;

namespace Tum.Siem.Agent.Services;

/// <summary>Where one installation keeps its program, settings and service (Linux) or scheduled task (Windows).</summary>
public sealed record AgentPlace(string Binary, string ConfigDir, string Service, string ContactFile, string UnitDir = "/etc/systemd/system")
{
    public string ConfigFile => Path.Combine(ConfigDir, AgentInstallLayout.ConfigFileName);
    public string Unit => Path.Combine(UnitDir, Service + ".service");

    public static AgentPlace Current => OperatingSystem.IsWindows()
        ? new(AgentInstallLayout.WindowsBinaryPath, AgentInstallLayout.WindowsConfigDir, AgentInstallLayout.WindowsTaskName, AgentInstallLayout.WindowsConfigDir + @"\last-contact")
        : new(AgentInstallLayout.LinuxBinaryPath, AgentInstallLayout.LinuxConfigDir, AgentInstallLayout.LinuxServiceName, "/run/alak-agent.contact");

    /// <summary>Where 2.x was installed.</summary>
    public static AgentPlace Old => OperatingSystem.IsWindows()
        ? new(AgentInstallLayout.OldWindowsBinaryPath, AgentInstallLayout.OldWindowsConfigDir, AgentInstallLayout.OldWindowsTaskName, string.Empty)
        : new(AgentInstallLayout.OldLinuxBinaryPath, AgentInstallLayout.OldLinuxConfigDir, AgentInstallLayout.OldLinuxServiceName, string.Empty);

    public bool IsInstalled => File.Exists(Binary) && File.Exists(ConfigFile);
}

/// <summary>
/// <c>--upgrade</c>: this program takes the place of the agent that is installed on this computer and keeps its settings and
/// identity. An agent of 2.x moves to the ALAK names on the way. If the new one does not reach the server, the old one comes back.
/// </summary>
public sealed class AgentUpgrade(
    AgentPlace old, AgentPlace current, string self, string version, TextWriter log,
    Func<string, string, Task<(int ExitCode, string Output)>> run, TimeSpan patience)
{
    private const string NewSuffix = ".new";
    private const string OldSuffix = ".old";

    public static async Task<int> UpgradeThisComputerAsync(bool offline)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            await Console.Error.WriteLineAsync("--upgrade works on Windows and Linux only.").ConfigureAwait(false);
            return 1;
        }

        IAgentHostEnvironment host = AgentCliSupport.DefaultHost;
        if (OperatingSystem.IsWindows() ? !host.IsWindowsAdministrator() : Environment.UserName != "root")
        {
            await Console.Error.WriteLineAsync(OperatingSystem.IsWindows() ? "Run --upgrade as Administrator." : "Run --upgrade with sudo.").ConfigureAwait(false);
            return 1;
        }

        // Started by the agent itself: nobody sees the console, and the agent reads the reason of a failure from this file.
        string self = Environment.ProcessPath!;
        string folder = AgentUpdate.FolderOf(AgentPlace.Current);
        using StreamWriter? file = Path.GetDirectoryName(self) == folder ? new StreamWriter(Path.Combine(folder, "log")) { AutoFlush = true } : null;
        TextWriter log = file ?? Console.Out;
        try
        {
            return await new AgentUpgrade(AgentPlace.Old, AgentPlace.Current, self, AgentCliSupport.GetAgentVersion(),
                log, host.RunCommandAsync, TimeSpan.FromSeconds(120)).RunAsync(!offline).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)   // before anything was changed
        {
            await log.WriteLineAsync($"[ERROR] {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    /// <param name="waitForServer">False while the installer runs, which checks the connection itself with a new identity.</param>
    public async Task<int> RunAsync(bool waitForServer)
    {
        AgentPlace? from = current.IsInstalled ? current : old.IsInstalled ? old : null;
        if (from is null)
        {
            await log.WriteLineAsync("No agent is installed on this computer. Install one from the console: Endpoints, Deploy Agent.").ConfigureAwait(false);
            return 1;
        }

        string fresh = current.Binary + NewSuffix;
        string config = await File.ReadAllTextAsync(from.ConfigFile).ConfigureAwait(false);
        string? task = OperatingSystem.IsWindows() ? null : await File.ReadAllTextAsync(from.Unit).ConfigureAwait(false);
        Directory.CreateDirectory(Path.GetDirectoryName(current.Binary)!);
        File.Copy(self, fresh, overwrite: true);   // a full disk fails here, while the old agent still runs
        MakeExecutable(fresh);

        DateTime started = DateTime.UtcNow;
        try
        {
            await StopAsync(from).ConfigureAwait(false);
            if (from == old)
            {
                await MoveInAsync(config, task).ConfigureAwait(false);
            }

            await RetryAsync(() =>
            {
                if (File.Exists(current.Binary))
                {
                    File.Move(current.Binary, current.Binary + OldSuffix, overwrite: true);   // Windows allows this for a running program too
                }

                File.Move(fresh, current.Binary);
            }).ConfigureAwait(false);
            await StartAsync(current).ConfigureAwait(false);
            await WaitAsync(started, waitForServer).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await log.WriteLineAsync($"[ERROR] {ex.Message}").ConfigureAwait(false);
            return await GoBackAsync(from, config, fresh).ConfigureAwait(false);
        }

        await RemoveLeftoversAsync().ConfigureAwait(false);
        await log.WriteLineAsync($"[OK] The agent runs version {version} with the settings and identity it had.").ConfigureAwait(false);
        return 0;
    }

    private async Task MoveInAsync(string config, string? unit)
    {
        if (Directory.Exists(current.ConfigDir))   // settings without a program: a try that did not finish
        {
            Directory.Move(current.ConfigDir, $"{current.ConfigDir}.before-{DateTime.UtcNow:yyyyMMddHHmmss}");
        }

        await RetryAsync(() => Directory.Move(old.ConfigDir, current.ConfigDir)).ConfigureAwait(false);   // keeps owner and permissions
        await WriteInPlaceAsync(current.ConfigFile, Renamed(config)).ConfigureAwait(false);
        if (unit is not null && !OperatingSystem.IsWindows())
        {
            await File.WriteAllTextAsync(current.Unit, Renamed(unit).Replace("TUM-OpenSIEM", "ALAK", StringComparison.Ordinal)).ConfigureAwait(false);
            if (Directory.Exists(old.Unit + ".d"))   // the administrator's own additions
            {
                Directory.CreateDirectory(current.Unit + ".d");
                foreach (string file in Directory.GetFiles(old.Unit + ".d"))
                {
                    await File.WriteAllTextAsync(Path.Combine(current.Unit + ".d", Path.GetFileName(file)), Renamed(await File.ReadAllTextAsync(file).ConfigureAwait(false))).ConfigureAwait(false);
                    File.SetUnixFileMode(Path.Combine(current.Unit + ".d", Path.GetFileName(file)), File.GetUnixFileMode(file));   // it may hold a password
                }
            }
        }
    }

    /// <summary>In the settings a Windows path has doubled backslashes.</summary>
    private string Renamed(string text) => text
        .Replace(old.Binary, current.Binary, StringComparison.Ordinal)
        .Replace(old.ConfigDir, current.ConfigDir, StringComparison.Ordinal)
        .Replace(old.ConfigDir.Replace(@"\", @"\\", StringComparison.Ordinal), current.ConfigDir.Replace(@"\", @"\\", StringComparison.Ordinal), StringComparison.Ordinal);

    /// <summary>Not a new file: this one is readable by administrators only, and stays so.</summary>
    private static async Task WriteInPlaceAsync(string path, string text)
    {
        using var file = new FileStream(path, FileMode.Truncate, FileAccess.Write);
        await file.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text)).ConfigureAwait(false);
    }

    private async Task<int> GoBackAsync(AgentPlace from, string config, string fresh)
    {
        await log.WriteLineAsync("Putting the agent back that ran before.").ConfigureAwait(false);
        try
        {
            await StopAsync(current).ConfigureAwait(false);
            await RetryAsync(() =>
            {
                File.Delete(fresh);
                if (File.Exists(current.Binary + OldSuffix))
                {
                    File.Move(current.Binary + OldSuffix, current.Binary, overwrite: true);
                }
                else if (from == old)
                {
                    File.Delete(current.Binary);
                }
            }).ConfigureAwait(false);
            if (from == old)
            {
                if (!Directory.Exists(old.ConfigDir) && Directory.Exists(current.ConfigDir))
                {
                    await RetryAsync(() => Directory.Move(current.ConfigDir, old.ConfigDir)).ConfigureAwait(false);
                }

                await WriteInPlaceAsync(old.ConfigFile, config).ConfigureAwait(false);
                await ForgetServiceAsync(current).ConfigureAwait(false);
                RemoveEmptyFolder(current);
            }

            await StartAsync(from).ConfigureAwait(false);
            await log.WriteLineAsync("The agent that ran before runs again.").ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await log.WriteLineAsync($"[ERROR] The agent that ran before could not be put back: {ex.Message}. Its program is {from.Binary} (or {current.Binary + OldSuffix}), its settings are in {from.ConfigDir} or {current.ConfigDir}.").ConfigureAwait(false);
        }

        return 1;
    }

    private async Task RemoveLeftoversAsync()
    {
        try
        {
            await RetryAsync(() => File.Delete(current.Binary + OldSuffix)).ConfigureAwait(false);
            await ForgetServiceAsync(old).ConfigureAwait(false);
            if (File.Exists(old.Binary))
            {
                await RetryAsync(() => File.Delete(old.Binary)).ConfigureAwait(false);
            }

            RemoveEmptyFolder(old);
        }
        catch (Exception ex)
        {
            await log.WriteLineAsync($"[NOTE] Something of the earlier version is left: {ex.Message}").ConfigureAwait(false);
        }
    }

    /// <summary>On Windows the program has a folder of its own.</summary>
    private static void RemoveEmptyFolder(AgentPlace place)
    {
        if (OperatingSystem.IsWindows() && Path.GetDirectoryName(place.Binary) is { } folder && Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any())
        {
            Directory.Delete(folder);
        }
    }

    private async Task ForgetServiceAsync(AgentPlace place)
    {
        if (OperatingSystem.IsWindows())
        {
            _ = await run("schtasks", $"/Delete /TN \"{place.Service}\" /F").ConfigureAwait(false);
        }
        else if (File.Exists(place.Unit))
        {
            _ = await run("systemctl", $"disable --now {place.Service}").ConfigureAwait(false);
            File.Delete(place.Unit);
            if (Directory.Exists(place.Unit + ".d"))
            {
                Directory.Delete(place.Unit + ".d", recursive: true);
            }

            _ = await run("systemctl", "daemon-reload").ConfigureAwait(false);
        }
    }

    private async Task StopAsync(AgentPlace place)
    {
        if (!OperatingSystem.IsWindows())
        {
            _ = await run("systemctl", $"stop {place.Service}").ConfigureAwait(false);
            return;
        }

        // Disabled first: the task starts a stopped agent again within a minute.
        _ = await run("schtasks", $"/Change /TN \"{place.Service}\" /DISABLE").ConfigureAwait(false);
        _ = await run("schtasks", $"/End /TN \"{place.Service}\"").ConfigureAwait(false);
        foreach (Process process in Running(place))
        {
            using (process)
            {
                process.Kill();
                process.WaitForExit(10_000);
            }
        }
    }

    private async Task StartAsync(AgentPlace place)
    {
        if (OperatingSystem.IsWindows())
        {
            if (place == current)
            {
                // By its full path: Windows looks in this program's own folder first.
                string shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
                await MustAsync(shell, "-NoProfile -NonInteractive -Command \"" + AgentInstallLayout.WindowsRegisterTaskCommand.Replace("\"", "\\\"", StringComparison.Ordinal) + "\"").ConfigureAwait(false);
            }

            await MustAsync("schtasks", $"/Change /TN \"{place.Service}\" /ENABLE").ConfigureAwait(false);
            await MustAsync("schtasks", $"/Run /TN \"{place.Service}\"").ConfigureAwait(false);
            return;
        }

        await MustAsync("systemctl", "daemon-reload").ConfigureAwait(false);
        await MustAsync("systemctl", $"enable {place.Service}").ConfigureAwait(false);
        await MustAsync("systemctl", $"restart {place.Service}").ConfigureAwait(false);
    }

    private async Task MustAsync(string program, string arguments)
    {
        (int code, string output) = await run(program, arguments).ConfigureAwait(false);
        if (code != 0)
        {
            throw new InvalidOperationException($"{Path.GetFileNameWithoutExtension(program)} failed with exit code {code}: {output}");
        }
    }

    /// <summary>The new agent writes the contact file after the first heartbeat that the server accepted.</summary>
    private async Task WaitAsync(DateTime started, bool waitForServer)
    {
        await log.WriteLineAsync(waitForServer ? "Waiting for the new agent to reach the server." : "Waiting for the new agent to start.").ConfigureAwait(false);
        if (!waitForServer)
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Min(5, patience.TotalSeconds))).ConfigureAwait(false);
            if (!await IsRunningAsync().ConfigureAwait(false))
            {
                throw new InvalidOperationException("The new agent does not keep running.");
            }

            return;
        }

        for (var waited = Stopwatch.StartNew(); waited.Elapsed < patience; await Task.Delay(500).ConfigureAwait(false))
        {
            if (File.Exists(current.ContactFile) && File.GetLastWriteTimeUtc(current.ContactFile) >= started.AddSeconds(-1) &&
                (await File.ReadAllTextAsync(current.ContactFile).ConfigureAwait(false)).Trim() == version)
            {
                return;
            }
        }

        throw new InvalidOperationException($"The new agent did not reach the server within {patience.TotalSeconds:0} seconds.");
    }

    private async Task<bool> IsRunningAsync()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (await run("systemctl", $"is-active --quiet {current.Service}").ConfigureAwait(false)).ExitCode == 0;
        }

        Process[] running = Running(current);
        Array.ForEach(running, p => p.Dispose());
        return running.Length > 0;
    }

    private static Process[] Running(AgentPlace place) =>
        [.. Process.GetProcessesByName(Path.GetFileNameWithoutExtension(place.Binary)).Where(p =>
        {
            try { return p.Id != Environment.ProcessId && string.Equals(p.MainModule?.FileName, place.Binary, StringComparison.OrdinalIgnoreCase); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return false; }
        })];

    /// <summary>Windows can hold a file for a moment after its process has ended.</summary>
    private static async Task RetryAsync(Action action)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                action();
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && OperatingSystem.IsWindows() && attempt < 30)
            {
                await Task.Delay(1000).ConfigureAwait(false);
            }
        }
    }

    private static void MakeExecutable(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        }
    }

    /// <summary>Called by the agent after the first heartbeat that the server accepted.</summary>
    public static void WriteContact(string version)
    {
        try
        {
            File.WriteAllText(AgentPlace.Current.ContactFile, version);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not installed as a service: nobody waits for this file.
        }
    }
}
