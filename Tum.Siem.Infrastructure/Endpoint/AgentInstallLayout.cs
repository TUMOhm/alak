// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Canonical endpoint agent filesystem layout and service/task names shared by the
/// one-liner installers (<see cref="AgentFleetService"/>) and the deploy wizard
/// (<see cref="EndpointDepthService"/>). Rollback and re-enrollment depend on these paths.
/// </summary>
#if TUM_AGENT
internal   // the endpoint agent compiles this file in; it does not reference this project
#else
public
#endif
static class AgentInstallLayout
{
    public const string ConfigFileName = "appsettings.json";

    // Linux (canonical systemd layout)
    public const string LinuxBinDir = "/usr/local/bin";
    public const string LinuxBinaryName = "alak-agent";
    public const string LinuxBinaryPath = LinuxBinDir + "/" + LinuxBinaryName;
    public const string LinuxConfigDir = "/etc/alak-agent";
    public const string LinuxConfigPath = LinuxConfigDir + "/" + ConfigFileName;
    public const string LinuxServiceName = "alak-agent";
    public const string LinuxServiceUnitFileName = LinuxServiceName + ".service";
    public const string LinuxServicePath = "/etc/systemd/system/" + LinuxServiceUnitFileName;

    // Windows (canonical Program Files / ProgramData / Scheduled Task layout)
    public const string WindowsBinDir = @"C:\Program Files\AlakAgent";
    public const string WindowsBinaryName = "alak-agent.exe";
    public const string WindowsBinaryPath = WindowsBinDir + @"\" + WindowsBinaryName;
    public const string WindowsProcessName = "alak-agent";
    public const string WindowsConfigDir = @"C:\ProgramData\AlakAgent";
    public const string WindowsConfigPath = WindowsConfigDir + @"\" + ConfigFileName;
    public const string WindowsTaskName = "AlakAgent";

    // Where 2.x was installed. "--upgrade" moves it from here.
    public const string OldLinuxBinaryPath = LinuxBinDir + "/Tum.Siem.Agent";
    public const string OldLinuxConfigDir = "/etc/tum-siem-agent";
    public const string OldLinuxServiceName = "tum-siem-agent";
    public const string OldLinuxServicePath = "/etc/systemd/system/" + OldLinuxServiceName + ".service";
    public const string OldWindowsBinaryPath = @"C:\Program Files\TumSiemAgent\Tum.Siem.Agent.exe";
    public const string OldWindowsConfigDir = @"C:\ProgramData\TumSiemAgent";
    public const string OldWindowsTaskName = "TumSiemAgent";

    /// <summary>
    /// Creates (or replaces) the task that runs the agent. The second trigger looks every minute whether it still runs and
    /// starts it when it does not, as systemd does on Linux: a task has no restart after the program itself has ended. The
    /// duration is spelled out because Windows Server 2012 R2 refuses a repetition without one.
    /// Not <c>schtasks /Create /TR</c>: Windows PowerShell 5.1 drops the quotes
    /// inside a native argument, so the space in "Program Files" broke that command. Also runs on battery power.
    /// </summary>
    public const string WindowsRegisterTaskCommand =
        "Register-ScheduledTask -Force -ErrorAction Stop -TaskName '" + WindowsTaskName + "' -User 'SYSTEM' -RunLevel Highest" +
        " -Trigger @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Once -At (Get-Date).Date" +
        " -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)))" +
        " -Action (New-ScheduledTaskAction -Execute '" + WindowsBinaryPath + "' -Argument '--config \"" + WindowsConfigPath + "\"')" +
        " -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) | Out-Null";

    /// <summary>Lets the task start the agent again after <see cref="WindowsStopAgentCommand"/>.</summary>
    public const string WindowsResumeTaskCommand =
        "try { Enable-ScheduledTask -TaskName '" + WindowsTaskName + "' -ErrorAction Stop | Out-Null } catch { }";

    /// <summary>
    /// Stops the installed agent and keeps it stopped: without the first command the task would start it again within a
    /// minute, in the middle of the replacement. <see cref="WindowsResumeTaskCommand"/> or a new registration ends that.
    /// </summary>
    public const string WindowsStopAgentCommand =
        "try { Disable-ScheduledTask -TaskName '" + WindowsTaskName + "' -ErrorAction Stop | Out-Null } catch { }; " +
        "try { & schtasks /End /TN '" + WindowsTaskName + "' *>&1 | Out-Null } catch { }; " +
        "Get-Process -Name '" + WindowsProcessName + "' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq '" + WindowsBinaryPath + "' } | " +
        "ForEach-Object { try { $_.Kill(); [void]$_.WaitForExit(10000) } catch { } }";

    /// <summary>
    /// Wraps the one command that puts the new agent file in place. Windows can hold the old file for a moment after its
    /// process has ended, so the command is tried for 30 seconds. If it never works, the installed agent is started again
    /// before the error is passed on: a failed update must not leave the computer without an agent.
    /// </summary>
    public static string WindowsReplaceBinaryCommand(string command) =>
        "for ($Try = 1; ; $Try++) { try { " + command + "; break } catch { " +
        "if ($Try -ge 30) { " + WindowsResumeTaskCommand + "; try { & schtasks /Run /TN '" + WindowsTaskName + "' *>&1 | Out-Null } catch { }; throw }; " +
        "Start-Sleep -Seconds 1 } }; " + WindowsResumeTaskCommand;

    // macOS (shares canonical Unix binary/config layout; manual launch)
    public const string MacOsBinDir = LinuxBinDir;
    public const string MacOsBinaryName = LinuxBinaryName;
    public const string MacOsBinaryPath = LinuxBinaryPath;
    public const string MacOsConfigDir = LinuxConfigDir;
    public const string MacOsConfigPath = LinuxConfigPath;
    public const string MacOsLogPath = "/var/log/alak-agent.log";

    /// <summary>Whether <paramref name="version"/> is newer than <paramref name="than"/>. False when one of them is not a version.</summary>
    public static bool IsNewer(string? version, string? than)
    {
        string[] a = (version ?? string.Empty).Split('-', 2), b = (than ?? string.Empty).Split('-', 2);
        if (!Version.TryParse(a[0], out Version? left) || !Version.TryParse(b[0], out Version? right))
        {
            return false;
        }

        if (left != right || a.Length != b.Length)
        {
            return left > right || (left == right && a.Length < b.Length);   // 3.0.0 is newer than 3.0.0-rc.1
        }

        string[] x = a[^1].Split('.'), y = b[^1].Split('.');
        for (int i = 0; a.Length == 2 && i < Math.Min(x.Length, y.Length); i++)
        {
            int order = int.TryParse(x[i], out int m) && int.TryParse(y[i], out int n) ? m.CompareTo(n) : string.CompareOrdinal(x[i], y[i]);
            if (order != 0)
            {
                return order > 0;
            }
        }

        return a.Length == 2 && x.Length > y.Length;
    }

    public static string BinaryNameForOs(string os) =>
        string.Equals(os, "windows", StringComparison.OrdinalIgnoreCase)
            ? WindowsBinaryName
            : LinuxBinaryName;
}
