// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Text.RegularExpressions;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Lets the administrator choose how Windows records which programs start: its own process log (Security event 4688 with
/// the command line), a Sysmon that is already there, or no change. The values from before a change are kept in
/// <see cref="PreviousValuesPath"/>, so <c>--uninstall</c> puts back only what was changed here.
/// </summary>
public static partial class WindowsProcessLog
{
    /// <summary>Audit subcategory "Process Creation". Its name is translated on other Windows languages, the GUID is not.</summary>
    public const string AuditSubcategory = "{0CCE922B-69AE-11D9-BED3-505054503030}";

    public const string CommandLineKey = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit";
    public const string CommandLineValue = "ProcessCreationIncludeCmdLine_Enabled";
    public const string SysmonChannel = "Microsoft-Windows-Sysmon/Operational";
    public const string PreviousValuesPath = AgentCliSupport.WindowsProgramDataDir + @"\process-log.previous";

    /// <summary>The audit settings that Group Policy applied last. Windows applies them again at every policy refresh.</summary>
    public const string PolicyAuditPath = @"C:\Windows\security\audit\audit.csv";

    private const string AuditOnCommand = "/set /subcategory:" + AuditSubcategory + " /success:enable";
    private const string AuditOffCommand = "/set /subcategory:" + AuditSubcategory + " /success:disable";
    private const string AuditEntry = "audit";
    private const string CommandLineEntry = "commandline";
    private const string Absent = "absent";

    /// <summary>Runs <c>--process-log windows|sysmon|none</c>.</summary>
    public static async Task<int> RunAsync(string choice, TextWriter writer, IAgentHostEnvironment host)
    {
        if (choice is not ("windows" or "sysmon" or "none"))
        {
            await writer.WriteLineAsync($"Unknown choice '{choice}'. Use --process-log windows, sysmon or none.").ConfigureAwait(false);
            return 2;
        }

        if (choice == "none")
        {
            await writer.WriteLineAsync("No Windows setting was changed.").ConfigureAwait(false);
            return 0;
        }

        if (!host.IsWindows)
        {
            await writer.WriteLineAsync("--process-log is only for Windows. No setting was changed.").ConfigureAwait(false);
            return 1;
        }

        if (!host.IsWindowsAdministrator())
        {
            await writer.WriteLineAsync("Administrator privileges are required for --process-log. No setting was changed.").ConfigureAwait(false);
            return 1;
        }

        return choice == "windows"
            ? await TurnOnAsync(writer, host).ConfigureAwait(false)
            : await UseSysmonAsync(writer, host).ConfigureAwait(false);
    }

    private static async Task<int> UseSysmonAsync(TextWriter writer, IAgentHostEnvironment host)
    {
        (bool installed, bool records) = await GetSysmonAsync(host).ConfigureAwait(false);
        if (!installed)
        {
            await writer.WriteLineAsync("[INFO] Sysmon is not installed on this computer. ALAK does not download it: get it from Microsoft Sysinternals").ConfigureAwait(false);
            await writer.WriteLineAsync("       (https://learn.microsoft.com/sysinternals/downloads/sysmon) and install it. The agent then reads it by itself.").ConfigureAwait(false);
        }
        else if (!records)
        {
            await writer.WriteLineAsync("[WARN] Sysmon is installed, but it recorded no program start in the last 24 hours. Check its configuration (event ID 1).").ConfigureAwait(false);
        }
        else
        {
            await writer.WriteLineAsync("[OK] Sysmon records program starts, and the agent reads them.").ConfigureAwait(false);
        }

        await writer.WriteLineAsync("No Windows setting was changed.").ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> TurnOnAsync(TextWriter writer, IAgentHostEnvironment host)
    {
        int? audit = await GetAuditFlagsAsync(host).ConfigureAwait(false);
        if (audit is null)
        {
            await writer.WriteLineAsync("[WARN] Could not read the current audit setting, so it could not be put back later. No setting was changed.").ConfigureAwait(false);
            return 1;
        }

        uint? commandLine = await GetCommandLineSettingAsync(host).ConfigureAwait(false);
        bool auditOn = (audit & 1) != 0;
        Dictionary<string, string> previous = [];
        if (!auditOn || commandLine != 1)
        {
            try
            {
                // Written before the change. An entry from an earlier run stays: it holds the value from before this agent.
                previous = ReadPreviousValues(host);
                if (!auditOn)
                {
                    previous.TryAdd(AuditEntry, audit.Value.ToString(CultureInfo.InvariantCulture));
                }

                if (commandLine != 1)
                {
                    previous.TryAdd(CommandLineEntry, commandLine?.ToString(CultureInfo.InvariantCulture) ?? Absent);
                }

                WritePreviousValues(previous, host);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                await writer.WriteLineAsync($"[WARN] Could not save the earlier values to '{PreviousValuesPath}': {ex.Message}. No setting was changed.").ConfigureAwait(false);
                return 1;
            }
        }

        if (!auditOn)
        {
            (int code, string output) = await host.RunCommandAsync("auditpol", AuditOnCommand).ConfigureAwait(false);
            if (code != 0)
            {
                await writer.WriteLineAsync($"[WARN] auditpol could not turn on the process log: {output}").ConfigureAwait(false);
            }
        }

        if (commandLine != 1)
        {
            (int code, string output) = await host.RunCommandAsync("reg", $"add \"{CommandLineKey}\" /v {CommandLineValue} /t REG_DWORD /d 1 /f").ConfigureAwait(false);
            if (code != 0)
            {
                await writer.WriteLineAsync($"[WARN] Could not turn on command lines in the process log: {output}").ConfigureAwait(false);
            }
        }

        // Read again: another tool or Group Policy may hold the setting.
        audit = await GetAuditFlagsAsync(host).ConfigureAwait(false);
        uint? commandLineNow = await GetCommandLineSettingAsync(host).ConfigureAwait(false);

        // What we could not change is not ours to put back, should somebody else turn it on later.
        bool forget = !auditOn && audit is { } now && (now & 1) == 0 && previous.Remove(AuditEntry);
        forget |= commandLine != 1 && commandLineNow != 1 && previous.Remove(CommandLineEntry);
        if (forget)
        {
            try { WritePreviousValues(previous, host); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        bool on = audit is { } flags && (flags & 1) != 0 && commandLineNow == 1;
        await writer.WriteLineAsync(on
            ? "[OK] Windows records every program start with its command line (Security event 4688), and the agent reads them."
            : "[WARN] The process log is not fully on after the change. Group Policy or another tool may control it; ask who manages this computer.").ConfigureAwait(false);

        if (PolicyTurnsAuditOff(host))
        {
            await writer.WriteLineAsync("[WARN] Group Policy manages the audit settings of this computer and does not turn on 'Process Creation', so the next policy refresh can turn it off again. Turn it on in the policy.").ConfigureAwait(false);
        }

        if (commandLine == 0)
        {
            await writer.WriteLineAsync("[WARN] Command lines had been switched off on purpose, perhaps by Group Policy ('Include command line in process creation events'). A policy refresh can switch them off again.").ConfigureAwait(false);
        }

        await writer.WriteLineAsync("[INFO] Command lines can contain passwords. Who can read the Security log can see them. The agent masks those it recognises before it sends them to ALAK.").ConfigureAwait(false);
        await writer.WriteLineAsync("[INFO] The Security log grows faster now. When it is full, Windows overwrites the oldest events, unless it was set up differently.").ConfigureAwait(false);
        await writer.WriteLineAsync("[INFO] Check later with --status. --uninstall puts back what was changed here.").ConfigureAwait(false);
        return on ? 0 : 1;
    }

    /// <summary>Puts back what <c>--process-log windows</c> changed. False when something could not be put back.</summary>
    public static async Task<bool> RestoreAsync(TextWriter writer, IAgentHostEnvironment host)
    {
        Dictionary<string, string> previous;
        try
        {
            previous = ReadPreviousValues(host);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await writer.WriteLineAsync($"[WARN] Could not read '{PreviousValuesPath}', so the process log settings were left as they are: {ex.Message}").ConfigureAwait(false);
            return false;
        }

        if (previous.Count > 0 && PolicyAuditFlags(host) is { } policy && (policy & 1) != 0)
        {
            await writer.WriteLineAsync("[INFO] Group Policy now turns on the process log of this computer, so its settings were left as they are.").ConfigureAwait(false);
            previous.Clear();
        }

        bool restored = true;
        if (previous.ContainsKey(AuditEntry))
        {
            // Only "success" was turned on here, so only that is turned off; "failure" keeps its value.
            restored &= await PutBackAsync("auditpol", AuditOffCommand, "the process log (Security event 4688)", writer, host).ConfigureAwait(false);
        }

        // Left alone when somebody changed it since.
        if (previous.TryGetValue(CommandLineEntry, out string? value) && await GetCommandLineSettingAsync(host).ConfigureAwait(false) == 1)
        {
            string arguments = uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out uint number)
                ? $"add \"{CommandLineKey}\" /v {CommandLineValue} /t REG_DWORD /d {number} /f"
                : $"delete \"{CommandLineKey}\" /v {CommandLineValue} /f";
            restored &= await PutBackAsync("reg", arguments, "command lines in the process log", writer, host).ConfigureAwait(false);
        }

        if (restored && host.FileExists(PreviousValuesPath))
        {
            try { host.DeleteFile(PreviousValuesPath); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }   // a second --uninstall must not do it again
        }

        return restored;
    }

    private static async Task<bool> PutBackAsync(string fileName, string arguments, string what, TextWriter writer, IAgentHostEnvironment host)
    {
        (int code, string output) = await host.RunCommandAsync(fileName, arguments).ConfigureAwait(false);
        await writer.WriteLineAsync(code == 0
            ? $"[OK] Put back the earlier setting of {what}."
            : $"[WARN] Could not put back the earlier setting of {what}: {output} Run this as Administrator: {fileName} {arguments}").ConfigureAwait(false);
        return code == 0;
    }

    /// <summary>For <c>--status</c>: whether program starts are visible, and through what.</summary>
    public static async Task<string> DescribeAsync(IAgentHostEnvironment host)
    {
        if (!host.IsWindowsAdministrator())
        {
            return "Unknown (run --status as Administrator)";
        }

        int? audit = await GetAuditFlagsAsync(host).ConfigureAwait(false);
        (bool sysmonInstalled, bool sysmonRecords) = await GetSysmonAsync(host).ConfigureAwait(false);
        var sources = new List<string>();
        if (audit is { } flags && (flags & 1) != 0)
        {
            bool commandLines = await GetCommandLineSettingAsync(host).ConfigureAwait(false) == 1;
            sources.Add($"Windows process log (event 4688, {(commandLines ? "with" : "WITHOUT")} command lines)");
        }

        if (sysmonRecords)
        {
            sources.Add("Sysmon");
        }

        if (sources.Count > 0)
        {
            return $"Visible through {string.Join(" and ", sources)}";
        }

        string state = audit is null ? "Unknown (could not read the audit setting)" : "NOT visible (to turn on: --process-log windows)";
        if (sysmonInstalled)
        {
            state += "; Sysmon is installed but recorded none in the last 24 hours";
        }

        if (audit is not null && host.FileExists(PreviousValuesPath))
        {
            state += "; it was turned on with --process-log before, so Group Policy or someone turned it off";
        }

        return state;
    }

    /// <summary>Value of "Process Creation" in an audit policy file: 1 = success, 2 = failure, 3 = both. Null without such a line.</summary>
    public static int? ParseAuditFlags(string csv)
    {
        // Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value.
        // The texts are translated; the GUID and the number are not.
        foreach (string line in csv.Replace("\0", string.Empty, StringComparison.Ordinal).Split('\n', StringSplitOptions.TrimEntries))
        {
            if (line.Contains(AuditSubcategory, StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(line[(line.LastIndexOf(',') + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int value))
            {
                return value;
            }
        }

        return null;
    }

    private static async Task<int?> GetAuditFlagsAsync(IAgentHostEnvironment host)
    {
        // "auditpol /get" prints only translated words; the backup file also has the number.
        string file = Path.Combine(Path.GetTempPath(), $"tum-audit-{Guid.NewGuid():N}.csv");
        try
        {
            (int code, _) = await host.RunCommandAsync("auditpol", $"/backup /file:\"{file}\"").ConfigureAwait(false);
            return code == 0 && host.FileExists(file) ? ParseAuditFlags(host.ReadFile(file)) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
        finally
        {
            try { host.DeleteFile(file); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static async Task<uint?> GetCommandLineSettingAsync(IAgentHostEnvironment host)
    {
        (int code, string output) = await host.RunCommandAsync("reg", $"query \"{CommandLineKey}\" /v {CommandLineValue}").ConfigureAwait(false);
        Match match = RegistryDword().Match(output);
        return code == 0 && match.Success ? uint.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) : null;
    }

    private static async Task<(bool Installed, bool Records)> GetSysmonAsync(IAgentHostEnvironment host)
    {
        // The log, not the service: the service can be installed under another name.
        (int code, _) = await host.RunCommandAsync("wevtutil", $"gl \"{SysmonChannel}\"").ConfigureAwait(false);
        if (code != 0)
        {
            return (false, false);
        }

        (code, string output) = await host.RunCommandAsync(
            "wevtutil",
            $"qe \"{SysmonChannel}\" /c:1 /rd:true \"/q:*[System[(EventID=1) and TimeCreated[timediff(@SystemTime) <= 86400000]]]\"").ConfigureAwait(false);
        return (true, code == 0 && output.Contains("<Event", StringComparison.Ordinal));
    }

    private static bool PolicyTurnsAuditOff(IAgentHostEnvironment host) => PolicyAuditFlags(host) is { } flags && (flags & 1) == 0;

    /// <summary>What Group Policy says about "Process Creation" (0 when it does not name it), or null without such a policy.</summary>
    private static int? PolicyAuditFlags(IAgentHostEnvironment host)
    {
        try
        {
            return host.FileExists(PolicyAuditPath) ? ParseAuditFlags(host.ReadFile(PolicyAuditPath)) ?? 0 : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void WritePreviousValues(Dictionary<string, string> previous, IAgentHostEnvironment host)
        => host.WriteFile(PreviousValuesPath, string.Concat(previous.Select(p => $"{p.Key}={p.Value}\n")));

    private static Dictionary<string, string> ReadPreviousValues(IAgentHostEnvironment host)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        if (host.FileExists(PreviousValuesPath))
        {
            foreach (string line in host.ReadFile(PreviousValuesPath).Split('\n', StringSplitOptions.TrimEntries))
            {
                int separator = line.IndexOf('=');
                if (separator > 0)
                {
                    values[line[..separator]] = line[(separator + 1)..];
                }
            }
        }

        return values;
    }

    [GeneratedRegex(@"REG_DWORD\s+0x([0-9a-fA-F]{1,8})\b", RegexOptions.CultureInvariant)]
    private static partial Regex RegistryDword();
}
