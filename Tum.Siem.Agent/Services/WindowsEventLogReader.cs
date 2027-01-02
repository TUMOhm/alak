// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Security;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Native Windows Event Log &amp; Sysmon reader using <c>wevtapi.dll</c> (Native-AOT safe).
/// Tracks per-channel <c>EventRecordID</c> cursors with atomic checkpoint persistence, fair channel
/// rotation, cleared-log recovery, and graceful degradation on non-Windows hosts.
/// </summary>
public sealed partial class WindowsEventLogReader
{
    private const uint EvtQueryChannelPath = 0x1;
    private const uint EvtQueryReverseDirection = 0x200;
    private const int EvtRenderEventXml = 1;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorChannelNotFound = 15007;

    // The server's decoder refuses a line over 32 KiB. Long values are cut first, so padding one field (a command
    // line, for example) cannot push out the others.
    private const int MaxXmlLength = 32 * 1024;
    private const int MaxValueLength = 4096;
    private const string LogLineEvent = "AGENT.LOG_LINE";

    /// <summary>
    /// Logs of which only some events are read. Remote desktop writes about 16 events for each connection, and the
    /// print log has the names of all printed documents; the rules need only these.
    /// </summary>
    private static readonly Dictionary<string, string> ChannelFilters = new(StringComparer.OrdinalIgnoreCase)
    {
        // 131 connection with its address, 140 wrong password, 104 time zone, 168 screen size; 148 names each channel
        // of a session, and only MS_T120 (BlueKeep) matters.
        ["Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"] =
            "System[(EventID=104 or EventID=131 or EventID=140 or EventID=168)] or (System[EventID=148] and EventData[Data[@Name='ChannelName']='MS_T120'])",
        // 316 driver added
        ["Microsoft-Windows-PrintService/Operational"] = "System[EventID=316]",
        // 1072 one account copied to another domain controller, 1644 search (off until an administrator turns it on)
        ["Directory Service"] = "System[(EventID=1072 or EventID=1644)]",
        // Program refused. What AppLocker allowed is as many events as programs started.
        ["Microsoft-Windows-AppLocker/EXE and DLL"] = "System[EventID=8004]",
        ["Microsoft-Windows-AppLocker/MSI and Script"] = "System[EventID=8007]",
        ["Microsoft-Windows-AppLocker/Packaged app-Execution"] = "System[EventID=8022]",
        ["Microsoft-Windows-AppLocker/Packaged app-Deployment"] = "System[EventID=8025]",
        // App package added, with the place it came from
        ["Microsoft-Windows-AppXDeploymentServer/Operational"] = "System[(EventID=400 or EventID=401 or EventID=603 or EventID=854)]",
        // 70 private key of a certificate used, 81 signature check failed (level 2 only)
        ["Microsoft-Windows-CAPI2/Operational"] = "System[EventID=70 or (EventID=81 and Level=2)]",
        // 1007 certificate exported
        ["Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational"] = "System[EventID=1007]",
        ["Microsoft-Windows-CertificateServicesClient-Lifecycle-User/Operational"] = "System[EventID=1007]",
        // 106 task registered, 141 task deleted, 142 task switched off, 200 program of a task started
        ["Microsoft-Windows-TaskScheduler/Operational"] = "System[(EventID=106 or EventID=141 or EventID=142 or EventID=200)]",
        // The address this computer connects to
        ["Microsoft-Windows-TerminalServices-RDPClient/Operational"] = "System[(EventID=1024 or EventID=1026 or EventID=1102)]",
        // Firewall: 2003 and 2082 settings, the others rules added or changed (Windows 10, then 11)
        ["Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"] =
            "System[(EventID=2003 or EventID=2004 or EventID=2005 or EventID=2071 or EventID=2073 or EventID=2082 or EventID=2097 or EventID=2099)]",
        // Driver or library refused
        ["Microsoft-Windows-CodeIntegrity/Operational"] = "System[(EventID=3033 or EventID=3077)]",
        // Program started at sign-in
        ["Microsoft-Windows-Shell-Core/Operational"] = "System[EventID=9707]",
        ["Microsoft-Windows-WinINet-Config/ProxyConfigChanged"] = "System[EventID=5600]",
        // PowerShell started, with its command line; 4104 text of a script
        ["Windows PowerShell"] = "System[EventID=400]",
        ["PowerShellCore/Operational"] = "System[EventID=4104]",
        // 150 plugin refused, 770 plugin loaded, 6001 zone copied
        ["DNS Server"] = "System[(EventID=150 or EventID=770 or EventID=6001)]",
        // 307 setting of the service changed
        ["AD FS/Admin"] = "System[(EventID=307 or EventID=1132 or EventID=1135 or EventID=1136 or EventID=1137)]",
        // 551 sign-in refused; 3000 a computer used SMB1
        ["Microsoft-Windows-SMBServer/Security"] = "System[EventID=551]",
        ["Microsoft-Windows-SMBServer/Operational"] = "System[EventID=1001]",
        ["Microsoft-Windows-SMBServer/Audit"] = "System[EventID=3000]",
        // 31012 and 31013 answer of a file server changed on its way, 31017 and 31022 file server let everybody in
        ["Microsoft-Windows-SmbClient/Security"] = "System[(EventID=31012 or EventID=31013 or EventID=31017 or EventID=31022)]",
        // Sign-ins sent out. 8002 and 8003 are as many as the sign-ins that arrive.
        ["Microsoft-Windows-NTLM/Operational"] = "System[(EventID=4001 or EventID=4020 or EventID=4021 or EventID=8001)]",
        // 1 disk image opened; the others are written for every read of the virtual disks
        ["Microsoft-Windows-VHDMP-Operational"] = "System[EventID=1]",
        // 201 and 301 refused, 302 connected to a computer behind the gateway
        ["Microsoft-Windows-TerminalServices-Gateway/Operational"] = "System[(EventID=201 or EventID=301 or EventID=302)]",
        ["Microsoft-IIS-Configuration/Operational"] = "System[EventID=29]",
    };

    private readonly IReadOnlyList<string> _channels;
    private readonly string? _cursorDirectory;
    private readonly Dictionary<string, long> _lastRecordIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _pendingRecordIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    private readonly Dictionary<string, int> _channelErrors = new(StringComparer.OrdinalIgnoreCase);   // channel -> Windows error of its last poll
    private int _nextChannelIndex;
    private long _unreadableEvents;

    public WindowsEventLogReader(IEnumerable<string> channels, string? cursorDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(channels);
        _channels = channels
            .Where(c => !string.IsNullOrWhiteSpace(c))
            .Select(c => c.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        _cursorDirectory = string.IsNullOrWhiteSpace(cursorDirectory) ? null : Path.GetFullPath(cursorDirectory.Trim());

        foreach (string ch in _channels)
        {
            long? persisted = LoadCursor(ch);
            if (persisted.HasValue)
            {
                _lastRecordIds[ch] = persisted.Value;
            }
        }
    }

    public IReadOnlyList<string> ConfiguredChannels => _channels;

    /// <summary>
    /// Running while at least one channel can be read: some, such as Sysmon, are missing on many computers. A channel
    /// that was read before (it has a cursor) and now is not means the reader has stopped, also when others still work.
    /// </summary>
    public AgentCollectorStatus GetStatus()
    {
        const string name = "Windows Event Log";
        lock (_lock)
        {
            string[] failed = _channels.Where(_channelErrors.ContainsKey).ToArray();
            if (failed.Length < _channels.Count)
            {
                // A log of a product that this computer does not have is nothing to report.
                failed = failed.Where(c => _channelErrors[c] != ErrorChannelNotFound || _lastRecordIds.ContainsKey(c)).ToArray();
            }

            if (_channels.Count == 0)
            {
                return AgentCollectorStatus.Off(name, "No channels configured.");
            }

            if (failed.Length == 0)
            {
                return AgentCollectorStatus.Running(name, _unreadableEvents);
            }

            string reason = "Cannot be read: " + string.Join(", ", failed.Select(c => $"{c} (Windows error {_channelErrors[c]})")) + ".";
            return failed.Any(_lastRecordIds.ContainsKey) ? AgentCollectorStatus.Stopped(name, reason, _unreadableEvents)
                : failed.Length == _channels.Count ? AgentCollectorStatus.Unavailable(name, reason, _unreadableEvents)
                : AgentCollectorStatus.Running(name, _unreadableEvents, reason);
        }
    }

    public long? GetCommittedRecordId(string channel)
    {
        lock (_lock)
        {
            return _lastRecordIds.TryGetValue(channel, out long id) ? id : null;
        }
    }

    /// <summary>
    /// Computes a fixed-length collision-resistant digest for a channel name so checkpoint filenames
    /// and deterministic <c>EventId</c> values stay bounded and never collide on punctuation.
    /// </summary>
    public static string ChannelKey(string channel)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes((channel ?? string.Empty).Trim().ToLowerInvariant()));
        return Convert.ToHexString(hash)[..16];
    }

    /// <summary>
    /// Seeds initial cursors at the latest record ID for channels without a persisted cursor,
    /// so daemon startup tails new events instead of flooding historical logs.
    /// </summary>
    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    public void SeedAtEnd()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        lock (_lock)
        {
            foreach (string channel in _channels)
            {
                if (_lastRecordIds.ContainsKey(channel))
                {
                    continue;
                }

                long? latest = TryReadLatestRecordId(channel);
                if (latest.HasValue)
                {
                    _lastRecordIds[channel] = latest.Value;
                    SaveCursor(channel, latest.Value);
                }
            }
        }
    }

    /// <summary>
    /// Polls new Windows Event Log / Sysmon records fairly across all configured channels.
    /// Call <see cref="CommitCheckpoints"/> after the SIEM accepts the batch.
    /// </summary>
    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    public IReadOnlyList<AgentEventDto> PollNewEvents(int maxEvents = 200)
    {
        if (!OperatingSystem.IsWindows() || maxEvents <= 0 || _channels.Count == 0)
        {
            return Array.Empty<AgentEventDto>();
        }

        var results = new List<AgentEventDto>();
        lock (_lock)
        {
            int count = _channels.Count;
            int start = _nextChannelIndex % count;
            for (int offset = 0; offset < count && results.Count < maxEvents; offset++)
            {
                int idx = (start + offset) % count;
                int channelsLeft = count - offset;
                int budget = Math.Max(1, (maxEvents - results.Count) / channelsLeft);
                PollChannel(_channels[idx], results.Count + budget, results);
            }

            _nextChannelIndex = (start + 1) % count;
        }

        return results;
    }

    /// <summary>
    /// Persists pending channel checkpoints after the SIEM server confirms batch ingestion.
    /// </summary>
    public void CommitCheckpoints()
    {
        lock (_lock)
        {
            foreach ((string channel, long recId) in _pendingRecordIds)
            {
                _lastRecordIds[channel] = recId;
                SaveCursor(channel, recId);
            }

            _pendingRecordIds.Clear();
        }
    }

    /// <summary>
    /// Discards unacknowledged checkpoints after a failed SIEM send so the next poll retries them.
    /// </summary>
    public void ResetPendingCheckpoints()
    {
        lock (_lock)
        {
            _pendingRecordIds.Clear();
        }
    }

    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    private void PollChannel(string channel, int maxTotalResults, List<AgentEventDto> results)
    {
        long afterRecordId = _pendingRecordIds.TryGetValue(channel, out long pendingId)
            ? pendingId
            : (_lastRecordIds.TryGetValue(channel, out long savedId) ? savedId : 0);

        // Handle cleared/recreated channel where EventRecordID resets below stored checkpoint.
        if (afterRecordId > 0)
        {
            long? latest = TryReadLatestRecordId(channel);
            if (latest.HasValue && latest.Value < afterRecordId)
            {
                afterRecordId = 0;
            }
        }

        IntPtr hQuery = EvtQuery(IntPtr.Zero, channel, BuildQuery(channel, afterRecordId), EvtQueryChannelPath);
        if (hQuery == IntPtr.Zero)
        {
            _channelErrors[channel] = Marshal.GetLastWin32Error();
            return;
        }

        _channelErrors.Remove(channel);

        try
        {
            var handles = new IntPtr[64];
            int remaining;
            while ((remaining = maxTotalResults - results.Count) > 0 &&
                   EvtNext(hQuery, Math.Clamp(remaining, 1, 64), handles, 500, 0, out int returned) &&
                   returned > 0)
            {
                for (int i = 0; i < returned; i++)
                {
                    IntPtr hEvent = handles[i];
                    try
                    {
                        string? xml = RenderEventXml(hEvent);
                        if (xml is null)
                        {
                            _unreadableEvents++;
                            continue;
                        }

                        (AgentEventDto? dto, long? recId) = ParseEventXml(xml, channel);
                        if (recId.HasValue && (!_pendingRecordIds.TryGetValue(channel, out long cur) || recId.Value > cur))
                        {
                            _pendingRecordIds[channel] = recId.Value;
                        }

                        if (dto is not null)
                        {
                            results.Add(dto);
                        }
                        else
                        {
                            _unreadableEvents++;
                        }
                    }
                    finally
                    {
                        EvtClose(hEvent);
                    }
                }
            }
        }
        finally
        {
            EvtClose(hQuery);
        }
    }

    /// <summary>The XPath query for the events of a log after a record, without those that no rule needs.</summary>
    public static string BuildQuery(string channel, long afterRecordId)
    {
        string? after = afterRecordId > 0 ? $"System[EventRecordID>{afterRecordId}]" : null;
        return ChannelFilters.TryGetValue(channel, out string? filter)
            ? after is null ? $"*[{filter}]" : $"*[({filter}) and {after}]"
            : after is null ? "*" : $"*[{after}]";
    }

    public static (AgentEventDto? Event, long? RecordId) ParseEventXml(string xml, string fallbackChannel)
    {
        if (string.IsNullOrWhiteSpace(xml))
        {
            return (null, null);
        }

        try
        {
            var doc = XDocument.Parse(xml, LoadOptions.None);
            var root = doc.Root;
            if (root is null)
            {
                return (null, null);
            }

            XNamespace ns = root.Name.Namespace;
            var sys = root.Element(ns + "System");
            if (sys is null)
            {
                return (null, null);
            }

            // Before anything is copied or cut: a password on a command line must not leave the computer.
            foreach (var d in root.Descendants(ns + "Data").Where(d => d.Attribute("Name")?.Value is "CommandLine" or "ParentCommandLine" && d.Value.Length > 0))
            {
                // The event is cut to less than this later; masking a longer text only costs time.
                d.Value = CommandLineMasker.MaskText(d.Value.Length > 8192 ? d.Value[..8192] : d.Value, windows: true);
            }

            string channel = sys.Element(ns + "Channel")?.Value ?? fallbackChannel;
            string provider = sys.Element(ns + "Provider")?.Attribute("Name")?.Value ?? channel;
            string eventIdText = sys.Element(ns + "EventID")?.Value ?? "0";
            string levelText = sys.Element(ns + "Level")?.Value ?? "4";
            string computer = sys.Element(ns + "Computer")?.Value ?? Environment.MachineName;

            long? recordId = long.TryParse(sys.Element(ns + "EventRecordID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long rid)
                ? rid
                : null;

            DateTimeOffset timestampUtc = DateTimeOffset.UtcNow;
            string? sysTime = sys.Element(ns + "TimeCreated")?.Attribute("SystemTime")?.Value;
            if (!string.IsNullOrWhiteSpace(sysTime) &&
                DateTimeOffset.TryParse(sysTime, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedTime))
            {
                timestampUtc = parsedTime;
            }

            var dataFields = new List<string>();
            var eventData = root.Element(ns + "EventData");
            if (eventData is not null)
            {
                foreach (var d in eventData.Elements(ns + "Data"))
                {
                    string name = d.Attribute("Name")?.Value ?? "Data";
                    string val = d.Value;
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        dataFields.Add($"{name}={val}");
                    }
                }
            }

            bool isSysmon = channel.Contains("Sysmon", StringComparison.OrdinalIgnoreCase)
                || provider.Contains("Sysmon", StringComparison.OrdinalIgnoreCase);

            string eventName = isSysmon
                ? $"SysmonEvent_{eventIdText}_{MapSysmonEventSuffix(eventIdText)}"
                : $"WindowsEvent_{SanitizeChannelToken(channel)}_{eventIdText}";

            string message = dataFields.Count > 0
                ? $"[{channel}] EventID={eventIdText} Provider={provider} Host={computer} | {string.Join("; ", dataFields)}"
                : $"[{channel}] EventID={eventIdText} Provider={provider} Host={computer}";

            string deterministicId = recordId.HasValue
                ? $"win_{ChannelKey(channel)}_{recordId.Value}_{timestampUtc.ToUnixTimeMilliseconds()}"
                : Guid.NewGuid().ToString("N");

            // The event goes to the server as a log line, so its decoder gives rules the same fields as an event
            // forwarded over syslog. The flat text below stays for an event that is still too long.
            foreach (var value in root.Descendants().Where(e => !e.HasElements && e.Value.Length > MaxValueLength))
            {
                // Not between the two halves of a character: XML refuses a half, and the event would be lost.
                value.Value = value.Value[..(char.IsHighSurrogate(value.Value[MaxValueLength - 1]) ? MaxValueLength - 1 : MaxValueLength)];
            }

            string line = root.ToString(SaveOptions.DisableFormatting);
            if (line.Length <= MaxXmlLength)
            {
                (eventName, message) = (LogLineEvent, line);
            }

            var dto = new AgentEventDto
            {
                EventId = deterministicId,
                EventName = eventName,
                Severity = MapWindowsLevelToSeverity(levelText, eventIdText, isSysmon),
                Message = message.Length > 4096 && eventName != LogLineEvent ? message[..4096] : message,
                SourcePath = $"winevt://{channel}",
                Category = isSysmon || string.Equals(channel, "Security", StringComparison.OrdinalIgnoreCase)
                    ? "SecurityAlert"
                    : "AuditTrail",
                TimestampUtc = timestampUtc,
            };

            return (dto, recordId);
        }
        catch
        {
            return (null, null);
        }
    }

    private static string MapWindowsLevelToSeverity(string level, string eventId, bool isSysmon)
    {
        if (isSysmon && eventId is "1" or "3" or "7" or "8" or "10" or "11")
        {
            return "Warning";
        }

        return level switch
        {
            "1" => "Critical",
            "2" => "Error",
            "3" => "Warning",
            _ => "Information",
        };
    }

    private static string MapSysmonEventSuffix(string eventId) => eventId switch
    {
        "1" => "ProcessCreate",
        "3" => "NetworkConnect",
        "7" => "ImageLoaded",
        "8" => "CreateRemoteThread",
        "10" => "ProcessAccess",
        "11" => "FileCreate",
        "12" or "13" or "14" => "RegistryEvent",
        "22" => "DnsQuery",
        _ => "Event",
    };

    private static string SanitizeChannelToken(string channel)
    {
        var sb = new StringBuilder(channel.Length);
        foreach (char c in channel)
        {
            sb.Append(char.IsLetterOrDigit(c) ? c : '_');
        }
        return sb.ToString();
    }

    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    private static long? TryReadLatestRecordId(string channel)
    {
        IntPtr hQuery = EvtQuery(IntPtr.Zero, channel, "*", EvtQueryChannelPath | EvtQueryReverseDirection);
        if (hQuery == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var handles = new IntPtr[1];
            if (EvtNext(hQuery, 1, handles, 500, 0, out int returned) && returned == 1)
            {
                try
                {
                    string? xml = RenderEventXml(handles[0]);
                    if (xml is not null)
                    {
                        (_, long? recId) = ParseEventXml(xml, channel);
                        return recId;
                    }
                }
                finally
                {
                    EvtClose(handles[0]);
                }
            }
        }
        finally
        {
            EvtClose(hQuery);
        }

        return null;
    }

    [ExcludeFromCodeCoverage(Justification = "Windows wevtapi.dll P/Invoke cannot execute on Linux CI runners.")]
    private static string? RenderEventXml(IntPtr hEvent)
    {
        EvtRender(IntPtr.Zero, hEvent, EvtRenderEventXml, 0, IntPtr.Zero, out int bufferUsed, out _);
        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || bufferUsed <= 0)
        {
            return null;
        }

        IntPtr buffer = Marshal.AllocHGlobal(bufferUsed);
        try
        {
            if (!EvtRender(IntPtr.Zero, hEvent, EvtRenderEventXml, bufferUsed, buffer, out _, out _))
            {
                return null;
            }
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private long? LoadCursor(string channel)
    {
        if (_cursorDirectory is null)
        {
            return null;
        }

        try
        {
            string file = Path.Combine(_cursorDirectory, $"winevt_{ChannelKey(channel)}.cursor");
            if (!File.Exists(file))
            {
                return null;
            }

            string raw = File.ReadAllText(file).Trim();
            return long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long val) ? val : null;
        }
        catch
        {
            return null;
        }
    }

    private void SaveCursor(string channel, long recordId)
    {
        if (_cursorDirectory is null)
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(_cursorDirectory);
            string file = Path.Combine(_cursorDirectory, $"winevt_{ChannelKey(channel)}.cursor");
            string tmp = $"{file}.tmp";
            File.WriteAllText(tmp, recordId.ToString(CultureInfo.InvariantCulture));
            File.Move(tmp, file, overwrite: true);
        }
        catch
        {
            // Non-fatal cursor persistence failure
        }
    }

    [LibraryImport("wevtapi.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial IntPtr EvtQuery(IntPtr session, string path, string query, uint flags);

    [LibraryImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtNext(IntPtr resultSet, int eventArraySize, [Out] IntPtr[] eventArray, int timeout, uint flags, out int returned);

    [LibraryImport("wevtapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtRender(IntPtr context, IntPtr fragment, int flags, int bufferSize, IntPtr buffer, out int bufferUsed, out int propertyCount);

    [LibraryImport("wevtapi.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtClose(IntPtr handle);
}
