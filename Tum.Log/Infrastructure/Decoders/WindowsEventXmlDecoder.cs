// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Xml;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Native-AOT-compatible, XXE-hardened decoder for Windows Security Event XML (<c>&lt;Event&gt;</c>)
    /// supporting EventIDs 4624, 4625, 4672, 4688, 4720, 1102, and generic Windows Event schemas. Sysmon for Linux writes the
    /// same XML about a Linux computer.
    /// </summary>
    public sealed class WindowsEventXmlDecoder : ILogDecoder
    {
        /// <summary>
        /// Maximum raw log character length permitted before failing closed.
        /// </summary>
        public const int MaxRawLogLength = 32 * 1024;

        private static readonly string[] Formats = ["Windows-EventXml", "Linux-Sysmon"];

        private const int MaxXmlNestingDepth = 16;

        /// <summary>Fields the message summary already names.</summary>
        private static readonly HashSet<string> SummaryFields = new(StringComparer.OrdinalIgnoreCase)
        {
            "IpAddress", "LogonType", "NewProcessName", "CommandLine", "FailureReason", "Status", "PrivilegeList"
        };

        /// <summary>Names that the System part of an event owns.</summary>
        private static readonly HashSet<string> SystemFields = new(StringComparer.OrdinalIgnoreCase)
        {
            "EventID", "event_id", "provider", "Provider_Name", "channel", "computer", "event_record_id", "windows_level"
        };

        private static readonly XmlReaderSettings SecureXmlSettings = new()
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            ConformanceLevel = ConformanceLevel.Document,
            MaxCharactersFromEntities = 1024,
            MaxCharactersInDocument = 65536,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
            CheckCharacters = true
        };

        /// <inheritdoc />
        public string Name => nameof(WindowsEventXmlDecoder);

        /// <inheritdoc />
        public int Priority => 10;

        /// <inheritdoc />
        public string Description => "XXE-hardened Windows Event Log XML decoder (Security EventIDs 4624, 4625, 4672, 4688, 4720, 1102).";

        /// <inheritdoc />
        public IReadOnlyList<string> SupportedFormats => Formats;

        /// <inheritdoc />
        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> trimmed = rawLog.AsSpan().Trim();
            if (trimmed.IsEmpty || trimmed[0] != '<')
            {
                return false;
            }

            if (trimmed.IndexOf("<!DOCTYPE", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmed.IndexOf("<!ENTITY", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return false;
            }

            return trimmed.IndexOf("<Event", StringComparison.OrdinalIgnoreCase) >= 0 &&
                   trimmed.IndexOf("</Event>", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <inheritdoc />
        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();

            try
            {
                using var stringReader = new StringReader(trimmed);
                using var reader = XmlReader.Create(stringReader, SecureXmlSettings);

                bool foundEventRoot = false;
                bool inSystem = false;
                bool inEventData = false;
                bool inUserData = false;
                string userDataName = string.Empty;   // the element of <UserData> that the next text belongs to

                int? eventId = null;
                int? level = null;
                string? providerName = null;
                string? computer = null;
                string? channel = null;
                string? eventRecordId = null;
                DateTimeOffset? timeCreatedUtc = null;

                var extracted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var otherData = new StringBuilder();

                bool advance = true;
                while ((!advance && !reader.EOF) || reader.Read())
                {
                    advance = true;

                    if (reader.Depth > MaxXmlNestingDepth)
                    {
                        return false;
                    }

                    if (reader.NodeType == XmlNodeType.Element)
                    {
                        string localName = reader.LocalName;

                        if (!foundEventRoot)
                        {
                            if (!string.Equals(localName, "Event", StringComparison.OrdinalIgnoreCase))
                            {
                                return false;
                            }

                            foundEventRoot = true;
                            continue;
                        }

                        if (string.Equals(localName, "System", StringComparison.OrdinalIgnoreCase))
                        {
                            inSystem = !reader.IsEmptyElement;
                            continue;
                        }

                        if (string.Equals(localName, "EventData", StringComparison.OrdinalIgnoreCase))
                        {
                            inEventData = !reader.IsEmptyElement;
                            continue;
                        }

                        if (string.Equals(localName, "UserData", StringComparison.OrdinalIgnoreCase))
                        {
                            inUserData = !reader.IsEmptyElement;
                            continue;
                        }

                        if (inSystem)
                        {
                            if (string.Equals(localName, "Provider", StringComparison.OrdinalIgnoreCase))
                            {
                                string? nameAttr = reader.GetAttribute("Name");
                                if (!string.IsNullOrWhiteSpace(nameAttr))
                                {
                                    providerName = nameAttr.Trim();
                                    extracted["provider"] = providerName;
                                    extracted["Provider_Name"] = providerName;
                                }
                            }
                            else if (string.Equals(localName, "TimeCreated", StringComparison.OrdinalIgnoreCase))
                            {
                                string? sysTime = reader.GetAttribute("SystemTime");
                                if (!string.IsNullOrWhiteSpace(sysTime) &&
                                    DateTimeOffset.TryParse(
                                        sysTime.Trim(),
                                        CultureInfo.InvariantCulture,
                                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                                        out var parsedTime))
                                {
                                    timeCreatedUtc = parsedTime;
                                }
                            }
                            else if (string.Equals(localName, "EventID", StringComparison.OrdinalIgnoreCase))
                            {
                                string text = reader.ReadElementContentAsString().Trim();
                                advance = false;
                                if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int id))
                                {
                                    eventId = id;
                                    extracted["event_id"] = text;
                                    extracted["EventID"] = text;
                                }
                            }
                            else if (string.Equals(localName, "Level", StringComparison.OrdinalIgnoreCase))
                            {
                                string text = reader.ReadElementContentAsString().Trim();
                                advance = false;
                                if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int lvl))
                                {
                                    level = lvl;
                                    extracted["windows_level"] = text;
                                }
                            }
                            else if (string.Equals(localName, "Computer", StringComparison.OrdinalIgnoreCase))
                            {
                                string text = reader.ReadElementContentAsString().Trim();
                                advance = false;
                                if (!string.IsNullOrEmpty(text))
                                {
                                    computer = text;
                                    extracted["computer"] = text;
                                }
                            }
                            else if (string.Equals(localName, "Channel", StringComparison.OrdinalIgnoreCase))
                            {
                                string text = reader.ReadElementContentAsString().Trim();
                                advance = false;
                                if (!string.IsNullOrEmpty(text))
                                {
                                    channel = text;
                                    extracted["channel"] = text;
                                }
                            }
                            else if (string.Equals(localName, "EventRecordID", StringComparison.OrdinalIgnoreCase))
                            {
                                string text = reader.ReadElementContentAsString().Trim();
                                advance = false;
                                if (!string.IsNullOrEmpty(text))
                                {
                                    eventRecordId = text;
                                    extracted["event_record_id"] = text;
                                }
                            }
                        }
                        else if (inEventData && string.Equals(localName, "Data", StringComparison.OrdinalIgnoreCase))
                        {
                            string? dataName = reader.GetAttribute("Name");
                            string value;
                            if (reader.IsEmptyElement)
                            {
                                value = string.Empty;
                            }
                            else
                            {
                                value = reader.ReadElementContentAsString().Trim();
                                advance = false;
                            }

                            if (!string.IsNullOrWhiteSpace(dataName) && !string.IsNullOrEmpty(value))
                            {
                                // Defender writes names with spaces ("Threat Name"), which no attribute or rule field can have.
                                // Event 4618 carries an EventId and a ComputerName of other events, which must not replace its own.
                                string key = dataName.Replace(" ", string.Empty, StringComparison.Ordinal);
                                extracted[SystemFields.Contains(key) ? "Data" + key : key] = value;
                            }

                            // The rest of the event, so text rules and searches see what the summary leaves out.
                            // Classic sources write values without a name.
                            string label = string.IsNullOrWhiteSpace(dataName) ? "Data" : dataName.Trim();
                            if (!string.IsNullOrEmpty(value) && value != "-" && !SummaryFields.Contains(label))
                            {
                                otherData.Append(' ').Append(label).Append('=').Append(value);
                            }
                        }
                        else if (inUserData)
                        {
                            userDataName = reader.IsEmptyElement ? string.Empty : localName;
                        }
                    }
                    else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA && userDataName.Length > 0)
                    {
                        // <UserData> names its values by element: <LogFileCleared><SubjectUserName>alice</SubjectUserName>…
                        string value = reader.Value.Trim();
                        if (value.Length > 0)
                        {
                            // The System part comes first and wins: a cleared log names itself in a second <Channel>.
                            if (!extracted.TryAdd(userDataName, value) && string.Equals(userDataName, "Channel", StringComparison.OrdinalIgnoreCase))
                            {
                                extracted["ClearedChannel"] = value;
                            }

                            if (value != "-" && !SummaryFields.Contains(userDataName))
                            {
                                otherData.Append(' ').Append(userDataName).Append('=').Append(value);
                            }
                        }

                        userDataName = string.Empty;
                    }
                    else if (reader.NodeType == XmlNodeType.EndElement)
                    {
                        string localName = reader.LocalName;
                        if (string.Equals(localName, "System", StringComparison.OrdinalIgnoreCase))
                        {
                            inSystem = false;
                        }
                        else if (string.Equals(localName, "EventData", StringComparison.OrdinalIgnoreCase))
                        {
                            inEventData = false;
                        }
                        else if (string.Equals(localName, "UserData", StringComparison.OrdinalIgnoreCase))
                        {
                            inUserData = false;
                            userDataName = string.Empty;
                        }
                    }
                }

                if (!foundEventRoot || !eventId.HasValue)
                {
                    return false;
                }

                result = BuildResult(
                    trimmed,
                    eventId.Value,
                    level,
                    providerName,
                    computer,
                    channel,
                    eventRecordId,
                    timeCreatedUtc,
                    extracted,
                    otherData.ToString());

                return true;
            }
            catch (XmlException)
            {
                // Fail closed on malformed XML, prohibited DTDs, XXE, or entity expansion limits.
                return false;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }

        private DecodedLogResult BuildResult(
            string rawXml,
            int eventId,
            int? windowsLevel,
            string? providerName,
            string? computer,
            string? channel,
            string? eventRecordId,
            DateTimeOffset? timeCreatedUtc,
            Dictionary<string, string> extracted,
            string otherData)
        {
            string? targetUser = GetNonDashValue(extracted, "TargetUserName");
            string? subjectUser = GetNonDashValue(extracted, "SubjectUserName");
            string? ipAddress = GetNonDashValue(extracted, "IpAddress")
                                ?? GetNonDashValue(extracted, "WorkstationName");
            string? ipPortText = GetNonDashValue(extracted, "IpPort");
            int? sourcePort = int.TryParse(ipPortText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int port) && port > 0 && port <= 65535
                ? port
                : null;

            bool isLinux = string.Equals(providerName, "Linux-Sysmon", StringComparison.OrdinalIgnoreCase) ||
                           (channel != null && channel.StartsWith("Linux-Sysmon", StringComparison.OrdinalIgnoreCase));
            if (isLinux)
            {
                // "-" stands for what Sysmon does not know, such as a parent that has ended.
                foreach (string unknown in extracted.Where(f => f.Value == "-").Select(f => f.Key).ToArray())
                {
                    extracted.Remove(unknown);
                }
            }

            string eventName;
            string standardAction;
            LogCategory category;
            string severity;
            string action;
            string? userId;

            switch (eventId)
            {
                case var _ when isLinux:
                    eventName = eventId switch
                    {
                        1 => "PROCESS.CREATE",
                        3 => "NET.CONNECT",
                        5 => "PROCESS.END",
                        11 => "FILE.CREATE",
                        23 or 26 => "FILE.DELETE",
                        _ => $"SYSMON.EVENT_{eventId}"
                    };
                    standardAction = eventName;
                    category = LogCategory.AuditTrail;
                    severity = MapWindowsLevel(windowsLevel);
                    action = $"EVENT_{eventId}";
                    userId = GetNonDashValue(extracted, "User");
                    break;

                case 4624:
                    eventName = StandardEventAction.AuthLogin;
                    standardAction = StandardEventAction.AuthLogin;
                    category = LogCategory.AuditTrail;
                    severity = "Information";
                    action = "LOGON_SUCCESS";
                    userId = targetUser ?? subjectUser;
                    break;

                case 4625:
                    eventName = StandardEventAction.AuthFailed;
                    standardAction = StandardEventAction.AuthFailed;
                    category = LogCategory.SecurityThreat;
                    severity = "Warning";
                    action = "LOGON_FAILURE";
                    userId = targetUser ?? subjectUser;
                    break;

                case 4672:
                    eventName = StandardEventAction.SecPrivilegeEscalate;
                    standardAction = StandardEventAction.SecPrivilegeEscalate;
                    category = LogCategory.SecurityThreat;
                    severity = "Warning";
                    action = "SPECIAL_PRIVILEGES_ASSIGNED";
                    userId = subjectUser ?? targetUser;
                    break;

                case 4688:
                    eventName = "PROCESS.CREATE";
                    standardAction = "PROCESS.CREATE";
                    category = LogCategory.AuditTrail;
                    severity = "Information";
                    action = "PROCESS_CREATE";
                    userId = subjectUser ?? targetUser;

                    // Process lineage under the Sigma names. In 4688 "ProcessId" is the creator (parent), so it is
                    // kept as CreatorProcessId/ParentProcessId and ProcessId becomes the new process.
                    if (extracted.TryGetValue("ProcessId", out var creatorId))
                    {
                        extracted["CreatorProcessId"] = creatorId;
                        extracted[TumLogAttributes.ParentProcessId] = creatorId;
                        extracted.Remove("ProcessId");
                    }

                    if (extracted.TryGetValue("NewProcessId", out var newProcessId))
                    {
                        extracted[TumLogAttributes.ProcessId] = newProcessId;
                    }

                    if (extracted.TryGetValue("NewProcessName", out var image))
                    {
                        extracted[TumLogAttributes.Image] = image;
                    }

                    if (extracted.TryGetValue("ParentProcessName", out var parentImage))
                    {
                        extracted[TumLogAttributes.ParentImage] = parentImage;
                    }

                    break;

                case 4720:
                    eventName = "IDENTITY.USER_CREATED";
                    standardAction = "IDENTITY.USER_CREATED";
                    category = LogCategory.AuditTrail;
                    severity = "Warning";
                    action = "USER_CREATED";
                    userId = targetUser ?? subjectUser;
                    break;

                case 1102:
                    eventName = "SEC.AUDIT_LOG_CLEARED";
                    standardAction = "SEC.AUDIT_LOG_CLEARED";
                    category = LogCategory.SecurityThreat;
                    severity = "Critical";
                    action = "AUDIT_LOG_CLEARED";
                    userId = subjectUser ?? targetUser;
                    break;

                default:
                    eventName = $"WINDOWS.EVENT_{eventId}";
                    standardAction = eventName;
                    category = LogCategory.AuditTrail;
                    severity = MapWindowsLevel(windowsLevel);
                    action = $"EVENT_{eventId}";
                    userId = targetUser ?? subjectUser ?? OtherUser(providerName, eventId, extracted);
                    break;
            }

            // Build normalized message carrying decoded values for downstream Sigma & PII inspection
            var msg = new StringBuilder(256);
            msg.Append(isLinux ? "LinuxSysmon EventID=" : "WindowsEvent EventID=").Append(eventId);
            msg.Append(" Action=").Append(action);
            if (!string.IsNullOrEmpty(computer))
            {
                msg.Append(" Computer=").Append(computer);
            }
            if (!string.IsNullOrEmpty(channel))
            {
                msg.Append(" Channel=").Append(channel);
            }
            if (!string.IsNullOrEmpty(userId))
            {
                msg.Append(" User=").Append(userId);
            }
            if (!string.IsNullOrEmpty(ipAddress))
            {
                msg.Append(" IpAddress=").Append(ipAddress);
            }
            if (extracted.TryGetValue("LogonType", out var logonType))
            {
                msg.Append(" LogonType=").Append(logonType);
            }
            if (extracted.TryGetValue("NewProcessName", out var newProcess))
            {
                msg.Append(" Process=").Append(newProcess);
            }
            if (extracted.TryGetValue("CommandLine", out var cmdLine))
            {
                msg.Append(" CommandLine=").Append(cmdLine);
            }
            if (extracted.TryGetValue("FailureReason", out var failReason))
            {
                msg.Append(" FailureReason=").Append(failReason);
            }
            if (extracted.TryGetValue("Status", out var statusHex))
            {
                msg.Append(" Status=").Append(statusHex);
            }
            if (extracted.TryGetValue("PrivilegeList", out var privList))
            {
                msg.Append(" Privileges=").Append(privList);
            }
            if (!string.IsNullOrEmpty(eventRecordId))
            {
                msg.Append(" RecordID=").Append(eventRecordId);
            }
            msg.Append(otherData);

            string? clientIp = GetNonDashValue(extracted, "IpAddress") ?? RemoteDesktopAddress(providerName, extracted);

            return new DecodedLogResult
            {
                Success = true,
                DecoderName = Name,
                Format = isLinux ? "Linux-Sysmon" : "Windows-EventXml",
                LogSourceProduct = isLinux ? "linux" : "windows",
                LogSourceService = (channel != null && channel.Contains("Sysmon", StringComparison.OrdinalIgnoreCase))
                    || (providerName != null && providerName.Contains("Sysmon", StringComparison.OrdinalIgnoreCase))
                    ? "sysmon"
                    : (string.IsNullOrWhiteSpace(channel) ? "security" : channel.Trim().ToLowerInvariant()),
                LogSourceCategory = ResolveWindowsLogSourceCategory(channel, providerName, eventId),
                EventName = eventName,
                StandardAction = standardAction,
                Category = category,
                Severity = severity,
                TimestampUtc = timeCreatedUtc,
                Hostname = computer,
                ApplicationName = providerName ?? "WindowsEventLog",
                ClientIp = clientIp,
                SourcePort = sourcePort,
                UserId = userId,
                Action = action,
                Message = msg.ToString(),
                RawLog = rawXml,
                ExtractedFields = extracted,
                AppliedDecoders = [Name]
            };
        }

        /// <summary>The address of the other computer in the logs of remote desktop, each of which names it its own way,
        /// some with a port. Anything else there, such as "LOCAL", is not an address.</summary>
        private static string? RemoteDesktopAddress(string? provider, Dictionary<string, string> fields)
        {
            string? value = provider switch
            {
                "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS" => GetNonDashValue(fields, "IPString") ?? GetNonDashValue(fields, "ClientIP"),
                "Microsoft-Windows-TerminalServices-LocalSessionManager" => GetNonDashValue(fields, "Address"),
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager" => GetNonDashValue(fields, "Param3"),
                // 4778, 4779 and 4825
                "Microsoft-Windows-Security-Auditing" => GetNonDashValue(fields, "ClientAddress"),
                "Microsoft-Windows-SMBServer" => GetNonDashValue(fields, "ClientName")?.TrimStart('\\'),
                _ => null
            };
            if (IPEndPoint.TryParse(value ?? string.Empty, out IPEndPoint? address))
            {
                return address.Address.ToString();
            }

            return provider == "Microsoft-Windows-SMBServer" ? SocketAddress(GetNonDashValue(fields, "ClientAddress")) : null;
        }

        /// <summary>An address as Windows holds it in memory, in hexadecimal: family (2 IPv4, 23 IPv6), port, and for IPv6 four
        /// bytes of flow before the address.</summary>
        private static string? SocketAddress(string? hex)
        {
            (int start, int length) = hex?.Length >= 16 && hex.StartsWith("0200", StringComparison.Ordinal) ? (8, 8)
                : hex?.Length >= 48 && hex.StartsWith("1700", StringComparison.Ordinal) ? (16, 32)
                : (0, 0);
            return length > 0 && hex.AsSpan(start, length).IndexOfAnyExcept("0123456789ABCDEFabcdef") < 0
                ? new IPAddress(Convert.FromHexString(hex.AsSpan(start, length))).ToString()
                : null;
        }

        /// <summary>The account in the logs that do not call it "TargetUserName" or "SubjectUserName".</summary>
        private static string? OtherUser(string? provider, int eventId, Dictionary<string, string> fields) => provider switch
        {
            "Microsoft-Windows-TerminalServices-Gateway" => GetNonDashValue(fields, "Username"),
            "Microsoft-Windows-SMBServer" => GetNonDashValue(fields, "UserName"),
            "Microsoft-Windows-Security-Auditing" when eventId == 4825 => GetNonDashValue(fields, "AccountName"),
            _ => null
        };

        private static string? GetNonDashValue(Dictionary<string, string> dict, string key)
        {
            if (dict.TryGetValue(key, out var val) &&
                !string.IsNullOrWhiteSpace(val) &&
                !string.Equals(val, "-", StringComparison.Ordinal))
            {
                return val;
            }

            return null;
        }

        /// <summary>The Sigma category of a Sysmon event.</summary>
        public static string? SysmonCategory(int eventId) => eventId switch
        {
            1 => "process_creation",
            2 => "file_change",
            3 => "network_connection",
            5 => "process_termination",
            6 => "driver_load",
            7 => "image_load",
            8 => "create_remote_thread",
            9 => "raw_access_thread",
            10 => "process_access",
            11 => "file_event",
            12 or 13 or 14 => "registry_event",
            15 => "create_stream_hash",
            17 or 18 => "pipe_created",
            19 or 20 or 21 => "wmi_event",
            22 => "dns_query",
            23 or 26 => "file_delete",
            25 => "process_tampering",
            _ => null
        };

        private static string? ResolveWindowsLogSourceCategory(string? channel, string? providerName, int eventId)
        {
            bool isSysmon = (channel != null && channel.Contains("Sysmon", StringComparison.OrdinalIgnoreCase)) ||
                            (providerName != null && providerName.Contains("Sysmon", StringComparison.OrdinalIgnoreCase));
            if (isSysmon)
            {
                return SysmonCategory(eventId);
            }

            bool isSecurity = string.Equals(channel, "Security", StringComparison.OrdinalIgnoreCase) ||
                              (providerName != null && providerName.Contains("Security-Auditing", StringComparison.OrdinalIgnoreCase));
            if (isSecurity)
            {
                return eventId switch
                {
                    4688 => "process_creation",
                    4624 or 4625 => "authentication",
                    _ => null
                };
            }

            return null;
        }

        private static string MapWindowsLevel(int? level) => level switch
        {
            1 => "Critical",
            2 => "Error",
            3 => "Warning",
            5 => "Debug",
            _ => "Information"
        };
    }
}
