// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Xml;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Windows events as a Splunk forwarder writes them without <c>renderXml</c>: the local time, then "LogName=", "EventCode="
    /// and so on, and after "Message=" the English text of the Event Viewer (a refused sign-in may be German). The labels of that text become the field names of
    /// the event's XML, and <see cref="WindowsEventXmlDecoder"/> does the rest.
    /// </summary>
    public sealed class WindowsEventTextDecoder : ILogDecoder
    {
        private static readonly string[] Formats = ["Windows-EventText"];

        private static readonly WindowsEventXmlDecoder Xml = new();

        /// <summary>Labels whose field has another name than the label without its spaces. "4776 Error Code" counts for that event only.</summary>
        private static readonly Dictionary<string, string> FieldNames = new(StringComparer.OrdinalIgnoreCase)
        {
            ["Creator Process ID"] = "ProcessId",
            ["Creator Process Name"] = "ParentProcessName",
            ["Process Command Line"] = "CommandLine",
            ["Caller Process ID"] = "ProcessId",
            ["Caller Process Name"] = "ProcessName",
            ["4798 Process ID"] = "CallerProcessId",
            ["4798 Process Name"] = "CallerProcessName",
            ["4799 Process ID"] = "CallerProcessId",
            ["4799 Process Name"] = "CallerProcessName",
            ["Logon Process"] = "LogonProcessName",
            ["Authentication Package"] = "AuthenticationPackageName",
            ["Package Name (NTLM only)"] = "LmPackageName",
            ["Source Network Address"] = "IpAddress",
            ["Client Address"] = "IpAddress",
            ["Network Address"] = "IpAddress",
            ["Client Port"] = "IpPort",
            ["Port"] = "IpPort",
            ["Source Port"] = "IpPort",
            ["5140 Source Address"] = "IpAddress",
            ["5145 Source Address"] = "IpAddress",
            ["Destination Address"] = "DestAddress",
            ["Destination Port"] = "DestPort",
            ["Application Name"] = "Application",
            ["Additional Information"] = "TargetInfo",
            ["4776 Authentication Package"] = "PackageName",
            ["Logon Account"] = "TargetUserName",
            ["Source Workstation"] = "Workstation",
            ["4776 Error Code"] = "Status",
            ["Result Code"] = "Status",
            ["Failure Code"] = "Status",
            ["Pre-Authentication Type"] = "PreAuthType",
            ["Certificate Issuer Name"] = "CertIssuerName",
            ["Certificate Serial Number"] = "CertSerialNumber",
            ["Certificate Thumbprint"] = "CertThumbprint",
            ["Accesses"] = "AccessList",
            ["Privileges"] = "PrivilegeList",
            ["Enabled Privileges"] = "EnabledPrivilegeList",
            ["Disabled Privileges"] = "DisabledPrivilegeList",
            ["Old Account Name"] = "OldTargetUserName",
            ["New Account Name"] = "NewTargetUserName",
            ["Share Path"] = "ShareLocalPath",
            ["DN"] = "ObjectDN",
            ["GUID"] = "ObjectGUID",
            ["Class"] = "ObjectClass",
            ["LDAP Display Name"] = "AttributeLDAPDisplayName",
            ["Value"] = "AttributeValue",
            ["Type"] = "OperationType",
            ["Changes"] = "AuditPolicyChanges",
            ["Task New Content"] = "TaskContentNew",
            ["4616 Name"] = "ProcessName",
            ["Kernel Debugging"] = "KernelDebug",
            ["7045 Service File Name"] = "ImagePath",
            ["7045 Service Start Type"] = "StartType",
            ["7045 Service Account"] = "AccountName",
        };

        /// <summary>The labels of a refused sign-in (4625) on a German Windows, as people published it. Other languages and the
        /// other German events are not known: a label from memory that is wrong would silently lose its field.</summary>
        private static readonly Dictionary<string, string> GermanLabels = new(StringComparer.OrdinalIgnoreCase)
        {
            ["Antragsteller"] = "Subject",
            ["Konto, für das die Anmeldung fehlgeschlagen ist"] = "Account For Which Logon Failed",
            ["Sicherheits-ID"] = "Security ID",
            ["Kontoname"] = "Account Name",
            ["Kontodomäne"] = "Account Domain",
            ["Anmelde-ID"] = "Logon ID",
            ["Anmeldetyp"] = "Logon Type",
            ["Fehlerinformationen"] = "Failure Information",
            ["Fehlerursache"] = "Failure Reason",
            ["Unterstatus"] = "Sub Status",
            ["Prozessinformationen"] = "Process Information",
            ["Aufrufprozess-ID"] = "Caller Process ID",
            ["Aufrufprozessname"] = "Caller Process Name",
            ["Netzwerkinformationen"] = "Network Information",
            ["Arbeitsstationsname"] = "Workstation Name",
            ["Quellnetzwerkadresse"] = "Source Network Address",
            ["Quellport"] = "Source Port",
            ["Detaillierte Authentifizierungsinformationen"] = "Detailed Authentication Information",
            ["Anmeldeprozess"] = "Logon Process",
            ["Authentifizierungspaket"] = "Authentication Package",
            ["Übertragene Dienste"] = "Transited Services",
            ["Paketname (nur NTLM)"] = "Package Name (NTLM only)",
            ["Schlüssellänge"] = "Key Length",
        };

        /// <summary>What the Event Viewer writes for the numbers that the event itself holds.</summary>
        private static readonly Dictionary<string, string> Accounts = new(StringComparer.OrdinalIgnoreCase)
        {
            ["NULL SID"] = "S-1-0-0",
            [@"NT AUTHORITY\ANONYMOUS LOGON"] = "S-1-5-7",
            [@"NT AUTHORITY\SYSTEM"] = "S-1-5-18",
            [@"NT AUTHORITY\LOCAL SERVICE"] = "S-1-5-19",
            [@"NT AUTHORITY\NETWORK SERVICE"] = "S-1-5-20",
            [@"BUILTIN\Administrators"] = "S-1-5-32-544",
            [@"NT-AUTORITÄT\SYSTEM"] = "S-1-5-18",
            [@"NT-AUTORITÄT\LOKALER DIENST"] = "S-1-5-19",
            [@"NT-AUTORITÄT\NETZWERKDIENST"] = "S-1-5-20",
            [@"VORDEFINIERT\Administratoren"] = "S-1-5-32-544",
            [@"BUILTIN\Remote Desktop Users"] = "S-1-5-32-555",
            [@"BUILTIN\Remote Management Users"] = "S-1-5-32-580",
        };

        private static readonly Dictionary<string, (string Text, string Code)[]> Codes = new(StringComparer.Ordinal)
        {
            ["Direction"] = [("Inbound", "%%14592"), ("Outbound", "%%14593")],
            ["OperationType"] = [("Value Added", "%%14674"), ("Value Deleted", "%%14675")],
            ["ElevatedToken"] = [("Yes", "%%1842"), ("No", "%%1843")],
            ["TestSigning"] = [("Yes", "%%1842"), ("No", "%%1843")],
            ["KernelDebug"] = [("Yes", "%%1842"), ("No", "%%1843")],
            ["DisableIntegrityChecks"] = [("Yes", "%%1842"), ("No", "%%1843")],
            ["AuditPolicyChanges"] = [("Success removed", "%%8448"), ("Success added", "%%8449"), ("Failure removed", "%%8450"), ("Failure added", "%%8451")],
            ["AccessList"] = [("WriteData", "%%4417"), ("Read from process memory", "%%4484")],
            // The rights with which a domain controller, or somebody who acts like one, asks for the passwords of a domain.
            ["Properties"] =
            [
                ("Replicating Directory Changes", "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"),
                ("Replicating Directory Changes All", "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"),
                ("Replicating Directory Changes In Filtered Set", "{89e95b76-444d-4c62-991a-0facbeda640c}"),
            ],
        };

        /// <summary>Values that may hold empty lines and labels of their own, and the line after them.</summary>
        private static readonly (string Label, string End)[] LongValues =
        [
            ("Process Command Line", "\nToken Elevation Type indicates"),
            ("Task Content", "\nOther Information:"),
            ("Task New Content", "\nOther Information:"),
        ];

        /// <inheritdoc />
        public string Name => nameof(WindowsEventTextDecoder);

        /// <inheritdoc />
        public int Priority => 11;

        /// <inheritdoc />
        public string Description => "Windows events as the text of a Splunk forwarder (LogName=, EventCode=, Message=).";

        /// <inheritdoc />
        public IReadOnlyList<string> SupportedFormats => Formats;

        /// <inheritdoc />
        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > WindowsEventXmlDecoder.MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> start = rawLog.AsSpan().TrimStart();
            start = start[..Math.Min(start.Length, 600)];
            return !start.IsEmpty && (char.IsAsciiDigit(start[0]) || start.StartsWith("LogName=", StringComparison.Ordinal)) &&
                   start.Contains("LogName=", StringComparison.Ordinal) && start.Contains("\nEventCode=", StringComparison.Ordinal);
        }

        /// <inheritdoc />
        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string text = rawLog.Trim().Replace("\r\n", "\n", StringComparison.Ordinal);
            int at = text.IndexOf("\nMessage=", StringComparison.Ordinal);
            string message = at < 0 ? string.Empty : text[(at + 9)..];
            var header = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string line in (at < 0 ? text : text[..at]).Split('\n'))
            {
                int equals = line.IndexOf('=');
                if (equals > 0)
                {
                    header.TryAdd(line[..equals].Trim(), line[(equals + 1)..].Trim());
                }
            }

            if (!int.TryParse(header.GetValueOrDefault("EventCode"), NumberStyles.None, CultureInfo.InvariantCulture, out int id))
            {
                return false;
            }

            string log = header.GetValueOrDefault("LogName", string.Empty);
            string source = header.GetValueOrDefault("SourceName", string.Empty);
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (log == "Security")
            {
                source = source.Contains("security auditing", StringComparison.OrdinalIgnoreCase) ? "Microsoft-Windows-Security-Auditing" : source;
                ReadLabels(id, message, fields);
            }
            else if (id is 4103 or 4104 && log.Contains("PowerShell", StringComparison.OrdinalIgnoreCase))
            {
                ReadPowerShell(id, message, fields);
            }
            else
            {
                if (source == "Microsoft-Windows-Service Control Manager")
                {
                    source = "Service Control Manager";
                }

                ReadLabels(id, message, fields, valuesOnNextLine: true);
                ReadServiceSentence(id, source, message, fields);
                ReadTaskSentence(source, message, fields);
                fields[string.Empty] = message;
            }

            string level = header.GetValueOrDefault("Type") switch { "Critical" => "1", "Error" => "2", "Warning" => "3", "Verbose" => "5", _ => "4" };
            var xml = new StringBuilder(text.Length + 512).Append("<Event><System><Provider Name=\"").Append(Escape(source))
                .Append("\"/><EventID>").Append(id).Append("</EventID><Level>").Append(level).Append("</Level><EventRecordID>")
                .Append(Escape(header.GetValueOrDefault("RecordNumber", string.Empty))).Append("</EventRecordID><Channel>").Append(Escape(log))
                .Append("</Channel><Computer>").Append(Escape(header.GetValueOrDefault("ComputerName", string.Empty))).Append("</Computer></System><EventData>");
            foreach (var (name, value) in fields)
            {
                // Escaped characters take more room; a very long script keeps its start.
                int room = WindowsEventXmlDecoder.MaxRawLogLength - xml.Length - 200;
                string escaped = Escape(value);
                if (escaped.Length > room)
                {
                    escaped = Escape(value[..Math.Min(value.Length, Math.Max(0, room / 6))]);
                }

                xml.Append(name.Length == 0 ? "<Data>" : "<Data Name=\"" + Escape(name) + "\">").Append(escaped).Append("</Data>");
            }

            if (!Xml.TryDecode(xml.Append("</EventData></Event>").ToString(), out result) || result is null)
            {
                return false;
            }

            // The time at the top has no zone; the time of receipt is closer.
            result.DecoderName = Name;
            result.Format = Formats[0];
            result.AppliedDecoders = [Name];
            result.RawLog = rawLog.Trim();
            return true;
        }

        /// <summary>
        /// Reads "Label:  value" lines. A label alone at the start of a line opens a section ("Subject:", "New Logon:"), which
        /// says whose name and domain follow. The explanation at the end of a Security event is not read. In other logs than
        /// Security the value may stand below its label.
        /// </summary>
        private static void ReadLabels(int id, string message, Dictionary<string, string> fields, bool valuesOnNextLine = false)
        {
            foreach (var (label, end) in LongValues)
            {
                int start = message.IndexOf(label + ":", StringComparison.Ordinal);
                if (start < 0)
                {
                    continue;
                }

                int from = start + label.Length + 1;
                int to = message.IndexOf(end, from, StringComparison.Ordinal);
                to = to < 0 ? message.Length : to;
                fields[FieldNames.GetValueOrDefault(label, "TaskContent")] = message[from..to].Trim();
                message = message.Remove(start, to - start);
            }

            string section = string.Empty;
            string last = string.Empty;
            bool first = true;
            bool afterEmpty = false;
            foreach (string line in message.Split('\n'))
            {
                string content = line.Trim();
                if (first || content.Length == 0)
                {
                    first = false;
                    afterEmpty = true;
                    continue;
                }

                bool indented = char.IsWhiteSpace(line[0]);
                int colon = content.IndexOf(':');
                string? german = colon > 0 ? GermanLabels.GetValueOrDefault(content[..colon].Trim()) : null;
                if (colon < 0 || (german is null && (colon is < 2 or > 45 || !content.AsSpan(0, colon).ContainsOnlyLabelCharacters())) ||
                    (colon + 1 < content.Length && !char.IsWhiteSpace(content[colon + 1])))
                {
                    if (!indented && afterEmpty)
                    {
                        break;
                    }

                    if (last.Length > 0)
                    {
                        fields[last] += " " + content;   // one right or access on each line
                    }
                    else if (valuesOnNextLine && section.Length > 0)
                    {
                        fields.TryAdd(FieldName(id, string.Empty, section), content);
                    }

                    afterEmpty = false;
                    continue;
                }

                afterEmpty = false;
                string label = german ?? content[..colon].Trim();
                string value = content[(colon + 1)..].Trim();
                if (!indented && value.Length == 0)
                {
                    section = label;
                    last = string.Empty;
                    continue;
                }

                last = FieldName(id, section, label);
                fields[last] = last.EndsWith("Sid", StringComparison.Ordinal) ? Accounts.GetValueOrDefault(value, value) : value;
            }

            foreach (var (name, codes) in Codes)
            {
                if (fields.TryGetValue(name, out string? value))
                {
                    fields[name] = string.Concat(codes.Where(c => value.Contains(c.Text, StringComparison.OrdinalIgnoreCase)).Select(c => c.Code + " ")) is { Length: > 0 } found
                        ? (name is "AccessList" or "AuditPolicyChanges" or "Properties" ? found + value : found.Trim())
                        : value;
                }
            }
        }

        private static string FieldName(int id, string section, string label)
        {
            bool subject = section is "" or "Subject" or "Creator Subject";
            string who = subject ? "Subject" : section == "Member" ? "Member" : "Target";
            switch (label)
            {
                case "Security ID" or "User ID":
                    return subject || id is 4624 or 4625 or 4688 or 4703 ? who + "UserSid" : who + "Sid";
                case "Account Name" or "Group Name":
                    return who == "Member" ? "MemberName" : who + "UserName";
                case "Account Domain" or "Group Domain" or "Domain Name" or "Supplied Realm Name":
                    return who + "DomainName";
                case "Logon ID":
                    return who + "LogonId";
                case "Source Port" when id is 5154 or 5156 or 5157 or 5158:
                    return "SourcePort";
            }

            return FieldNames.GetValueOrDefault(id.ToString(CultureInfo.InvariantCulture) + " " + label) ?? FieldNames.GetValueOrDefault(label) ??
                   string.Concat(label.Where(char.IsAsciiLetterOrDigit));
        }

        private static void ReadPowerShell(int id, string message, Dictionary<string, string> fields)
        {
            if (id == 4103)
            {
                int context = message.IndexOf("\nContext:", StringComparison.Ordinal);
                fields["Payload"] = (context < 0 ? message : message[..context]).Trim();
                if (context >= 0)
                {
                    fields["ContextInfo"] = message[(context + 9)..].Trim();
                }

                return;
            }

            // "Creating Scriptblock text (1 of 2):", the script, "ScriptBlock ID: ...", "Path: ..."
            int start = message.IndexOf('\n');
            int end = message.LastIndexOf("\nScriptBlock ID:", StringComparison.Ordinal);
            if (end >= 0)
            {
                string tail = message[(end + 1)..];
                int path = tail.IndexOf("\nPath:", StringComparison.Ordinal);
                fields["ScriptBlockId"] = (path < 0 ? tail : tail[..path])["ScriptBlock ID:".Length..].Trim();
                if (path >= 0)
                {
                    fields["Path"] = tail[(path + 6)..].Trim();
                }
            }

            end = end < 0 ? message.Length : end;
            fields["ScriptBlockText"] = start < 0 || start >= end ? message.Trim() : message[start..end].Trim();
        }

        /// <summary>"The X service entered the stopped state." and "The start type of the X service was changed from A to B."</summary>
        private static void ReadServiceSentence(int id, string source, string message, Dictionary<string, string> fields)
        {
            if (source != "Service Control Manager")
            {
                return;
            }

            string[] parts = id switch
            {
                7036 => ["The ", " service entered the ", " state."],
                7040 => ["The start type of the ", " service was changed from ", " to ", "."],
                _ => []
            };
            int at = 0;
            for (int i = 0; i + 1 < parts.Length; i++)
            {
                int start = message.IndexOf(parts[i], at, StringComparison.Ordinal);
                int end = start < 0 ? -1 : message.IndexOf(parts[i + 1], start + parts[i].Length, StringComparison.Ordinal);
                if (end < 0)
                {
                    return;
                }

                fields["param" + (i + 1).ToString(CultureInfo.InvariantCulture)] = message[(start + parts[i].Length)..end];
                at = end;
            }
        }

        /// <summary>'User "A" deleted Task Scheduler task "\B"' and the other sentences of the Task Scheduler's log that name a task.</summary>
        private static void ReadTaskSentence(string source, string message, Dictionary<string, string> fields)
        {
            if (source != "Microsoft-Windows-TaskScheduler")
            {
                return;
            }

            Quoted("User \"", "UserName");
            Quoted("task \"", "TaskName");
            Quoted("action \"", "ActionName");

            void Quoted(string before, string name)
            {
                int start = message.IndexOf(before, StringComparison.Ordinal);
                int end = start < 0 ? -1 : message.IndexOf('"', start + before.Length);
                if (end > 0)
                {
                    fields[name] = message[(start + before.Length)..end];
                }
            }
        }

        private static string Escape(string value)
        {
            var text = new StringBuilder(value.Length + 16);
            foreach (char c in value)
            {
                _ = c switch
                {
                    '<' => text.Append("&lt;"),
                    '>' => text.Append("&gt;"),
                    '&' => text.Append("&amp;"),
                    '"' => text.Append("&quot;"),
                    _ => text.Append(XmlConvert.IsXmlChar(c) ? c : ' ')
                };
            }

            return text.ToString();
        }
    }

    file static class LabelCharacters
    {
        /// <summary>Letters, digits and the few signs that occur in the labels of the Event Viewer.</summary>
        public static bool ContainsOnlyLabelCharacters(this ReadOnlySpan<char> label)
        {
            foreach (char c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c is not (' ' or '(' or ')' or '-' or '_' or '/' or '.'))
                {
                    return false;
                }
            }

            return char.IsAsciiLetter(label[0]);
        }
    }
}
