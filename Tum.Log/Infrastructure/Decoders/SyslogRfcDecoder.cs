// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Native-AOT-compatible, ReDoS-protected Syslog decoder supporting RFC 5424 and RFC 3164 (BSD)
    /// wire envelopes, designed for cascading payload enrichment with specialized decoders.
    /// </summary>
    public sealed partial class SyslogRfcDecoder : ILogDecoder
    {
        /// <summary>
        /// Maximum raw log character length permitted before failing closed.
        /// </summary>
        public const int MaxRawLogLength = 32 * 1024;

        private static readonly string[] Formats = ["Syslog-RFC5424", "Syslog-RFC3164"];

        // RFC 5424: <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP STRUCTURED-DATA [SP MSG]
        // A structured-data element ends at the first "]" that is not inside a quoted PARAM-VALUE. Inside a quoted value
        // a backslash escapes the next character (RFC 5424 section 6.3.3: \", \\ and \]); outside quotes a backslash is a
        // literal character, so "[abc\]" is still a complete element. Any character (including a line feed) may follow a backslash
        // inside quotes; an escape that RFC 5424 does not define is kept verbatim. The branches start on disjoint characters, so matching is linear.
        // A date and a time with a space between them are not this format: the TP-Link Omada controller writes that, and its decoder pack reads the whole line.
        [GeneratedRegex(
            @"^<(?<pri>\d{1,3})>(?<ver>[1-9]\d{0,2})\s+(?<ts>(?!\d{4}-\d\d-\d\d\s)\S+)\s+(?<host>\S+)\s+(?<app>\S+)\s+(?<proc>\S+)\s+(?<msgid>\S+)\s+(?<sd>-|(?:\[(?:[^\]""]|""(?:[^""\\]|\\[\s\S])*"")*\])+)(?:\s+(?<msg>[\s\S]*))?$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex Rfc5424Regex();

        // Same envelope when the structured data cannot be parsed (for example an unbalanced quote): the header fields are kept
        // and everything from the opening "[" onwards is treated as message text.
        [GeneratedRegex(
            @"^<(?<pri>\d{1,3})>(?<ver>[1-9]\d{0,2})\s+(?<ts>(?!\d{4}-\d\d-\d\d\s)\S+)\s+(?<host>\S+)\s+(?<app>\S+)\s+(?<proc>\S+)\s+(?<msgid>\S+)\s+(?<msg>\[[\s\S]*)$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex Rfc5424UnparsedSdRegex();

        // RFC 3164: <PRI>Mmm dd HH:MM:SS HOSTNAME TAG[PID]: MSG
        // pfSense leaves out the host name; a word that ends with a colon is the program, never the host.
        // rsyslog writes the time as ISO 8601 by default on Debian 12 and Ubuntu 24.04. systemd puts a process that has not
        // started its program yet in parentheses: "(cron)[1]:". A relay may put a header of its own before the one of the sender,
        // as it happens with VMware ESXi: "May  8 14:27:22 192.0.2.5 2026-05-08T14:25:34.138Z esx1 shell[7]: ...".
        // The syslog service of BusyBox (Alpine, routers) writes "auth.info" between the host and the program.
        // Network devices bend the header: Dell and Netgear switches put the name of a task in the brackets
        // ("Oct 21 09:10:54 sw1 TRAPMGR[trapTask]: ..."), Aruba controllers write the year after the time ("Oct 21 09:10:54 2026 wlc1
        // authmgr[4130]: ..."), Infoblox puts the address of the member after its name, and UniFi devices their MAC address and version.
        [GeneratedRegex(
            @"^<(?<pri>\d{1,3})>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?<relay>\S+)\s+(?=\d{4}-\d{2}-\d{2}T\S+\s+\S*[^\s:]\s))?(?:(?<month>[A-Z][a-z]{2})\s+(?<day>\d{1,2})\s+(?<time>\d{2}:\d{2}:\d{2})(?:\s+20\d{2}(?=\s+\S*[^\s:]\s))?|(?<iso>\d{4}-\d{2}-\d{2}T[0-9:.+\-Z]+))\s+(?:(?<host>[^\s,]+)[\s,][0-9a-f]{12},[\w.+-]+:?\s+|(?<host>\S*[^\s:])\s+(?:\d{1,3}(?:\.\d{1,3}){3}\s+)?)?(?:(?:kern|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|local[0-7])\.(?:emerg|alert|crit|err|warn|notice|info|debug)\s+)?(?<tag>[A-Za-z0-9_.\-\/]+|\([A-Za-z0-9_.\-\/]+\))(?:\[(?:(?<pid>\d+)|\w*)\])?:\s*(?<msg>.*)$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex Rfc3164Regex();

        // ClearPass writes the year and the zone, Vectra "vectra_cef -:", AirTight "<2013.09.09 19:45:16>".
        // CEF and LEEF devices put the record straight after the header, without a program name, so the pattern above would take
        // "CEF" for one. Many leave out the priority, the time or the host, or write the time as ISO 8601. The record must
        // follow the header at once: CEF text further on belongs to another program's message and may come from an attacker.
        // Some write a version as RFC 5424 does but none of its other fields, or a program with its number and no colon.
        [GeneratedRegex(
            @"^(?=<\d|[A-Z][a-z]{2}\s+\d|\d{4}-)(?:<(?<pri>\d{1,3})>\s*(?:1\s+(?=\d{4}-))?)?(?:(?:(?<month>[A-Z][a-z]{2})\s+(?<day>\d{1,2})\s+(?:20\d{2}\s+(?<time>\d{2}:\d{2}:\d{2})(?:\.\d{1,6})?(?:\s+[A-Z]{3,4})?|(?<time>\d{2}:\d{2}:\d{2}))|(?<iso>\d{4}-\d{2}-\d{2}T[0-9:.+\-Z]+))\s+(?:(?<host>[^\s|]+)\s+)?|<\d{4}\.\d\d\.\d\d [\d:]{8}>)?(?:(?<tag>[A-Za-z0-9_.\-\/]+)(?:(?:\[(?<pid>\d+)\]|\s-)?:\s*|\[(?<pid>\d+)\]\s+))?(?<msg>(?:[Cc][Ee][Ff]: ?0|[Ll][Ee][Ee][Ff]:[12]\.0)\|[\s\S]*)$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex CefHeaderRegex();

        // A header is far shorter than this; looking no further keeps other lines cheap.
        private const int MaxCefHeaderLength = 512;

        private static bool MayCarryCef(ReadOnlySpan<char> line)
        {
            ReadOnlySpan<char> start = line[..Math.Min(line.Length, MaxCefHeaderLength)];
            return start.Contains("CEF:0|", StringComparison.OrdinalIgnoreCase) || start.Contains("CEF: 0|", StringComparison.OrdinalIgnoreCase) || start.Contains("LEEF:", StringComparison.OrdinalIgnoreCase);
        }

        /// <inheritdoc />
        public string Name => nameof(SyslogRfcDecoder);

        /// <inheritdoc />
        public int Priority => 50;

        /// <inheritdoc />
        public string Description => "RFC 5424 and RFC 3164 Syslog envelope decoder with facility/severity extraction and cascading payload support.";

        /// <inheritdoc />
        public IReadOnlyList<string> SupportedFormats => Formats;

        /// <inheritdoc />
        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().TrimStart();
            return (span.Length >= 5 && span[0] == '<' && char.IsAsciiDigit(span[1])) ||
                   (char.IsAsciiLetterOrDigit(span[0]) && MayCarryCef(span));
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
                // 1. Try RFC 5424 first
                var m5424 = Rfc5424Regex().MatchRetrying(trimmed);
                if (!m5424.Success)
                {
                    m5424 = Rfc5424UnparsedSdRegex().MatchRetrying(trimmed);
                }

                if (m5424.Success && TryParsePri(m5424.Groups["pri"].Value, out int pri, out int facility, out int sevCode))
                {
                    string version = m5424.Groups["ver"].Value;
                    string tsRaw = m5424.Groups["ts"].Value;
                    string? host = NilToNull(m5424.Groups["host"].Value);
                    string? app = NilToNull(m5424.Groups["app"].Value);
                    string? procId = NilToNull(m5424.Groups["proc"].Value);
                    string? msgId = NilToNull(m5424.Groups["msgid"].Value);
                    string? sd = NilToNull(m5424.Groups["sd"].Value);
                    string msg = m5424.Groups["msg"].Success ? m5424.Groups["msg"].Value.Trim().TrimStart('\uFEFF') : string.Empty;   // RFC 5424 allows a byte order mark before UTF-8 text

                    // Claroty names its rule with a space ("syslog-Alert-EMC SITE"), which moves every field behind it by one.
                    if (app is not null && app.StartsWith("syslog-Alert", StringComparison.Ordinal) && msg.StartsWith("- CEF:", StringComparison.Ordinal))
                    {
                        msg = msg[2..];
                    }

                    DateTimeOffset? timestampUtc = null;
                    if (tsRaw != "-" && DateTimeOffset.TryParse(
                            tsRaw,
                            CultureInfo.InvariantCulture,
                            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                            out var parsedTs))
                    {
                        timestampUtc = parsedTs;
                    }

                    var fields = BuildSyslogFields(pri, facility, sevCode, version, host, app, procId, msgId, sd);
                    fields["syslog_message"] = msg;

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "Syslog-RFC5424",
                        LogSourceProduct = "tumlog",
                        LogSourceService = "syslog",
                        EventName = "SYSLOG.EVENT",
                        StandardAction = "SYSLOG.EVENT",
                        Category = MapFacilityToCategory(facility, sevCode),
                        Severity = MapSyslogSeverity(sevCode),
                        TimestampUtc = timestampUtc,
                        Hostname = host,
                        ApplicationName = app ?? "syslog",
                        Message = msg,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                // 2. Try RFC 3164 (BSD Syslog)
                Match m3164 = MayCarryCef(trimmed) ? CefHeaderRegex().MatchRetrying(trimmed) : Match.Empty;
                if (!m3164.Success)
                {
                    m3164 = Rfc3164Regex().MatchRetrying(trimmed);
                }

                // RFC 3164 section 4.3.3: a message without a priority counts as 13 (user, notice).
                if (m3164.Success && TryParsePri(m3164.Groups["pri"].Success ? m3164.Groups["pri"].Value : "13", out int pri3164, out int fac3164, out int sev3164))
                {
                    DateTimeOffset? timestampUtc = null;
                    if (m3164.Groups["month"].Success)
                    {
                        timestampUtc = OpenSshAuthLogDecoder.ParseBsdTimestamp(
                            m3164.Groups["month"].Value,
                            m3164.Groups["day"].Value,
                            m3164.Groups["time"].Value);
                    }
                    else if (DateTimeOffset.TryParse(
                                 m3164.Groups["iso"].Value,
                                 CultureInfo.InvariantCulture,
                                 DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                                 out var parsedIso))
                    {
                        timestampUtc = parsedIso;
                    }

                    string? host = m3164.Groups["host"].Success ? m3164.Groups["host"].Value : null;
                    string? tag = m3164.Groups["tag"].Success ? m3164.Groups["tag"].Value : null;
                    string? pid = m3164.Groups["pid"].Success ? m3164.Groups["pid"].Value : null;
                    string msg = m3164.Groups["msg"].Value.Trim();

                    var fields = BuildSyslogFields(pri3164, fac3164, sev3164, "3164", host, tag, pid, null, null);
                    if (m3164.Groups["relay"].Success)
                    {
                        fields["relay_host"] = m3164.Groups["relay"].Value;
                    }

                    fields["syslog_message"] = msg;

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "Syslog-RFC3164",
                        LogSourceProduct = "tumlog",
                        LogSourceService = "syslog",
                        EventName = "SYSLOG.EVENT",
                        StandardAction = "SYSLOG.EVENT",
                        Category = MapFacilityToCategory(fac3164, sev3164),
                        Severity = MapSyslogSeverity(sev3164),
                        TimestampUtc = timestampUtc,
                        Hostname = host,
                        ApplicationName = tag ?? "syslog",
                        Message = msg,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                return false;
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        private static bool TryParsePri(string priText, out int pri, out int facility, out int severity)
        {
            facility = 0;
            severity = 0;
            if (!int.TryParse(priText, NumberStyles.Integer, CultureInfo.InvariantCulture, out pri) ||
                pri < 0 || pri > 191)
            {
                return false;
            }

            facility = pri / 8;
            severity = pri % 8;
            return true;
        }

        private static string? NilToNull(string value) =>
            string.IsNullOrWhiteSpace(value) || string.Equals(value, "-", StringComparison.Ordinal)
                ? null
                : value;

        private static Dictionary<string, string> BuildSyslogFields(
            int pri,
            int facility,
            int severityCode,
            string version,
            string? host,
            string? app,
            string? procId,
            string? msgId,
            string? structuredData)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["syslog_pri"] = pri.ToString(CultureInfo.InvariantCulture),
                ["syslog_facility"] = facility.ToString(CultureInfo.InvariantCulture),
                ["syslog_facility_name"] = MapFacilityName(facility),
                ["syslog_severity"] = severityCode.ToString(CultureInfo.InvariantCulture),
                ["syslog_version"] = version
            };

            if (!string.IsNullOrEmpty(host)) dict["hostname"] = host;
            if (!string.IsNullOrEmpty(app)) dict["app_name"] = app;
            if (!string.IsNullOrEmpty(procId)) dict["proc_id"] = procId;
            if (!string.IsNullOrEmpty(msgId)) dict["msg_id"] = msgId;
            if (!string.IsNullOrEmpty(structuredData)) dict["structured_data"] = structuredData;

            return dict;
        }

        private static string MapSyslogSeverity(int severityCode) => severityCode switch
        {
            0 or 1 or 2 => "Critical",
            3 => "Error",
            4 => "Warning",
            7 => "Debug",
            _ => "Information"
        };

        private static LogCategory MapFacilityToCategory(int facility, int severityCode)
        {
            // Facility 4 (auth) or 10 (authpriv) with warning or worse -> SecurityThreat
            if ((facility == 4 || facility == 10) && severityCode <= 4)
            {
                return LogCategory.SecurityThreat;
            }

            if (severityCode <= 3)
            {
                return LogCategory.SystemDiagnostic;
            }

            return LogCategory.AuditTrail;
        }

        private static string MapFacilityName(int facility) => facility switch
        {
            0 => "kern",
            1 => "user",
            2 => "mail",
            3 => "daemon",
            4 => "auth",
            5 => "syslog",
            6 => "lpr",
            7 => "news",
            8 => "uucp",
            9 => "cron",
            10 => "authpriv",
            11 => "ftp",
            16 => "local0",
            17 => "local1",
            18 => "local2",
            19 => "local3",
            20 => "local4",
            21 => "local5",
            22 => "local6",
            23 => "local7",
            _ => $"facility_{facility}"
        };
    }
}
