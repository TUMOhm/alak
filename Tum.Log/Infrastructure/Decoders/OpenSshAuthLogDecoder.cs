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
    /// Native-AOT-compatible, ReDoS-protected decoder for Linux OpenSSH (<c>sshd</c>) authentication logs
    /// and <c>sudo</c> privilege escalation command execution logs.
    /// </summary>
    public sealed partial class OpenSshAuthLogDecoder : ILogDecoder
    {
        /// <summary>
        /// Maximum raw log character length permitted before failing closed.
        /// </summary>
        public const int MaxRawLogLength = 32 * 1024;

        private static readonly string[] Formats = ["OpenSSH-Auth", "Linux-Sudo"];

        [GeneratedRegex(
            // "Dec 30 07:04:48", or the ISO 8601 stamp that rsyslog and Debian 12 write by default. A forwarded line of that kind
            // may still carry its syslog priority, because it fits neither RFC 3164 nor RFC 5424.
            // BusyBox writes "auth.info" between the host and the program.
            @"^(?:(?<month>[A-Z][a-z]{2})\s+(?<day>\d{1,2})\s+(?<time>\d{2}:\d{2}:\d{2})|(?:<\d{1,3}>)?(?<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})))\s+(?<host>\S+)\s+(?:(?:kern|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|local[0-7])\.(?:emerg|alert|crit|err|warn|notice|info|debug)\s+)?(?<proc>[A-Za-z0-9_.\-\/]+)(?:\[(?<pid>\d+)\])?:\s+(?<msg>.+)$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex AuthLogPrefixRegex();

        [GeneratedRegex(
            @"^(?<proc>sshd|sudo)(?:\[(?<pid>\d+)\])?:\s+(?<msg>.+)$",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex BareProcessPrefixRegex();

        [GeneratedRegex(
            // The client chooses the name, which may itself say "from 10.0.0.1 port 22": the last address is the real one. Solaris puts
            // "[ID 800047 auth.info]" first and writes "<invalid username>".
            @"^(?:\[ID \d+ \w+\.\w+\]\s+)?Failed\s+(?<method>password|publickey|keyboard-interactive(?:\/pam)?|hostbased|gssapi-with-mic|none)\s+for\s+(?:(?<invalid>invalid user)\s)?(?<user>.{0,512})\s+from\s+(?<ip>[0-9A-Fa-f:\.]+)\s+port\s+(?<port>\d{1,5})(?:\s+(?<proto>[^\s:]+))?",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex FailedAuthRegex();

        [GeneratedRegex(
            @"^Invalid user\s(?<user>.{0,512})\s+from\s+(?<ip>[0-9A-Fa-f:\.]+)(?:\s+port\s+(?<port>\d{1,5}))?",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex InvalidUserRegex();

        [GeneratedRegex(
            @"^Accepted\s+(?<method>\S+)\s+for\s+(?<user>\S+)\s+from\s+(?<ip>[0-9A-Fa-f:\.]+)\s+port\s+(?<port>\d{1,5})(?:\s+(?<proto>\S+))?(?:\s*:\s*(?<keyInfo>.*))?$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex AcceptedAuthRegex();

        [GeneratedRegex(
            @"^Disconnected from authenticating user\s+(?<user>\S+)\s+(?<ip>[0-9A-Fa-f:\.]+)\s+port\s+(?<port>\d{1,5})",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex DisconnectedAuthRegex();

        // Since OpenSSH 9.8 sshd refuses an address for a while after a few failures and logs no "Failed password" for it.
        [GeneratedRegex(
            @"^drop connection #\d+ from \[(?<ip>[0-9A-Fa-f:\.]+)(?:%[^\]\s]+)?\]:(?<port>\d{1,5}) on \S+ penalty: failed authentication\b",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex PenaltyRegex();

        [GeneratedRegex(
#pragma warning disable S2068 // "PWD" is the working folder in a line of sudo, not a password
            @"^(?<user>[^\s:;]+)\s*:\s*(?:(?<err>[^;]+?)\s*;\s*)?TTY=(?<tty>[^;]*)\s*;\s*(?:CHROOT=(?<chroot>[^;]*)\s*;\s*)?PWD=(?<workingDir>[^;]*)\s*;\s*USER=(?<target>[^;]*)\s*;\s*(?:(?:GROUP|TSID|ENV)=[^;]*;\s*){0,3}COMMAND=(?<cmd>.+)$",
#pragma warning restore S2068
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex SudoExecRegex();

        /// <inheritdoc />
        public string Name => nameof(OpenSshAuthLogDecoder);

        /// <inheritdoc />
        public int Priority => 30;

        /// <inheritdoc />
        public string Description => "Linux OpenSSH (sshd) authentication and sudo privilege escalation decoder.";

        /// <inheritdoc />
        public IReadOnlyList<string> SupportedFormats => Formats;

        /// <inheritdoc />
        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().Trim();
            if (span.IsEmpty || (span[0] == '<' && !HasPriorityBeforeIsoDate(span)))
            {
                return false;   // SyslogRfcDecoder opens these and hands their message on
            }

            return span.IndexOf("Failed password for ", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf("Failed publickey for ", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf("Failed keyboard-interactive", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf("Failed hostbased for ", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf("Failed gssapi-with-mic for ", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf("Invalid user ", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf("Accepted ", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf(" penalty: failed authentication", StringComparison.Ordinal) >= 0 ||
                   span.IndexOf("Disconnected from authenticating user ", StringComparison.Ordinal) >= 0 ||
                   (span.IndexOf("TTY=", StringComparison.Ordinal) >= 0 &&
                    span.IndexOf("COMMAND=", StringComparison.Ordinal) >= 0);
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
            DateTimeOffset? timestampUtc = null;
            string? hostname = null;
            string? processName = null;
            string? pid = null;
            string body = trimmed;

            try
            {
                var prefixMatch = AuthLogPrefixRegex().MatchRetrying(trimmed);
                if (prefixMatch.Success)
                {
                    hostname = prefixMatch.Groups["host"].Value;
                    processName = prefixMatch.Groups["proc"].Value;
                    pid = prefixMatch.Groups["pid"].Success ? prefixMatch.Groups["pid"].Value : null;
                    body = prefixMatch.Groups["msg"].Value.Trim();
                    timestampUtc = prefixMatch.Groups["iso"].Success
                        ? ParseIsoTimestamp(prefixMatch.Groups["iso"].Value)
                        : ParseBsdTimestamp(
                            prefixMatch.Groups["month"].Value,
                            prefixMatch.Groups["day"].Value,
                            prefixMatch.Groups["time"].Value);
                }
                else
                {
                    var bareProc = BareProcessPrefixRegex().MatchRetrying(trimmed);
                    if (bareProc.Success)
                    {
                        processName = bareProc.Groups["proc"].Value;
                        pid = bareProc.Groups["pid"].Success ? bareProc.Groups["pid"].Value : null;
                        body = bareProc.Groups["msg"].Value.Trim();
                    }
                }

                // 1. Failed password / publickey
                var failedMatch = FailedAuthRegex().MatchRetrying(body);
                if (failedMatch.Success)
                {
                    string method = failedMatch.Groups["method"].Value;
                    bool isInvalidUser = failedMatch.Groups["invalid"].Success;
                    string user = failedMatch.Groups["user"].Value.Trim();
                    string ip = failedMatch.Groups["ip"].Value;
                    int? port = ParsePort(failedMatch.Groups["port"].Value);
                    string? proto = failedMatch.Groups["proto"].Success ? failedMatch.Groups["proto"].Value : null;

                    var fields = CreateBaseFields(hostname, processName ?? "sshd", pid);
                    fields["auth_method"] = method;
                    fields["invalid_user"] = isInvalidUser ? "true" : "false";
                    fields["user"] = user;
                    fields["client_ip"] = ip;
                    if (port.HasValue) fields["source_port"] = port.Value.ToString(CultureInfo.InvariantCulture);
                    if (!string.IsNullOrEmpty(proto)) fields["protocol"] = proto;

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "OpenSSH-Auth",
                        LogSourceProduct = "linux",
                        LogSourceService = processName ?? "sshd",
                        LogSourceCategory = "authentication",
                        EventName = StandardEventAction.AuthFailed,
                        StandardAction = StandardEventAction.AuthFailed,
                        Category = LogCategory.SecurityThreat,
                        Severity = "Warning",
                        TimestampUtc = timestampUtc,
                        Hostname = hostname,
                        ApplicationName = processName ?? "sshd",
                        ClientIp = ip,
                        SourcePort = port,
                        Protocol = proto?.ToUpperInvariant() ?? "SSH",
                        UserId = user,
                        Action = isInvalidUser ? "SSH_FAILED_INVALID_USER" : "SSH_FAILED_AUTH",
                        Message = trimmed,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                // 2. Standalone Invalid user
                var invalidMatch = InvalidUserRegex().MatchRetrying(body);
                if (invalidMatch.Success)
                {
                    string user = invalidMatch.Groups["user"].Value.Trim();
                    string ip = invalidMatch.Groups["ip"].Value;
                    int? port = invalidMatch.Groups["port"].Success ? ParsePort(invalidMatch.Groups["port"].Value) : null;

                    var fields = CreateBaseFields(hostname, processName ?? "sshd", pid);
                    fields["invalid_user"] = "true";
                    fields["user"] = user;
                    fields["client_ip"] = ip;
                    if (port.HasValue) fields["source_port"] = port.Value.ToString(CultureInfo.InvariantCulture);

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "OpenSSH-Auth",
                        LogSourceProduct = "linux",
                        LogSourceService = processName ?? "sshd",
                        LogSourceCategory = "authentication",
                        EventName = StandardEventAction.AuthFailed,
                        StandardAction = StandardEventAction.AuthFailed,
                        Category = LogCategory.SecurityThreat,
                        Severity = "Warning",
                        TimestampUtc = timestampUtc,
                        Hostname = hostname,
                        ApplicationName = processName ?? "sshd",
                        ClientIp = ip,
                        SourcePort = port,
                        Protocol = "SSH",
                        UserId = user,
                        Action = "SSH_INVALID_USER",
                        Message = trimmed,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                // 2b. Connection refused after failed sign-ins; the line names no account
                var penaltyMatch = PenaltyRegex().MatchRetrying(body);
                if (penaltyMatch.Success)
                {
                    string ip = penaltyMatch.Groups["ip"].Value;
                    int? port = ParsePort(penaltyMatch.Groups["port"].Value);
                    var fields = CreateBaseFields(hostname, processName ?? "sshd", pid);
                    fields["client_ip"] = ip;
                    if (port.HasValue) fields["source_port"] = port.Value.ToString(CultureInfo.InvariantCulture);

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "OpenSSH-Auth",
                        LogSourceProduct = "linux",
                        LogSourceService = processName ?? "sshd",
                        LogSourceCategory = "authentication",
                        EventName = StandardEventAction.AuthFailed,
                        StandardAction = StandardEventAction.AuthFailed,
                        Category = LogCategory.SecurityThreat,
                        Severity = "Warning",
                        TimestampUtc = timestampUtc,
                        Hostname = hostname,
                        ApplicationName = processName ?? "sshd",
                        ClientIp = ip,
                        SourcePort = port,
                        Protocol = "SSH",
                        Action = "SSH_PENALTY",
                        Message = trimmed,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                // 3. Accepted key / password
                var acceptedMatch = AcceptedAuthRegex().MatchRetrying(body);
                if (acceptedMatch.Success)
                {
                    string method = acceptedMatch.Groups["method"].Value;
                    string user = acceptedMatch.Groups["user"].Value;
                    string ip = acceptedMatch.Groups["ip"].Value;
                    int? port = ParsePort(acceptedMatch.Groups["port"].Value);
                    string? proto = acceptedMatch.Groups["proto"].Success ? acceptedMatch.Groups["proto"].Value : null;
                    string? keyInfo = acceptedMatch.Groups["keyInfo"].Success ? acceptedMatch.Groups["keyInfo"].Value.Trim() : null;

                    var fields = CreateBaseFields(hostname, processName ?? "sshd", pid);
                    fields["auth_method"] = method;
                    fields["user"] = user;
                    fields["client_ip"] = ip;
                    if (port.HasValue) fields["source_port"] = port.Value.ToString(CultureInfo.InvariantCulture);
                    if (!string.IsNullOrEmpty(proto)) fields["protocol"] = proto;
                    if (!string.IsNullOrEmpty(keyInfo)) fields["key_fingerprint"] = keyInfo;

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "OpenSSH-Auth",
                        LogSourceProduct = "linux",
                        LogSourceService = processName ?? "sshd",
                        LogSourceCategory = "authentication",
                        EventName = StandardEventAction.AuthLogin,
                        StandardAction = StandardEventAction.AuthLogin,
                        Category = LogCategory.AuditTrail,
                        Severity = "Information",
                        TimestampUtc = timestampUtc,
                        Hostname = hostname,
                        ApplicationName = processName ?? "sshd",
                        ClientIp = ip,
                        SourcePort = port,
                        Protocol = proto?.ToUpperInvariant() ?? "SSH",
                        UserId = user,
                        Action = $"SSH_ACCEPTED_{method.ToUpperInvariant()}",
                        Message = trimmed,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                // 4. Disconnected from authenticating user
                var disconnectedMatch = DisconnectedAuthRegex().MatchRetrying(body);
                if (disconnectedMatch.Success)
                {
                    string user = disconnectedMatch.Groups["user"].Value;
                    string ip = disconnectedMatch.Groups["ip"].Value;
                    int? port = ParsePort(disconnectedMatch.Groups["port"].Value);

                    var fields = CreateBaseFields(hostname, processName ?? "sshd", pid);
                    fields["user"] = user;
                    fields["client_ip"] = ip;
                    if (port.HasValue) fields["source_port"] = port.Value.ToString(CultureInfo.InvariantCulture);

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "OpenSSH-Auth",
                        LogSourceProduct = "linux",
                        LogSourceService = processName ?? "sshd",
                        LogSourceCategory = "authentication",
                        EventName = StandardEventAction.AuthFailed,
                        StandardAction = StandardEventAction.AuthFailed,
                        Category = LogCategory.SecurityThreat,
                        Severity = "Warning",
                        TimestampUtc = timestampUtc,
                        Hostname = hostname,
                        ApplicationName = processName ?? "sshd",
                        ClientIp = ip,
                        SourcePort = port,
                        Protocol = "SSH",
                        UserId = user,
                        Action = "SSH_AUTH_DISCONNECTED",
                        Message = trimmed,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                // 5. Linux sudo execution
                var sudoMatch = SudoExecRegex().MatchRetrying(body);
                if (sudoMatch.Success)
                {
                    string user = sudoMatch.Groups["user"].Value.Trim();
                    string? err = sudoMatch.Groups["err"].Success ? sudoMatch.Groups["err"].Value.Trim() : null;
                    string tty = sudoMatch.Groups["tty"].Value.Trim();
                    string workingDir = sudoMatch.Groups["workingDir"].Value.Trim();
                    string targetUser = sudoMatch.Groups["target"].Value.Trim();
                    string command = sudoMatch.Groups["cmd"].Value.Trim();

                    bool isUnauthorized = !string.IsNullOrEmpty(err) &&
                        (err.Contains("NOT in sudoers", StringComparison.OrdinalIgnoreCase) ||
                         err.Contains("incorrect password", StringComparison.OrdinalIgnoreCase) ||
                         err.Contains("authentication failure", StringComparison.OrdinalIgnoreCase));

                    var fields = CreateBaseFields(hostname, processName ?? "sudo", pid);
                    fields["user"] = user;
                    fields["tty"] = tty;
                    fields["pwd"] = workingDir;
                    fields["target_user"] = targetUser;
                    fields["command"] = command;
                    if (sudoMatch.Groups["chroot"].Success)
                    {
                        fields["sudo_chroot"] = sudoMatch.Groups["chroot"].Value.Trim();
                    }

                    if (!string.IsNullOrEmpty(err))
                    {
                        fields["sudo_error"] = err;
                    }

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "Linux-Sudo",
                        LogSourceProduct = "linux",
                        LogSourceService = "sudo",
                        LogSourceCategory = "authentication",
                        EventName = StandardEventAction.SecPrivilegeEscalate,
                        StandardAction = StandardEventAction.SecPrivilegeEscalate,
                        Category = LogCategory.SecurityThreat,
                        Severity = isUnauthorized ? "Critical" : "Warning",
                        TimestampUtc = timestampUtc,
                        Hostname = hostname,
                        ApplicationName = processName ?? "sudo",
                        UserId = user,
                        Action = isUnauthorized ? "SUDO_DENIED" : "SUDO_EXEC",
                        Message = trimmed,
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

        private static Dictionary<string, string> CreateBaseFields(string? hostname, string appName, string? pid)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["process_name"] = appName
            };
            if (!string.IsNullOrEmpty(hostname)) dict["hostname"] = hostname;
            if (!string.IsNullOrEmpty(pid)) dict["pid"] = pid;
            return dict;
        }

        private static int? ParsePort(string text)
        {
            if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int port) &&
                port >= 0 && port <= 65535)
            {
                return port;
            }

            return null;
        }

        /// <summary>True for "&lt;38&gt;2026-...".</summary>
        private static bool HasPriorityBeforeIsoDate(ReadOnlySpan<char> line)
        {
            int end = line.IndexOf('>');
            return end is >= 2 and <= 4 && line.Length > end + 5 && line[end + 5] == '-';
        }

        private static DateTimeOffset? ParseIsoTimestamp(string value) =>
            DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var parsed) ? parsed : null;

        internal static DateTimeOffset? ParseBsdTimestamp(string month, string day, string time) =>
            ParseBsdTimestamp(month, day, time, TimeSpan.Zero);

        /// <summary>
        /// Parses a yearless BSD syslog header time, reading the wall-clock fields in the fixed
        /// <paramref name="sourceOffset"/> the sender logs in, and returns it as UTC.
        /// </summary>
        internal static DateTimeOffset? ParseBsdTimestamp(string month, string day, string time, TimeSpan sourceOffset) =>
            ParseBsdTimestamp(month, day, time, sourceOffset, DateTimeOffset.UtcNow);

        /// <summary>
        /// Clock-injectable form. The year is inferred from <paramref name="utcNow"/> expressed in the sender's
        /// offset, and the future-date rollback is applied in that same frame, so a sender already in the new
        /// year (or still in the old one) near New Year resolves to the right year.
        /// </summary>
        internal static DateTimeOffset? ParseBsdTimestamp(
            string month, string day, string time, TimeSpan sourceOffset, DateTimeOffset utcNow)
        {
            DateTimeOffset senderNow = utcNow.ToOffset(sourceOffset);
            string combined = $"{senderNow.Year} {month} {day} {time}";
            if (DateTime.TryParseExact(
                    combined,
                    ["yyyy MMM d HH:mm:ss", "yyyy MMM dd HH:mm:ss"],
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out DateTime wallClock))
            {
                var parsed = new DateTimeOffset(wallClock, sourceOffset);
                if (parsed > senderNow.AddDays(1))
                {
                    parsed = new DateTimeOffset(wallClock.AddYears(-1), sourceOffset);
                }

                return parsed.ToUniversalTime();
            }

            return null;
        }
    }
}
