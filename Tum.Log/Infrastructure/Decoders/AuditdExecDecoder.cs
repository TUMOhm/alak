// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Linux audit (auditd) records, written from the audit record format: <c>type=SYSCALL</c> (who ran what: exe, pid,
    /// ppid, uid/auid), <c>type=EXECVE</c> (the argument vector) and the records of <see cref="DecodeOther"/>: commands run
    /// with sudo, process titles, files, new accounts, kernel modules and changes to auditing itself. Text is hex-encoded
    /// when it holds spaces or quotes. All carry the event serial from <c>msg=audit(seconds.millis:serial)</c>, kept as
    /// <c>audit_serial</c> so that the records of one event can be joined. Accepts the optional <c>node=</c> prefix, the
    /// ENRICHED format's resolved names (<c>UID="www-data"</c>) and what <c>ausearch -i</c> prints: a readable date, names
    /// instead of numbers, and text without quotes or hex.
    /// </summary>
    public sealed partial class AuditdExecDecoder : ILogDecoder
    {
        /// <summary>Maximum raw log character length permitted before failing closed.</summary>
        public const int MaxRawLogLength = 32 * 1024;

        /// <summary>At most this many EXECVE arguments are joined into the command line.</summary>
        public const int MaxArguments = 128;

        /// <summary>The last second <see cref="DateTimeOffset"/> can represent (9999-12-31T23:59:59Z).</summary>
        private const long MaxUnixSeconds = 253_402_300_799;

        private static readonly string[] Formats = ["Auditd-Syscall", "Auditd-Execve", "Auditd-Record"];

        // execve / execveat per audit arch: x86_64 59/322, aarch64 221/281, i386 11/358.
        private static readonly HashSet<string> ExecSyscalls = new(StringComparer.Ordinal)
        {
            "c000003e:59", "c000003e:322", "c00000b7:221", "c00000b7:281", "40000003:11", "40000003:358"
        };

        // The fields that the kernel or a program writes as text: quoted, or unquoted hex. All others are numbers or fixed words.
        private static readonly HashSet<string> TextFields = new(StringComparer.Ordinal)
        {
            "exe", "comm", "key", "cmd", "cwd", "proctitle", "name", "acct", "grp", "ocomm", "path", "sw"
        };

        // auditd prints "UNKNOWN[number]" for a record that is newer than its own list of names (linux/audit.h).
        private static readonly Dictionary<string, string> NewerTypes = new(StringComparer.Ordinal)
        {
            ["UNKNOWN[1338]"] = "DM_CTRL", ["UNKNOWN[1339]"] = "DM_EVENT", ["UNKNOWN[1420]"] = "IPE_ACCESS",
            ["UNKNOWN[1421]"] = "IPE_CONFIG_CHANGE", ["UNKNOWN[1422]"] = "IPE_POLICY_LOAD",
            ["UNKNOWN[1423]"] = "LANDLOCK_ACCESS", ["UNKNOWN[1424]"] = "LANDLOCK_DOMAIN",
            ["UNKNOWN[1808]"] = "INTEGRITY_USERSPACE"
        };

        [GeneratedRegex(
            @"^(?:node=(?<node>\S{1,255})\s+)?type=(?<type>[A-Z][A-Z0-9_]{1,39}|UNKNOWN\[\d{4}\])\s+msg=audit\((?:(?<sec>\d{1,12})|(?<date>\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4} \d{2}:\d{2}:\d{2}))\.(?<ms>\d{1,3}):(?<serial>\d{1,20})\)\s?:\s?(?<body>.*)$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex RecordRegex();

        [GeneratedRegex(
            @"(?<k>[A-Za-z_][A-Za-z0-9_]{0,31})=(?:""(?<q>[^""]{0,8192})""|(?<v>[^\s""\x1d]{1,8192}))",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex FieldRegex();

        // "ausearch -i" writes text as it is, so a value ends where the next "name=" begins.
        [GeneratedRegex(
            @"(?<![^\s\x1d])(?<k>[A-Za-z_][A-Za-z0-9_]{0,31})=(?<v>[^\s\x1d]*(?:[ \t]+(?![A-Za-z_][A-Za-z0-9_]{0,31}=)[^\s\x1d]+)*)",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex ReadableFieldRegex();

        /// <inheritdoc />
        public string Name => nameof(AuditdExecDecoder);

        /// <inheritdoc />
        public int Priority => 25;

        /// <inheritdoc />
        public string Description => "Linux auditd records: program starts, sudo commands, process titles, files, accounts, services, kernel modules, audit changes.";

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
            return (span.StartsWith("type=", StringComparison.Ordinal) || span.StartsWith("node=", StringComparison.Ordinal)) &&
                   span.IndexOf("msg=audit(", StringComparison.Ordinal) >= 0;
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
                var record = RecordRegex().MatchRetrying(trimmed);
                if (!record.Success)
                {
                    return false;
                }

                string type = record.Groups["type"].Value;
                type = NewerTypes.GetValueOrDefault(type, type);
                bool execve = type == "EXECVE";

                // A program's own record comes inside msg='...'. What the kernel wrote around it is read first, so that the
                // text inside cannot replace the user.
                string body = record.Groups["body"].Value;
                int inner = body.IndexOf(" msg='", StringComparison.Ordinal);
                int end = body.LastIndexOf('\'');
                if (inner >= 0 && end >= inner + 6)
                {
                    body = $"{body[..inner]} {body[(end + 1)..]} {body[(inner + 6)..end]}";
                }

                bool readable = record.Groups["date"].Success;
                var fields = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (Match m in (readable ? ReadableFieldRegex() : FieldRegex()).MatchesRetrying(body))
                {
                    string key = m.Groups["k"].Value;
                    bool quoted = m.Groups["q"].Success;
                    string value = quoted ? m.Groups["q"].Value : m.Groups["v"].Value;
                    if (readable)
                    {
                        value = Unquote(value);
                    }
                    else if (TextFields.Contains(key) || (execve && key.Length > 1 && key[0] == 'a' && char.IsAsciiDigit(key[1])))
                    {
                        value = DecodeArgument(value, quoted);   // a0.. of EXECVE only; those of SYSCALL are registers
                    }

                    // ENRICHED names (UID="www-data") have their own upper-case keys; a repeated key keeps the first.
                    fields.TryAdd(key, value);
                }

                if (fields.Count == 0)
                {
                    return false;   // EOE only marks the end of an event
                }

                if (readable)
                {
                    ReadWholeText(type, body, fields);
                }

                // Beyond year 9999 DateTimeOffset cannot hold it: not an audit record, leave it to the raw fallback.
                // A readable date has the order and the zone of the computer that printed it, which the line does not say: the time
                // of receipt is closer.
                DateTimeOffset? timestamp = null;
                if (!readable)
                {
                    long seconds = long.Parse(record.Groups["sec"].Value, CultureInfo.InvariantCulture);
                    if (seconds > MaxUnixSeconds)
                    {
                        return false;
                    }

                    timestamp = DateTimeOffset.FromUnixTimeSeconds(seconds)
                        .AddMilliseconds(int.Parse(record.Groups["ms"].Value.PadRight(3, '0'), CultureInfo.InvariantCulture));
                }

                string serial = record.Groups["serial"].Value;
                string? node = record.Groups["node"].Success ? record.Groups["node"].Value : null;

                result = type switch
                {
                    "EXECVE" => DecodeExecve(fields, timestamp, serial, node, trimmed),
                    "SYSCALL" => DecodeSyscall(fields, timestamp, serial, node, trimmed),
                    _ => DecodeOther(type, fields, timestamp, serial, node, trimmed)
                };
                return result != null;
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        private static string Unquote(string value)
        {
            value = value.Trim();
            return value.Length > 1 && value[0] == '"' && value[^1] == '"' ? value[1..^1] : value;
        }

        /// <summary>A process title and the arguments that <c>ausearch -i</c> printed may hold "name=" themselves.</summary>
        private static void ReadWholeText(string type, string body, Dictionary<string, string> fields)
        {
            const string Title = "proctitle=";
            int title = type == "PROCTITLE" ? body.IndexOf(Title, StringComparison.Ordinal) : -1;
            if (title >= 0)
            {
                fields["proctitle"] = Unquote(body[(title + Title.Length)..]);
            }

            if (type != "EXECVE" || !int.TryParse(fields.GetValueOrDefault("argc"), NumberStyles.None, CultureInfo.InvariantCulture, out int argc))
            {
                return;
            }

            int start = body.IndexOf(" a0=", StringComparison.Ordinal);
            for (int i = 0; start >= 0 && i < Math.Min(argc, MaxArguments); i++)
            {
                string name = "a" + i.ToString(CultureInfo.InvariantCulture);
                int from = start + name.Length + 2;
                start = i + 1 < argc ? body.IndexOf($" a{i + 1}=", from, StringComparison.Ordinal) : -1;
                fields[name] = Unquote(start < 0 ? body[from..] : body[from..start]);
            }
        }

        private static DecodedLogResult? DecodeSyscall(Dictionary<string, string> f, DateTimeOffset? ts, string serial, string? node, string raw)
        {
            f.TryGetValue("arch", out string? arch);
            f.TryGetValue("syscall", out string? syscall);
            bool isExec = syscall is "execve" or "execveat" ||
                (arch != null && syscall != null && ExecSyscalls.Contains($"{arch}:{syscall}"));

            var extracted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["audit_serial"] = serial };
            Copy(f, extracted, ("exe", TumLogAttributes.Image), ("pid", TumLogAttributes.ProcessId), ("ppid", TumLogAttributes.ParentProcessId),
                ("comm", "comm"), ("success", "success"), ("key", "audit_key"), ("syscall", "syscall"));
            string? user = CopyUser(f, extracted);

            bool succeeded = !string.Equals(f.GetValueOrDefault("success"), "no", StringComparison.Ordinal);
            return new DecodedLogResult
            {
                Success = true,
                DecoderName = nameof(AuditdExecDecoder),
                Format = "Auditd-Syscall",
                LogSourceProduct = "linux",
                LogSourceService = "auditd",
                LogSourceCategory = isExec ? "process_creation" : null,
                EventName = isExec ? "PROCESS.CREATE" : "PROCESS.SYSCALL",
                StandardAction = isExec ? "PROCESS.CREATE" : "PROCESS.SYSCALL",
                Category = LogCategory.AuditTrail,
                Severity = succeeded ? "Information" : "Warning",
                TimestampUtc = ts,
                Hostname = node,
                ApplicationName = "auditd",
                UserId = user,
                Action = isExec ? "EXEC" : "SYSCALL",
                // The record itself: every field stays searchable, and the structured ones are also attributes.
                Message = raw,
                RawLog = raw,
                ExtractedFields = extracted,
                AppliedDecoders = new List<string> { nameof(AuditdExecDecoder) }
            };
        }

        private static void Copy(Dictionary<string, string> f, Dictionary<string, string> extracted, params (string From, string To)[] names)
        {
            foreach (var (from, to) in names)
            {
                if (f.TryGetValue(from, out string? value) && value is not ("" or "?" or "(none)"))
                {
                    extracted[to] = value;
                }
            }
        }

        /// <summary>Keeps the user ids and returns the account the process ran as: the ENRICHED name, else the numeric uid.</summary>
        private static string? CopyUser(Dictionary<string, string> f, Dictionary<string, string> extracted)
        {
            Copy(f, extracted, ("uid", "uid"), ("auid", "auid"), ("euid", "euid"));
            string? loginUser = f.TryGetValue("AUID", out string? namedAuid) ? namedAuid : f.GetValueOrDefault("auid");
            if (loginUser is "4294967295" or "unset")
            {
                loginUser = null;   // no login session: a daemon (web server, cron), not a person
            }

            if (loginUser != null)
            {
                extracted["login_user"] = loginUser;
            }

            // A daemon without a login session keeps its uid; a record with a login id only is that user's.
            return f.GetValueOrDefault("UID") ?? f.GetValueOrDefault("uid") ?? loginUser;
        }

        /// <summary>The records other than a system call and its arguments. What they say is in the attributes; the message is the record.</summary>
        private static DecodedLogResult DecodeOther(string type, Dictionary<string, string> f, DateTimeOffset? ts, string serial, string? node, string raw)
        {
            var extracted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["audit_serial"] = serial, ["audit_type"] = type };
            Copy(f, extracted, ("res", "result"));
            bool succeeded = f.GetValueOrDefault("res") is not ("failed" or "no" or "0");
            string eventName;
            string? category = null;
            switch (type)
            {
                case "USER_CMD":   // sudo wrote it: the program and process in the record are sudo's, the parent of the command
                    eventName = succeeded ? "PROCESS.CREATE" : "PROCESS.DENIED";
                    category = succeeded ? "process_creation" : null;
                    Copy(f, extracted, ("cmd", "CommandLine"), ("cwd", "CurrentDirectory"), ("exe", TumLogAttributes.ParentImage),
                        ("pid", TumLogAttributes.ParentProcessId), ("terminal", "terminal"));
                    break;
                case "PROCTITLE":   // the command line of the process behind any audited event, not only of one that starts
                    eventName = "PROCESS.TITLE";
                    Copy(f, extracted, ("proctitle", "CommandLine"));
                    break;
                case "PATH":
                    eventName = "FILE.PATH";
                    category = f.GetValueOrDefault("nametype") switch { "CREATE" => "file_event", "DELETE" => "file_delete", _ => null };
                    Copy(f, extracted, ("name", "TargetFilename"), ("nametype", "nametype"), ("mode", "mode"), ("ouid", "ouid"), ("ogid", "ogid"));
                    break;
                case "KERN_MODULE":
                    eventName = "KERNEL.MODULE_LOAD";
                    category = "driver_load";
                    Copy(f, extracted, ("name", "module_name"));
                    break;
                case "CONFIG_CHANGE":
                    eventName = "AUDIT.CONFIG_CHANGE";
                    Copy(f, extracted, ("op", "operation"), ("audit_enabled", "audit_enabled"), ("old", "old_value"), ("key", "audit_key"), ("list", "audit_list"));
                    break;
                case "AVC" or "USER_AVC":   // SELinux: which program was refused what
                    eventName = "AUDIT." + type;
                    Copy(f, extracted, ("comm", "comm"), ("exe", TumLogAttributes.Image), ("pid", TumLogAttributes.ProcessId), ("path", "TargetFilename"),
                        ("name", "object_name"), ("dev", "device"), ("scontext", "source_context"), ("tcontext", "target_context"),
                        ("tclass", "target_class"), ("permissive", "permissive"));
                    int open = raw.IndexOf("denied", StringComparison.Ordinal);
                    open = open < 0 ? -1 : raw.IndexOf('{', open);
                    int close = open < 0 ? -1 : raw.IndexOf('}', open);
                    if (close > open + 1)
                    {
                        extracted["permission"] = raw[(open + 1)..close].Trim();
                    }

                    break;
                case "SERVICE_START" or "SERVICE_STOP":   // systemd wrote it
                    eventName = type == "SERVICE_STOP" ? "SERVICE.STOP" : "SERVICE.START";
                    Copy(f, extracted, ("unit", "service_name"), ("exe", TumLogAttributes.Image));
                    break;
                case "DAEMON_START" or "DAEMON_END" or "DAEMON_ABORT" or "DAEMON_CONFIG":   // the audit service about itself
                    eventName = "AUDIT." + type;
                    Copy(f, extracted, ("op", "operation"), ("pid", TumLogAttributes.ProcessId));
                    break;
                case not ("ADD_USER" or "ADD_GROUP"):   // every other record keeps its own name
                    eventName = "AUDIT." + type;
                    Copy(f, extracted, ("op", "operation"), ("acct", "target_user"), ("grp", "target_group"), ("exe", TumLogAttributes.Image),
                        ("pid", TumLogAttributes.ProcessId), ("opid", "target_process_id"), ("ocomm", "target_process"), ("comm", "comm"),
                        ("cwd", "CurrentDirectory"), ("addr", "remote_address"), ("dev", "device"), ("prom", "promiscuous"), ("sig", "signal"),
                        ("terminal", "terminal"), ("cmd", "CommandLine"), ("name", "object_name"), ("path", "TargetFilename"), ("cause", "reason"),
                        ("rule", "policy_rule"), ("module", "module"), ("sw", "package"), ("gpg_res", "signature_good"));
                    break;
                default:
                    eventName = type == "ADD_USER" ? "ACCOUNT.USER_ADD" : "ACCOUNT.GROUP_ADD";
                    Copy(f, extracted, ("op", "operation"), ("acct", type == "ADD_USER" ? "target_user" : "target_group"), ("grp", "target_group"),
                        ("exe", TumLogAttributes.Image), ("pid", TumLogAttributes.ProcessId), ("terminal", "terminal"));
                    break;
            }

            return new DecodedLogResult
            {
                Success = true,
                DecoderName = nameof(AuditdExecDecoder),
                Format = "Auditd-Record",
                LogSourceProduct = "linux",
                LogSourceService = "auditd",
                LogSourceCategory = category,
                EventName = eventName,
                StandardAction = eventName,
                Category = LogCategory.AuditTrail,
                Severity = succeeded ? "Information" : "Warning",
                TimestampUtc = ts,
                Hostname = node,
                ApplicationName = "auditd",
                UserId = CopyUser(f, extracted),
                Action = type,
                Message = raw,
                RawLog = raw,
                ExtractedFields = extracted,
                AppliedDecoders = new List<string> { nameof(AuditdExecDecoder) }
            };
        }

        private static DecodedLogResult? DecodeExecve(Dictionary<string, string> f, DateTimeOffset? ts, string serial, string? node, string raw)
        {
            if (!f.TryGetValue("argc", out string? argcText) || !int.TryParse(argcText, NumberStyles.None, CultureInfo.InvariantCulture, out int argc))
            {
                return null;
            }

            var args = new List<string>();
            for (int i = 0; i < Math.Min(argc, MaxArguments); i++)
            {
                if (!f.TryGetValue("a" + i.ToString(CultureInfo.InvariantCulture), out string? arg))
                {
                    break;   // long arguments arrive split as aN[0]=..., which this single-line view does not join
                }

                args.Add(arg);
            }

            string commandLine = string.Join(' ', args);
            var extracted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["audit_serial"] = serial,
                ["argc"] = argcText,
                ["CommandLine"] = commandLine
            };
            return new DecodedLogResult
            {
                Success = true,
                DecoderName = nameof(AuditdExecDecoder),
                Format = "Auditd-Execve",
                LogSourceProduct = "linux",
                LogSourceService = "auditd",
                LogSourceCategory = "process_creation",
                EventName = "PROCESS.EXEC_ARGS",
                StandardAction = "PROCESS.CREATE",
                Category = LogCategory.AuditTrail,
                Severity = "Information",
                TimestampUtc = ts,
                Hostname = node,
                ApplicationName = "auditd",
                UserId = CopyUser(f, extracted),   // auditd itself writes none here; some forwarders add it
                Action = "EXEC",
                Message = commandLine,
                RawLog = raw,
                ExtractedFields = extracted,
                AppliedDecoders = new List<string> { nameof(AuditdExecDecoder) }
            };
        }

        /// <summary>
        /// auditd quotes a printable argument and hex-encodes one with spaces, quotes or control characters, leaving it
        /// unquoted. An unquoted value that is not even-length hex is returned as is. <see cref="FieldRegex"/> caps the length.
        /// </summary>
        private static string DecodeArgument(string value, bool quoted)
        {
            if (quoted || value.Length % 2 != 0 || value.Length == 0)
            {
                return value;
            }

            foreach (char c in value)
            {
                if (!char.IsAsciiHexDigit(c))
                {
                    return value;
                }
            }

            byte[] bytes = Convert.FromHexString(value);
            return Encoding.UTF8.GetString(bytes).Replace('\0', ' ');
        }
    }
}
