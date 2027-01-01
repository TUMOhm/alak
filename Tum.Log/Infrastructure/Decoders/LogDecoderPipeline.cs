// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Encodings.Web;
using System.Text.Json.Nodes;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Ordered, Native-AOT-compatible raw log decoder pipeline supporting ReDoS-bounded input checks,
    /// Syslog RFC 5424/3164 envelope cascading into specialized decoders, declarative YAML/JSON decoder packs
    /// routed via Aho-Corasick pre-matching, and normalization to <see cref="TumLogEntry"/>.
    /// </summary>
    public sealed partial class LogDecoderPipeline : ILogDecoderPipeline
    {
        /// <summary>
        /// Maximum raw log character length permitted across the pipeline (32 KB) to prevent ReDoS and memory exhaustion.
        /// </summary>
        public const int MaxRawLogLength = 32 * 1024;

        private readonly IReadOnlyList<ILogDecoder> _decoders;
        private readonly SyslogRfcDecoder? _syslogDecoder;
        private readonly IReadOnlyList<DecoderDescriptor> _descriptors;
        private readonly IDecoderPackSnapshotProvider? _packProvider;

        /// <summary>
        /// Initializes a new instance of the <see cref="LogDecoderPipeline"/> class with the specified decoders.
        /// </summary>
        /// <param name="decoders">The collection of decoders to register.</param>
        public LogDecoderPipeline(IEnumerable<ILogDecoder> decoders)
            : this(decoders, packProvider: null)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="LogDecoderPipeline"/> class with the specified built-in
        /// decoders and an optional atomic snapshot provider for declarative YAML/JSON decoder packs.
        /// </summary>
        /// <param name="decoders">The collection of built-in decoders to register.</param>
        /// <param name="packProvider">Optional atomic provider of compiled declarative decoder packs.</param>
        public LogDecoderPipeline(IEnumerable<ILogDecoder> decoders, IDecoderPackSnapshotProvider? packProvider)
        {
            ArgumentNullException.ThrowIfNull(decoders);

            var ordered = decoders
                .Where(d => d is not null)
                .OrderBy(d => d.Priority)
                .ThenBy(d => d.Name, StringComparer.Ordinal)
                .ToList();

            _decoders = ordered.AsReadOnly();
            _syslogDecoder = ordered.OfType<SyslogRfcDecoder>().FirstOrDefault();
            _descriptors = ordered
                .Select(d => new DecoderDescriptor(d.Name, d.Priority, d.Description, d.SupportedFormats))
                .ToList()
                .AsReadOnly();
            _packProvider = packProvider;
        }

        /// <summary>
        /// Creates the default production pipeline preloaded with all built-in decoders.
        /// </summary>
        public static LogDecoderPipeline CreateDefault() => CreateDefault(packProvider: null);

        /// <summary>
        /// Creates the default production pipeline preloaded with all built-in decoders plus an optional
        /// declarative decoder pack provider for hot-reloaded YAML/JSON packs.
        /// </summary>
        public static LogDecoderPipeline CreateDefault(IDecoderPackSnapshotProvider? packProvider) => new(
            [
                new WindowsEventXmlDecoder(),
                new WindowsEventTextDecoder(),
                new KubernetesAuditDecoder(),
                new OtProtocolLogDecoder(),
                new OcsfAiTelemetryDecoder(),
                new NginxAccessLogDecoder(),
                new JavaSpringLogDecoder(),
                new PhpFpmErrorLogDecoder(),
                new AuditdExecDecoder(),
                new OpenSshAuthLogDecoder(),
                new CefLogDecoder(),
                new LeefLogDecoder(),
                new FirewallLogDecoder(),
                new GenericJsonDecoder(),
                new SyslogRfcDecoder()
            ],
            packProvider);

        /// <inheritdoc />
        public IReadOnlyList<DecoderDescriptor> RegisteredDecoders => _descriptors;

        private static bool TryReadDockerLine(string text, out string line, out string? time)
        {
            line = string.Empty;
            time = null;
            if (!text.StartsWith("{\"log\":\"", StringComparison.Ordinal) || !text.Contains("\"stream\":\"std", StringComparison.Ordinal))
            {
                return false;
            }

            try
            {
                using JsonDocument document = JsonDocument.Parse(text);
                foreach (JsonProperty property in document.RootElement.EnumerateObject())
                {
                    switch (property.Name)
                    {
                        case "log": line = property.Value.GetString()?.Trim() ?? string.Empty; break;
                        case "time": time = property.Value.GetString(); break;
                        case "stream" or "attrs": break;
                        default: return false;
                    }
                }

                // A line that holds another such line was written by the container itself, so it is not opened again.
                return line.Length > 0 && !line.StartsWith("{\"log\":\"", StringComparison.Ordinal);
            }
            catch (Exception exception) when (exception is JsonException or InvalidOperationException)
            {
                return false;
            }
        }

        /// <inheritdoc />
        public DecodedLogResult Decode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog))
            {
                return new DecodedLogResult
                {
                    Success = false,
                    DecoderName = "RawFallback",
                    Format = "Empty",
                    EventName = "RAW.LOG",
                    StandardAction = "RAW.LOG",
                    Category = LogCategory.AuditTrail,
                    Severity = "Information",
                    Message = string.Empty,
                    RawLog = string.Empty,
                    FailureReason = "Raw log input is empty or whitespace."
                };
            }

            if (rawLog.Length > MaxRawLogLength)
            {
                if (ShortenJson(rawLog) is { } shorter)
                {
                    return Decode(shorter);
                }

                string truncated = rawLog.Substring(0, MaxRawLogLength);
                return new DecodedLogResult
                {
                    Success = false,
                    DecoderName = "RawFallback",
                    Format = "Oversized",
                    EventName = "RAW.OVERSIZED",
                    StandardAction = "RAW.OVERSIZED",
                    Category = LogCategory.SystemDiagnostic,
                    Severity = "Warning",
                    Message = truncated,
                    RawLog = truncated,
                    FailureReason = $"Raw log length ({rawLog.Length}) exceeds maximum allowed length of {MaxRawLogLength} characters."
                };
            }

            string trimmed = rawLog.Trim();

            // containerd and CRI-O write "2026-12-30T20:15:00.1+07:00 stdout F " before each line of a pod.
            Match pod = PodLinePrefix().Match(trimmed);
            if (pod.Success && !PodLinePrefix().IsMatch(trimmed[pod.Length..]) && Decode(trimmed[pod.Length..]) is { Success: true } podLine)
            {
                podLine.TimestampUtc ??= DateTimeOffset.TryParse(pod.Groups[1].Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset written) ? written.ToUniversalTime() : null;
                podLine.RawLog = trimmed;
                return podLine;
            }

            // Some switches write a space between the priority and the time: "<189> Oct 21 09:10:54 sw1 ...".
            int afterPriority = trimmed.IndexOf('>') + 1;
            if (afterPriority is >= 3 and <= 5 && afterPriority < trimmed.Length && trimmed[0] == '<' && trimmed[afterPriority] == ' ' &&
                !trimmed.AsSpan(1, afterPriority - 2).ContainsAnyExceptInRange('0', '9'))
            {
                DecodedLogResult closed = Decode(trimmed[..afterPriority] + trimmed[afterPriority..].TrimStart());
                closed.RawLog = trimmed;
                return closed;
            }

            // A Nexus 7000 puts its virtual device before the message: "2026 Dec 31 10:01:02 core1 %$ VDC-1 %$ %VPC-2-...".
            Match virtualDevice = VirtualDevice().Match(trimmed);
            // A real line names one. A line full of them would call this method thousands of times inside itself.
            if (virtualDevice.Success && trimmed.Remove(virtualDevice.Index, virtualDevice.Length) is var message && !VirtualDevice().IsMatch(message))
            {
                DecodedLogResult cisco = Decode(message);
                cisco.RawLog = trimmed;
                return cisco;
            }

            // The debug log of the Windows DNS server writes a name as "(3)www(7)example(3)com(0)".
            if (trimmed.EndsWith("(0)", StringComparison.Ordinal) && trimmed.Contains(" PACKET ", StringComparison.Ordinal))
            {
                int name = trimmed.LastIndexOf(' ') + 1;
                DecodedLogResult dns = Decode(trimmed[..name] + LabelLength().Replace(trimmed[name..], ".").Trim('.'));
                dns.RawLog = trimmed;
                return dns;
            }

            // Docker keeps each line of a container as {"log":"<line>\n","stream":"stdout","time":"..."}.
            if (TryReadDockerLine(trimmed, out string inner, out string? writtenAt) && Decode(inner) is { Success: true } containerLine)
            {
                containerLine.TimestampUtc ??= DateTimeOffset.TryParse(writtenAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset at) ? at.ToUniversalTime() : null;
                containerLine.RawLog = trimmed;
                return containerLine;
            }

            // Capture one atomic pack snapshot for this entire decode call so concurrent reloads never split state.
            DecoderPackSnapshot? packSnapshot = _packProvider?.CurrentSnapshot;

            // CloudTrail from Security Lake is read as CloudTrail; the raw line stays what was received.
            if (AwsOcsfCloudTrail.TryToCloudTrail(trimmed, out string cloudTrail) &&
                TryDecodeOrdered(cloudTrail, cloudTrail, skipSyslog: true, packSnapshot) is { LogSourceProduct: "aws" } fromOcsf)
            {
                fromOcsf.RawLog = trimmed;
                return fromOcsf;
            }

            // A search result exported from Splunk is read as the record it holds; the raw line stays what was received.
            if (SplunkSearchExport.TryToRecord(trimmed, out string exported) &&
                TryDecodeOrdered(exported, exported, skipSyslog: false, packSnapshot) is { } fromSplunk &&
                fromSplunk.DecoderName != nameof(GenericJsonDecoder))
            {
                fromSplunk.RawLog = trimmed;
                return fromSplunk;
            }

            // 1. Syslog envelope cascading: unwrap RFC 5424 / RFC 3164 header and cascade inner message
            //    to specialized security decoders and candidate declarative packs while preserving
            //    syslog hostname, timestamp, facility, and severity metadata.
            bool syslogAttempted = false;
            if (_syslogDecoder is not null && _syslogDecoder.CanDecode(trimmed))
            {
                syslogAttempted = true;
                if (_syslogDecoder.TryDecode(trimmed, out var syslogResult) && syslogResult is not null)
                {
                    var cascaded = TryCascadeFromSyslog(trimmed, syslogResult, packSnapshot);
                    return cascaded ?? syslogResult;
                }
            }

            // 2. Standard ordered evaluation across built-in decoders and Aho-Corasick candidate packs
            var decodedResult = TryDecodeOrdered(rawLog, trimmed, skipSyslog: syslogAttempted, packSnapshot);
            if (decodedResult is not null)
            {
                return decodedResult;
            }

            // 3. A line of a syslog file has the header without a priority. A decoder or pack that knows the message comes
            //    first; RFC 3164 section 4.3.3 gives such a line priority 13.
            if (_syslogDecoder is not null && !syslogAttempted && StartsWithTime(trimmed) &&
                _syslogDecoder.TryDecode("<13>" + trimmed, out var fileLine) && fileLine is not null &&
                !LogLevels.Contains(fileLine.Hostname ?? string.Empty))
            {
                if (!char.IsAsciiDigit(trimmed[0]))
                {
                    // "Dec 30 20:15:00" is the local time of a host whose zone is unknown; the time of receipt is closer.
                    fileLine.TimestampUtc = null;
                }

                if (TryCascadeFromSyslog(trimmed, fileLine, packSnapshot) is { } fromFile)
                {
                    return fromFile;
                }

                if (IsLinuxLogLine(trimmed, fileLine))
                {
                    return ToLinuxLogLine(trimmed, fileLine);
                }
            }

            // 4. Unmatched fallback
            return new DecodedLogResult
            {
                Success = false,
                DecoderName = "RawFallback",
                Format = "Raw",
                EventName = "RAW.LOG",
                StandardAction = "RAW.LOG",
                Category = LogCategory.AuditTrail,
                Severity = "Information",
                Message = trimmed,
                RawLog = trimmed,
                FailureReason = "No registered decoder matched the raw log format."
            };
        }

        /// <summary>
        /// A JSON record over the limit is most often one long value, such as the body of a request. With long texts cut and long
        /// lists ended, the rest of the record can still be read. Null when that does not help.
        /// </summary>
        private static string? ShortenJson(string rawLog)
        {
            if (rawLog.Length > MaxJsonToShorten || !rawLog.AsSpan().TrimStart().StartsWith("{"))
            {
                return null;
            }

            try
            {
                JsonNode? record = JsonNode.Parse(rawLog);
                Shorten(record);
                string shorter = record!.ToJsonString(PlainJson);
                return shorter.Length <= MaxRawLogLength ? shorter : null;
            }
            catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
            {
                return null;   // not JSON, the same name twice, or half a character
            }
        }

        private static void Shorten(JsonNode? node)
        {
            if (node is JsonObject record)
            {
                foreach (var (name, value) in record.ToList())
                {
                    if (value is JsonValue text && text.TryGetValue(out string? s) && s.Length > MaxJsonText)
                    {
                        record[name] = s[..(char.IsHighSurrogate(s[MaxJsonText - 1]) ? MaxJsonText - 1 : MaxJsonText)];
                    }
                    else
                    {
                        Shorten(value);
                    }
                }
            }
            else if (node is JsonArray list)
            {
                while (list.Count > MaxJsonItems)
                {
                    list.RemoveAt(list.Count - 1);
                }

                foreach (JsonNode? item in list)
                {
                    Shorten(item);
                }
            }
        }

        private const int MaxJsonToShorten = 1024 * 1024;
        private const int MaxJsonText = 1024;
        private const int MaxJsonItems = 64;
        private static readonly JsonSerializerOptions PlainJson = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

        // "2026-12-30T20:15:00Z ERROR api: ..." is an application's own log, not syslog from a host called ERROR.
        private static readonly HashSet<string> LogLevels = new(StringComparer.OrdinalIgnoreCase)
        {
            "TRACE", "DEBUG", "INFO", "INFORMATION", "NOTICE", "WARN", "WARNING", "ERR", "ERROR", "CRIT", "CRITICAL", "FATAL"
        };

        /// <summary>
        /// "Dec 30 20:15:00 host program[1]: text", or the same with the ISO 8601 time. Applications write "time word word: text"
        /// with that time too, so it needs the process id, the kernel, or the microseconds and the offset that rsyslog writes. The agent
        /// writes neither: a journal line that no reader knows keeps its journal name.
        /// </summary>
        private static bool IsLinuxLogLine(string line, DecodedLogResult header)
        {
            int space = line.IndexOf(' ');
            return !string.IsNullOrEmpty(header.Hostname) &&
                   header.ExtractedFields.TryGetValue("app_name", out string? program) && program.Any(char.IsAsciiLetter) &&
                   (!char.IsAsciiDigit(line[0]) || program == "kernel" || header.ExtractedFields.ContainsKey("proc_id") ||
                    (space == 32 && line[19] == '.' && line[26] is '+' or '-'));
        }

        private static DecodedLogResult ToLinuxLogLine(string line, DecodedLogResult header)
        {
            // The line does not say them; 13 is only the value to read it with.
            foreach (string assumed in new[] { "syslog_pri", "syslog_facility", "syslog_facility_name", "syslog_severity" })
            {
                header.ExtractedFields.Remove(assumed);
            }

            if (header.ExtractedFields.TryGetValue("proc_id", out string? pid))
            {
                header.ExtractedFields[TumLogAttributes.ProcessId] = pid;
            }

            header.LogSourceProduct = "linux";
            header.RawLog = line;
            return header;
        }

        [GeneratedRegex(@"%\$ VDC-\d+ %\$ (?=%)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
        private static partial Regex VirtualDevice();

        [GeneratedRegex(@"\(\d{1,2}\)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
        private static partial Regex LabelLength();

        [GeneratedRegex(@"^(\d{4}-\d\d-\d\dT[\d:.]{8,18}(?:Z|[+-]\d\d:\d\d)) (?:stdout|stderr) F ", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
        private static partial Regex PodLinePrefix();

        /// <summary>A cloud log file posted as one text, {"Records":[...]}: one log for each record. Every other text stays as it is.</summary>
        public static IReadOnlyList<string> SplitRecords(string? rawLog)
        {
            if (rawLog != null && rawLog.TrimStart().StartsWith('{') && rawLog.Contains("\"Records\"", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    using JsonDocument document = JsonDocument.Parse(rawLog);
                    if (document.RootElement.EnumerateObject().ToList() is [{ Value.ValueKind: JsonValueKind.Array } records] &&
                        records.Name.Equals("Records", StringComparison.OrdinalIgnoreCase) && records.Value.GetArrayLength() > 0)
                    {
                        return records.Value.EnumerateArray().Select(r => r.GetRawText()).ToList();
                    }
                }
                catch (JsonException)
                {
                    // not a batch: the decoders see the text as it came
                }
            }

            return new[] { rawLog ?? string.Empty };
        }

        /// <summary>"Dec 30 ..." or "2026-12-30T..."; keeps every other line from the attempt.</summary>
        private static bool StartsWithTime(string line) =>
            line.Length > 16 &&
            ((char.IsAsciiLetterUpper(line[0]) && char.IsAsciiLetterLower(line[1]) && char.IsAsciiLetterLower(line[2]) && line[3] == ' ') ||
             (char.IsAsciiDigit(line[0]) && line[4] == '-' && line[10] == 'T'));

        /// <inheritdoc />
        public TumLogEntry DecodeToEntry(string rawLog, string? sourceHint = null)
        {
            var decoded = Decode(rawLog);
            return decoded.ToTumLogEntry(sourceHint);
        }

        private DecodedLogResult? TryDecodeOrdered(string rawLog, string trimmed, bool skipSyslog, DecoderPackSnapshot? packSnapshot)
        {
            IReadOnlyList<CompiledDecoderPack> candidates = packSnapshot is { Router.PackCount: > 0 }
                ? packSnapshot.Router.MatchCandidates(trimmed)
                : Array.Empty<CompiledDecoderPack>();

            if (candidates.Count == 0)
            {
                for (int i = 0; i < _decoders.Count; i++)
                {
                    var decoder = _decoders[i];
                    if (skipSyslog && ReferenceEquals(decoder, _syslogDecoder))
                    {
                        continue;
                    }

                    if (decoder.CanDecode(trimmed) && decoder.TryDecode(trimmed, out var decoded) && decoded is not null)
                    {
                        return decoded;
                    }
                }

                return null;
            }

            // Deterministic priority merge: lower priority runs first; on exact tie, built-in C# decoder runs before pack;
            // among packs, AhoCorasickRouter already orders ties by Id (Ordinal ascending).
            int decIdx = 0;
            int packIdx = 0;

            while (decIdx < _decoders.Count || packIdx < candidates.Count)
            {
                if (decIdx < _decoders.Count && skipSyslog && ReferenceEquals(_decoders[decIdx], _syslogDecoder))
                {
                    decIdx++;
                    continue;
                }

                bool pickBuiltIn = packIdx >= candidates.Count ||
                                   (decIdx < _decoders.Count && _decoders[decIdx].Priority <= candidates[packIdx].Priority);

                if (pickBuiltIn)
                {
                    var decoder = _decoders[decIdx++];
                    if (decoder.CanDecode(trimmed) && decoder.TryDecode(trimmed, out var decoded) && decoded is not null)
                    {
                        return decoded;
                    }
                }
                else
                {
                    var pack = candidates[packIdx++];
                    if (pack.TryDecode(rawLog, out var decoded) && decoded is not null)
                    {
                        return decoded;
                    }
                }
            }

            return null;
        }

        private DecodedLogResult? TryCascadeFromSyslog(
            string originalRawLog,
            DecodedLogResult syslogResult,
            DecoderPackSnapshot? packSnapshot)
        {
            string innerPayload = syslogResult.Message;
            if (string.IsNullOrWhiteSpace(innerPayload) &&
                syslogResult.ExtractedFields.TryGetValue("structured_data", out string? structuredData))
            {
                // Some exporters (Check Point Log Exporter) put the whole record in the RFC 5424 structured-data
                // element and leave MSG empty; cascade on that element so the vendor pack can still decode it.
                innerPayload = structuredData;
            }

            if (string.IsNullOrWhiteSpace(innerPayload))
            {
                return null;
            }

            if (!ReferenceEquals(innerPayload, syslogResult.Message) &&
                (innerPayload.StartsWith("[junos@", StringComparison.Ordinal) || innerPayload.StartsWith("[source-address=", StringComparison.Ordinal)) &&
                syslogResult.ExtractedFields.TryGetValue("msg_id", out string? messageId))
            {
                // Junos names the event (RT_FLOW_SESSION_DENY) only in the header.
                innerPayload = messageId + " " + innerPayload;
            }

            if (AwsOcsfCloudTrail.TryToCloudTrail(innerPayload, out string cloudTrail) &&
                TryDecodeOrdered(cloudTrail, cloudTrail, skipSyslog: true, packSnapshot) is { LogSourceProduct: "aws" } fromOcsf)
            {
                return MergeSyslogEnvelope(originalRawLog, syslogResult, fromOcsf);
            }

            string? taggedPayload = !string.IsNullOrWhiteSpace(syslogResult.ApplicationName)
                ? $"{syslogResult.ApplicationName}: {innerPayload}"
                : null;

            IReadOnlyList<CompiledDecoderPack> directPacks = packSnapshot is { Router.PackCount: > 0 }
                ? packSnapshot.Router.MatchCandidates(innerPayload)
                : Array.Empty<CompiledDecoderPack>();

            IReadOnlyList<CompiledDecoderPack> taggedPacks = taggedPayload is not null && packSnapshot is { Router.PackCount: > 0 }
                ? packSnapshot.Router.MatchCandidates(taggedPayload)
                : Array.Empty<CompiledDecoderPack>();

            List<(CompiledDecoderPack Pack, bool Direct, bool Tagged)>? mergedPacks = null;
            if (directPacks.Count > 0 || taggedPacks.Count > 0)
            {
                mergedPacks = MergeCascadePackCandidates(directPacks, taggedPacks);
            }

            int decIdx = 0;
            int packIdx = 0;
            int packCount = mergedPacks?.Count ?? 0;

            while (decIdx < _decoders.Count || packIdx < packCount)
            {
                if (decIdx < _decoders.Count && ReferenceEquals(_decoders[decIdx], _syslogDecoder))
                {
                    decIdx++;
                    continue;
                }

                bool pickBuiltIn = packIdx >= packCount ||
                                   (decIdx < _decoders.Count && _decoders[decIdx].Priority <= mergedPacks![packIdx].Pack.Priority);

                DecodedLogResult? innerResult = null;
                if (pickBuiltIn)
                {
                    var decoder = _decoders[decIdx++];
                    if (decoder.CanDecode(innerPayload) && decoder.TryDecode(innerPayload, out var directMatch))
                    {
                        innerResult = directMatch;
                    }
                    else if (taggedPayload is not null &&
                             decoder.CanDecode(taggedPayload) &&
                             decoder.TryDecode(taggedPayload, out var taggedMatch))
                    {
                        innerResult = taggedMatch;
                    }
                }
                else
                {
                    var (pack, canDirect, canTagged) = mergedPacks![packIdx++];
                    if (canDirect && pack.TryDecode(innerPayload, out var directPackMatch))
                    {
                        innerResult = directPackMatch;
                    }
                    else if (canTagged && taggedPayload is not null && pack.TryDecode(taggedPayload, out var taggedPackMatch))
                    {
                        innerResult = taggedPackMatch;
                    }
                }

                if (innerResult is not null)
                {
                    return MergeSyslogEnvelope(originalRawLog, syslogResult, innerResult);
                }
            }

            return null;
        }

        private static List<(CompiledDecoderPack Pack, bool Direct, bool Tagged)> MergeCascadePackCandidates(
            IReadOnlyList<CompiledDecoderPack> directPacks,
            IReadOnlyList<CompiledDecoderPack> taggedPacks)
        {
            var merged = new List<(CompiledDecoderPack Pack, bool Direct, bool Tagged)>(directPacks.Count + taggedPacks.Count);
            int i = 0;
            int j = 0;

            while (i < directPacks.Count || j < taggedPacks.Count)
            {
                if (j >= taggedPacks.Count)
                {
                    merged.Add((directPacks[i++], true, false));
                }
                else if (i >= directPacks.Count)
                {
                    merged.Add((taggedPacks[j++], false, true));
                }
                else
                {
                    var a = directPacks[i];
                    var b = taggedPacks[j];
                    int cmp = a.Priority.CompareTo(b.Priority);
                    if (cmp == 0)
                    {
                        cmp = string.Compare(a.Id, b.Id, StringComparison.Ordinal);
                    }

                    if (cmp == 0)
                    {
                        merged.Add((a, true, true));
                        i++;
                        j++;
                    }
                    else if (cmp < 0)
                    {
                        merged.Add((a, true, false));
                        i++;
                    }
                    else
                    {
                        merged.Add((b, false, true));
                        j++;
                    }
                }
            }

            return merged;
        }

        private static DecodedLogResult MergeSyslogEnvelope(
            string originalRawLog,
            DecodedLogResult syslogResult,
            DecodedLogResult innerResult)
        {
            innerResult.Hostname ??= syslogResult.Hostname;
            innerResult.TimestampUtc ??= syslogResult.TimestampUtc;

            if (string.IsNullOrWhiteSpace(innerResult.ApplicationName) &&
                !string.IsNullOrWhiteSpace(syslogResult.ApplicationName))
            {
                innerResult.ApplicationName = syslogResult.ApplicationName;
            }

            foreach (var kvp in syslogResult.ExtractedFields)
            {
                if (!innerResult.ExtractedFields.ContainsKey(kvp.Key))
                {
                    innerResult.ExtractedFields[kvp.Key] = kvp.Value;
                }
            }

            innerResult.ExtractedFields["envelope_decoder"] = syslogResult.DecoderName;
            innerResult.ExtractedFields["envelope_format"] = syslogResult.Format;
            innerResult.RawLog = originalRawLog;

            // Keep the structured summary of the XML and OCSF-AI decoders (rules match on it);
            // for CEF/LEEF/K8s, retain both the structured summary and original raw payload in Message
            // so PayloadSanitized-based Sigma rules can match either representation.
            if (string.Equals(innerResult.DecoderName, nameof(KubernetesAuditDecoder), StringComparison.Ordinal) ||
                string.Equals(innerResult.DecoderName, nameof(CefLogDecoder), StringComparison.Ordinal) ||
                string.Equals(innerResult.DecoderName, nameof(LeefLogDecoder), StringComparison.Ordinal))
            {
                innerResult.Message = string.IsNullOrWhiteSpace(innerResult.Message)
                    ? originalRawLog
                    : $"{innerResult.Message} {originalRawLog}";
            }
            else if (!string.Equals(innerResult.DecoderName, nameof(WindowsEventXmlDecoder), StringComparison.Ordinal) &&
                     !string.Equals(innerResult.DecoderName, nameof(OcsfAiTelemetryDecoder), StringComparison.Ordinal) &&
                     !string.Equals(innerResult.Format, "Auditd-Execve", StringComparison.Ordinal))
            {
                innerResult.Message = originalRawLog;
            }

            var applied = new List<string>(2) { syslogResult.DecoderName };
            foreach (var d in innerResult.AppliedDecoders)
            {
                if (!applied.Contains(d, StringComparer.Ordinal))
                {
                    applied.Add(d);
                }
            }
            innerResult.AppliedDecoders = applied;

            return innerResult;
        }
    }
}
