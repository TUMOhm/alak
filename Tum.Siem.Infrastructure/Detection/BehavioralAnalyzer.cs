// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Text.RegularExpressions;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Per-source behavioral scoring. Each check fires once per episode (not on every following event) and reports the
/// numbers behind it.
/// <list type="bullet">
/// <item>Machine cadence: the last <see cref="CadenceWindow"/> events from a source arrive with a mean gap under
/// <see cref="MaxMachineMeanGap"/> and a coefficient of variation under <see cref="MaxMachineCv"/> (humans jitter).</item>
/// <item>Low-and-slow: failure events from one source reach <see cref="LowSlow24h"/> in 24 h or <see cref="LowSlow7d"/>
/// in 7 d while never forming a burst (no <see cref="BurstCount"/> within <see cref="BurstWindow"/>), i.e. paced under
/// fixed Sigma thresholds.</item>
/// <item>High entropy: a token of at least <see cref="MinTokenLength"/> chars with Shannon entropy at or above
/// <see cref="MinEntropy"/> bits/char (base64/hex blobs, packed or encrypted arguments).</item>
/// </list>
/// ponytail: in-memory state per source, capped at <see cref="MaxSources"/> (oldest evicted), so it resets on restart
/// and is per instance; a shared store (ClickHouse aggregates) is the upgrade path for multi-replica or multi-week windows.
/// </summary>
public sealed class BehavioralAnalyzer : IBehavioralAnalyzer
{
    internal const int CadenceWindow = 12;
    internal static readonly TimeSpan MaxMachineMeanGap = TimeSpan.FromSeconds(2);
    internal const double MaxMachineCv = 0.15;
    internal const int LowSlow24h = 20;
    internal const int LowSlow7d = 60;
    internal const int BurstCount = 5;
    internal static readonly TimeSpan BurstWindow = TimeSpan.FromMinutes(5);
    internal const int MinTokenLength = 24;
    internal const double MinEntropy = 4.5;
    internal const int MaxSources = 50_000;
    internal static readonly TimeSpan History = TimeSpan.FromDays(7);

    /// <summary>How far ahead of the clock an event time is trusted; later claims are clamped to now + this.</summary>
    internal static readonly TimeSpan MaxFutureSkew = TimeSpan.FromMinutes(5);

    /// <summary>Failure timestamps kept per source: counts saturate past the thresholds, so this bounds memory and work.</summary>
    internal const int MaxFailuresPerSource = 2 * LowSlow7d;

    private static readonly Regex Base64Token = new(@"^[A-Za-z0-9+/]{40,}={0,2}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly Regex HexToken = new(@"^[0-9a-fA-F]{48,}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    /// <summary>What Windows itself writes, each in its exact form and length: the raw bytes that a driver adds to its event (no
    /// command line can bring that element in, as Windows escapes the brackets there), a GUID in braces, the id of a store app's
    /// server, the SID of an account as bytes or as text, and the version in the name of a program.</summary>
    private static readonly Regex WindowsOwnText = new(
        @"<Binary>[0-9A-Fa-f]*</Binary>|\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}|(?<=\s-ServerName:[\w.]{1,80}\.)AppX[0-9a-hjkmnp-tv-z]{32}(?=\.mca\b)|" +
        @"\b0105000000000005[0-9A-F]{40}\b|(?<![A-Za-z0-9])S-1-5-21(-[0-9]{1,10}){4}(?![0-9-])|_[0-9]{1,5}(\.[0-9]{1,5}){3}(?=\.exe\b)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>Edge's updater passes its report to itself in base64. Only an administrator can put a program at this path.</summary>
    private const string EdgeUpdater = @"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe";
    private static readonly Regex EdgeReport = new(" /ping PD94bWwg[A-Za-z0-9+/=_-]+", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>The name of an app package, which ends with the 13 characters of its publisher, of a part of Windows itself
    /// (WinSxS), or of the folder of an error report. All are measured part by part.</summary>
    private static readonly Regex WindowsPackage = new(@"(_[0-9a-hjkmnp-tv-z]{13}(![\w.]+|-(In|Out)-(Block|Allow))?|^(amd64|x86|wow64|arm64|msil)_.+_[0-9a-f]{16}_.+_[0-9a-f]{16}|^(AppCrash|AppHang|Critical|NonCritical)_.+_[0-9a-f]{8}_[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})\z", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    // sshd writes the fingerprint of the key at each sign-in. The exact length only: longer text with this prefix is still measured.
    private static readonly Regex KeyFingerprint = new(@"^SHA256:[A-Za-z0-9+/]{43}=?\z", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly string[] FailureMarkers = ["FAIL", "DENIED", "INVALID", "UNAUTHORIZED", "REJECT"];

    private sealed class SourceState
    {
        public readonly Queue<DateTimeOffset> Recent = new();         // last CadenceWindow arrivals (any event)
        public readonly List<DateTimeOffset> Failures = new();        // failure times, sorted, within History of the newest, capped
        public DateTimeOffset LastSeen;
        public DateTimeOffset? CadenceReportedUntil;
        public DateTimeOffset? LastBurstAt;                            // end of the latest burst; suppresses while within History
        public DateTimeOffset? LowSlowReportedAt;                      // newest failure when reported; rearms once it expired
    }

    private readonly Dictionary<string, SourceState> _sources = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    private readonly TimeProvider _time;

    private readonly ProcessLineageTracker? _lineage;

    public BehavioralAnalyzer(TimeProvider? timeProvider = null, ProcessLineageTracker? lineage = null)
    {
        _time = timeProvider ?? TimeProvider.System;
        _lineage = lineage;
    }

    public IReadOnlyList<BehavioralFinding> Observe(TumLogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var findings = new List<BehavioralFinding>();
        string source = string.IsNullOrWhiteSpace(entry.ClientIp) ? "unknown" : entry.ClientIp.Trim();
        // A client-supplied future time would become every window's reference point and expire real history
        // (suppressing the source until the clock catches up), so it is clamped. The sealed record keeps its claim.
        DateTimeOffset now = _time.GetUtcNow();
        DateTimeOffset at = entry.TimestampUtc == default ? now : entry.TimestampUtc;
        if (at > now + MaxFutureSkew)
        {
            at = now + MaxFutureSkew;
        }

        // What an enrolled agent saw programs do on its computer. They always start at a machine's pace, and name long paths,
        // as Windows' own events and the journal of systemd and containerd do.
        bool isAgent = !string.IsNullOrEmpty(entry.AuthenticatedAgentId);
        // Of a decoded event the server notes the source in source_path; the request path is then what the line says, such as a
        // URL that a stranger asked for.
        string? from = entry.Attributes?.GetValueOrDefault("source_path") ?? entry.RequestPath;
        bool programs = isAgent && from?.StartsWith("kernel://", StringComparison.Ordinal) == true;
        // The same logs forwarded over syslog, without an agent, read the same. Only these forms: a web request or any other line
        // that a stranger can fill is measured whole.
        bool forwardedWindows = entry.Attributes?.ContainsKey("EventID") == true &&
                                string.Equals(entry.Attributes?.GetValueOrDefault(TumLogAttributes.LogSourceProduct), "windows", StringComparison.OrdinalIgnoreCase);
        bool windows = forwardedWindows || (isAgent && from?.StartsWith("winevt://", StringComparison.Ordinal) == true);
        bool paths = programs || windows || entry.EventName == "SYSLOG.EVENT" ||
                     (isAgent && from?.StartsWith("journald://", StringComparison.Ordinal) == true);
        // A service that writes its report to the journal of its computer, such as the daily audit of lynis, writes as fast as it
        // works. A line that a reader understood, such as a web server's, keeps its own name and the address of the visitor.
        bool ownPace = programs || (isAgent && from?.StartsWith("journald://", StringComparison.Ordinal) == true &&
                                    entry.EventName?.StartsWith("JOURNALD_", StringComparison.OrdinalIgnoreCase) == true);
        string? payload = entry.PayloadSanitized;
        if (windows && payload is not null)
        {
            payload = WindowsOwnText.Replace(payload, string.Empty);
            if (string.Equals(entry.Attributes?.GetValueOrDefault("Image"), EdgeUpdater, StringComparison.OrdinalIgnoreCase))
            {
                payload = EdgeReport.Replace(payload, string.Empty, 1);
            }
        }

        if (HighEntropyToken(payload, entry.RequestPath, paths) is { } blob)
        {
            findings.Add(new BehavioralFinding
            {
                Kind = BehavioralFindingKinds.HighEntropyPayload,
                Source = source,
                Score = Math.Min(100, 40 + Math.Max(0, blob.Entropy - MinEntropy) * 40 + Math.Min(20, blob.Length / 20.0)),
                Summary = $"{(blob.Encoding == "none" ? "High-entropy" : blob.Encoding)} token ({blob.Length} chars, {blob.Entropy:F2} bits/char) in {entry.EventName}",
                Features = new Dictionary<string, string>
                {
                    ["encoding"] = blob.Encoding,
                    ["tokenLength"] = blob.Length.ToString(CultureInfo.InvariantCulture),
                    ["entropyBitsPerChar"] = blob.Entropy.ToString("F2", CultureInfo.InvariantCulture),
                    ["tokenPrefix"] = blob.Token[..Math.Min(12, blob.Token.Length)]
                }
            });
        }

        lock (_lock)
        {
            var state = StateFor(source, at);
            state.LastSeen = now;   // observation time: a backfilled event must not make an active source look idle to eviction

            if (!ownPace)
            {
                state.Recent.Enqueue(at);
            }

            while (state.Recent.Count > CadenceWindow)
            {
                state.Recent.Dequeue();
            }

            if (!ownPace && state.Recent.Count == CadenceWindow &&
                (state.CadenceReportedUntil is null || at > state.CadenceReportedUntil) &&
                Cadence(state.Recent) is { } cadence)
            {
                state.CadenceReportedUntil = at + TimeSpan.FromMinutes(10);   // one finding per 10-minute episode
                findings.Add(new BehavioralFinding
                {
                    Kind = BehavioralFindingKinds.MachineCadence,
                    Source = source,
                    Score = Math.Min(100, 60 + (MaxMachineCv - cadence.Cv) / MaxMachineCv * 30),
                    Summary = $"{CadenceWindow} events at {cadence.MeanMs:F0} ms mean gap with CV {cadence.Cv:F3}: machine-paced",
                    Features = new Dictionary<string, string>
                    {
                        ["events"] = CadenceWindow.ToString(CultureInfo.InvariantCulture),
                        ["meanGapMs"] = cadence.MeanMs.ToString("F0", CultureInfo.InvariantCulture),
                        ["coefficientOfVariation"] = cadence.Cv.ToString("F3", CultureInfo.InvariantCulture)
                    }
                });
            }

            if (IsFailure(entry) && LowAndSlow(state, at, source) is { } slow)
            {
                findings.Add(slow);
            }
        }

        if (_lineage?.Observe(entry) is { } chain)
        {
            findings.Add(chain);
        }

        return findings;
    }

    /// <summary>
    /// Records a failure and reports low-and-slow pacing. Works on event time in sorted order, so a late (out-of-order)
    /// event neither forms a fake burst nor counts stale history; per-source work and memory are bounded by
    /// <see cref="MaxFailuresPerSource"/>.
    /// </summary>
    private static BehavioralFinding? LowAndSlow(SourceState state, DateTimeOffset at, string source)
    {
        var failures = state.Failures;
        int index = failures.BinarySearch(at);
        index = index < 0 ? ~index : index;
        failures.Insert(index, at);

        DateTimeOffset newest = failures[^1];
        int expired = 0;
        while (expired < failures.Count && newest - failures[expired] > History)
        {
            expired++;
        }

        expired = Math.Max(expired, failures.Count - MaxFailuresPerSource);
        failures.RemoveRange(0, expired);
        index -= expired;
        if (index < 0)
        {
            return null;   // a late event older than the history window
        }

        // A burst: BurstCount consecutive failures (in time order) spanning at most BurstWindow, including this one.
        for (int start = Math.Max(0, index - BurstCount + 1); start <= index && start + BurstCount - 1 < failures.Count; start++)
        {
            DateTimeOffset end = failures[start + BurstCount - 1];
            if (end - failures[start] <= BurstWindow && (state.LastBurstAt is null || end > state.LastBurstAt))
            {
                state.LastBurstAt = end;
            }
        }

        if (state.LowSlowReportedAt is { } reported && newest - reported > History)
        {
            state.LowSlowReportedAt = null;   // the reported episode has left the history: a new one may be reported
        }

        bool burstInHistory = state.LastBurstAt is { } burst && newest - burst <= History;
        int in24h = failures.Count(t => newest - t <= TimeSpan.FromHours(24));
        int in7d = failures.Count;

        // Bursts are Sigma's job; this catches the attacker who never forms one.
        if (burstInHistory || state.LowSlowReportedAt is not null || (in24h < LowSlow24h && in7d < LowSlow7d))
        {
            return null;
        }

        state.LowSlowReportedAt = newest;
        int peak = 0;
        for (int lo = 0, hi = 0; hi < failures.Count; hi++)
        {
            while (failures[hi] - failures[lo] > BurstWindow)
            {
                lo++;
            }

            peak = Math.Max(peak, hi - lo + 1);
        }

        return new BehavioralFinding
        {
            Kind = BehavioralFindingKinds.LowAndSlow,
            Source = source,
            Score = Math.Min(100, 50 + in24h + in7d / 4.0),
            Summary = $"{in24h} failures in 24 h / {in7d} in 7 d, never {BurstCount} within {BurstWindow.TotalMinutes:F0} min: paced under burst thresholds",
            Features = new Dictionary<string, string>
            {
                ["failures24h"] = in24h.ToString(CultureInfo.InvariantCulture),
                ["failures7d"] = in7d.ToString(CultureInfo.InvariantCulture),
                ["maxInBurstWindow"] = peak.ToString(CultureInfo.InvariantCulture)
            }
        };
    }

    private SourceState StateFor(string source, DateTimeOffset at)
    {
        if (!_sources.TryGetValue(source, out var state))
        {
            if (_sources.Count >= MaxSources)
            {
                // Evict the least recently seen 10% in one pass (amortized).
                foreach (var key in _sources.OrderBy(kv => kv.Value.LastSeen).Take(MaxSources / 10).Select(kv => kv.Key).ToList())
                {
                    _sources.Remove(key);
                }
            }

            state = new SourceState { LastSeen = at };
            _sources[source] = state;
        }

        return state;
    }

    private static (double MeanMs, double Cv)? Cadence(Queue<DateTimeOffset> arrivals)
    {
        Span<long> ticks = stackalloc long[CadenceWindow];
        int count = 0;
        foreach (var arrival in arrivals)
        {
            ticks[count++] = arrival.UtcTicks;
        }

        ticks[..count].Sort();
        int gapCount = count - 1;
        double sum = 0;
        for (int i = 0; i < gapCount; i++)
        {
            sum += (ticks[i + 1] - ticks[i]) / (double)TimeSpan.TicksPerMillisecond;
        }

        double mean = sum / gapCount;
        if (mean <= 0 || mean >= MaxMachineMeanGap.TotalMilliseconds)
        {
            return null;
        }

        double sqDiffSum = 0;
        for (int i = 0; i < gapCount; i++)
        {
            double diff = ((ticks[i + 1] - ticks[i]) / (double)TimeSpan.TicksPerMillisecond) - mean;
            sqDiffSum += diff * diff;
        }

        double sd = Math.Sqrt(sqDiffSum / gapCount);
        double cv = sd / mean;
        return cv < MaxMachineCv ? (mean, cv) : null;
    }

    private static bool IsFailure(TumLogEntry e)
    {
        string name = e.EventName ?? string.Empty;
        return FailureMarkers.Any(m => name.Contains(m, StringComparison.OrdinalIgnoreCase)) ||
               e.StatusCode is 401 or 403;
    }

    /// <summary>The most suspicious token: one at or above the entropy threshold, or a long base64/hex blob (encoded
    /// data such as UTF-16 PowerShell has lower per-char entropy but is still an obfuscation signal).</summary>
    private static (string Token, int Length, double Entropy, string Encoding)? HighEntropyToken(string? primary, string? secondary, bool paths)
    {
        (string Token, int Length, double Entropy, string Encoding)? best = null;
        ScanHighEntropyTokens(primary, paths, ref best);
        ScanHighEntropyTokens(secondary, paths, ref best);
        return best;
    }

    private static void ScanHighEntropyTokens(string? text, bool paths, ref (string Token, int Length, double Entropy, string Encoding)? best)
    {
        if (string.IsNullOrEmpty(text) || text.Length < MinTokenLength)
        {
            return;
        }

        ReadOnlySpan<char> span = text.AsSpan();
        int i = 0;
        while (i < span.Length)
        {
            while (i < span.Length && IsTokenDelimiter(span[i]))
            {
                i++;
            }

            int start = i;
            while (i < span.Length && !IsTokenDelimiter(span[i]))
            {
                i++;
            }

            int len = i - start;
            if (len < MinTokenLength)
            {
                continue;
            }

            // Key separators: '=' followed by more token ("data=QUJD"), never trailing base64 padding ("QUJD==").
            ReadOnlySpan<char> outer = span.Slice(start, len);
            int subStart = 0;
            int j = 0;
            while (j < outer.Length)
            {
                if (outer[j] != '=')
                {
                    j++;
                    continue;
                }

                int eqEnd = j;
                while (eqEnd < outer.Length && outer[eqEnd] == '=')
                {
                    eqEnd++;
                }

                if (eqEnd == outer.Length)
                {
                    break;
                }

                EvaluateCandidateToken(outer.Slice(subStart, j - subStart), paths, ref best);
                subStart = eqEnd;
                j = eqEnd;
            }

            EvaluateCandidateToken(outer.Slice(subStart), paths, ref best);
        }
    }

    private static bool IsTokenDelimiter(char c)
        => char.IsWhiteSpace(c) || c is '"' or '\'' or '<' or '>' or '(' or ')' or ',' or ';' or '&' or '|' or '?';

    private static void EvaluateCandidateToken(ReadOnlySpan<char> candidate, bool paths, ref (string Token, int Length, double Entropy, string Encoding)? best)
    {
        // Before anything is cut at a slash: half of all fingerprints hold one.
        if (candidate.Length <= 51 && KeyFingerprint.IsMatch(candidate))
        {
            return;
        }

        if (paths && IsSystemdUnit(candidate))
        {
            // The unit of a mount is its path with '-' for '/': var-lib-docker-overlay2-<id>-merged.mount
            foreach (Range part in candidate.SplitAny('-', '/', '\\'))
            {
                EvaluateCandidateToken(candidate[part], paths: false, ref best);
            }

            return;
        }

        if (paths && candidate.Length <= 260 && WindowsPackage.IsMatch(candidate))
        {
            foreach (Range part in candidate.SplitAny('_', '.'))
            {
                EvaluateCandidateToken(candidate[part], paths: false, ref best);
            }

            return;
        }

        if (paths && candidate.ContainsAny('/', '\\'))
        {
            // A path is measured name by name, as its length alone gives it many different characters. Base64 may hold a
            // slash too: it is still known as a whole, unless it begins with one, and its parts are long.
            foreach (Range part in candidate.SplitAny('/', '\\'))
            {
                EvaluateCandidateToken(candidate[part], paths, ref best);
            }

            if (candidate[0] == '/' || EncodingOf(candidate.ToString()) == "none")
            {
                return;
            }
        }

        if (candidate.Length < MinTokenLength || candidate[0] == '[' /* redaction markers */)
        {
            return;
        }

        string token = candidate.ToString();
        double h = ShannonEntropy(token);
        string encoding = EncodingOf(token);
        if ((h >= MinEntropy || encoding != "none") && (best is null || h > best.Value.Entropy))
        {
            best = (token, token.Length, h, encoding);
        }
    }

    private static bool IsSystemdUnit(ReadOnlySpan<char> candidate)
    {
        candidate = candidate.TrimEnd(":.");
        return candidate.EndsWith(".mount", StringComparison.Ordinal) || candidate.EndsWith(".scope", StringComparison.Ordinal) ||
               candidate.EndsWith(".service", StringComparison.Ordinal) || candidate.EndsWith(".slice", StringComparison.Ordinal);
    }

    private static string EncodingOf(string token)
    {
        try
        {
            if (HexToken.IsMatch(token))
            {
                // Exact SHA-256/512 lengths are file or record hashes (FIM, ledger), not encoded payloads, in any case
                // mix: checked before base64, which would otherwise accept a digest with one upper-case letter.
                return token.Length is 64 or 128 ? "none" : "hex";
            }

            if (Base64Token.IsMatch(token) && token.Length % 4 == 0 &&
                Convert.TryFromBase64String(token, new byte[token.Length], out _) &&
                token.Any(char.IsUpper) && token.Any(char.IsLower) && token.Any(char.IsDigit))
            {
                return "base64";
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return "none";
    }

    internal static double ShannonEntropy(string s)
    {
        var counts = new Dictionary<char, int>();
        foreach (char c in s)
        {
            counts[c] = counts.TryGetValue(c, out int n) ? n + 1 : 1;
        }

        double h = 0;
        foreach (int n in counts.Values)
        {
            double p = (double)n / s.Length;
            h -= p * Math.Log2(p);
        }

        return h;
    }
}
