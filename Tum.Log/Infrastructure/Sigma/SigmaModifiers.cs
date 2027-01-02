// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>How a (possibly transformed) value is compared with the field.</summary>
    public enum SigmaMatch { Exact, Contains, StartsWith, EndsWith, Regex, Cidr }

    /// <summary>
    /// A parsed Sigma value-modifier chain (the part after the field name: <c>Field|base64offset|contains|all</c>).
    /// Supported: <c>contains</c>, <c>startswith</c>, <c>endswith</c>, <c>re</c>, <c>cidr</c>, <c>all</c>, <c>base64</c>,
    /// <c>base64offset</c>, <c>windash</c>. Anything else rejects the rule instead of silently matching exactly.
    /// </summary>
    public sealed class SigmaModifiers
    {
        /// <summary>Per-match regex budget: a pathological pattern or input cannot stall ingestion (ReDoS).</summary>
        public static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

        internal static readonly MethodInfo RegexIsMatchMethod =
            typeof(SigmaModifiers).GetMethod(nameof(SafeIsMatch), BindingFlags.NonPublic | BindingFlags.Static)!;

        internal static readonly MethodInfo CidrContainsMethod =
            typeof(SigmaModifiers).GetMethod(nameof(CidrContains), BindingFlags.NonPublic | BindingFlags.Static)!;

        internal static readonly MethodInfo WildcardMatchMethod =
            typeof(SigmaModifiers).GetMethod(nameof(WildcardMatchPlan), BindingFlags.NonPublic | BindingFlags.Static)!;

        private static readonly string[] DashVariants = { "-", "/", "–", "—", "―" };
        private static readonly Regex WindowsDashRegex = new(@"(?<!\w)[-/–—―](?=\w)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

        public SigmaMatch Match { get; private set; } = SigmaMatch.Exact;
        public bool All { get; private set; }
        public bool Base64 { get; private set; }
        public bool Base64Offset { get; private set; }
        public bool WindowsDash { get; private set; }
        public bool IgnoreCase { get; private set; }

        public static bool TryParse(IEnumerable<string> rawModifiers, out SigmaModifiers modifiers, out string? error)
        {
            modifiers = new SigmaModifiers();
            error = null;
            foreach (string raw in rawModifiers)
            {
                string modifier = raw.Trim().ToLowerInvariant();
                switch (modifier)
                {
                    case "contains": error = modifiers.SetMatch(SigmaMatch.Contains); break;
                    case "startswith": error = modifiers.SetMatch(SigmaMatch.StartsWith); break;
                    case "endswith": error = modifiers.SetMatch(SigmaMatch.EndsWith); break;
                    case "re": error = modifiers.SetMatch(SigmaMatch.Regex); break;
                    case "cidr": error = modifiers.SetMatch(SigmaMatch.Cidr); break;
                    case "all": modifiers.All = true; break;
                    case "base64": modifiers.Base64 = true; break;
                    case "base64offset": modifiers.Base64Offset = true; break;
                    case "windash": modifiers.WindowsDash = true; break;
                    case "i": modifiers.IgnoreCase = true; break;
                    default:
                        error = $"unsupported Sigma modifier '{raw.Trim()}'";
                        break;
                }

                if (error != null)
                {
                    return false;
                }
            }

            if (modifiers.IgnoreCase && modifiers.Match != SigmaMatch.Regex)
            {
                error = "modifier 'i' can only be used with 're'";
                return false;
            }

            if ((modifiers.Base64 || modifiers.Base64Offset) && modifiers.Match is SigmaMatch.Regex or SigmaMatch.Cidr)
            {
                error = "base64/base64offset cannot be combined with re or cidr";
                return false;
            }

            if (modifiers.Base64 && modifiers.Base64Offset)
            {
                error = "base64 and base64offset are mutually exclusive";
                return false;
            }

            return true;
        }

        private string? SetMatch(SigmaMatch match)
        {
            if (Match != SigmaMatch.Exact && Match != match)
            {
                return $"conflicting Sigma match modifiers '{Match}' and '{match}'";
            }

            Match = match;
            return null;
        }

        /// <summary>The literal values to compare for one rule value, after windash and base64 transforms (any one matching counts).</summary>
        public IEnumerable<string> ExpandValue(string value)
        {
            IEnumerable<string> values = WindowsDash ? ExpandWindowsDash(value) : new[] { value };
            if (Base64)
            {
                values = values.Select(v => Convert.ToBase64String(Encoding.UTF8.GetBytes(v)));
            }
            else if (Base64Offset)
            {
                values = values.SelectMany(Base64OffsetVariants);
            }

            return values.Distinct(StringComparer.Ordinal).ToList();
        }

        /// <summary>Dash positions expanded per value: 5^n variants. ponytail: cap; switch to a regex matcher if rules need more.</summary>
        internal const int MaxWindowsDashPositions = 4;

        /// <summary>
        /// Every permutation of Windows dash forms (<c>-</c>, <c>/</c>, en/em dash, bar) over the command-line flag dashes
        /// at word starts: each position varies independently, as the Sigma spec requires. Empty when the value has more
        /// than <see cref="MaxWindowsDashPositions"/> positions (the rule is then rejected rather than half-matched).
        /// </summary>
        internal static IEnumerable<string> ExpandWindowsDash(string value)
        {
            var positions = WindowsDashRegex.MatchesRetrying(value);   // a pause of a busy computer must not drop the rule
            if (positions.Count > MaxWindowsDashPositions)
            {
                return Array.Empty<string>();
            }

            IEnumerable<string> results = new[] { string.Empty };
            int copied = 0;
            foreach (Match position in positions)
            {
                string literal = value[copied..position.Index];
                results = results.SelectMany(prefix => DashVariants.Select(dash => prefix + literal + dash)).ToList();
                copied = position.Index + position.Length;
            }

            string tail = value[copied..];
            return results.Select(prefix => prefix + tail).ToList();
        }

        /// <summary>
        /// The three base64 encodings of <paramref name="value"/> as it would appear at byte offsets 0, 1 and 2 inside a larger
        /// encoded blob, trimmed to the characters that don't depend on the surrounding bytes (same scheme as pySigma).
        /// </summary>
        internal static IEnumerable<string> Base64OffsetVariants(string value)
        {
            byte[] raw = Encoding.UTF8.GetBytes(value);
            int[] startOffsets = { 0, 2, 3 };
            int?[] endOffsets = { null, -3, -2 };
            for (int i = 0; i < 3; i++)
            {
                byte[] shifted = new byte[i + raw.Length];
                Array.Fill(shifted, (byte)' ', 0, i);
                raw.CopyTo(shifted, i);
                string encoded = Convert.ToBase64String(shifted);

                int start = startOffsets[i];
                int? endOffset = endOffsets[(raw.Length + i) % 3];
                int end = endOffset is int e ? encoded.Length + e : encoded.Length;
                if (end > start)
                {
                    yield return encoded[start..end];
                }
            }
        }

        internal static bool TryCreateRegex(string pattern, out Regex regex, out string? error)
            => TryCreateRegex(pattern, ignoreCase: false, out regex, out error);

        // The explanation of an event asks for every pattern of every rule again. A Regex never changes, so all can share it.
        // ponytail: emptied when full instead of dropping the oldest; enough while the rules on a server number thousands.
        private const int MaxSharedRegexes = 20_000;
        private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string Pattern, bool IgnoreCase), Regex> SharedRegexes = new();

        internal static bool TryCreateRegex(string pattern, bool ignoreCase, out Regex regex, out string? error)
        {
            if (SharedRegexes.TryGetValue((pattern, ignoreCase), out regex!))
            {
                error = null;
                return true;
            }

            try
            {
                var options = RegexOptions.CultureInvariant | (ignoreCase ? RegexOptions.IgnoreCase : RegexOptions.None);
                regex = new Regex(pattern, options, RegexTimeout);
                if (SharedRegexes.Count >= MaxSharedRegexes)
                {
                    SharedRegexes.Clear();
                }

                SharedRegexes[(pattern, ignoreCase)] = regex;
                error = null;
                return true;
            }
            catch (ArgumentException ex)
            {
                regex = null!;
                error = $"invalid regular expression '{pattern}': {ex.Message}";
                return false;
            }
        }

        internal sealed class WildcardPlan
        {
            public readonly bool HasStar;
            public readonly WildcardSegment? Prefix;
            public readonly WildcardSegment? Suffix;
            public readonly WildcardSegment[] Middle;

            public WildcardPlan(bool hasStar, WildcardSegment? prefix, WildcardSegment? suffix, WildcardSegment[] middle)
            {
                HasStar = hasStar;
                Prefix = prefix;
                Suffix = suffix;
                Middle = middle;
            }
        }

        internal sealed class WildcardSegment
        {
            public readonly string? Literal; // non-null when the segment has no '?' wildcards
            public readonly char[] Chars;    // used when '?' is present
            public readonly bool[] IsAny;    // true at positions with '?'
            public int Length => Literal?.Length ?? Chars.Length;

            public WildcardSegment(string literal)
            {
                Literal = literal;
                Chars = Array.Empty<char>();
                IsAny = Array.Empty<bool>();
            }

            public WildcardSegment(char[] chars, bool[] isAny)
            {
                Literal = null;
                Chars = chars;
                IsAny = isAny;
            }
        }

        /// <summary>
        /// A wildcard, an escaped one, or an escaped backslash: Sigma writes one backslash as <c>\</c> or <c>\\</c>.
        /// </summary>
        internal static bool ContainsWildcardOrEscape(string value)
            => value.IndexOfAny(['*', '?']) >= 0 || value.Contains(@"\\", StringComparison.Ordinal);

        /// <summary>
        /// Compiles a Sigma string value containing <c>*</c>/<c>?</c> wildcards (or <c>\*</c>/<c>\?</c> escapes)
        /// into a segment-based linear-time <see cref="WildcardPlan"/>, or returns <paramref name="unescapedLiteral"/>
        /// when all wildcard characters were escaped.
        /// </summary>
        internal static bool TryCompileWildcard(
            string pattern,
            SigmaMatch matchMode,
            bool normalizeLiterals,
            out WildcardPlan plan,
            out string? unescapedLiteral)
        {
            var segments = new List<WildcardSegment>();
            var segChars = new List<char>();
            var segIsAny = new List<bool>();
            var literalRun = new StringBuilder(pattern.Length);
            bool hasWildcard = false;
            bool hasStar = false;

            if (matchMode is SigmaMatch.Contains or SigmaMatch.EndsWith)
            {
                hasStar = true;
                segments.Add(new WildcardSegment(string.Empty));
            }

            for (int i = 0; i < pattern.Length; i++)
            {
                char c = pattern[i];
                if (c == '\\' && i + 1 < pattern.Length && pattern[i + 1] is '*' or '?' or '\\')
                {
                    literalRun.Append(pattern[++i]);
                }
                else if (c == '*')
                {
                    hasWildcard = true;
                    hasStar = true;
                    FlushSegmentLiteralRun(literalRun, segChars, segIsAny, normalizeLiterals);
                    segments.Add(BuildSegment(segChars, segIsAny));
                    segChars.Clear();
                    segIsAny.Clear();
                }
                else if (c == '?')
                {
                    hasWildcard = true;
                    FlushSegmentLiteralRun(literalRun, segChars, segIsAny, normalizeLiterals);
                    segChars.Add('\0');
                    segIsAny.Add(true);
                }
                else
                {
                    literalRun.Append(c);
                }
            }

            FlushSegmentLiteralRun(literalRun, segChars, segIsAny, normalizeLiterals);

            if (matchMode is SigmaMatch.Contains or SigmaMatch.StartsWith)
            {
                hasStar = true;
                segments.Add(BuildSegment(segChars, segIsAny));
                segChars.Clear();
                segIsAny.Clear();
                segments.Add(new WildcardSegment(string.Empty));
            }
            else
            {
                segments.Add(BuildSegment(segChars, segIsAny));
            }

            if (!hasWildcard)
            {
                // When Contains/EndsWith added a leading empty segment, the literal is in segments[^1] (or segChars before EndsWith/Contains).
                // For Contains and StartsWith, segments[^2] holds the literal before the trailing empty segment; for EndsWith/Exact, segments[^1] holds it.
                int literalIdx = matchMode is SigmaMatch.Contains or SigmaMatch.StartsWith ? segments.Count - 2 : segments.Count - 1;
                unescapedLiteral = segments[literalIdx].Literal ?? string.Empty;
                plan = null!;
                return false;
            }

            unescapedLiteral = null;
            if (!hasStar)
            {
                plan = new WildcardPlan(hasStar: false, prefix: segments[0], suffix: null, middle: Array.Empty<WildcardSegment>());
                return true;
            }

            WildcardSegment prefix = segments[0];
            WildcardSegment suffix = segments[^1];
            var middleList = new List<WildcardSegment>(Math.Max(0, segments.Count - 2));
            for (int i = 1; i < segments.Count - 1; i++)
            {
                if (segments[i].Length > 0)
                {
                    middleList.Add(segments[i]);
                }
            }

            plan = new WildcardPlan(hasStar: true, prefix, suffix, middleList.ToArray());
            return true;
        }

        private static void FlushSegmentLiteralRun(
            StringBuilder literalRun,
            List<char> segChars,
            List<bool> segIsAny,
            bool normalize)
        {
            if (literalRun.Length == 0)
            {
                return;
            }

            string text = literalRun.ToString();
            literalRun.Clear();
            if (normalize)
            {
                text = SigmaEvasionNormalizer.Normalize(text);
            }

            foreach (char ch in text)
            {
                segChars.Add(ch);
                segIsAny.Add(false);
            }
        }

        private static WildcardSegment BuildSegment(List<char> segChars, List<bool> segIsAny)
        {
            if (segChars.Count == 0)
            {
                return new WildcardSegment(string.Empty);
            }

            for (int i = 0; i < segIsAny.Count; i++)
            {
                if (segIsAny[i])
                {
                    return new WildcardSegment(segChars.ToArray(), segIsAny.ToArray());
                }
            }

            return new WildcardSegment(new string(segChars.ToArray()));
        }

        internal static bool WildcardMatchPlan(WildcardPlan plan, string input)
        {
            ReadOnlySpan<char> text = input.AsSpan();
            if (!plan.HasStar)
            {
                var exact = plan.Prefix!;
                return text.Length == exact.Length && SegmentMatchesAt(text, 0, exact);
            }

            int pos = 0;
            if (plan.Prefix is { Length: > 0 } prefix)
            {
                if (text.Length < prefix.Length || !SegmentMatchesAt(text, 0, prefix))
                {
                    return false;
                }
                pos = prefix.Length;
            }

            int end = text.Length;
            if (plan.Suffix is { Length: > 0 } suffix)
            {
                int suffixStart = text.Length - suffix.Length;
                if (suffixStart < pos || !SegmentMatchesAt(text, suffixStart, suffix))
                {
                    return false;
                }
                end = suffixStart;
            }

            foreach (var seg in plan.Middle)
            {
                if (seg.Literal != null)
                {
                    int idx = text.Slice(pos, end - pos).IndexOf(seg.Literal.AsSpan(), StringComparison.OrdinalIgnoreCase);
                    if (idx < 0)
                    {
                        return false;
                    }
                    pos += idx + seg.Length;
                }
                else
                {
                    int limit = end - seg.Length;
                    int found = -1;
                    for (int p = pos; p <= limit; p++)
                    {
                        if (SegmentMatchesAt(text, p, seg))
                        {
                            found = p;
                            break;
                        }
                    }
                    if (found < 0)
                    {
                        return false;
                    }
                    pos = found + seg.Length;
                }
            }

            return true;
        }

        private static bool SegmentMatchesAt(ReadOnlySpan<char> text, int offset, WildcardSegment seg)
        {
            if (seg.Literal != null)
            {
                return text.Slice(offset, seg.Literal.Length).Equals(seg.Literal.AsSpan(), StringComparison.OrdinalIgnoreCase);
            }

            for (int i = 0; i < seg.Chars.Length; i++)
            {
                if (!seg.IsAny[i] && char.ToUpperInvariant(text[offset + i]) != char.ToUpperInvariant(seg.Chars[i]))
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// A match that runs out of its time budget twice counts as no match rather than stalling ingestion. Once is not
        /// enough: the budget is wall-clock time, and on a busy CPU a rule would miss an ordinary event.
        /// </summary>
        private static bool SafeIsMatch(Regex regex, string[][] required, string input)
        {
            foreach (string[] words in required)
            {
                if (!ContainsAny(input, words) && !input.Contains(SigmaRegexLiterals.KelvinSign))
                {
                    return false;
                }
            }

            try
            {
                return RegexRetry.Once((regex, input), static x => x.regex.IsMatch(x.input));
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        private static bool ContainsAny(string input, string[] words)
        {
            foreach (string word in words)
            {
                if (input.Contains(word, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool CidrContains(IPNetwork network, string input)
        {
            if (!IPAddress.TryParse(input.Trim(), out var address))
            {
                return false;
            }

            if (address.IsIPv4MappedToIPv6 && network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                address = address.MapToIPv4();
            }

            return network.Contains(address);
        }
    }
}
