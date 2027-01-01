// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// AI-powered PII detection and redaction engine for Thai and international compliance.
    /// Recognizes Thai National IDs via Modulo-11, Credit Cards via Luhn, Passports, Phones, Emails, and Secrets.
    /// </summary>
    public partial class TumPiiSanitizer : ITumPiiSanitizer
    {
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
        // A whole run of digit groups joined by single separators. IDs and cards are searched inside it group by group
        // (MaskInDigitRuns), so a checksum-rejected window never hides a valid number that overlaps it.
        private static readonly Regex DigitRunRegex = new(@"(?<![0-9])[0-9](?:[ .-]?[0-9])*", RegexOptions.Compiled, RegexTimeout);
        // Instead of \b and \w: to .NET a Thai letter is a word character too, so there is no \b between it and a value
        // written without a space, as Thai is. Fullwidth ones count, so the canonical pass sees such a value whole.
        private const string WordChar = @"[A-Za-z0-9_\uFF10-\uFF19\uFF21-\uFF3A\uFF3F\uFF41-\uFF5A]";
        // Not the first part of a GUID, such as E3514235-4B06-11D1-...: rules look for well-known ones.
        private static readonly Regex PassportRegex = new($@"(?<!{WordChar})[A-Z]{{1,2}}\d{{7,8}}(?!{WordChar}|\d|-[0-9A-Fa-f]{{4}}-)", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex ThaiPhoneRegex = new($@"(?:(?<!\d)0[689](?:[ .-]?\d){{8}}|(?<!{WordChar})\+66[ .-]?[689](?:[ .-]?\d){{8}})(?!\d)", RegexOptions.Compiled, RegexTimeout);   // separators anywhere after the 0/+66 prefix digit
        private static readonly Regex PhoneSeparatorRegex = new(@"[ .+-]", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex EmailRegex = new($@"(?<!{WordChar})(?={WordChar})[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{{2,}}(?!{WordChar})", RegexOptions.Compiled, RegexTimeout);
        // An address as pass 1 may see it: also with fullwidth or format characters.
        private static readonly Regex RawEmailRegex = new(
            $@"(?<!{WordChar})(?={WordChar})[A-Za-z0-9._%+\-\uFF05\uFF0B\uFF0D\uFF0E\uFF10-\uFF19\uFF21-\uFF3A\uFF3F\uFF41-\uFF5A\p{{Cf}}]+[@\uFF20][A-Za-z0-9.\-\uFF0D\uFF0E\uFF10-\uFF19\uFF21-\uFF3A\uFF41-\uFF5A\p{{Cf}}]+[.\uFF0E]\p{{Cf}}*[A-Za-z\uFF21-\uFF3A\uFF41-\uFF5A]+",
            RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex BearerJwtRegex = new(@"Bearer\s+(eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+)", RegexOptions.Compiled, RegexTimeout);
        private static readonly HashSet<string> SensitiveJsonKeys = new(StringComparer.OrdinalIgnoreCase)
        {
            "password",
            "secret",
            "apiKey",
            "api_key",
            "token",
            "access_token",
            "private_key",
            "pin"
        };

        internal const int MaxEvidenceChecks = 500;
        private const string Stars = "***";

        private readonly TumLogOptions? _options;
        private readonly IPiiDetector[] _packDetectors = Array.Empty<IPiiDetector>();

        /// <summary>
        /// Initializes a new instance of <see cref="TumPiiSanitizer"/> with optional live PDPA policy options.
        /// </summary>
        public TumPiiSanitizer(TumLogOptions? options = null)
        {
            _options = options;
        }

        /// <summary>
        /// Same, plus the identifier detectors of the registered jurisdiction packs. The Thai national ID is always
        /// detected, with or without a pack.
        /// </summary>
        public TumPiiSanitizer(TumLogOptions? options, IEnumerable<IJurisdictionPack> jurisdictionPacks)
            : this(options)
        {
            ArgumentNullException.ThrowIfNull(jurisdictionPacks);
            _packDetectors = jurisdictionPacks.SelectMany(p => p.PiiDetectors).Where(d => d is not ThaiNationalIdDetector).ToArray();
        }

        private TumPiiSanitizer(IPiiDetector[] packDetectors) => _packDetectors = packDetectors;

        /// <summary>The same detectors with every masking switch on.</summary>
        internal TumPiiSanitizer WithEveryRuleOn() => new(_packDetectors);

        private bool IsCategoryEnabled(PiiType type)
        {
            if (_options == null) return true;
            if (!_options.EnableAutoPiiMasking) return false;

            return type switch
            {
                PiiType.ThaiNationalId => _options.MaskThaiNationalId,
                PiiType.CreditCardNumber => _options.MaskCreditCard,
                PiiType.PhoneNumber => _options.MaskPhoneNumber,
                PiiType.EmailAddress => _options.MaskEmailAddress,
                PiiType.PassportNumber => _options.MaskPassportNumber,
                PiiType.BearerToken => _options.MaskBearerToken,
                PiiType.SecretOrPassword => _options.MaskSecretsAndPasswords,
                _ => true
            };
        }

        /// <inheritdoc />
        public (string SanitizedText, List<PiiDetectionResult> Detections) SanitizeText(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return (string.Empty, new List<PiiDetectionResult>());
            }

            if (_options != null && !_options.EnableAutoPiiMasking)
            {
                return (input, new List<PiiDetectionResult>());
            }

            try
            {
                return SanitizeOnce(input);
            }
            catch (RegexMatchTimeoutException)
            {
                // The timeout is wall-clock: a GC pause or a busy CPU can push an ordinary match past it (TS-143,
                // about 1 in 1.5M under load). Retry once; input that really backtracks times out again and fails closed.
                return SanitizeOnce(input);
            }
        }

        private (string SanitizedText, List<PiiDetectionResult> Detections) SanitizeOnce(string input)
        {
            var detections = new List<PiiDetectionResult>();
            string emailStars = Stars;
            // Pass 1 on the original text (secret boundaries intact), pass 2 on its canonical form for
            // obfuscated values (fullwidth, zero-width). Pass 1 masks first, so nothing is reported twice.
            string sanitized = SanitizeCore(input, detections, ref emailStars, canonicalPass: false, out bool hasNonAscii);
            if (hasNonAscii)
            {
                string canonical = Canonicalize(sanitized);
                if (!ReferenceEquals(canonical, sanitized))
                {
                    sanitized = SanitizeCore(canonical, detections, ref emailStars, canonicalPass: true, out _);
                }

                sanitized = sanitized.Replace(emailStars, Stars, StringComparison.Ordinal);
            }

            // Addresses are masked by now, so a passport number in the domain of one can go too.
            // Whatever the email switch says now: it may have been turned off since the passport rule left the address alone.
            if (sanitized.Contains('@', StringComparison.Ordinal) && IsCategoryEnabled(PiiType.PassportNumber))
            {
                sanitized = MaskWithEvidence(sanitized, detections, (text, found) => MaskPassports(text, found));
            }

            // Identifiers of other registered jurisdictions, strictly after every built-in rule: whatever a pack
            // matches, it cannot break up a value that a built-in rule would have masked.
            if (_packDetectors.Length > 0)
            {
                int digits = sanitized.Count(char.IsAsciiDigit);
                foreach (var detector in _packDetectors)
                {
                    if (digits >= detector.MinDigits && IsCategoryEnabled(detector.Type))
                    {
                        sanitized = MaskWithEvidence(sanitized, detections, detector.Mask);
                    }
                }
            }

            return (sanitized, detections);
        }

        /// <summary>
        /// Applies a rule that runs after others. A snippet recorded earlier that is no longer in the text held
        /// something this rule masked (say, in the domain of an address): it is stored with the log entry, so it goes too.
        /// </summary>
        private static string MaskWithEvidence(string text, List<PiiDetectionResult> detections, Func<string, List<PiiDetectionResult>, string> mask)
        {
            int known = detections.Count;
            string masked = mask(text, detections);
            if (masked == text)
            {
                return masked;
            }

            // ponytail: one search of the text per snippet, so at most MaxEvidenceChecks of them; evidence beyond that is
            // withheld unchecked. Track the changed spans if a text with that many values has to keep all its evidence.
            int searches = 0;
            foreach (var earlier in detections.Take(known))
            {
                if (++searches > MaxEvidenceChecks || !masked.Contains(earlier.MaskedSnippet, StringComparison.Ordinal))
                {
                    earlier.MaskedSnippet = "[REDACTED]";
                }
            }

            return masked;
        }

        /// <summary>Masks passport numbers outside addresses: one replaced inside an address would leave the rest of it readable.</summary>
        private static string MaskPassportsOutsideEmails(string input, List<PiiDetectionResult> detections)
        {
            var output = new StringBuilder(input.Length);
            int copied = 0;
            foreach (Match address in RawEmailRegex.Matches(input))
            {
                output.Append(MaskPassports(input[copied..address.Index], detections, copied)).Append(address.ValueSpan);
                copied = address.Index + address.Length;
            }

            return output.Append(MaskPassports(input[copied..], detections, copied)).ToString();
        }

        /// <param name="canonicalPass">
        /// True for the second pass, whose input already went through the first: only there are this call's own masks
        /// recognized and skipped. In the first pass nothing the caller supplied is trusted as a mask.
        /// </param>
        /// <param name="input">Text to mask.</param>
        /// <param name="detections">Receives one entry per masked value.</param>
        /// <param name="emailStars">What the first pass writes for the stars of an email mask, so the second pass knows its masks from the caller's.</param>
        /// <param name="hasNonAscii">True when <paramref name="input"/> contains any non-ASCII character (requiring canonicalization).</param>
        private string SanitizeCore(string input, List<PiiDetectionResult> detections, ref string emailStars, bool canonicalPass, out bool hasNonAscii)
        {
            string sanitized = input;

            // Single-pass character inventory so rules that cannot possibly match skip regex execution.
            int asciiDigits = 0;
            int totalDigits = 0;
            bool hasAsciiUpper = false;
            bool hasAt = false;
            bool hasDot = false;
            bool hasQuote = false;
            bool hasColon = false;
            hasNonAscii = false;

            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                if (c < 0x80)
                {
                    if (c is >= '0' and <= '9')
                    {
                        asciiDigits++;
                        totalDigits++;
                    }
                    else if (c is >= 'A' and <= 'Z')
                    {
                        hasAsciiUpper = true;
                    }
                    else if (c == '@')
                    {
                        hasAt = true;
                    }
                    else if (c == '.')
                    {
                        hasDot = true;
                    }
                    else if (c == '"')
                    {
                        hasQuote = true;
                    }
                    else if (c == ':')
                    {
                        hasColon = true;
                    }
                }
                else
                {
                    hasNonAscii = true;
                    if (char.IsDigit(c))
                    {
                        totalDigits++;
                    }
                }
            }

            // 1. Bearer JWT Tokens
            if (hasAsciiUpper && hasDot && IsCategoryEnabled(PiiType.BearerToken) &&
                sanitized.Contains("Bearer", StringComparison.Ordinal))
            sanitized = BearerJwtRegex.Replace(sanitized, match =>
            {
                string raw = match.Groups[1].Value;
                string masked = "eyJ***[REDACTED_JWT]***";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.BearerToken,
                    MaskedSnippet = masked,
                    ConfidenceScore = 1.0,
                    CharacterOffset = match.Index
                });
                return $"Bearer {masked}";
            });

            // 2. Sensitive JSON / Key-Value Secrets & Passwords (preserve JSON key cleanly, decode JSON escapes)
            if (hasQuote && hasColon && IsCategoryEnabled(PiiType.SecretOrPassword))
            {
                sanitized = MaskJsonSecrets(sanitized, detections, canonicalPass);
            }

            // 3. Thai National ID (13 Digits with Modulo-11 Checksum Validation)
            if (asciiDigits >= ThaiNationalIdDetector.Instance.MinDigits && IsCategoryEnabled(PiiType.ThaiNationalId))
            {
                sanitized = ThaiNationalIdDetector.Instance.Mask(sanitized, detections);
            }

            // 4. Credit / Debit Cards (with Luhn Validation)
            if (asciiDigits >= 15 && IsCategoryEnabled(PiiType.CreditCardNumber))
            sanitized = MaskInDigitRuns(sanitized, 15, 16, (digits, offset) =>
            {
                if (!IsValidCreditCard(digits))
                {
                    return null;
                }

                string masked = $"{digits.Substring(0, 4)}-XXXX-XXXX-{digits.Substring(digits.Length - 4)}";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.CreditCardNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.98,
                    CharacterOffset = offset
                });
                return masked;
            });

            // 5. Thai Mobile Phone Numbers
            if (totalDigits >= 10 && IsCategoryEnabled(PiiType.PhoneNumber))
            sanitized = ThaiPhoneRegex.Replace(sanitized, match =>
            {
                string raw = match.Value;
                string digits = PhoneSeparatorRegex.Replace(raw, string.Empty);
                string masked;
                if (digits.Length >= 10)
                {
                    masked = $"{digits.Substring(0, 3)}-XXX-{digits.Substring(digits.Length - 4)}";
                }
                else
                {
                    masked = "08X-XXX-XXXX";
                }

                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.PhoneNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.95,
                    CharacterOffset = match.Index
                });
                return masked;
            });

            // 6. Passport Numbers
            if (hasAsciiUpper && totalDigits >= 7 && sanitized.Length >= 8 && IsCategoryEnabled(PiiType.PassportNumber))
            {
                sanitized = sanitized.AsSpan().IndexOfAny('@', '\uFF20') >= 0 && IsCategoryEnabled(PiiType.EmailAddress)
                    ? MaskPassportsOutsideEmails(sanitized, detections)
                    : MaskPassports(sanitized, detections);
            }

            // 7. Emails
            if (hasAt && hasDot && IsCategoryEnabled(PiiType.EmailAddress))
            {
                if (hasNonAscii && !canonicalPass)
                {
                    // A character the input does not have. If it has them all, '***' stays and a mask may be masked twice.
                    char free = Enumerable.Range(0xE000, 16).Select(c => (char)c).FirstOrDefault(c => !input.Contains(c), '*');
                    emailStars = new string(free, Stars.Length);
                }

                sanitized = MaskEmails(sanitized, detections, emailStars, canonicalPass);
            }

            return sanitized;
        }

        private static string MaskPassports(string text, List<PiiDetectionResult> detections, int start = 0)
            => PassportRegex.Replace(text, match =>
            {
                string raw = match.Value;
                string masked = raw.Length >= 4 ? $"{raw.Substring(0, 2)}***{raw.Substring(raw.Length - 2)}" : "[REDACTED_PASSPORT]";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.PassportNumber,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.85,
                    CharacterOffset = start + match.Index
                });
                return masked;
            });

        private static string MaskEmails(string input, List<PiiDetectionResult> detections, string stars, bool canonicalPass)
        {
            var output = new StringBuilder(input.Length);
            int copied = 0;
            foreach (Match match in EmailRegex.Matches(input))
            {
                int end = match.Index + match.Length;
                // The tail of an address the first pass masked (a***z@...) matches again here. Its stars are a character
                // the input did not have; a '*' the caller wrote proves nothing.
                if (canonicalPass && stars != Stars && match.Index > 0 && input[match.Index - 1] == stars[0])
                {
                    output.Append(input, copied, end - copied);
                    copied = end;
                    continue;
                }

                int start = LocalNameStart(input, copied, match.Index);
                int at = input.IndexOf('@', match.Index);
                string name = Canonicalize(input[start..at]);
                (string first, string last) = name.Length > 2 ? (name[..1], name[^1..]) : ("", "");
                string domain = input[at..end];
                output.Append(input, copied, start - copied).Append(first).Append(stars).Append(last).Append(domain);
                copied = end;
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.EmailAddress,
                    MaskedSnippet = $"{first}{Stars}{last}{domain}",
                    ConfidenceScore = 0.95,
                    CharacterOffset = start
                });
            }

            return output.Append(input, copied, input.Length - copied).ToString();
        }

        /// <summary>
        /// Where the local name that contains <paramref name="index"/> starts, not before <paramref name="min"/>: a
        /// zero-width or fullwidth character ends the regex match but not the name.
        /// </summary>
        private static int LocalNameStart(string input, int min, int index)
        {
            int start = index;
            for (int i = index; i > min;)
            {
                Rune.DecodeLastFromUtf16(input.AsSpan(min, i - min), out Rune rune, out int width);
                i -= width;
                int c = rune.Value is >= 0xFF01 and <= 0xFF5E ? rune.Value - 0xFF01 + '!' : rune.Value;
                if (c < 0x80 && (char.IsAsciiLetterOrDigit((char)c) || c == '_'))
                {
                    start = i;
                }
                else if (!(c is '.' or '%' or '+' or '-') && Rune.GetUnicodeCategory(rune) != System.Globalization.UnicodeCategory.Format)
                {
                    break;
                }
            }

            return start;
        }

        private static string MaskJsonSecrets(string input, List<PiiDetectionResult> detections, bool canonicalPass)
        {
            StringBuilder? sb = null;
            int lastCopied = 0;

            for (int i = 0; i < input.Length;)
            {
                if (input[i] != '"' || IsEscapedQuote(input, i))
                {
                    i++;
                    continue;
                }

                int keyStart = i;
                if (!TryReadSensitiveJsonKey(input, keyStart, out int keyEnd))
                {
                    i = keyStart + 1;
                    continue;
                }

                int pos = SkipJsonWhitespace(input, keyEnd + 1);
                if (pos >= input.Length || input[pos] != ':')
                {
                    i = keyStart + 1;
                    continue;
                }

                pos = SkipJsonWhitespace(input, pos + 1);
                if (pos >= input.Length || input[pos] != '"')
                {
                    i = keyStart + 1;
                    continue;
                }

                int valStart = pos;
                ScanJsonStringValueEnd(input, valStart, canonicalPass, out int valEnd, out bool hasClosingQuote);

                int valLength = valEnd - (valStart + 1);
                if (valLength <= 0)
                {
                    i = hasClosingQuote ? valEnd + 1 : valEnd;
                    continue;
                }

                if (canonicalPass && input.AsSpan(valStart + 1, valLength).SequenceEqual("[REDACTED_SECRET]"))
                {
                    i = hasClosingQuote ? valEnd + 1 : valEnd;
                    continue;
                }

                const string masked = "[REDACTED_SECRET]";
                sb ??= new StringBuilder(input.Length);
                sb.Append(input, lastCopied, (valStart + 1) - lastCopied);
                sb.Append(masked);
                if (hasClosingQuote)
                {
                    sb.Append('"');
                }

                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.SecretOrPassword,
                    MaskedSnippet = masked,
                    ConfidenceScore = 1.0,
                    CharacterOffset = keyStart
                });

                lastCopied = hasClosingQuote ? valEnd + 1 : valEnd;
                i = lastCopied;
            }

            if (sb == null)
            {
                return input;
            }

            sb.Append(input, lastCopied, input.Length - lastCopied);
            return sb.ToString();
        }

        private static bool IsEscapedQuote(string input, int quoteIndex)
        {
            int backslashes = 0;
            for (int j = quoteIndex - 1; j >= 0 && input[j] == '\\'; j--)
            {
                backslashes++;
            }

            return (backslashes & 1) == 1;
        }

        private static int SkipJsonWhitespace(string input, int index)
        {
            while (index < input.Length && input[index] is ' ' or '\t' or '\r' or '\n')
            {
                index++;
            }

            return index;
        }

        private static bool TryReadSensitiveJsonKey(string input, int keyStart, out int keyEnd)
        {
            keyEnd = -1;
            const int maxRawKeyLength = 256;
            int limit = Math.Min(input.Length, keyStart + 1 + maxRawKeyLength);

            Span<char> decoded = stackalloc char[32];
            int decodedLen = 0;

            for (int i = keyStart + 1; i < limit;)
            {
                char c = input[i];
                if (c == '"')
                {
                    keyEnd = i;
                    return decodedLen > 0 && SensitiveJsonKeys.Contains(new string(decoded[..decodedLen]));
                }

                if (c == '\\')
                {
                    if (i + 1 >= limit)
                    {
                        return false;
                    }

                    char esc = input[i + 1];
                    char decodedChar;
                    int step = 2;
                    switch (esc)
                    {
                        case '"':
                        case '\\':
                        case '/':
                            decodedChar = esc;
                            break;
                        case 'b': decodedChar = '\b'; break;
                        case 'f': decodedChar = '\f'; break;
                        case 'n': decodedChar = '\n'; break;
                        case 'r': decodedChar = '\r'; break;
                        case 't': decodedChar = '\t'; break;
                        case 'u':
                            if (i + 5 >= limit || !TryParseHex4(input, i + 2, out int codeUnit))
                            {
                                return false;
                            }
                            decodedChar = (char)codeUnit;
                            step = 6;
                            break;
                        default:
                            return false;
                    }

                    if (decodedLen >= decoded.Length)
                    {
                        return false;
                    }

                    decoded[decodedLen++] = decodedChar;
                    i += step;
                }
                else
                {
                    if (decodedLen >= decoded.Length)
                    {
                        return false;
                    }

                    decoded[decodedLen++] = c;
                    i++;
                }
            }

            return false;
        }

        private static bool TryParseHex4(string input, int start, out int value)
        {
            value = 0;
            for (int k = 0; k < 4; k++)
            {
                char ch = input[start + k];
                int nibble = ch switch
                {
                    >= '0' and <= '9' => ch - '0',
                    >= 'a' and <= 'f' => ch - 'a' + 10,
                    >= 'A' and <= 'F' => ch - 'A' + 10,
                    _ => -1
                };
                if (nibble < 0)
                {
                    return false;
                }

                value = (value << 4) | nibble;
            }

            return true;
        }

        private static void ScanJsonStringValueEnd(string input, int valStart, bool canonicalPass, out int valEnd, out bool hasClosingQuote)
        {
            for (int i = valStart + 1; i < input.Length;)
            {
                char c = input[i];
                if (c == '\\')
                {
                    i += (i + 1 < input.Length) ? 2 : 1;
                    continue;
                }

                if (c == '"')
                {
                    if (!canonicalPass || IsJsonValueTerminatorAfter(input, i + 1))
                    {
                        valEnd = i;
                        hasClosingQuote = true;
                        return;
                    }
                }

                i++;
            }

            valEnd = input.Length;
            hasClosingQuote = false;
        }

        private static bool IsJsonValueTerminatorAfter(string input, int index)
        {
            int pos = SkipJsonWhitespace(input, index);
            return pos >= input.Length || input[pos] is ',' or '}' or ']';
        }

        /// <summary>
        /// Undoes cheap obfuscation before matching: format characters (zero-width space/joiners, BOM) are removed and
        /// fullwidth ASCII (e.g. fullwidth digits) becomes plain ASCII, so a value can't slip past the patterns that way.
        /// </summary>
        private static string Canonicalize(string input)
        {
            StringBuilder? sb = null;
            for (int i = 0; i < input.Length;)
            {
                // Whole scalar values, so a supplementary format character (e.g. U+E0001) is removed too.
                Rune.DecodeFromUtf16(input.AsSpan(i), out Rune rune, out int width);
                bool format = Rune.GetUnicodeCategory(rune) == System.Globalization.UnicodeCategory.Format;
                bool fullwidth = rune.Value is >= 0xFF01 and <= 0xFF5E;
                if (sb != null || format || fullwidth)
                {
                    sb ??= new StringBuilder(input, 0, i, input.Length);
                    if (fullwidth)
                    {
                        sb.Append((char)(rune.Value - 0xFF01 + '!'));
                    }
                    else if (!format)
                    {
                        sb.Append(input, i, width);
                    }
                }

                i += width;
            }

            return sb?.ToString() ?? input;
        }

        /// <summary>
        /// Masks numbers of <paramref name="minDigits"/>..<paramref name="maxDigits"/> digits inside each digit run. A
        /// candidate starts and ends on a digit-group boundary, the longest valid one from each start wins, and a start
        /// whose candidates all fail validation moves on to the next group, so overlapping numbers are still found.
        /// </summary>
        /// <param name="text">Text to mask.</param>
        /// <param name="minDigits">Fewest digits in a candidate.</param>
        /// <param name="maxDigits">Most digits in a candidate.</param>
        /// <param name="tryMask">Gets the digits and their offset; returns the mask, or null when validation fails.</param>
        internal static string MaskInDigitRuns(string text, int minDigits, int maxDigits, Func<string, int, string?> tryMask)
            => DigitRunRegex.Replace(text, run =>
            {
                if (run.Length < minDigits)
                {
                    return run.Value;
                }

                string raw = run.Value;
                var output = new StringBuilder(raw.Length);
                var digits = new StringBuilder(maxDigits);
                var ends = new List<(int End, string Digits)>();
                int copied = 0;
                for (int start = 0; start < raw.Length; start++)
                {
                    if (start < copied || !char.IsAsciiDigit(raw[start]) || (start > 0 && char.IsAsciiDigit(raw[start - 1])))
                    {
                        continue;
                    }

                    digits.Clear();
                    ends.Clear();
                    for (int j = start; j < raw.Length && digits.Length <= maxDigits; j++)
                    {
                        if (!char.IsAsciiDigit(raw[j]))
                        {
                            continue;
                        }

                        digits.Append(raw[j]);
                        bool groupEnd = j + 1 == raw.Length || !char.IsAsciiDigit(raw[j + 1]);
                        if (groupEnd && digits.Length >= minDigits && digits.Length <= maxDigits)
                        {
                            ends.Add((j + 1, digits.ToString()));
                        }
                    }

                    for (int k = ends.Count - 1; k >= 0; k--)
                    {
                        string? masked = tryMask(ends[k].Digits, run.Index + start);
                        if (masked != null)
                        {
                            output.Append(raw, copied, start - copied).Append(masked);
                            copied = ends[k].End;
                            break;
                        }
                    }
                }

                return output.Append(raw, copied, raw.Length - copied).ToString();
            });

        /// <inheritdoc />
        public List<PiiDetectionResult> DetectPii(string input)
        {
            var (_, detections) = SanitizeText(input);
            return detections;
        }

        /// <inheritdoc />
        public bool IsValidThaiNationalId(string nationalId) => ThaiNationalIdDetector.IsValid(nationalId);

        [GeneratedRegex(@"[ -]")]
        private static partial Regex CardSeparatorRegex();

        /// <inheritdoc />
        public bool IsValidCreditCard(string cardNumber)
        {
            if (string.IsNullOrWhiteSpace(cardNumber))
            {
                return false;
            }

            string digits = CardSeparatorRegex().Replace(cardNumber, string.Empty);
            if (digits.Length < 13 || digits.Length > 19)
            {
                return false;
            }

            // No issuer has 16-digit cards that begin with 0 or 1. The number of an LDAP filter, 1.2.840.113556.1.4.803, looks like one.
            if (digits.Length == 16 && (digits[0] is '0' or '1'))
            {
                return false;
            }

            int sum = 0;
            bool alternate = false;

            for (int i = digits.Length - 1; i >= 0; i--)
            {
                if (!char.IsDigit(digits[i]))
                {
                    return false;
                }

                int n = digits[i] - '0';
                if (alternate)
                {
                    n *= 2;
                    if (n > 9)
                    {
                        n = (n % 10) + 1;
                    }
                }

                sum += n;
                alternate = !alternate;
            }

            return sum % 10 == 0;
        }
    }
}
