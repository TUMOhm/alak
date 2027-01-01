using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>The words a regex needs, and the shortcut built on them: it may only save work, never lose a match.</summary>
public sealed class SigmaRegexLiteralsTests
{
    [Theory]
    [InlineData(@"(?i)\bwevtutil(\.exe)?\s+(sl|set-log)\s", "WEVTUTIL")]
    [InlineData(@"(Stop|Remove)-Service", "REMOVE|STOP", "-SERVICE")]
    [InlineData(@"curl(?!x)https?", "CURL", "HTTP")]
    [InlineData(@"abcd*", "ABC")]
    [InlineData(@"abcd{0,3}ef", "ABC")]
    [InlineData(@"abc{2}def", "ABC", "DEF")]
    [InlineData(@"a\.b\\c", @"A.B\C")]
    [InlineData(@"(?:abc|(?<name>def)+ghi)", "ABC|DEF")]
    [InlineData(@"[]abc]xyz[^]a]", "XYZ")]
    [InlineData(@"\x41bcd\u0041efg", "BCD", "EFG")]
    [InlineData(@"a{b}c", "A{B}C")]
    public void Needed_Words_Are_Found(string pattern, params string[] clauses)
        => Assert.Equal(clauses, SigmaRegexLiterals.Required(pattern).Select(c => string.Join('|', c.Order(StringComparer.Ordinal))));

    [Theory]
    [InlineData("abc|")]
    [InlineData("(abc)?")]
    [InlineData("(?!abc)")]
    [InlineData("(?<=abc)")]
    [InlineData("(?x) a b c d e f")]
    [InlineData(@"(abc)\1")]
    [InlineData("[a-z-[aeiou]]word")]
    [InlineData("(?(abc)def|ghi)")]
    [InlineData("(?#word)")]
    [InlineData(@"\d+")]
    public void Nothing_Is_Needed_Where_The_Reader_Is_Not_Sure(string pattern) => Assert.Empty(SigmaRegexLiterals.Required(pattern));

    [Fact]
    public void Only_The_Kelvin_Sign_Matches_A_Letter_That_An_Ordinary_Comparison_Does_Not_Fold()
    {
        for (char letter = 'a'; letter <= 'z'; letter++)
        {
            var regex = new Regex(letter.ToString(), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            for (int c = 128; c <= char.MaxValue; c++)
            {
                if (c != SigmaRegexLiterals.KelvinSign)
                {
                    Assert.False(regex.IsMatch(((char)c).ToString()), $"{letter} matches U+{c:X4}");
                }
            }
        }
    }

    public static TheoryData<string, string, bool> Events => new()
    {
        { "PayloadSanitized|re: '(?i)net\\s+(stop|pause)\\s'", "NET stop x", true },
        { "PayloadSanitized|re: '(?i)net\\s+(stop|pause)\\s'", "net start x", false },
        { "PayloadSanitized|re: '(?i)kill'", "\u212Aill", true },
        { "PayloadSanitized|contains: '%24%7Bjndi:'", "a ${jndi:x}", true },
        { "PayloadSanitized|contains: 'union select'", "1+union%20select", true },
        { "EventID: '4688'", "x", true },
        { "EventID: '4689'", "x", false },
        { "EventID:\n            - '1'\n            - '4688'", "x", true },
        { "TargetObject|endswith: '\\Run'", "x", true },
        { "TargetObject|endswith: '\\RunOnce'", "x", false },
        { "targetobject|re: 'software'", "x", true },
        { "TargetObject: 'hklm\\SOFTWARE\\\\*\\Run'", "x", true },
        { "Missing: null", "x", true },
        { "Missing|contains: 'a'", "x", false },
    };

    [Theory]
    [MemberData(nameof(Events))]
    public void The_Shortcut_Gives_The_Same_Answer(string condition, string text, bool expected)
    {
        var rule = SigmaRuleParser.ParseYaml($"""
            title: Shortcut
            id: 11111111-2222-4333-8444-555555555555
            level: high
            logsource:
                product: windows
            detection:
                selection:
                    {condition}
                condition: selection
            """);
        var entry = new TumLogEntry
        {
            EventName = "TEST",
            PayloadSanitized = text,
            Attributes = new Dictionary<string, string>
            {
                ["EventID"] = "4688",
                ["TargetObject"] = @"HKLM\software\Vendor\Run",
                ["logsource.product"] = "windows"
            }
        };

        foreach (bool shortcut in new[] { true, false })
        {
            var engine = new SigmaRuleEngine(new SigmaEngineOptions { EnableKeywordPrefilter = shortcut });
            engine.ReplaceRules([rule]);
            Assert.Equal(expected, engine.EvaluateIndexed(entry).Count == 1);
        }
    }
}
