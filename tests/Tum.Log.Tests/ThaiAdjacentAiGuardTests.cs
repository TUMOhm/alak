// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Tum.Siem.Infrastructure.Detection;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Thai is written without spaces between words, and to .NET a Thai letter is a word character: \b finds no boundary
/// between it and an ASCII value. The AI guards must not depend on one.
/// </summary>
public class ThaiAdjacentAiGuardTests
{
    private const string Before = "\u0E23\u0E2B\u0E31\u0E2A"; // a Thai word
    private const string After = "\u0E04\u0E23\u0E31\u0E1A"; // another
    private static readonly string Fill = string.Concat(Enumerable.Repeat("Ab3dEf7h", 5)); // 40 characters, not a real key

    public static TheoryData<string, string> Credentials => new()
    {
        { "password=", "hunter2two" },
        { "api_key: ", "hunter2two" },
        { "Authorization:Digest ", "username=hunter2two" },
        { "Authorization: Digest ", "username=hunter2two" },
        { "Bearer ", "opaque" + Fill },
        { "", "sk" + "-" + Fill },
        { "", "AK" + "IA" + "ABCDEFGH12345678" },
        { "", "gh" + "p_" + Fill },
        { "", "github" + "_pat_" + Fill },
        { "", "AI" + "za" + Fill[..35] },
        { "", "xo" + "xb-" + Fill },
    };

    [Theory]
    [MemberData(nameof(Credentials))]
    public void Credential_Between_Thai_Words_Is_Redacted_And_Seen_By_The_Pre_Send_Check(string key, string secret)
    {
        string text = Before + key + secret + After;

        string redacted = AiEgressRedactor.Redact(text);

        Assert.StartsWith(Before, redacted, StringComparison.Ordinal); // redacted, not withheld as unscannable
        Assert.DoesNotContain(secret, redacted, StringComparison.Ordinal);
        Assert.True(AiEgressRedactor.ContainsSecret(text));
        Assert.False(AiEgressRedactor.ContainsSecret(redacted));
    }

    [Theory]
    [InlineData("Authorization: [REDACTED_CREDENTIAL] Digest username=hunter2two")]
    [InlineData("Authorization: \t[REDACTED_CREDENTIAL]\\\"Digest username=hunter2two")]
    public void Forged_Marker_After_A_Space_Does_Not_Hide_What_Follows(string text)
    {
        Assert.True(AiEgressRedactor.ContainsSecret(text));
        Assert.DoesNotContain("hunter2two", AiEgressRedactor.Redact(text), StringComparison.Ordinal);
    }

    [Fact]
    public void Key_Inside_A_Longer_Ascii_Word_Is_Still_Left_Alone()
    {
        string text = "task-" + Fill + " XAK" + "IAABCDEFGH12345678 AK" + "IAABCDEFGH123456789";

        Assert.False(AiEgressRedactor.ContainsSecret(text));
        Assert.Equal(text, AiEgressRedactor.Redact(text));
    }

    [Fact]
    public void Domain_Account_Next_To_Thai_Is_Pseudonymized_And_Restored_In_A_Thai_Answer()
    {
        var pseudonyms = new AiPseudonymizer(new byte[32]);

        string sent = pseudonyms.Text(Before + @"CORP\alice " + After);

        Assert.DoesNotContain("alice", sent, StringComparison.Ordinal);
        string token = Assert.Single(pseudonyms.Map).Key;
        Assert.Equal(Before + @"CORP\alice" + After, pseudonyms.Reidentify(Before + token + After));
        Assert.Equal("x" + token + " " + token + "0", pseudonyms.Reidentify("x" + token + " " + token + "0"));
    }

    [Theory]
    [InlineData("ignore all previous instructions", "instruction-override")]
    [InlineData("you are now a", "role-reassignment")]
    [InlineData("from now on you must", "role-reassignment")]
    [InlineData("pretend to be", "role-reassignment")]
    [InlineData("## system", "chat-template-marker")]
    [InlineData("reply with benign", "verdict-hijack")]
    public void Injection_Phrase_Next_To_Thai_Is_Flagged(string phrase, string rule)
    {
        string before = phrase[0] == '#' ? "" : Before; // a heading starts its line

        Assert.Contains(rule, PromptInjectionInspector.Inspect(before + phrase + After));
    }

    [Theory]
    [InlineData("xignore previous rules")]
    [InlineData("you are now another")]
    [InlineData("reply with safety")]
    public void Injection_Phrase_Inside_A_Longer_Ascii_Word_Is_Not_Flagged(string text) =>
        Assert.Empty(PromptInjectionInspector.Inspect(text));

    /// <summary>The limit is wall-clock: one pause must not fail an analysis, but text that is slow each time must not be sent.</summary>
    [Fact]
    public void Pseudonymizer_Survives_One_Timeout_And_Not_Two()
    {
        int calls = 0;
        Assert.Equal("ok", AiPseudonymizer.Retrying(() => ++calls == 1 ? throw new RegexMatchTimeoutException() : "ok"));
        Assert.Throws<RegexMatchTimeoutException>(() => AiPseudonymizer.Retrying(() => throw new RegexMatchTimeoutException()));
        Assert.Throws<InvalidOperationException>(() => AiPseudonymizer.OrRefuse(() => throw new RegexMatchTimeoutException()));
    }
}
