// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Server.Controllers;
using Tum.Log;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>The built-in Thai pack, and what a further (fictional) pack adds without weakening it.</summary>
public sealed class JurisdictionPackTests
{
    private const string ThaiId = "1-1017-00207-03-0";
    private const string Card = "4111 1111 1111 1111";

    internal sealed class RegexDetector(string pattern, int minDigits) : IPiiDetector
    {
        public PiiType Type => PiiType.NationalId;
        public int MinDigits => minDigits;
        public string Mask(string text, List<PiiDetectionResult> detections) => Regex.Replace(text, pattern, m =>
        {
            detections.Add(new PiiDetectionResult { Type = Type, MaskedSnippet = "[ZZ-ID]", ConfidenceScore = 1, CharacterOffset = m.Index });
            return "[ZZ-ID]";
        });
    }

    internal sealed class FictionalPack(string pattern = @"\bZZ-\d{7}\b", int minDigits = 7) : IJurisdictionPack
    {
        public string Code => "ZZ";
        public string Name => "Zedland";
        public int MinRetentionDays => 365;
        public int? BreachNotificationHours => null;
        public IReadOnlyList<IPiiDetector> PiiDetectors { get; } = [new RegexDetector(pattern, minDigits)];
    }

    private static ITumPiiSanitizer Sanitizer(Action<TumLogOptions>? configure = null, params IJurisdictionPack[] packs)
    {
        var services = new ServiceCollection();
        services.AddTumLog(configure);
        foreach (var pack in packs)
        {
            services.AddSingleton(pack);
        }

        return services.BuildServiceProvider().GetRequiredService<ITumPiiSanitizer>();
    }

    [Fact]
    public void The_Thai_Pack_Is_Registered_Once_And_Its_Id_Is_Reported_Once()
    {
        var services = new ServiceCollection();
        services.AddTumLog();
        services.AddTumLog();
        using var provider = services.BuildServiceProvider();
        var pack = Assert.Single(provider.GetServices<IJurisdictionPack>());
        Assert.Equal(("TH", 90, 72), (pack.Code, pack.MinRetentionDays, pack.BreachNotificationHours));

        var (text, detections) = provider.GetRequiredService<ITumPiiSanitizer>().SanitizeText($"id={ThaiId}");
        Assert.Equal("id=1-XXXX-XXXXX-XX-0", text);
        Assert.Equal(PiiType.ThaiNationalId, Assert.Single(detections).Type);
    }

    [Fact]
    public void The_Thai_Id_Is_Masked_Without_Any_Pack()
    {
        Assert.DoesNotContain("00207", new TumPiiSanitizer().SanitizeText(ThaiId).SanitizedText, StringComparison.Ordinal);
        Assert.DoesNotContain("00207", new TumPiiSanitizer(null, []).SanitizeText(ThaiId).SanitizedText, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("member ZZ-1234567 logged in")]
    [InlineData("member ZZ-1\u200B234567 logged in")]   // zero-width space inside the number
    public void A_Registered_Pack_Adds_Its_Own_Identifier(string input)
    {
        var (text, detections) = Sanitizer(null, new FictionalPack()).SanitizeText(input);

        Assert.Equal("member [ZZ-ID] logged in", text);
        Assert.Equal(PiiType.NationalId, Assert.Single(detections).Type);
    }

    [Fact]
    public void Pack_Detectors_Follow_The_Automatic_Masking_Switch()
        => Assert.Equal("ZZ-1234567", Sanitizer(o => o.EnableAutoPiiMasking = false, new FictionalPack()).SanitizeText("ZZ-1234567").SanitizedText);

    [Fact]
    public void A_Greedy_Pack_Cannot_Take_Digits_From_A_Card_Or_A_Thai_Id()
    {
        var (_, detections) = Sanitizer(null, new FictionalPack(@"\d{4}", 4)).SanitizeText($"id={ThaiId} card={Card}");

        Assert.Contains(detections, d => d.Type == PiiType.ThaiNationalId);
        Assert.Contains(detections, d => d.Type == PiiType.CreditCardNumber);
    }

    [Fact]
    public void An_Identifier_Inside_An_Email_Does_Not_Leave_The_Address_Readable()
    {
        var (text, detections) = Sanitizer(null, new FictionalPack()).SanitizeText("alice.ZZ-1234567@example.com");

        Assert.Equal("a***7@example.com", text);
        Assert.Equal(PiiType.EmailAddress, Assert.Single(detections).Type);
    }

    [Theory]
    [InlineData("alice.ZZ-1234567\uFF20example.com", "a***7@example.com")]           // fullwidth @
    [InlineData("alice.ZZ-1234567\u200B@example.com", "a***7@example.com")]
    [InlineData("alice.ZZ-1234567@example\uFF0Ecom", "a***7@example.com")]
    [InlineData("alice.zz1234567@example.com", "a***7@example.com")]
    [InlineData("bob.lee@zz1234567.com", "b***e@[ZZ-ID].com")]
    [InlineData("ZZ-1234567 bob.lee@example.com ZZ-7654321", "[ZZ-ID] b***e@example.com [ZZ-ID]")]
    [InlineData("081 234 5678@example.com", "0***8@example.com")]                    // the phone rule still runs before the e-mail rule
    public void Pack_Identifiers_And_Addresses_Do_Not_Break_Each_Other(string input, string expected)
        => Assert.Equal(expected, Sanitizer(null, new FictionalPack(@"\b(?i:zz)-?\d{7}\b")).SanitizeText(input).SanitizedText);

    [Theory]
    [InlineData("alice.AA1234567@example.com", "a***7@example.com")]
    [InlineData("alice.AA1234567\uFF20example.com", "a***7@example.com")]
    [InlineData("ผู้ใช้ bob.lee@AA1234567.com", "ผู้ใช้ b***e@AA***67.com")]
    public void A_Passport_Number_Inside_An_Address_Does_Not_Leave_The_Rest_Readable(string input, string expected)
        => Assert.Equal(expected, new TumPiiSanitizer().SanitizeText(input).SanitizedText);

    [Fact]
    public void A_Pack_Does_Not_Change_Text_Its_Detector_Never_Matches()
    {
        foreach (string text in new[] { "081 234 5678@example.com", "call 081 234 5678 or bob.lee@example.com", "AA1234567@example.com", "alice\uFF20example.com" })
        {
            Assert.Equal(new TumPiiSanitizer().SanitizeText(text).SanitizedText, Sanitizer(null, new FictionalPack()).SanitizeText(text).SanitizedText);
        }
    }

    [Theory]
    [InlineData("call 081 234 5678 now", @"\b234 5678\b")]
    [InlineData("passport AA1234567", @"1234")]
    [InlineData("081 234\u200B 5678", @"\b234")]
    public void An_Overlapping_Pack_Cannot_Weaken_A_Built_In_Mask(string input, string pattern)
        => Assert.Equal(new TumPiiSanitizer().SanitizeText(input).SanitizedText, Sanitizer(null, new FictionalPack(pattern, 3)).SanitizeText(input).SanitizedText);

    [Theory]
    [InlineData("bob.lee@AA1234567.com", "1234567")]
    [InlineData("bob.lee@ZZ-1234567.com", "1234567")]
    [InlineData("bob.lee@ZZ-1234567.com;country=ZZ", "1234567", @"\bZZ-\d{7}\b(?=\.com;country=ZZ)")]   // matches only in context
    public void Evidence_Does_Not_Keep_An_Identifier_From_The_Domain_Of_An_Address(string input, string hidden, string pattern = @"\bZZ-\d{7}\b")
    {
        var (text, detections) = Sanitizer(null, new FictionalPack(pattern)).SanitizeText(input);

        Assert.DoesNotContain(hidden, text, StringComparison.Ordinal);
        Assert.Contains(detections, d => d.Type == PiiType.EmailAddress);
        Assert.All(detections, d => Assert.DoesNotContain(hidden, d.MaskedSnippet, StringComparison.Ordinal));
    }

    [Fact]
    public void Evidence_Of_Other_Values_Is_Kept()
    {
        var (_, detections) = Sanitizer(null, new FictionalPack()).SanitizeText($"bob.lee@example.com {Card} ZZ-1234567");

        Assert.Equal(["4111-XXXX-XXXX-1111", "b***e@example.com", "[ZZ-ID]"], detections.Select(d => d.MaskedSnippet));
    }

    [Fact]
    public void Evidence_Beyond_The_Search_Limit_Is_Withheld_Not_Leaked()
    {
        string many = string.Join(' ', Enumerable.Range(0, TumPiiSanitizer.MaxEvidenceChecks).Select(i => $"user@host{i}.example"));
        var (_, detections) = Sanitizer(null, new FictionalPack()).SanitizeText(many + " last@ZZ-1234567.com ZZ-7654321");

        Assert.Equal("u***r@host0.example", detections[0].MaskedSnippet);
        Assert.Equal("[REDACTED]", detections[TumPiiSanitizer.MaxEvidenceChecks].MaskedSnippet);
        Assert.All(detections, d => Assert.DoesNotContain("1234567", d.MaskedSnippet, StringComparison.Ordinal));
    }

    [Fact]
    public void A_Fullwidth_Identifier_Is_Masked_By_A_Pattern_For_Plain_Characters()
        => Assert.Equal("id [ZZ-ID]", Sanitizer(null, new FictionalPack()).SanitizeText("id \uFF3A\uFF3A-1234567").SanitizedText);

    [Fact]
    public void A_Passport_After_An_Address_Keeps_Its_Offset()
        => Assert.Equal(20, Assert.Single(new TumPiiSanitizer().SanitizeText("bob.lee@example.com AA1234567").Detections, d => d.Type == PiiType.PassportNumber).CharacterOffset);

    [Fact]
    public async Task Analysis_Masks_Pack_Identifiers_With_Automatic_Masking_Off()
    {
        string body = await AnalysisBody(new TumPiiSanitizer(new TumLogOptions { EnableAutoPiiMasking = false }), "member ZZ-1234567");

        Assert.Contains("[ZZ-ID]", body, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZ-1234567", body, StringComparison.Ordinal);
    }

    /// <summary>A site rule that finds a larger field by the identifier in it.</summary>
    private sealed class PatientRule : TumPiiSanitizer, ITumPiiSanitizer
    {
        (string SanitizedText, List<PiiDetectionResult> Detections) ITumPiiSanitizer.SanitizeText(string input) =>
            (Regex.Replace(input, @"patient ZZ-\d{7} diagnosis \w+", "[PATIENT]"), []);
    }

    [Fact]
    public async Task Analysis_Lets_A_Site_Rule_See_The_Identifier_Before_A_Pack_Masks_It()
    {
        string body = await AnalysisBody(new PatientRule(), "patient ZZ-1234567 diagnosis influenza, visitor ZZ-7654321");

        Assert.Contains("[PATIENT], visitor [ZZ-ID]", body, StringComparison.Ordinal);
        Assert.DoesNotContain("influenza", body, StringComparison.Ordinal);
    }

    /// <summary>What the AI provider is sent for one event.</summary>
    private static async Task<string> AnalysisBody(ITumPiiSanitizer siteSanitizer, string payload)
    {
        string dir = Directory.CreateTempSubdirectory("tum_packs_").FullName;
        try
        {
            var provider = new Recorder(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"message":{"role":"assistant","content":"{\"summary\":\"ok\"}"}}""", Encoding.UTF8, "application/json")
            });
            var service = new Tum.Siem.Infrastructure.Detection.AiThreatAnalyzerService(
                provider,
                new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir }),
                siteSanitizer,
                Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.SiemServerOptions { StorageDirectory = dir }),
                new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build(),
                jurisdictionPacks: [new FictionalPack()]);
            await service.UpdateConfigAsync(new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = "http://localhost:11434", Model = "m" });
            await service.AnalyzeAsync(new AnalyzeAttackRequest { Mode = "event", Event = new AnalyzeInlineEventDto { EventName = "HTTP.TEST", PayloadSanitized = payload } });

            return Assert.Single(provider.Bodies);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>Answers every request and keeps the bodies it was sent.</summary>
    private sealed class Recorder(Func<string, HttpResponseMessage> answer) : HttpMessageHandler, IHttpClientFactory
    {
        public List<string> Bodies { get; } = [];
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            return answer(Bodies[^1]);
        }
    }

    [Fact]
    public async Task The_Ai_Guard_Masks_Its_Preview_And_Still_Reports_To_An_Older_Siem()
    {
        // An older SIEM answers 400 to a category name it does not know.
        var siem = new Recorder(body => new HttpResponseMessage(body.Contains("NationalId", StringComparison.Ordinal) ? HttpStatusCode.BadRequest : HttpStatusCode.Accepted));
        using var http = new HttpClient(siem) { BaseAddress = new Uri("http://siem.test/") };
        var sanitizer = new TumPiiSanitizer(new TumLogOptions { EnableAutoPiiMasking = true }, [new FictionalPack()]);

        var result = await new TumAiGuard(http, "app", AiGuardMode.Redact, sanitizer).CheckAsync("member ZZ-1234567 mail bob.lee@example.com");

        Assert.True(result.Reported);
        Assert.Contains("NationalId", result.PiiCategories);
        Assert.Equal(2, siem.Bodies.Count);
        Assert.Contains("EmailAddress", siem.Bodies[1], StringComparison.Ordinal);
        Assert.All(siem.Bodies, b => Assert.DoesNotContain("ZZ-1234567", b, StringComparison.Ordinal));
    }

    /// <summary>An app's own sanitizer around a pack-aware one.</summary>
    private sealed class Wrapper(ITumPiiSanitizer inner) : ITumPiiSanitizer
    {
        public (string SanitizedText, List<PiiDetectionResult> Detections) SanitizeText(string input) => inner.SanitizeText(input);
        public List<PiiDetectionResult> DetectPii(string input) => inner.DetectPii(input);
        public bool IsValidThaiNationalId(string nationalId) => inner.IsValidThaiNationalId(nationalId);
        public bool IsValidCreditCard(string cardNumber) => inner.IsValidCreditCard(cardNumber);
    }

    /// <summary>Masks more than its base class, through the interface.</summary>
    private sealed class Subclass : TumPiiSanitizer, ITumPiiSanitizer
    {
        (string SanitizedText, List<PiiDetectionResult> Detections) ITumPiiSanitizer.SanitizeText(string input) => (input.Replace("staff-77", "***", StringComparison.Ordinal), []);
    }

    [Fact]
    public async Task The_Ai_Guard_Keeps_The_Preview_When_A_Wrapper_Only_Delegates()
    {
        var siem = new Recorder(_ => new HttpResponseMessage(HttpStatusCode.Accepted));
        using var http = new HttpClient(siem) { BaseAddress = new Uri("http://siem.test/") };

        await new TumAiGuard(http, "app", AiGuardMode.Monitor, new Wrapper(new TumPiiSanitizer())).CheckAsync("mail bob.lee@example.com");

        Assert.Contains("mail b***e@example.com", Assert.Single(siem.Bodies), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_Ai_Guard_Treats_A_Subclass_As_A_Custom_Sanitizer()
    {
        var siem = new Recorder(_ => new HttpResponseMessage(HttpStatusCode.Accepted));
        using var http = new HttpClient(siem) { BaseAddress = new Uri("http://siem.test/") };

        await new TumAiGuard(http, "app", AiGuardMode.Monitor, new Subclass()).CheckAsync("staff-77 asked");

        Assert.DoesNotContain("staff-77", Assert.Single(siem.Bodies), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("member ZZ-1234567 mail bob.lee@example.com", null)]          // the pack identifier is unknown to the built-in rules
    [InlineData("alice.ZZ-1234567@example.com", null)]
    [InlineData("card 4111 1111 1111 1111, bob.lee@example.com", "card 4111-XXXX-XXXX-1111, b***e@example.com")]
    [InlineData("hello", "hello")]
    public async Task The_Ai_Guard_Preview_Never_Shows_What_A_Custom_Sanitizer_Masks(string text, string? preview)
    {
        var siem = new Recorder(_ => new HttpResponseMessage(HttpStatusCode.Accepted));
        using var http = new HttpClient(siem) { BaseAddress = new Uri("http://siem.test/") };
        var sanitizer = new Wrapper(new TumPiiSanitizer(new TumLogOptions { EnableAutoPiiMasking = true, MaskEmailAddress = false }, [new FictionalPack()]));

        await new TumAiGuard(http, "app", AiGuardMode.Monitor, sanitizer).CheckAsync(text);

        using var body = System.Text.Json.JsonDocument.Parse(Assert.Single(siem.Bodies));
        Assert.Equal(preview, body.RootElement.TryGetProperty("preview", out var sent) ? sent.GetString() : null);
    }

    [Fact]
    public void A_Retention_Below_A_Packs_Minimum_Is_Warned_About()
    {
        IJurisdictionPack[] packs = [new ThailandJurisdictionPack(), new FictionalPack()];

        Assert.Contains("365d minimum of jurisdiction pack 'Zedland' (ZZ)", RetentionPolicyGate.Warning(180, 90, "p", packs), StringComparison.Ordinal);
        Assert.Null(RetentionPolicyGate.Warning(365, 90, "p", packs));

        // The Thai baseline is the advisory minimum, which an operator can lower or switch off.
        Assert.Contains("advisory minimum (90d)", RetentionPolicyGate.Warning(30, 90, "p", packs[..1]), StringComparison.Ordinal);
        Assert.Null(RetentionPolicyGate.Warning(30, 0, "p", packs[..1]));
    }
}
