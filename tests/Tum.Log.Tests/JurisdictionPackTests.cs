// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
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

    private sealed class RegexDetector(string pattern, int minDigits) : IPiiDetector
    {
        public PiiType Type => PiiType.NationalId;
        public int MinDigits => minDigits;
        public string Mask(string text, List<PiiDetectionResult> detections) => Regex.Replace(text, pattern, m =>
        {
            detections.Add(new PiiDetectionResult { Type = Type, MaskedSnippet = "[ZZ-ID]", ConfidenceScore = 1, CharacterOffset = m.Index });
            return "[ZZ-ID]";
        });
    }

    private sealed class FictionalPack(string pattern = @"\bZZ\d{7}\b", int minDigits = 7) : IJurisdictionPack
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
    [InlineData("member ZZ1234567 logged in")]
    [InlineData("member ZZ1\u200B234567 logged in")]   // zero-width space inside the number
    public void A_Registered_Pack_Adds_Its_Own_Identifier(string input)
    {
        var (text, detections) = Sanitizer(null, new FictionalPack()).SanitizeText(input);

        Assert.Equal("member [ZZ-ID] logged in", text);
        Assert.Equal(PiiType.NationalId, Assert.Single(detections).Type);
    }

    [Fact]
    public void Pack_Detectors_Follow_The_Automatic_Masking_Switch()
        => Assert.Equal("ZZ1234567", Sanitizer(o => o.EnableAutoPiiMasking = false, new FictionalPack()).SanitizeText("ZZ1234567").SanitizedText);

    [Fact]
    public void A_Greedy_Pack_Cannot_Take_Digits_From_A_Card_Or_A_Thai_Id()
    {
        var (_, detections) = Sanitizer(null, new FictionalPack(@"\d{4}", 4)).SanitizeText($"id={ThaiId} card={Card}");

        Assert.Contains(detections, d => d.Type == PiiType.ThaiNationalId);
        Assert.Contains(detections, d => d.Type == PiiType.CreditCardNumber);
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
