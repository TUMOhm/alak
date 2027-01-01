// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>value_count with field RuleId: several different rules on one computer, not repeats of one.</summary>
public sealed class SigmaDifferentRulesCorrelationTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 31, 8, 0, 0, TimeSpan.Zero);

    private static SigmaRule Sign(string id) => SigmaRuleParser.ParseYaml(
        $"title: {id}\nid: {id}\nlevel: high\ndetection:\n  selection:\n    PayloadSanitized|contains: '{id}'\n  condition: selection\n");

    private static SigmaRule Several(string rules = "[sign-a, sign-b, sign-c]", string groupBy = "  group-by: [Hostname]\n", int gte = 2) => SigmaRuleParser.ParseYaml(
        $"title: Several\nid: several\nlevel: critical\ncorrelation:\n  type: value_count\n  rules: {rules}\n{groupBy}  timespan: 30m\n  field: RuleId\n  condition:\n    gte: {gte}\n  generate: true\n");

    private static SigmaRuleEngine Engine()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules([Sign("sign-a"), Sign("sign-b"), Sign("sign-c"), Several()]);
        return engine;
    }

    private static bool Fires(SigmaRuleEngine engine, string text, double minute, string? host = "PC1")
    {
        var entry = new TumLogEntry
        {
            LogId = Guid.NewGuid().ToString("N"),
            EventName = "TEST",
            PayloadSanitized = text,
            TimestampUtc = T0.AddMinutes(minute),
            Attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        };
        if (host != null)
        {
            entry.Attributes[TumLogAttributes.Hostname] = host;
        }

        var matches = engine.Evaluate(entry);
        Assert.Contains(matches, m => !m.IsCorrelation);   // generate: true keeps the signs visible
        return matches.Any(m => m.IsCorrelation && m.RuleId == "several");
    }

    [Fact]
    public void Repeats_Of_One_Rule_Are_One_Sign()
    {
        var engine = Engine();
        Assert.All(Enumerable.Range(0, 20), i => Assert.False(Fires(engine, "sign-a", i)));
        Assert.True(Fires(engine, "sign-b", 20));
    }

    [Fact]
    public void Each_Further_Different_Rule_Alerts_Once()
    {
        var engine = Engine();
        Assert.False(Fires(engine, "sign-a", 0));
        Assert.True(Fires(engine, "sign-b", 1));
        Assert.False(Fires(engine, "sign-a", 2));
        Assert.False(Fires(engine, "sign-b", 3));
        Assert.True(Fires(engine, "sign-c", 4));
        Assert.False(Fires(engine, "sign-c", 5));
    }

    [Fact]
    public void Other_Computers_And_Old_Signs_Do_Not_Count()
    {
        var engine = Engine();
        Assert.False(Fires(engine, "sign-a", 0));
        Assert.False(Fires(engine, "sign-b", 1, "PC2"));
        Assert.False(Fires(engine, "sign-b", 31));
        Assert.True(Fires(engine, "sign-a", 40));
    }

    [Fact]
    public void Events_Without_A_Computer_Name_Are_Not_Added_Up()
    {
        var engine = Engine();
        Assert.False(Fires(engine, "sign-a", 0, null));
        Assert.False(Fires(engine, "sign-b", 1, null));
        Assert.False(Fires(engine, "sign-b", 2, " "));
        Assert.False(Fires(engine, "sign-a", 3, " "));
    }

    [Fact]
    public void One_Event_That_Two_Rules_Describe_Is_One_Sign()
    {
        var engine = Engine();
        Assert.False(Fires(engine, "sign-a sign-b", 0));
        Assert.False(Fires(engine, "sign-a sign-b", 1));
        Assert.True(Fires(engine, "sign-c", 2));
    }

    [Fact]
    public void Validation_Needs_A_Group_And_Enough_Rules()
    {
        Assert.Null(SigmaCorrelationParser.Validate(Several().Correlation!));
        Assert.Contains("group-by", SigmaCorrelationParser.Validate(Several(groupBy: "").Correlation!));
        Assert.Contains("different rules", SigmaCorrelationParser.Validate(Several(gte: 4).Correlation!));
        Assert.Contains("RuleId", SigmaCorrelationParser.Validate(Several(groupBy: "  group-by: [RuleId]\n").Correlation!));
    }
}
