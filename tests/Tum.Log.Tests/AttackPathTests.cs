// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Weak signs joined by computer, user or address: what becomes one alert, and what must not.</summary>
public class AttackPathTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.UtcNow.AddHours(-2);
    private readonly AttackPathTracker _paths = new();

    private AttackPath? See(int minute, string technique, SigmaRuleLevel level, string? host = null, string? user = null, string? from = null, string? to = null, bool agent = false, string tenant = "t")
    {
        var a = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (host is not null) a[TumLogAttributes.Hostname] = host;
        if (to is not null) a[TumLogAttributes.DestinationIp] = to;
        if (agent) a["agent_id"] = "agt-" + host;
        var entry = new TumLogEntry { TimestampUtc = Start.AddMinutes(minute), EventName = "X", UserId = user, ClientIp = from ?? "", Attributes = a };
        return _paths.Observe(tenant, entry, technique.Length == 0 ? [] :
            [new SigmaMatchResult { RuleId = technique, RuleTitle = "Rule " + technique, Level = level, MitreTechniques = [technique] }]);
    }

    [Fact]
    public void Signs_Of_One_User_On_Three_Devices_Become_One_Alert_In_Order()
    {
        Assert.Null(See(5, "T1136", SigmaRuleLevel.Medium, "pc7", "somchai"));
        Assert.Null(See(1, "T1078", SigmaRuleLevel.Medium, "vpn1", "somchai", "203.0.113.9"));   // arrives late
        var path = See(9, "T1562", SigmaRuleLevel.High, "server1", "somchai");

        Assert.NotNull(path);
        Assert.Equal(("user", "somchai"), (path.Kind, path.Name));
        Assert.Equal(["vpn1", "pc7", "server1"], path.Steps.Select(s => s.Host));
        Assert.Contains("203.0.113.9 -> vpn1 (somchai): Rule T1078", path.Describe());
        Assert.Null(See(12, "T1041", SigmaRuleLevel.High, "server1", "somchai"));   // the same path alerts once
    }

    [Fact]
    public void One_Person_Is_Joined_However_The_Logs_Write_The_Name_And_Masked_People_Are_Not()
    {
        var sysmon = new TumLogEntry { TimestampUtc = Start, Attributes = new() { [TumLogAttributes.Hostname] = "pc7", ["User"] = @"CORP\somchai" } };
        Assert.Null(_paths.Observe("t", sysmon, [new SigmaMatchResult { RuleId = "a", RuleTitle = "A", Level = SigmaRuleLevel.High }]));
        Assert.Null(See(1, "T1136", SigmaRuleLevel.Medium, "vpn1", "Somchai"));
        var mail = new TumLogEntry { TimestampUtc = Start.AddMinutes(2), UserId = "somchai@corp.example" };
        string? person = AttackPathTracker.PersonOf(mail);
        mail.UserId = "s***i@corp.example";   // what masking leaves
        var path = _paths.Observe("t", mail, [new SigmaMatchResult { RuleId = "b", RuleTitle = "B", Level = SigmaRuleLevel.High }], person);

        Assert.NotNull(path);
        Assert.Equal(@"CORP\somchai", path.Name);
        Assert.Equal([false, true, true], path.Steps.Select(s => s.Likely));
        for (int i = 0; i < 9; i++)
        {
            Assert.Null(See(10 + i, "T10" + (10 + i), SigmaRuleLevel.High, "srv" + i, "k***a@corp.example"));   // who this is, nobody knows
            Assert.Null(See(10 + i, "T10" + (10 + i), SigmaRuleLevel.High, "box" + i, "info@shop" + i + ".example"));
        }
    }

    [Fact]
    public void Much_Of_The_Same_Is_Not_A_Path()
    {
        for (int i = 0; i < 100; i++)
        {
            Assert.Null(See(i, "T1110", SigmaRuleLevel.High, "pc7", "somchai"));
            Assert.Null(See(i, "T1110.001", SigmaRuleLevel.High, "pc7", "somchai"));   // the same technique in another form
        }
    }

    [Fact]
    public void What_Was_Only_Noted_Or_Stopped_Never_Alerts_Alone()
    {
        for (int i = 0; i < 20; i++)
        {
            Assert.Null(See(i, "T10" + (10 + i), SigmaRuleLevel.Low, "fw1", null, "203.0.113.9"));
        }
    }

    [Fact]
    public void A_Shared_Address_And_Accounts_Of_Every_Computer_Join_Nobody()
    {
        string[] kinds = ["T1078", "T1136", "T1562", "T1041", "T1003", "T1059", "T1021", "T1105"];
        for (int i = 0; i < 6; i++)
        {
            See(i, "", SigmaRuleLevel.Low);
            See(i, "T1078", SigmaRuleLevel.Low, null, "person" + i, "198.51.100.1");
        }

        for (int i = 0; i < kinds.Length; i++)
        {
            Assert.Null(See(10 + i, kinds[i], SigmaRuleLevel.High, "gate" + i, "person" + i, "198.51.100.1"));
            Assert.Null(See(30 + i, kinds[i], SigmaRuleLevel.High, "srv" + i, "root"));
            Assert.Null(See(50 + i, kinds[i], SigmaRuleLevel.High, "srv" + i, @"CORP\Administrator"));
        }
    }

    [Fact]
    public void A_Jump_From_A_Known_Computer_Continues_Its_Path_As_Likely()
    {
        See(0, "", SigmaRuleLevel.Low, "pc7", from: "10.0.0.7", agent: true);   // the agent tells which computer has the address
        Assert.Null(See(1, "T1059", SigmaRuleLevel.High, "pc7", "a"));
        Assert.Null(See(2, "T1003", SigmaRuleLevel.Medium, "pc7", "b"));
        var path = See(3, "T1021", SigmaRuleLevel.High, "server1", "c", "10.0.0.7");

        Assert.NotNull(path);
        Assert.Equal(("computer", "pc7"), (path.Kind, path.Name));
        Assert.Equal([false, false, true], path.Steps.Select(s => s.Likely));
    }

    [Fact]
    public void Tenants_And_Days_Are_Kept_Apart()
    {
        Assert.Null(See(-60 * 30, "T1003", SigmaRuleLevel.High, "pc7"));
        Assert.Null(See(1, "T1059", SigmaRuleLevel.High, "pc7"));
        Assert.Null(See(2, "T1136", SigmaRuleLevel.High, "pc7", tenant: "other"));
        Assert.Null(See(3, "T1562", SigmaRuleLevel.Medium, "pc7"));
        Assert.NotNull(See(4, "T1041", SigmaRuleLevel.High, "pc7"));
    }
}
