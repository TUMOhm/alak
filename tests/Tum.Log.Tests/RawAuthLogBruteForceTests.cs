// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using Tum.Log.Infrastructure.Decoders;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Tum.Trust.Security.Core.Models.Risk;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// The shipped authentication rules against log lines as OpenSSH and Windows write them, through the real decoders.
/// Made-up payloads hid that the rules matched neither.
/// </summary>
public sealed class RawAuthLogBruteForceTests
{
    private const string Burst = "02b4861b-318c-45f2-aafb-ed5e2796e45f";
    private const string Spraying = "e79f6652-303c-44da-a377-64d0625e3f2b";
    private const string Attacker = "203.0.113.50";

    private readonly LogDecoderPipeline _decoder = LogDecoderPipeline.CreateDefault();
    private readonly SigmaRuleEngine _engine = LoadIdentityRules();
    private readonly DynamicRiskEngine _risk = new();

    private static SigmaRuleEngine LoadIdentityRules()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (!Directory.Exists(Path.Combine(dir!.FullName, "rules", "identity")))
        {
            dir = dir.Parent;
        }

        var engine = new SigmaRuleEngine();
        engine.RegisterRules(Directory.GetFiles(Path.Combine(dir.FullName, "rules", "identity"), "*.yml")
            .Select(f => SigmaRuleParser.ParseYaml(File.ReadAllText(f))));
        return engine;
    }

    /// <summary>The rules one raw line matches, and whether its risk score reaches the alert threshold.</summary>
    private (string[] Rules, bool Alerts) Feed(string raw)
    {
        var entry = _decoder.DecodeToEntry(raw);
        var matches = _engine.Evaluate(entry);
        double score = _risk.EvaluateRisk(entry, matches).Score;
        return (matches.Select(m => m.RuleId).ToArray(), score >= new DynamicRiskOptions().AlertThreshold);
    }

    private static string Ssh(int n, string message, string process = "sshd")
        => $"Dec 30 10:00:{n % 60:00} web01 {process}[{4000 + n}]: {message}";

    private static string SshFailed(int n, string user = "root", string process = "sshd")
        => Ssh(n, $"Failed password for {user} from {Attacker} port {40000 + n} ssh2", process);

    private static string WindowsFailed(string user, string ip = Attacker) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing" />
            <EventID>4625</EventID>
            <TimeCreated SystemTime="{DateTime.UtcNow:O}" />
            <Channel>Security</Channel>
            <Computer>DC01.corp.example</Computer>
          </System>
          <EventData>
            <Data Name="TargetUserName">{user}</Data>
            <Data Name="Status">0xc000006d</Data>
            <Data Name="LogonType">3</Data>
            <Data Name="IpAddress">{ip}</Data>
          </EventData>
        </Event>
        """;

    [Theory]
    [InlineData("root", "sshd")]
    [InlineData("invalid user admin", "sshd")]
    [InlineData("root", "sshd-session")] // OpenSSH 9.8 and later
    public void The_Tenth_Failed_Ssh_Password_Is_The_First_Alert(string user, string process)
        => AssertFirstAlertIsTheTenth(n => SshFailed(n, user, process));

    [Fact]
    public void The_Tenth_Failed_Windows_Logon_Is_The_First_Alert()
        => AssertFirstAlertIsTheTenth(_ => WindowsFailed("administrator"));

    private void AssertFirstAlertIsTheTenth(Func<int, string> line)
    {
        for (int n = 1; n <= 10; n++)
        {
            var (rules, alerts) = Feed(line(n));
            Assert.NotEmpty(rules);
            Assert.Equal(n == 10, rules.Contains(Burst));
            Assert.Equal(n == 10, alerts);
        }
    }

    [Fact]
    public void Nine_Wrong_Passwords_And_Then_The_Right_One_Raise_No_Alert()
    {
        for (int n = 1; n <= 9; n++)
        {
            Assert.False(Feed(SshFailed(n)).Alerts);
        }

        var (rules, alerts) = Feed(Ssh(10, $"Accepted password for root from {Attacker} port 40010 ssh2"));
        Assert.Empty(rules);
        Assert.False(alerts);
    }

    /// <summary>sshd writes both lines for one attempt on an unknown account; it must count once.</summary>
    [Fact]
    public void An_Attempt_On_An_Unknown_Account_Counts_Once()
    {
        for (int n = 1; n <= 9; n++)
        {
            Assert.Empty(Feed(Ssh(n, $"Invalid user admin from {Attacker} port {40000 + n}")).Rules);
            Assert.DoesNotContain(Burst, Feed(SshFailed(n, "invalid user admin")).Rules);
        }

        Assert.Contains(Burst, Feed(SshFailed(10, "invalid user admin")).Rules);
    }

    [Fact]
    public void Keys_That_A_Normal_Client_Offers_First_Are_Not_Counted()
    {
        for (int n = 1; n <= 20; n++)
        {
            Assert.Empty(Feed(Ssh(n, $"Failed publickey for alice from {Attacker} port {40000 + n} ssh2: ED25519 SHA256:abc")).Rules);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Five_Accounts_From_One_Address_Are_Password_Spraying(bool ssh)
    {
        for (int n = 1; n <= 5; n++)
        {
            var (rules, _) = Feed(ssh ? SshFailed(n, $"user{n}") : WindowsFailed($"user{n}"));
            Assert.Equal(n == 5, rules.Contains(Spraying));
        }
    }

    /// <summary>A failed logon at the keyboard has no address or a loopback one: such events must not add up to one source.</summary>
    [Theory]
    [InlineData("-")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("0:0:0:0:0:0:0:1")]
    public void Windows_Logon_Failures_At_The_Machine_Itself_Are_Not_One_Source(string address)
    {
        for (int n = 1; n <= 12; n++)
        {
            Assert.DoesNotContain(Burst, Feed(WindowsFailed($"user{n}", address)).Rules);
        }
    }
}
