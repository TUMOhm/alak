// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Trust.Security.Infrastructure.Sigma;
using Tum.Log.Tests;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Attacks that raised no alert, in the form in which the event really arrives, beside the ordinary events closest to them.</summary>
public sealed class QuietAttackTests
{
    private const string Metadata = "6e0c9b52-3f7a-4d18-a5c4-92b7d1e8f036";

    private static readonly SigmaRuleEngine Engine = ShippedRules();

    private static SigmaRuleEngine ShippedRules()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (!Directory.Exists(Path.Combine(dir!.FullName, "rules", "identity")))
        {
            dir = dir.Parent;
        }

        var engine = new SigmaRuleEngine();
        engine.RegisterRules(Directory.GetFiles(Path.Combine(dir.FullName, "rules"), "*.yml", SearchOption.AllDirectories).Select(f => SigmaRuleParser.ParseYaml(File.ReadAllText(f))));
        return engine;
    }

    private static string Access(string target) => $"203.0.113.9 - - [31/Dec/2026:10:00:00 +0000] \"GET {target} HTTP/1.1\" 200 512 \"-\" \"curl/8.5.0\"";

    [Theory]
    [InlineData("/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/", true)]
    [InlineData("/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data", true)]
    [InlineData("/fetch?url=http%3A%2F%2F169%2E254%2E169%2E254%2Flatest", true)]
    [InlineData("/fetch?a=1&url=HTTP://Metadata.Google.Internal/computeMetadata/v1/", true)]
    [InlineData("/fetch?url=http://2852039166/latest", true)]
    [InlineData("/fetch?url=http://[::ffff:a9fe:a9fe]/latest", true)]
    [InlineData("/fetch?url=http://169.254.1.5/status", false)]
    [InlineData("/docs/how-169.254.169.254-works", false)]
    [InlineData("/fetch?url=https://example.com/image.png", false)]
    public void A_Request_That_Points_At_The_Cloud_Metadata_Address(string target, bool expected)
    {
        Assert.Equal(expected, Fired(Access(target)).Contains(Metadata));
        string iis = "2026-12-31 10:00:00 10.0.0.5 " + "GET " + target.Replace('?', ' ') + " 443 - 203.0.113.9 curl/8.5.0 - 200 0 0 15";
        Assert.Equal(expected, Fired(iis).Contains(Metadata));
    }

    [Theory]
    [InlineData("time=2026-12-31T10:00:00Z level=info msg=\"refresh credentials\" url=http://169.254.169.254/latest/api/token")]
    [InlineData("Dec 31 10:00:00 web1 cloud-init[812]: url_helper.py[DEBUG]: [0/1] open 'http://169.254.169.254/latest/api/token' with {}")]
    public void Cloud_Programs_That_Log_The_Address_Themselves_Stay_Quiet(string line) => Assert.DoesNotContain(Metadata, Fired(line));

    [Fact]
    public async Task Password_Guessing_That_Sshd_Cuts_Short_Raises_The_Alert()
    {
        var engine = ShippedRules();
        var titles = new List<string>();
        for (int i = 0; i < 40; i++)
        {
            string message = i < 6
                ? $"Failed password for root from 203.0.113.9 port {5000 + i} ssh2"
                : $"drop connection #0 from [203.0.113.9]:{5000 + i} on [10.1.0.53]:22 penalty: failed authentication";
            var read = Journal("sshd", message);
            var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent(read.EventName, read.Message, read.SourcePath));
            Assert.Equal("203.0.113.9", entry.ClientIp);
            titles.AddRange(engine.Evaluate(entry).Select(m => m.RuleTitle));
        }

        Assert.Contains("Authentication Failure Burst From One Source", titles);
        Assert.DoesNotContain(titles, t => t.Contains("Spray", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("Dec 31 08:51:20 web1 sshd[4425]: drop connection #0 from [203.0.113.9]:34008 on [10.1.0.53]:22 penalty: failed authentication", true)]
    [InlineData("<38>Dec 31 08:51:20 web1 sshd[4425]: drop connection #3 from [2001:db8::9]:34008 on [2001:db8::1]:22 penalty: failed authentication", true)]
    [InlineData("Dec 31 08:51:20 web1 sshd[4425]: drop connection #0 from [203.0.113.9]:34008 on [10.1.0.53]:22 past MaxStartups", false)]
    [InlineData("Dec 31 08:51:20 web1 sshd[4425]: drop connection #0 from [203.0.113.9]:34008 on [10.1.0.53]:22 penalty: connections without attempting authentication", false)]
    public void Only_The_Penalty_For_Failed_Sign_Ins_Counts(string line, bool expected) => Assert.Equal(expected, Fired(line).Contains("0d353d18-9feb-400f-9405-3fdab5d9fdae"));

    private const string DovecotLogin = "imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 12 secs): user=<alice>, method=PLAIN, rip=203.0.113.9, lip=10.0.0.5, TLS, session=<abc>";
    private const string Postfix = "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6";

    [Theory]
    [InlineData("dovecot", DovecotLogin)]
    [InlineData("postfix/smtpd", Postfix)]
    public async Task A_Refused_Sign_In_To_A_Mail_Server_Is_Seen_In_The_Journal(string program, string message)
    {
        var read = Journal(program, message);
        var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent(read.EventName, read.Message, read.SourcePath));
        Assert.Equal("203.0.113.9", entry.ClientIp);
        Assert.Contains("7cdf5c19-015e-4f6b-bbf4-3ee9f4d1ac7a", Engine.Evaluate(entry).Select(m => m.RuleId));
    }

    /// <summary>Each service in the agent's list, with a sample of its reader as the journal holds it: the text without a header.</summary>
    [Theory]
    [InlineData("dovecot", "dovecot-auth-failed")]
    [InlineData("postfix/smtpd", "postfix-auth-failed")]
    [InlineData("openvpn", "openvpn-auth-failed")]
    [InlineData("ovpn-server", "openvpn-auth-failed")]
    [InlineData("charon", "strongswan-auth-failed")]
    [InlineData("charon-systemd", "strongswan-auth-failed")]
    [InlineData("ipsec", "strongswan-auth-failed")]
    [InlineData("dropbear", "dropbear-auth-failed")]
    [InlineData("hostapd", "hostapd-client")]
    [InlineData("haproxy", "haproxy-http")]
    [InlineData("named", "bind-query")]
    [InlineData("dnsmasq", "dnsmasq-query")]
    [InlineData("dhcpd", "isc-dhcpd")]
    [InlineData("kea-dhcp4", "kea-dhcp4")]
    public async Task The_Server_Reads_Every_Service_That_The_Agent_Sends(string program, string pack)
    {
        string sample = MoreLogSourcePacksTests.Samples(pack)[0];
        string text = Regex.Replace(sample, @"^(<\d+>)?([A-Z][a-z]{2} [ \d]\d [\d:]{8} \S+ |\d{4}-\d\d-\d\dT\S+ \S+ )?([\w./-]+(\[\d+\])?: )?", string.Empty);
        var read = Journal(program, text);
        var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent(read.EventName, read.Message, read.SourcePath));
        Assert.False(entry.EventName.StartsWith("Journald_", StringComparison.Ordinal), text);
    }

    [Fact]
    public async Task Nginx_Access_Lines_In_The_Journal_Are_Read()
    {
        var read = Journal("nginx", Access("/fetch?url=http://169.254.169.254/latest"));
        var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent(read.EventName, read.Message, read.SourcePath));
        Assert.Equal("203.0.113.9", entry.ClientIp);
        Assert.Contains(Metadata, Engine.Evaluate(entry).Select(m => m.RuleId));
    }

    [Fact]
    public async Task A_Service_Line_That_No_Reader_Knows_Keeps_Its_Journal_Name()
    {
        var read = Journal("dovecot", "master: Dovecot v2.3.21 starting up for imap");
        Assert.Equal("Journald_test.service", Assert.Single(await AgentLogLineDecodingTests.IngestEvent(read.EventName, read.Message, read.SourcePath)).EventName);
        Assert.Equal("Journald_test.service", Journal("dovecot-backup", DovecotLogin).EventName);
    }

    [Theory]
    [InlineData("dovecot", "mail.log", false)]
    [InlineData("dovecot", "syslog", false)]
    [InlineData("dovecot", "messages", true)]   // Red Hat writes mail to maillog only
    [InlineData("openvpn", "messages", false)]
    [InlineData("openvpn", "mail.log", true)]
    [InlineData("haproxy", "haproxy.log", false)]
    public void A_Line_Is_Decoded_Once_When_Its_Log_File_Is_Tailed_Too(string program, string file, bool decoded)
    {
        string dir = Directory.CreateTempSubdirectory("tum-journal-").FullName;
        try
        {
            string path = Path.Combine(dir, file);
            Assert.Equal("AGENT.LOG_LINE", Journal(program, "text", path).EventName);   // no such file: nothing else reads it
            File.WriteAllText(path, string.Empty);
            Assert.Equal(decoded, Journal(program, "text", path).EventName == "AGENT.LOG_LINE");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static AgentEventDto Journal(string program, string message, params string[] tailed)
    {
        string line = $$"""{"__CURSOR":"s=a;i=1","__REALTIME_TIMESTAMP":"1798711200000000","_HOSTNAME":"mail1","_SYSTEMD_UNIT":"test.service","SYSLOG_IDENTIFIER":"{{program}}","PRIORITY":"6","MESSAGE":{{System.Text.Json.JsonSerializer.Serialize(message)}}}""";
        return Assert.Single(new SystemdJournaldReader(runJournalctl: (_, _, _) => ([line], 0), tailedFiles: tailed).PollNewEvents());
    }

    [Theory]
    [InlineData(".qwe", 20, true)]
    [InlineData(".locked", 20, true)]
    [InlineData(".qwe", 19, false)]
    [InlineData(".1", 60, false)]    // log rotation
    [InlineData(".bak", 60, false)]
    public async Task Many_Files_With_A_New_Extra_Ending_Raise_The_Alert(string ending, int files, bool expected)
        => Assert.Equal(expected, (await Renames(files, i => ($"/srv/share/file{i}.docx", $"/srv/share/file{i}.docx{ending}"))).Contains(MassRename));

    [Fact]
    public async Task Renamed_Photos_And_Finished_Downloads_Stay_Quiet()
    {
        Assert.DoesNotContain(MassRename, await Renames(300, i => ($"/srv/photos/IMG_{i}.jpg", $"/srv/photos/2026-12-{i}.jpg")));
        Assert.DoesNotContain(MassRename, await Renames(300, i => ($"/srv/in/{i}.pdf.part", $"/srv/in/{i}.pdf")));
    }

    private const string MassRename = "b8e15c70-4d2f-4a6b-93e8-0f7d2c5a1b94";

    private static async Task<List<string>> Renames(int count, Func<int, (string Old, string New)> names)
    {
        var engine = ShippedRules();
        var fired = new List<string>();
        for (int i = 0; i < count; i++)
        {
            (string old, string renamed) = names(i);
            var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent("FIM.FILE_RENAMED", $"FIM detected file rename from '{old}' to '{renamed}' (sha256=n/a).", renamed));
            fired.AddRange(engine.Evaluate(entry).Select(m => m.RuleId));
        }

        return fired;
    }

    private static string[] Fired(string line) => [.. Engine.Evaluate(MoreLogSourcePacksTests.Pipeline.DecodeToEntry(line)).Select(m => m.RuleId)];
}
