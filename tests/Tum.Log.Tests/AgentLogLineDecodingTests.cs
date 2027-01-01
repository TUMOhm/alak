// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Agent.Services;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Tum.Log.Tests;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Lines the agent tails from host log files are decoded like syslog, keeping the agent's identity.</summary>
public sealed class AgentLogLineDecodingTests
{
    private sealed class Fleet : IAgentFleetService
    {
        public AgentFleetSummaryResponse GetFleetSummary() => throw new NotSupportedException();
        public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null) => throw new NotSupportedException();
        public bool DeleteAgent(string agentId) => throw new NotSupportedException();
        public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request)
            => new AgentSummaryDto { AgentId = agentId, Hostname = "web-01", IpAddress = "10.0.0.5" };
    }

    private sealed class Capture : IEventIngestionPipeline
    {
        public List<TumLogEntry> Entries { get; } = new();
        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            Entries.AddRange(entries);
            return Task.FromResult<IReadOnlyList<IngestBatchResult>>(entries.Select(e => new IngestBatchResult(new IngestLogResponse { LogId = e.LogId }, null)).ToList());
        }
    }

    private static Task<List<TumLogEntry>> Ingest(bool withDecoders, params string[] lines)
        => Send(withDecoders, lines.Select((l, i) => new AgentSubmittedEventDto { EventId = $"e{i}", EventName = "AGENT.LOG_LINE", Message = l, SourcePath = "/var/log/nginx/access.log" }).ToArray());

    /// <summary>One event as an agent submits it, mapped to the entry the pipeline would get.</summary>
    internal static Task<List<TumLogEntry>> IngestEvent(string eventName, string message, string? sourcePath)
        => Send(true, new AgentSubmittedEventDto { EventId = "e0", EventName = eventName, Message = message, SourcePath = sourcePath });

    private static async Task<List<TumLogEntry>> Send(bool withDecoders, params AgentSubmittedEventDto[] events)
    {
        var capture = new Capture();
        var http = new DefaultHttpContext();
        http.Request.Headers[AgentsController.AgentTokenHeaderName] = "token";
        var controller = new AgentIngestController(new Fleet(), capture, withDecoders ? MoreLogSourcePacksTests.Pipeline : null)
        {
            ControllerContext = new ControllerContext { HttpContext = http }
        };
        var request = new AgentEventBatchRequest
        {
            Events = events
        };
        Assert.IsType<OkObjectResult>(await controller.IngestEvents("agt-" + Guid.NewGuid().ToString("N"), request, agentToken: "token"));
        return capture.Entries;
    }

    private const string NginxSqli = "203.0.113.9 - - [02/Dec/2026:10:00:00 +0700] \"GET /item?id=1%20UNION%20SELECT%20password HTTP/1.1\" 200 512 \"-\" \"sqlmap/1.8\"";

    [Fact]
    public async Task A_Recognised_Line_Is_Decoded_And_Keeps_The_Agent()
    {
        var entry = Assert.Single(await Ingest(true, NginxSqli));

        Assert.Equal("HTTP.REQUEST", entry.EventName);
        Assert.Equal("203.0.113.9", entry.ClientIp);   // the remote client from the line, not the agent host
        Assert.Equal("/item?id=1%20UNION%20SELECT%20password", entry.RequestPath);
        Assert.Equal("web-01", TumLogAttributes.Get(entry, TumLogAttributes.Hostname));
        Assert.Equal("/var/log/nginx/access.log", TumLogAttributes.Get(entry, "source_path"));
        Assert.NotNull(TumLogAttributes.Get(entry, "agent_id"));
        Assert.Equal(NginxSqli, entry.PayloadSanitized);   // as from any other source: web rules read the path of the file as part of the request
        Assert.Equal("agent:web-01", entry.ApplicationName);
        Assert.Equal("nginx", TumLogAttributes.Get(entry, "source_app"));
    }

    [Fact]
    public async Task Hostname_Is_The_Enrolled_Agent_And_A_Host_In_The_Line_Is_Kept_Apart()
    {
        var entry = Assert.Single(await Ingest(true, "<38>1 2026-12-02T03:00:00Z db-07 sshd 2101 - - Failed password for root from 203.0.113.9 port 50522 ssh2"));

        Assert.Equal("web-01", TumLogAttributes.Get(entry, TumLogAttributes.Hostname));
        Assert.Equal("db-07", TumLogAttributes.Get(entry, "log_hostname"));
    }

    /// <summary>Rules that count per computer group by this field, so the agent's own events need it as much as a log line.</summary>
    [Theory]
    [InlineData("PROCESS.START", "kernel://exec", "pid=950 ppid=900 exe=\"/usr/bin/id\" user=\"bob\" cmd=\"id\"")]
    [InlineData("FIM.FILE_CREATED", "/etc/cron.d/x", "FIM detected file creation at '/etc/cron.d/x' (size=20 bytes, sha256=n/a).")]
    [InlineData("HOST.METRICS", null, "cpu=1")]
    public async Task An_Event_Of_The_Agent_Itself_Names_Its_Computer(string eventName, string? sourcePath, string message)
    {
        var entry = Assert.Single(await IngestEvent(eventName, message, sourcePath));

        Assert.Equal("web-01", TumLogAttributes.Get(entry, TumLogAttributes.Hostname));
    }

    [Fact]
    public async Task An_Unrecognised_Line_Or_No_Decoder_Keeps_The_Old_Mapping()
    {
        var unknown = Assert.Single(await Ingest(true, "just some text the app printed"));
        Assert.Equal("AGENT.LOG_LINE", unknown.EventName);
        Assert.Equal("10.0.0.5", unknown.ClientIp);

        var undecoded = Assert.Single(await Ingest(false, NginxSqli));
        Assert.Equal("AGENT.LOG_LINE", undecoded.EventName);
    }

    /// <summary>The default source of the Linux agent is the systemd journal: its lines carry no "sshd[1]:" in front.</summary>
    [Fact]
    public async Task Failed_Ssh_Passwords_From_The_Journal_Raise_The_Brute_Force_Alert()
    {
        var engine = new SigmaRuleEngine();
        foreach (string rule in new[] { "ssh_password_failure.yml", "brute_force_burst_correlation.yml" })
        {
            engine.RegisterRule(SigmaRuleParser.ParseYaml(File.ReadAllText(RepoFile("rules", "identity", rule))));
        }

        var fired = new List<string>();
        for (int i = 0; i < 10; i++)
        {
            string line = $$"""{"__CURSOR":"s=a;i={{i}}","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd-session","PRIORITY":"6","MESSAGE":"Failed password for root from 203.0.113.9 port {{5000 + i}} ssh2"}""";
            var read = Assert.Single(new SystemdJournaldReader(runJournalctl: (_, _, _) => ([line], 0)).PollNewEvents());
            var entry = Assert.Single(await IngestEvent(read.EventName, read.Message, read.SourcePath));
            Assert.Equal("AUTH.FAILED", entry.EventName);
            Assert.Equal("203.0.113.9", entry.ClientIp);
            Assert.Equal("root", entry.UserId);
            Assert.Equal("journald://ssh.service", TumLogAttributes.Get(entry, "source_path"));
            fired.AddRange(engine.Evaluate(entry).Select(m => m.RuleTitle));
        }

        Assert.Contains("Authentication Failure Burst From One Source", fired);
    }

    [Theory]
    [InlineData("sudo", true, "AGENT.LOG_LINE")]
    [InlineData("sudo", false, "Journald_ssh.service")]   // auth.log is tailed too: only one of the two may be decoded
    [InlineData("cron", true, "Journald_ssh.service")]
    public void Only_Sign_In_Programs_Are_Sent_For_Decoding(string program, bool signInsAsLogLines, string expected)
    {
        string line = $$"""{"__CURSOR":"s=a;i=1","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"{{program}}","MESSAGE":"text"}""";
        var reader = new SystemdJournaldReader(runJournalctl: (_, _, _) => ([line], 0), signInsAsLogLines: signInsAsLogLines);

        Assert.Equal(expected, Assert.Single(reader.PollNewEvents()).EventName);
    }

    [Fact]
    public void A_Tailed_Sign_In_File_Is_Recognised_Only_When_It_Exists()
    {
        string dir = Directory.CreateTempSubdirectory("tum-authlog-").FullName;
        try
        {
            string auth = Path.Combine(dir, "auth.log");
            Assert.False(SystemdJournaldReader.IsSignInLogTailed([auth]));   // Debian 12 without rsyslog has no such file
            File.WriteAllText(auth, string.Empty);
            Assert.True(SystemdJournaldReader.IsSignInLogTailed([Path.Combine(dir, "app.log"), auth]));
            File.WriteAllText(Path.Combine(dir, "app.log"), string.Empty);
            Assert.False(SystemdJournaldReader.IsSignInLogTailed([Path.Combine(dir, "app.log")]));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task An_Unrecognised_Journal_Line_Keeps_Its_Journal_Name()
    {
        var entry = Assert.Single(await IngestEvent("AGENT.LOG_LINE", "Server listening on 0.0.0.0 port 22.", "journald://ssh.service"));

        Assert.Equal("Journald_ssh.service", entry.EventName);
        Assert.Equal("systemd-journald", TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService));
    }

    /// <summary>With the log source that the server puts on the agent's file events, not a hand-made entry without one.</summary>
    [Theory]
    [InlineData("/var/www/html/uploads/shell.php", true)]
    [InlineData("/var/www/html/uploads/photo.png", false)]
    public async Task A_Php_File_In_An_Upload_Directory_Fires_The_Webshell_Rule(string path, bool fires)
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(SigmaRuleParser.ParseYaml(File.ReadAllText(RepoFile("rules", "web_post_exploit", "php_webroot_webshell_drop.yml"))));

        var entry = Assert.Single(await IngestEvent("FIM.FILE_CREATED", "File created", path));

        Assert.Equal(fires, engine.Evaluate(entry).Count > 0);
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine([dir.FullName, .. parts]);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(Path.Combine(parts));
    }
}
