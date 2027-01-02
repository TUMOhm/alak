// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Machine cadence, low-and-slow pacing and high-entropy payloads are flagged with explainable features.</summary>
public sealed class BehavioralAnalyzerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);

    private static TumLogEntry Event(string ip, DateTimeOffset at, string name = "HTTP.REQUEST", string payload = "GET /index.html 200")
        => new() { ClientIp = ip, TimestampUtc = at, EventName = name, PayloadSanitized = payload };

    private static List<BehavioralFinding> Feed(BehavioralAnalyzer a, IEnumerable<TumLogEntry> events)
        => events.SelectMany(a.Observe).ToList();

    [Fact]
    public void Uniform_Sub_Second_Requests_Are_Machine_Cadence_Reported_Once_Per_Episode()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var findings = Feed(analyzer, Enumerable.Range(0, 30).Select(i => Event("203.0.113.10", T0.AddMilliseconds(i * 400 + (i % 2) * 5))));

        var cadence = Assert.Single(findings, f => f.Kind == BehavioralFindingKinds.MachineCadence);
        Assert.Equal("203.0.113.10", cadence.Source);
        Assert.True(double.Parse(cadence.Features["coefficientOfVariation"], System.Globalization.CultureInfo.InvariantCulture) < 0.15);
        Assert.InRange(double.Parse(cadence.Features["meanGapMs"], System.Globalization.CultureInfo.InvariantCulture), 350, 450);
    }

    /// <summary>Programs on an enrolled computer start at a machine's pace and name long paths; an encoded argument still counts.</summary>
    [Fact]
    public void Program_Starts_That_An_Agent_Reports_Are_Judged_By_Their_Arguments_Only()
    {
        static TumLogEntry Start(int i, string command, string? agent = "agt-1") => new()
        {
            ClientIp = "10.0.0.5", AuthenticatedAgentId = agent, RequestPath = "kernel://exec", EventName = "PROCESS.START",
            TimestampUtc = T0.AddMilliseconds(i * 100), PayloadSanitized = $"pid={i} ppid=1 exe=\"/usr/bin/git\" cmd=\"{command}\""
        };
        const string path = "git clone /var/tmp/Build-9xQ.UJiLrv/Zm4/kHs2/repo/.git/objects/pack/tmp_pack_Wb7EoY";
        Assert.Empty(Feed(new BehavioralAnalyzer(Later), Enumerable.Range(0, 30).Select(i => Start(i, path))));
        Assert.NotEmpty(Feed(new BehavioralAnalyzer(Later), Enumerable.Range(0, 30).Select(i => Start(i, path, agent: null))));   // not from an agent: anyone can write this path

        string blob = Convert.ToBase64String(Enumerable.Range(0, 90).Select(i => (byte)(i * 73 + 41)).ToArray());
        Assert.Contains(Feed(new BehavioralAnalyzer(Later), [Start(1, $"sh -c 'echo {blob} | base64 -d | sh'")]), f => f.Kind == BehavioralFindingKinds.HighEntropyPayload);
    }

    /// <summary>The report that a service writes to its computer's journal comes as fast as the service works; requests in a journal still count.</summary>
    [Theory]
    [InlineData("JOURNALD_LYNIS.SERVICE", "agt-1", false)]
    [InlineData("JOURNALD_LYNIS.SERVICE", null, true)]
    [InlineData("HTTP.REQUEST", "agt-1", true)]
    public void A_Service_That_Writes_Its_Report_To_The_Journal_Is_No_Machine_Cadence(string name, string? agent, bool found)
    {
        var lines = Enumerable.Range(0, 30).Select(i => new TumLogEntry
        {
            ClientIp = "10.0.0.5", AuthenticatedAgentId = agent, RequestPath = "journald://lynis.service", EventName = name,
            TimestampUtc = T0.AddMilliseconds(i * 100), PayloadSanitized = $"- Checking item {i} [ OK ]"
        });
        Assert.Equal(found, Feed(new BehavioralAnalyzer(Later), lines).Any(f => f.Kind == BehavioralFindingKinds.MachineCadence));
    }

    /// <summary>A Windows path is measured name by name too; an encoded command in the same event still counts.</summary>
    [Theory]
    [InlineData(@"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", false)]
    [InlineData(@"C:\WindowsAzure\Packages\GuestAgent_2.7.41491.1183\WaAppAgent.exe", false)]
    [InlineData("powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA", true)]
    [InlineData(@"C:\Users\Public\Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq.exe", true)]
    public void Windows_Events_Of_An_Agent_Are_Not_Judged_By_Their_Paths(string command, bool found)
    {
        var entry = new TumLogEntry
        {
            ClientIp = "10.0.0.5", AuthenticatedAgentId = "agt-1", RequestPath = "winevt://Security", EventName = "WINDOWS.EVENT", TimestampUtc = T0,
            PayloadSanitized = $"<Event><EventData><Data Name='CommandLine'>{command}</Data></EventData></Event>"
        };
        Assert.Equal(found, new BehavioralAnalyzer(Later).Observe(entry).Any(f => f.Kind == BehavioralFindingKinds.HighEntropyPayload));
    }

    /// <summary>Names and raw bytes that Windows itself puts into its events, taken from Windows Server 2022.</summary>
    [Theory]
    [InlineData("<Data Name='param2'>stopped</Data><Binary>4300650072007400500072006F0070005300760063002F0031000000</Binary>", false)]
    [InlineData("<Data Name='RuleName'>@{Microsoft.Windows.CloudExperienceHost_10.0.20348.1_neutral_neutral_cw5n1h2txyewy?ms-resource://x}</Data>", false)]
    [InlineData(@"<Data Name='HiveName'>\??\C:\AppRepository\Packages\1527c705-839a-4832-9118-54d4Bd6a0c89_10.0.19640.1000_neutral_neutral_cw5n1h2txyewy\ActivationStore.dat</Data>", false)]
    [InlineData(@"<Data Name='NewProcessName'>C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.20348.6004_none_b1f433a8f96b077a\TiWorker.exe</Data>", false)]
    [InlineData("<Data Name='CommandLine'>x &lt;Binary&gt;4300650072007400500072006F0070005300760063002F0031000000&lt;/Binary&gt;</Data>", true)]
    [InlineData("<Data Name='CommandLine'>x Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq_cw5n1h2txyewy</Data>", true)]
    public void Names_And_Bytes_Of_Windows_Itself_Are_Ordinary(string data, bool found)
    {
        static TumLogEntry Event(string data, string path) => new()
        {
            ClientIp = "10.0.0.5", AuthenticatedAgentId = "agt-1", RequestPath = path, EventName = "WINDOWS.EVENT", TimestampUtc = T0,
            PayloadSanitized = $"<Event><EventData>{data}</EventData></Event>"
        };
        Assert.Equal(found, new BehavioralAnalyzer(Later).Observe(Event(data, "winevt://System")).Any(f => f.Kind == BehavioralFindingKinds.HighEntropyPayload));
        // Elsewhere anybody can write such an element.
        if (data.Contains("<Binary>", StringComparison.Ordinal))
        {
            Assert.Contains(new BehavioralAnalyzer(Later).Observe(Event(data, "kernel://exec")), f => f.Kind == BehavioralFindingKinds.HighEntropyPayload);
        }
    }

    /// <summary>As the server makes them from what an agent sends, with the decoder in between: it puts the channel into
    /// source_path and leaves the request path empty. The paths are from Windows Server 2022.</summary>
    [Theory]
    [InlineData(@"C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe368075903", "wsl -u root -e ls", false)]
    [InlineData(@"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.20348.6004_none_b1f433a8f96b077a\TiWorker.exe", "x", false)]
    [InlineData(@"C:\Windows\explorer.exe", @"reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", false)]
    [InlineData(@"C:\Windows\explorer.exe", "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA", true)]
    public async Task Decoded_Windows_Events_Are_Not_Judged_By_Their_Paths(string parent, string command, bool found)
    {
        string xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID>" +
            "<Level>0</Level><TimeCreated SystemTime='2026-11-29T08:00:00.0000000Z'/><EventRecordID>7</EventRecordID><Channel>Security</Channel><Computer>pc</Computer></System>" +
            $"<EventData><Data Name='NewProcessName'>C:\\Windows\\System32\\a.exe</Data><Data Name='CommandLine'>{command}</Data><Data Name='ParentProcessName'>{parent}</Data></EventData></Event>";
        var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent("AGENT.LOG_LINE", xml, "winevt://Security"));
        Assert.Equal("PROCESS.CREATE", entry.EventName);   // it was decoded
        Assert.Equal(found, new BehavioralAnalyzer(Later).Observe(entry).Any(f => f.Kind == BehavioralFindingKinds.HighEntropyPayload));
    }

    /// <summary>What Windows 10 and its programs write by themselves, and the same text where it does not belong.</summary>
    [Theory]
    [InlineData(@"C:\Windows\System32\dllhost.exe", "DllHost.exe /Processid:{7966B4D8-4FDC-4126-A10B-39A3209AD251}", false)]
    [InlineData(@"C:\Windows\System32\backgroundTaskHost.exe", "backgroundTaskHost.exe -ServerName:microsoft.windowslive.mail.AppXck8wg1kmbyhcav4m1f20qdp9js3rp7e4.mca", false)]
    [InlineData(@"C:\Windows\System32\backgroundTaskHost.exe", "backgroundTaskHost.exe -ServerName:App.AppXck8wg1kmbyhcav4m1f20qdp9js3rp7e4mtcan0h2tfbfy7k9kn8hbxb6dmzz1zh0.mca", true)]
    [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeUpdate\Install\CopilotUndockedHost_X64_159.0.4402.78.exe", "x", false)]
    [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe", "MicrosoftEdgeUpdate.exe /ping PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz48cmVxdWVzdCBwcm90b2NvbD0iMy4wIiB1cGRhdGVyPSJPbWFoYSIgdXBkYXRlcnZlcnNpb249IjEuMy4zMzEuNyIgc2hlbGw_8-PG9zIHBsYXR", false)]
    [InlineData(@"C:\Users\Public\MicrosoftEdgeUpdate.exe", "MicrosoftEdgeUpdate.exe /ping PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz48cmVxdWVzdCBwcm90b2NvbD0iMy4wIiB1cGRhdGVyPSJPbWFoYSIgdXBkYXRlcnZlcnNpb249IjEuMy4zMzEuNyIgc2hlbGw_8-PG9zIHBsYXR", true)]
    [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe", "MicrosoftEdgeUpdate.exe /x PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz48cmVxdWVzdCBwcm90b2NvbD0iMy4wIiB1cGRhdGVyPSJPbWFoYSIgdXBkYXRlcnZlcnNpb249IjEuMy4zMzEuNyIgc2hlbGw_8-PG9zIHBsYXR", true)]
    [InlineData(@"C:\Windows\System32\a.exe", "a.exe 010500000000000515000000298A20290E158F5CF02C1936F4010000", false)]
    [InlineData(@"C:\Windows\System32\a.exe", "a.exe 4D5A00000000000515000000298A20290E158F5CF02C1936F4010000", true)]
    [InlineData(@"C:\Windows\System32\SearchProtocolHost.exe", @"SearchProtocolHost.exe Global\UsGthrFltPipeMssGthrPipe_S-1-5-21-905619203-2758799926-49858637-5003_ Global\UsGthrCtrlFltPipeMssGthrPipe_S-1-5-21-905619203-2758799926-49858637-5003 1", false)]
    [InlineData(@"C:\Windows\System32\a.exe", "a.exe Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq_S-1-5-21-905619203-2758799926-49858637-5003", true)]
    [InlineData(@"C:\Windows\System32\a.exe", @"a.exe C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppHang_Microsoft.Micros_c8fcd4bfedc9238ce3e9c3ae43c15187594cf36_b20a1fdb_cb1986f7-029f-4368-a4cb-5b58a7204e82", false)]
    [InlineData(@"C:\Windows\System32\a.exe", "a.exe AppHang_Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq_b20a1fdb_cb1986f7-029f-4368-a4cb-5b58a7204e82", true)]
    [InlineData(@"C:\Windows\System32\a.exe", "a.exe MicrosoftCorporationII.WindowsSubsystemForLinux_8wekyb3d8bbwe-In-Block", false)]
    [InlineData(@"C:\Windows\System32\a.exe", "a.exe @{Microsoft.Windows.XGpuEjectDialog_10.0.18362.449_neutral_neutral_cw5n1h2txyewy?ms-resource", false)]
    [InlineData(@"C:\Windows\System32\a.exe", "a.exe Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq_8wekyb3d8bbwe-In-Block", true)]
    public async Task Only_The_Exact_Texts_Of_Windows_Itself_Are_Left_Out(string image, string command, bool found)
    {
        string xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID>" +
            "<Level>0</Level><TimeCreated SystemTime='2026-11-29T08:00:00.0000000Z'/><EventRecordID>7</EventRecordID><Channel>Security</Channel><Computer>pc</Computer></System>" +
            $"<EventData><Data Name='NewProcessName'>{image}</Data><Data Name='CommandLine'>{command}</Data></EventData></Event>";
        var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent("AGENT.LOG_LINE", xml, "winevt://Security"));
        Assert.Equal(image, TumLogAttributes.Get(entry, "Image"));
        Assert.Equal(found, new BehavioralAnalyzer(Later).Observe(entry).Any(f => f.Kind == BehavioralFindingKinds.HighEntropyPayload));
    }

    /// <summary>Logs forwarded over syslog, without an agent, hold the same paths and ids.</summary>
    [Theory]
    [InlineData("windows", "WINDOWS.EVENT", @"<Event><Data>C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.20348.6004_none_b1f433a8f96b077a\TiWorker.exe</Data></Event>", false)]
    [InlineData("windows", "WINDOWS.EVENT", "<Event><Data>powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA</Data></Event>", true)]
    [InlineData("linux", "SYSLOG.EVENT", "<30>Jan  1 10:00:00 h systemd[1]: var-lib-docker-overlay2-5f2b9c7e1a4d8036-merged.mount: Deactivated successfully.", false)]
    [InlineData("linux", "SYSLOG.EVENT", "<30>Jan  1 10:00:00 h app[7]: run Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq", true)]
    [InlineData("windows", "HTTP.REQUEST", @"GET /x?f=C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.20348.6004_none_b1f433a8f96b077a\TiWorker.exe", true)]
    public void Forwarded_System_Logs_Are_Not_Judged_By_Their_Paths(string product, string eventName, string line, bool found)
    {
        var entry = new TumLogEntry
        {
            ClientIp = "10.0.0.5", EventName = eventName, TimestampUtc = T0, PayloadSanitized = line,
            Attributes = new() { [TumLogAttributes.LogSourceProduct] = product, [eventName == "WINDOWS.EVENT" ? "EventID" : "x"] = "1" }
        };
        Assert.Equal(found, new BehavioralAnalyzer(Later).Observe(entry).Any(f => f.Kind == BehavioralFindingKinds.HighEntropyPayload));
    }

    /// <summary>The address that a stranger asks a web server for does not say where the line comes from.</summary>
    [Fact]
    public async Task A_Request_For_An_Event_Log_Address_Is_Still_Measured()
    {
        const string line = "203.0.113.9 - - [02/Dec/2026:10:00:00 +0700] \"GET winevt://Security/Zx9Qk2Lm7/Vb4Tr8Wn1Yc/6Hs3Jp0Ud5Ae/2Ig7Ko9Rf4Xt1Bq HTTP/1.1\" 404 512 \"-\" \"curl/8.5\"";
        var entry = Assert.Single(await AgentLogLineDecodingTests.IngestEvent("AGENT.LOG_LINE", line, "/var/log/nginx/access.log"));
        Assert.StartsWith("winevt://", entry.RequestPath, StringComparison.Ordinal);
        Assert.Contains(new BehavioralAnalyzer(Later).Observe(entry), f => f.Kind == BehavioralFindingKinds.HighEntropyPayload);
    }

    /// <summary>What systemd and containerd write about each container is ordinary; an encoded command in the journal still counts.</summary>
    [Theory]
    [InlineData(@"var-lib-docker-tmp-buildkit\x2dmount2058791127.mount: Deactivated successfully.", false)]
    [InlineData("var-lib-docker-overlay2-3ec1a7b5d94f0c628e7b15ad903fc246e8b7d05a1c9f3e62847ab0d5f1c3e967-merged.mount: Deactivated successfully.", false)]
    [InlineData(@"var-lib-docker-overlay2-3ec1a7b5d94f0c628e7b15ad903fc246e8b7d05a1c9f3e62847ab0d5f1c3e967\x2dinit-merged.mount: Deactivated successfully.", false)]
    [InlineData("docker-f2b1b45a0c4f5767ea9d0d2ae3ff1531fefa3a95e0292c6050dd01b098906a03.scope: Consumed 1.021s CPU time.", false)]
    [InlineData("msg=\"connecting to shim f2b1b45a0c4f5767ea9d0d2ae3ff1531fefa3a95e0292c6050dd01b098906a03\" address=\"unix:///run/containerd/s/773977732202a236f70505d1116875955b4696215d0a8420-XXXX-XXXX-9886fb644\"", false)]
    [InlineData("Accepted publickey for somying from 127.0.0.1 port 51306 ssh2: ED25519 SHA256:NCKDrok6f/8ezuPOeXCR2F5AlF445listWBErM79qoA", false)]
    [InlineData("Accepted publickey for somying from 127.0.0.1 port 51306 ssh2: ED25519 SHA256:NCKDrok6f/8ezuPOeXCR2F5AlF445listWBErM79qoAW9pLr2Tn5Vc8", true)]
    [InlineData("backup[812]: aWV4IChOZXctT2JqZWN0IE5ldC5XZWJDbGllbnQpLkRvd25sb2FkU3RyaW5nKCdodHRwJyk5", true)]
    [InlineData("Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq.service: Main process exited", true)]
    public void Journal_Messages_Of_An_Agent_Are_Not_Judged_By_Their_Paths(string message, bool found)
    {
        var entry = new TumLogEntry
        {
            ClientIp = "10.0.0.5", AuthenticatedAgentId = "agt-1", RequestPath = "journald://init.scope", EventName = "JOURNALD_INIT.SCOPE", TimestampUtc = T0,
            PayloadSanitized = message
        };
        Assert.Equal(found, new BehavioralAnalyzer(Later).Observe(entry).Any(f => f.Kind == BehavioralFindingKinds.HighEntropyPayload));
    }

    [Fact]
    public void Human_Paced_And_Jittery_Traffic_Is_Not_Machine_Cadence()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var rng = new Random(7);
        var at = T0;
        var events = Enumerable.Range(0, 40).Select(_ =>
        {
            at = at.AddMilliseconds(rng.Next(300, 6000));   // irregular, sometimes slower than a person reads
            return Event("10.0.0.20", at);
        });

        Assert.DoesNotContain(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.MachineCadence);
    }

    [Fact]
    public void Failures_Paced_Under_Burst_Thresholds_For_A_Day_Are_Low_And_Slow()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        // One failed login every 50 minutes: never 5 in 5 minutes, 20+ within 24 h.
        var findings = Feed(analyzer, Enumerable.Range(0, 24).Select(i => Event("198.51.100.30", T0.AddMinutes(i * 50), "AUTH.FAILED", "sshd: invalid password")));

        var slow = Assert.Single(findings, f => f.Kind == BehavioralFindingKinds.LowAndSlow);
        Assert.Equal("20", slow.Features["failures24h"]);
        Assert.True(int.Parse(slow.Features["maxInBurstWindow"], System.Globalization.CultureInfo.InvariantCulture) < 5);
    }

    [Fact]
    public void A_Burst_Is_Left_To_Sigma_And_Not_Reported_As_Low_And_Slow()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var burst = Enumerable.Range(0, 6).Select(i => Event("198.51.100.31", T0.AddSeconds(i * 20), "AUTH.FAILED"));
        var slowTail = Enumerable.Range(0, 30).Select(i => Event("198.51.100.31", T0.AddHours(1).AddMinutes(i * 40), "AUTH.FAILED"));

        Assert.DoesNotContain(Feed(analyzer, burst.Concat(slowTail)), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Theory]
    [InlineData("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA")]
    [InlineData("run SHA256:Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4XqW8e")]   // longer than a key fingerprint
    [InlineData("GET /api/x?d=Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4Xt1Bq HTTP/1.1")]
    public void Long_High_Entropy_Tokens_Are_Flagged_With_Their_Measurements(string payload)
    {
        var finding = Assert.Single(new BehavioralAnalyzer(Later).Observe(Event("203.0.113.40", T0, "PROCESS.START", payload)));

        Assert.Equal(BehavioralFindingKinds.HighEntropyPayload, finding.Kind);
        Assert.True(double.Parse(finding.Features["entropyBitsPerChar"], System.Globalization.CultureInfo.InvariantCulture) >= 4.5 || finding.Features["encoding"] != "none");
        Assert.True(int.Parse(finding.Features["tokenLength"], System.Globalization.CultureInfo.InvariantCulture) >= 24);
    }

    [Theory]
    [InlineData("GET /api/v1/customers/orders/history?page=2 HTTP/1.1 200")]
    [InlineData("User alice logged in successfully from desktop workstation-aaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("payload [REDACTED_SECRET] and [REDACTED_CREDENTIAL_WITH_A_LONG_MARKER_NAME]")]
    [InlineData("Accepted publickey for deploy from 10.0.0.41 port 50122 ssh2: ED25519 SHA256:Zx9Qk2Lm7Vb4Tr8Wn1Yc6Hs3Jp0Ud5Ae2Ig7Ko9Rf4X")]
    [InlineData("FIM.MODIFIED /etc/passwd sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")]
    public void Ordinary_Payloads_Have_No_Entropy_Finding(string payload)
    {
        Assert.DoesNotContain(new BehavioralAnalyzer(Later).Observe(Event("10.0.0.41", T0, "HTTP.REQUEST", payload)),
            f => f.Kind == BehavioralFindingKinds.HighEntropyPayload);
    }

    [Fact]
    public async System.Threading.Tasks.Task Ingestion_Returns_And_Alerts_Behavioral_Findings()
    {
        string dir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "behavior_" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(dir);
        Microsoft.AspNetCore.Builder.WebApplication? app = null;
        try
        {
            var builder = Microsoft.AspNetCore.Builder.WebApplication.CreateBuilder();
            Microsoft.AspNetCore.Hosting.HostingAbstractionsWebHostBuilderExtensions.UseUrls(builder.WebHost, "http://127.0.0.1:0");
            Microsoft.Extensions.Configuration.MemoryConfigurationBuilderExtensions.AddInMemoryCollection(builder.Configuration, new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_behavior_test",
                ["Auth:SigningKey"] = "behavior-integration-signing-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "BehaviorAdmin!2026"
            });
            Tum.Siem.Server.Extensions.ServiceCollectionExtensions.AddSiemInfrastructure(builder.Services, builder.Configuration);
            var captured = new CapturingDispatcher();
            Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton<Tum.Trust.Security.Core.Interfaces.Logging.IAlertDispatcher>(builder.Services, captured);
            Microsoft.Extensions.DependencyInjection.MvcCoreMvcCoreBuilderExtensions.AddApplicationPart(
                Microsoft.Extensions.DependencyInjection.MvcCoreServiceCollectionExtensions.AddMvcCore(builder.Services), typeof(Tum.Siem.Server.Controllers.LogsController).Assembly);
            app = builder.Build();
            Tum.Siem.Server.Extensions.WebApplicationExtensions.UseSiemPipeline(app);
            await app.StartAsync();

            using var client = new System.Net.Http.HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var login = await System.Net.Http.Json.HttpContentJsonExtensions.ReadFromJsonAsync<Tum.Siem.Application.Contracts.Identity.LoginResponse>(
                (await System.Net.Http.Json.HttpClientJsonExtensions.PostAsJsonAsync(client, "/api/auth/login", new Tum.Siem.Application.Contracts.Identity.LoginRequest { Username = "admin", Password = "BehaviorAdmin!2026" })).Content);
            client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", login!.Token);

            DateTimeOffset backfilled = DateTimeOffset.UtcNow.AddHours(-2);
            var resp = await System.Net.Http.Json.HttpClientJsonExtensions.PostAsJsonAsync(client, "/api/logs/ingest",
                Event("203.0.113.70", backfilled, "PROCESS.START", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"));
            var result = await System.Net.Http.Json.HttpContentJsonExtensions.ReadFromJsonAsync<Tum.Siem.Application.Contracts.Ingestion.IngestLogResponse>(resp.Content);

            var finding = Assert.Single(result!.BehavioralFindings);
            Assert.Equal(BehavioralFindingKinds.HighEntropyPayload, finding.Kind);
            Assert.Equal("base64", finding.Features["encoding"]);

            // ...and the alert is actually dispatched, stamped with the event's time.
            var alert = await captured.Alert.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal("BEHAVIORAL_HIGH_ENTROPY_PAYLOAD", alert.StandardAction);
            Assert.Equal("203.0.113.70", alert.ClientIp);
            Assert.InRange((alert.TimestampUtc - backfilled).Duration(), TimeSpan.Zero, TimeSpan.FromSeconds(1));
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }

            try { System.IO.Directory.Delete(dir, true); } catch { }
        }
    }

    private sealed class CapturingDispatcher : Tum.Trust.Security.Core.Interfaces.Logging.IAlertDispatcher
    {
        public System.Threading.Tasks.TaskCompletionSource<Tum.Trust.Security.Core.Models.Alerts.AlertNotification> Alert { get; } =
            new(System.Threading.Tasks.TaskCreationOptions.RunContinuationsAsynchronously);
        public void RegisterChannel(Tum.Trust.Security.Core.Models.Alerts.AlertChannelConfig channel) { }
        public System.Threading.Tasks.Task<int> DispatchAlertAsync(Tum.Trust.Security.Core.Models.Alerts.AlertNotification alert, System.Threading.CancellationToken cancellationToken = default)
        {
            if (alert.StandardAction.StartsWith("BEHAVIORAL_", StringComparison.Ordinal))
            {
                Alert.TrySetResult(alert);
            }

            return System.Threading.Tasks.Task.FromResult(1);
        }
        public void Dispose() { }
        public System.Threading.Tasks.ValueTask DisposeAsync() => System.Threading.Tasks.ValueTask.CompletedTask;
    }

    private static TumLogEntry Fail(string ip, DateTimeOffset at) => Event(ip, at, "AUTH.FAILED", "sshd: invalid password");

    [Fact]
    public void A_Late_Event_Does_Not_Form_A_Burst_With_Newer_Failures()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var events = Enumerable.Range(1, 4).Select(h => Fail("198.51.100.50", T0.AddHours(h)))
            .Append(Fail("198.51.100.50", T0))                                       // late arrival, hours before the others
            .Concat(Enumerable.Range(5, 20).Select(h => Fail("198.51.100.50", T0.AddMinutes(h * 50))));

        Assert.Single(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    /// <summary>A clock after every test event, so the future-skew clamp never touches the scenarios.</summary>
    private static readonly TimeProvider Later = new FixedClock(new DateTimeOffset(2027, 6, 1, 0, 0, 0, TimeSpan.Zero));

    [Fact]
    public void A_Far_Future_Timestamp_Cannot_Expire_Current_Failure_History()
    {
        var analyzer = new BehavioralAnalyzer(new FixedClock(T0.AddDays(1)));
        var events = Enumerable.Range(0, 10).Select(i => Fail("198.51.100.54", T0.AddMinutes(i * 50)))
            .Append(Fail("198.51.100.54", T0.AddDays(30)))                            // forged: 30 days ahead
            .Concat(Enumerable.Range(10, 10).Select(i => Fail("198.51.100.54", T0.AddMinutes(i * 50))));

        Assert.Single(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Fact]
    public void The_Capacity_Cap_Does_Not_Rearm_A_Still_Running_Episode()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        // Every 50 minutes for ~5 days: 140 failures, past the 120-entry cap, all one episode.
        var events = Enumerable.Range(0, 140).Select(i => Fail("198.51.100.55", T0.AddMinutes(i * 50)));

        Assert.Single(Feed(analyzer, events), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Fact]
    public void Burst_Suppression_Expires_With_The_Seven_Day_History()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var burst = Enumerable.Range(0, 6).Select(i => Fail("198.51.100.51", T0.AddSeconds(i * 20)));
        var dayEight = Enumerable.Range(0, 20).Select(h => Fail("198.51.100.51", T0.AddDays(8).AddHours(h)));

        Assert.Single(Feed(analyzer, burst.Concat(dayEight)), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
    }

    [Fact]
    public void Low_And_Slow_Rearms_For_A_New_Episode_But_Not_Within_One()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var first = Enumerable.Range(0, 30).Select(h => Fail("198.51.100.52", T0.AddHours(h)));             // 30 failures: one finding
        var second = Enumerable.Range(0, 20).Select(h => Fail("198.51.100.52", T0.AddDays(9).AddHours(h)));  // after 8 idle days

        Assert.Equal(2, Feed(analyzer, first.Concat(second)).Count(f => f.Kind == BehavioralFindingKinds.LowAndSlow));
    }

    [Fact]
    public void The_Finding_Reports_The_Peak_Five_Minute_Count()
    {
        var analyzer = new BehavioralAnalyzer(Later);
        var opening = Enumerable.Range(0, 4).Select(i => Fail("198.51.100.53", T0.AddMinutes(i)));
        var tail = Enumerable.Range(1, 16).Select(h => Fail("198.51.100.53", T0.AddHours(h)));

        var slow = Assert.Single(Feed(analyzer, opening.Concat(tail)), f => f.Kind == BehavioralFindingKinds.LowAndSlow);
        Assert.Equal("4", slow.Features["maxInBurstWindow"]);
    }

    [Theory]
    [InlineData(2000, false)]   // the bound is strict: exactly two seconds is not machine cadence
    [InlineData(1990, true)]
    public void Machine_Cadence_Requires_A_Mean_Gap_Under_Two_Seconds(int gapMs, bool expected)
    {
        var findings = Feed(new BehavioralAnalyzer(Later), Enumerable.Range(0, 12).Select(i => Event("203.0.113.60", T0.AddMilliseconds(i * gapMs))));
        Assert.Equal(expected, findings.Any(f => f.Kind == BehavioralFindingKinds.MachineCadence));
    }

    [Fact]
    public void Base64_Padding_Survives_Tokenization_After_A_Key_Separator()
    {
        string b64 = Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes("Run1 the setup2 script now 3ok!"));        // 31 bytes: 42 data chars + "=="
        Assert.EndsWith("==", b64, StringComparison.Ordinal);

        var finding = Assert.Single(new BehavioralAnalyzer(Later).Observe(Event("203.0.113.61", T0, "HTTP.REQUEST", "POST /upload data=" + b64)));
        Assert.Equal("base64", finding.Features["encoding"]);
        Assert.Equal("44", finding.Features["tokenLength"]);
    }

    [Fact]
    public void A_Sha256_Digest_With_Mixed_Case_Is_Not_Base64()
        => Assert.Empty(new BehavioralAnalyzer(Later).Observe(Event("10.0.0.62", T0, "FIM.MODIFIED",
            "/etc/shadow sha256=9F86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")));
}
