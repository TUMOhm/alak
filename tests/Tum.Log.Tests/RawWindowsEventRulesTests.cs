// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Threading.Tasks;
using Tum.Log.Tests;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Agent.Services;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// The shipped rules against events as Windows and Sysmon write them, read by the endpoint agent and decoded by the
/// server. Made-up payloads hid that the rules matched none of these.
/// </summary>
public sealed class RawWindowsEventRulesTests
{
    private const string Kerberoasting = "credential_access/ad_kerberoasting_service_ticket.yml";
    private const string Lsass = "credential_access/mimikatz_lsass_read.yml";
    private const string LogClearing = "defense_evasion/event_log_clearing.yml";
    private const string Office = "initial_access/office_spawning_command_shell.yml";
    private const string WebShell = "web_post_exploit/web_proc_shell_spawn.yml";
    private const string PsExec = "lateral_movement/psexec_remote_service_creation.yml";
    private const string PsExecOnHost = "lateral_movement/psexec_service_on_host.yml";
    private const string RunKey = "persistence/registry_run_keys_persistence.yml";
    private const string RunKeyTarget = "persistence/registry_run_key_suspicious_target.yml";
    private const string UserCreated = "persistence/windows_user_account_created.yml";
    private const string ShadowCopies = "ransomware/vssadmin_shadow_copy_deletion.yml";
    private const string LogonFailed = "identity/windows_logon_failure.yml";

    private const string Sys32 = @"C:\Windows\System32\";
    private const string OfficeDir = @"C:\Program Files\Microsoft Office\root\Office16\";
    private const string RunValue = @"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Updater";

    private const string CleanUp = @"rundll32.exe C:\Windows\system32\advpack.dll,DelNodeRunDLL32 ""C:\Users\alice\AppData\Local\Temp\IXP000.TMP\""";

    private static readonly SigmaRuleEngine Engine = new();
    private static readonly Dictionary<string, string> FileById = LoadRules();

    private static Dictionary<string, string> LoadRules()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (!Directory.Exists(Path.Combine(dir!.FullName, "rules", "identity")))
        {
            dir = dir.Parent;
        }

        string root = Path.Combine(dir.FullName, "rules");
        var rules = Directory.GetFiles(root, "*.yml", SearchOption.AllDirectories)
            .ToDictionary(f => Path.GetRelativePath(root, f).Replace('\\', '/'), f => SigmaRuleParser.ParseYaml(File.ReadAllText(f)));
        Engine.RegisterRules(rules.Values);
        return rules.ToDictionary(r => r.Value.Id, r => r.Key);
    }

    private static string Event(string channel, string provider, int id, params string[] data)
    {
        string fields = string.Concat(data.Select(d => d.Split('=', 2)).Select(d => $"<Data Name='{d[0]}'>{SecurityElement.Escape(d[1])}</Data>"));
        return $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID><Level>4</Level>" +
               $"<TimeCreated SystemTime='2026-12-30T03:00:00.0000000Z'/><EventRecordID>4242</EventRecordID><Channel>{channel}</Channel><Computer>PC-07.corp.example</Computer></System>" +
               $"<EventData>{fields}</EventData></Event>";
    }

    private static string Security(int id, params string[] data) => Event("Security", "Microsoft-Windows-Security-Auditing", id, data);

    private static string Sysmon(int id, params string[] data) => Event("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", id, data);

    private static string Process(string image, string commandLine, string parent)
        => Security(4688, "SubjectUserName=alice", "NewProcessId=0x1a2c", $"NewProcessName={image}", "ProcessId=0x9c4", $"CommandLine={commandLine}", $"ParentProcessName={parent}");

    private static string Ticket(string service, string encryption)
        => Security(4769, "TargetUserName=alice@CORP.EXAMPLE", $"ServiceName={service}", $"TicketEncryptionType={encryption}", "IpAddress=::ffff:10.0.0.7", "Status=0x0");

    private static string LsassAccess(string source, string mask)
        => Sysmon(10, $"SourceImage={source}", $"TargetImage={Sys32}lsass.exe", $"GrantedAccess={mask}");

    private static string Service(string name, string path)
        => Event("System", "Service Control Manager", 7045, $"ServiceName={name}", $"ImagePath={path}", "StartType=demand start");

    private static string Cleared(string provider = "Microsoft-Windows-Eventlog") =>
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>1102</EventID><Level>4</Level><EventRecordID>9</EventRecordID>" +
        $"<Channel>{(provider == "Microsoft-Windows-Eventlog" ? "Security" : "Application")}</Channel><Computer>PC-07</Computer></System><UserData>" +
        "<LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserName>alice</SubjectUserName></LogFileCleared></UserData></Event>";

    private static string RunKeySet(string writer, string value)
        => Sysmon(13, "EventType=SetValue", $"Image={Sys32}{writer}", $"TargetObject={RunValue}", $"Details={value}");

    /// <summary>Programs that install themselves like this every day; the rule that only marks a Run value still sees them.</summary>
    [Theory]
    [InlineData(@"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background")]
    [InlineData(@"C:\Program Files\Vendor\tray.exe")]
    public async Task Run_Values_Of_Ordinary_Programs_Are_Not_Critical(string value)
    {
        var files = Matches(await ThroughAgent(RunKeySet("msiexec.exe", value)));
        Assert.Contains(RunKey, files);
        Assert.DoesNotContain(RunKeyTarget, files);
    }

    /// <summary>Self-extracting installers leave this entry to delete their folder. Its text in another command or in the value's name hides nothing.</summary>
    [Theory]
    [InlineData("RunOnce", "wextract_cleanup0", CleanUp, false)]
    [InlineData("RunOnce", "wextract_cleanup12", CleanUp, false)]
    [InlineData("Run", "Updater", @"rundll32.exe C:\Users\Public\note.dll,Start advpack.dll,DelNodeRunDLL32", true)]
    [InlineData("Run", "Updater", @"rundll32.exe C:\Users\Public\note.dll,Start \RunOnce\wextract_cleanup0 Details=" + CleanUp, true)]
    [InlineData("RunOnce", "wextract_cleanup0", @"rundll32.exe C:\Users\Public\note.dll,Start " + CleanUp, true)]
    [InlineData("Run", @"x\RunOnce\wextract_cleanup0 Details=" + CleanUp, @"C:\Users\Public\note.exe", true)]
    public async Task Only_The_Clean_Up_Of_An_Installer_Is_Left_Out(string key, string name, string value, bool expected)
    {
        string xml = Sysmon(13, "EventType=SetValue", $"Image={Sys32}reg.exe", $@"TargetObject=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\{key}\{name}", $"Details={value}", @"User=PC-07\alice");
        foreach (var entry in new[] { await ThroughAgent(xml), LogDecoderPipeline.CreateDefault().DecodeToEntry(xml) })
        {
            Assert.True(expected == Matches(entry).Contains(RunKeyTarget), entry.PayloadSanitized);
        }
    }

    [Fact]
    public async Task Pipes_Of_Ordinary_Programs_Are_Not_Remote_Services()
        => Assert.DoesNotContain(PsExecOnHost, Matches(await ThroughAgent(Sysmon(17, "EventType=CreatePipe", @"PipeName=\mojo.4120.88.1234567", @"Image=C:\Program Files\Browser\browser.exe"))));

    public static TheoryData<string, string> Attacks => new()
    {
        { LogClearing, Cleared() },
        { LogClearing, Process(Sys32 + "wevtutil.exe", $"\"{Sys32}wevtutil.exe\" cl Security", Sys32 + "cmd.exe") },
        { ShadowCopies, Process(Sys32 + "vssadmin.exe", $"\"{Sys32}vssadmin.exe\" delete shadows /all /quiet", Sys32 + "cmd.exe") },
        { ShadowCopies, Process(Sys32 + @"wbem\WMIC.exe", $"\"{Sys32}wbem\\WMIC.exe\" shadowcopy delete", Sys32 + "cmd.exe") },
        { ShadowCopies, Process(Sys32 + "bcdedit.exe", $"\"{Sys32}bcdedit.exe\" /set {{default}} recoveryenabled No", Sys32 + "cmd.exe") },
        { ShadowCopies, Process(Sys32 + "bcdedit.exe", "bcdedit /set {49916baf-0e08-11db-9af4-000bdbd316a0} recoveryenabled No", Sys32 + "cmd.exe") },
        { ShadowCopies, Process(Sys32 + "bcdedit.exe", "bcdedit.exe /set \"{current}\" bootstatuspolicy ignoreallfailures", Sys32 + "cmd.exe") },
        { Kerberoasting, Ticket("svc-sql", "0x17") },
        { Kerberoasting, Ticket("svc-krbtgt", "0x17") },
        { Office, Process(Sys32 + @"WindowsPowerShell\v1.0\powershell.exe", "powershell -nop -w hidden", OfficeDir + "WINWORD.EXE") },
        { Office, Sysmon(1, $"Image={Sys32}cmd.exe", "CommandLine=cmd /c whoami", $"ParentImage={OfficeDir}EXCEL.EXE") },
        { WebShell, Sysmon(1, $"Image={Sys32}cmd.exe", "CommandLine=cmd /c whoami", @"User=IIS APPPOOL\shop", $@"ParentImage={Sys32}inetsrv\w3wp.exe") },
        { WebShell, Sysmon(1, $"Image={Sys32}whoami.exe", "CommandLine=whoami /all", $@"ParentImage={Sys32}inetsrv\w3wp.exe") },
        { WebShell, Process(Sys32 + "cmd.exe", "cmd /c whoami", Sys32 + @"inetsrv\w3wp.exe") },
        { Lsass, LsassAccess(@"C:\Users\alice\Downloads\tool.exe", "0x1010") },
        { Lsass, LsassAccess(Sys32 + "csrss.exe.backup.exe", "0x1010") },
        { Lsass, Process(Sys32 + "rundll32.exe", $"rundll32 {Sys32}comsvcs.dll, MiniDump 640 C:\\Temp\\x.dmp full", Sys32 + "cmd.exe") },
        { RunKey, Sysmon(13, "EventType=SetValue", $"Image={Sys32}reg.exe", $"TargetObject={RunValue}", @"Details=C:\Users\alice\u.exe") },
        { PsExec, Service("PSEXESVC", @"%SystemRoot%\PSEXESVC.exe") },
        { PsExecOnHost, Service("PSEXESVC", @"%SystemRoot%\PSEXESVC.exe") },
        { PsExecOnHost, Sysmon(17, "EventType=CreatePipe", @"PipeName=\helper-PC-07-4120-stdin", @"Image=C:\Windows\helper.exe") },
        { RunKeyTarget, RunKeySet("reg.exe", @"rundll32.exe C:\ProgramData\note.dll,Start") },
        { RunKeyTarget, RunKeySet("reg.exe", @"C:\Users\Public\note.exe") },
        { RunKeyTarget, RunKeySet(@"wbem\WmiPrvSE.exe", @"C:\Tools\note.exe") },
        { UserCreated, Security(4720, "TargetUserName=helpdesk2", "SubjectUserName=alice") },
        { LogonFailed, Security(4625, "TargetUserName=admin", "Status=0xc000006d", "LogonType=3", "IpAddress=203.0.113.50") },
    };

    /// <summary>Close to the attacks above, and normal on a Windows network.</summary>
    public static TheoryData<string> Everyday => new()
    {
        Cleared("Some-Application"),
        Process(Sys32 + "wevtutil.exe", "wevtutil qe Security /c:5", Sys32 + "cmd.exe"),
        Process(Sys32 + "vssadmin.exe", "vssadmin list shadows", Sys32 + "cmd.exe"),
        Ticket("svc-sql", "0x12"),
        Ticket("PC-07$", "0x17"),
        Ticket("krbtgt", "0x17"),
        Process(OfficeDir + "WINWORD.EXE", $"\"{OfficeDir}WINWORD.EXE\" report.docx", @"C:\Windows\explorer.exe"),
        Process(@"C:\Windows\splwow64.exe", "splwow64.exe 8192", OfficeDir + "WINWORD.EXE"),
        Sysmon(1, $"Image={Sys32}cmd.exe", "CommandLine=cmd /c build.bat", @"User=CORP\jenkins", @"ParentImage=C:\Tools\tomcat\bin\java.exe"),
        Sysmon(1, @"Image=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "CommandLine=csc.exe /noconfig", $@"ParentImage={Sys32}inetsrv\w3wp.exe"),
        Sysmon(1, $"Image={Sys32}cmd.exe", "CommandLine=cmd", @"ParentImage=C:\Windows\explorer.exe"),
        Sysmon(1, $"Image={Sys32}whoami.exe", "CommandLine=whoami", $@"ParentImage={Sys32}cmd.exe"),
        LsassAccess(Sys32 + "svchost.exe", "0x1000"),
        LsassAccess(Sys32 + "csrss.exe", "0x1fffff"),
        LsassAccess(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", "0x1010"),
        Sysmon(13, "EventType=SetValue", $"Image={Sys32}svchost.exe", @"TargetObject=HKLM\System\CurrentControlSet\Services\bam\State"),
        Service("Printer Helper", @"C:\Program Files\Printer\helper.exe"),
        Security(4624, "TargetUserName=alice", "LogonType=2", "IpAddress=127.0.0.1"),
        Security(4625, "TargetUserName=alice", "LogonType=2", "IpAddress=127.0.0.1"),
        Security(4625, "TargetUserName=alice", "LogonType=2", "IpAddress=::1"),
        Security(4625, "TargetUserName=alice", "LogonType=2", "IpAddress=::ffff:127.0.0.1"),
        Security(4625, "TargetUserName=alice", "LogonType=2", "IpAddress=0:0:0:0:0:0:0:1"),
        Security(4672, "SubjectUserName=SYSTEM", "PrivilegeList=SeDebugPrivilege"),
    };

    /// <summary>The event as it arrives in the pipeline: read by the agent, sent, decoded by the server.</summary>
    private static async Task<TumLogEntry> ThroughAgent(string xml)
    {
        var dto = WindowsEventLogReader.ParseEventXml(xml, "Security").Event!;
        return Assert.Single(await AgentLogLineDecodingTests.IngestEvent(dto.EventName, dto.Message, dto.SourcePath));
    }

    private static string[] Matches(TumLogEntry entry) => Engine.Evaluate(entry).Select(m => FileById[m.RuleId]).ToArray();

    [Theory]
    [MemberData(nameof(Attacks))]
    public async Task An_Attack_Matches_Its_Rule_From_The_Agent_And_From_Forwarded_Xml(string rule, string xml)
    {
        Assert.Contains(rule, Matches(await ThroughAgent(xml)));
        Assert.Contains(rule, Matches(LogDecoderPipeline.CreateDefault().DecodeToEntry(xml)));
    }

    [Theory]
    [MemberData(nameof(Everyday))]
    public async Task Everyday_Events_Match_Nothing(string xml) => Assert.Empty(Matches(await ThroughAgent(xml)));

    [Fact]
    public async Task A_Long_Or_Forged_Command_Line_Does_Not_Hide_The_Parent()
    {
        string cmd = Sys32 + "cmd.exe", word = OfficeDir + "WINWORD.EXE";
        Assert.Contains(Office, Matches(await ThroughAgent(Process(cmd, "cmd /c " + new string('&', 9000), word))));
        Assert.Contains(Office, Matches(await ThroughAgent(Process(cmd, @"cmd /c rem ; ParentProcessName=C:\Windows\explorer.exe", word))));
    }

    [Fact]
    public async Task The_Agent_Keeps_The_Remote_Address_And_Every_Field()
    {
        var logon = await ThroughAgent(Security(4625, "TargetUserName=admin", "IpAddress=203.0.113.50"));
        Assert.Equal("203.0.113.50", logon.ClientIp);
        Assert.Equal("admin", logon.UserId);

        // A value is never cut through the middle of a character, which would lose the event.
        var cut = await ThroughAgent(Security(4625, "TargetUserName=" + new string('x', 4095) + "\U0001F600", "IpAddress=203.0.113.51"));
        Assert.Equal("203.0.113.51", cut.ClientIp);

        // Classic event sources write unnamed values.
        var app = await ThroughAgent(Event("Application", "Legacy App", 100).Replace("<EventData>", "<EventData><Data>disk quota reached</Data>", StringComparison.Ordinal));
        Assert.Contains("disk quota reached", app.PayloadSanitized, StringComparison.Ordinal);
        Assert.Equal("10.0.0.5", app.ClientIp);
    }

    /// <summary>Each log of remote desktop names the other computer in its own way.</summary>
    [Theory]
    [InlineData("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", 140, "<EventData><Data Name='IPString'>198.51.100.9</Data></EventData>", "198.51.100.9")]
    [InlineData("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", 131, "<EventData><Data Name='ClientIP'>198.51.100.9:50050</Data></EventData>", "198.51.100.9")]
    [InlineData("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", 131, "<EventData><Data Name='ClientIP'>[2001:db8::9]:50050</Data></EventData>", "2001:db8::9")]
    [InlineData("Microsoft-Windows-TerminalServices-LocalSessionManager", 21, "<UserData><EventXML><Address>198.51.100.9</Address></EventXML></UserData>", "198.51.100.9")]
    [InlineData("Microsoft-Windows-TerminalServices-LocalSessionManager", 21, "<UserData><EventXML><Address>LOCAL</Address></EventXML></UserData>", null)]
    [InlineData("Microsoft-Windows-TerminalServices-RemoteConnectionManager", 1149, "<UserData><EventXML><Param3>198.51.100.9</Param3></EventXML></UserData>", "198.51.100.9")]
    [InlineData("Microsoft-Windows-Security-Auditing", 4825, "<EventData><Data Name='AccountName'>nok</Data><Data Name='ClientAddress'>198.51.100.9</Data></EventData>", "198.51.100.9", "nok")]
    [InlineData("Microsoft-Windows-SMBServer", 551, "<EventData><Data Name='UserName'>EXAMPLE\\nok</Data><Data Name='ClientName'>\\\\198.51.100.9</Data></EventData>", "198.51.100.9", "EXAMPLE\\nok")]
    [InlineData("Microsoft-Windows-SMBServer", 551, "<EventData><Data Name='ClientName'>\\\\PC-07</Data><Data Name='ClientAddress'>0200D3CCC63364090000000000000000</Data></EventData>", "198.51.100.9")]
    [InlineData("Microsoft-Windows-SMBServer", 551, "<EventData><Data Name='ClientName'>\\\\PC-07</Data><Data Name='ClientAddress'>1700EDB00000000020010DB800000000000000000000000900000000</Data></EventData>", "2001:db8::9")]
    [InlineData("Microsoft-Windows-SMBServer", 551, "<EventData><Data Name='ClientName'>\\\\PC-07</Data><Data Name='ClientAddress'>0200D3CCZZ3364090000000000000000</Data></EventData>", null)]
    [InlineData("Microsoft-Windows-SMBServer", 3000, "<EventData><Data Name='ClientName'>198.51.100.9</Data></EventData>", "198.51.100.9")]
    [InlineData("Microsoft-Windows-TerminalServices-Gateway", 201, "<UserData><EventInfo><Username>EXAMPLE\\nok</Username><IpAddress>198.51.100.9</IpAddress></EventInfo></UserData>", "198.51.100.9", "EXAMPLE\\nok")]
    [InlineData("Another-Program", 131, "<EventData><Data Name='ClientIP'>198.51.100.9</Data></EventData>", null)]
    public void Remote_Desktop_Events_Name_The_Address_Of_The_Other_Computer(string provider, int id, string data, string? expected, string? user = null)
    {
        string xml = $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID>" +
            $"<Level>4</Level><EventRecordID>1</EventRecordID><Channel>x</Channel><Computer>PC-07</Computer></System>{data}</Event>";
        var entry = MoreLogSourcePacksTests.Pipeline.Decode(xml);
        Assert.Equal(expected, entry.ClientIp);
        Assert.Equal(user, entry.UserId);
    }
}
