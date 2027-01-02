// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Linq;
using System.Text;
using Tum.Log.Core.Models;
using Tum.Log.Infrastructure.Decoders;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Linux audit records beside program starts, the risky settings of a Kubernetes pod, and lines of a syslog file without a priority.</summary>
public sealed class LinuxAndKubernetesFieldTests
{
    private const string Audit = " msg=audit(1767261600.123:77): ";

    private static LogDecoderPipeline Pipeline => MoreLogSourcePacksTests.Pipeline;

    private static string Hex(string text) => Convert.ToHexString(Encoding.UTF8.GetBytes(text));

    private static string? Field(DecodedLogResult result, string name) => result.ExtractedFields.GetValueOrDefault(name);

    private static DecodedLogResult Record(string type, string body)
    {
        DecodedLogResult result = Pipeline.Decode("type=" + type + Audit + body);
        Assert.Equal(("AuditdExecDecoder", "linux", "auditd", "77"), (result.DecoderName, result.LogSourceProduct, result.LogSourceService, Field(result, "audit_serial")));
        return result;
    }

    // ---------------- auditd ----------------

    [Fact]
    public void A_Command_Run_With_Sudo_Is_A_Program_Start_Of_That_User()
    {
        string line = "pid=812 uid=1000 auid=1000 ses=3 msg='cwd=\"/home/somchai\" cmd=" + Hex("cat /etc/hosts") + " exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'\u001dUID=\"somchai\" AUID=\"somchai\"";
        DecodedLogResult run = Record("USER_CMD", line);
        Assert.Equal(("PROCESS.CREATE", "process_creation", "somchai", "Information"), (run.EventName, run.LogSourceCategory, run.UserId, run.Severity));
        Assert.Equal(("cat /etc/hosts", "/home/somchai", "/usr/bin/sudo", "812", "somchai"),
            (Field(run, "CommandLine"), Field(run, "CurrentDirectory"), Field(run, "ParentImage"), Field(run, "ParentProcessId"), Field(run, "login_user")));

        DecodedLogResult refused = Record("USER_CMD", line.Replace("res=success", "res=failed", StringComparison.Ordinal));
        Assert.Equal(("PROCESS.DENIED", null, "Warning"), (refused.EventName, refused.LogSourceCategory, refused.Severity));
    }

    [Theory]
    [InlineData("PATH", "item=1 name=\"/etc/cron.d/x\" inode=5 dev=08:01 mode=0100644 ouid=0 ogid=0 nametype=CREATE", "FILE.PATH", "file_event", "TargetFilename=/etc/cron.d/x;nametype=CREATE;mode=0100644;ouid=0")]
    [InlineData("PATH", "item=1 name=2F746D702F61206222 nametype=DELETE", "FILE.PATH", "file_delete", "TargetFilename=/tmp/a b\"")]
    [InlineData("PATH", "item=0 name=\"/etc/shadow\" nametype=NORMAL", "FILE.PATH", null, "TargetFilename=/etc/shadow")]
    [InlineData("KERN_MODULE", "name=\"example\"", "KERNEL.MODULE_LOAD", "driver_load", "module_name=example")]
    [InlineData("CONFIG_CHANGE", "op=set audit_enabled=0 old=1 auid=1000 ses=3 res=1", "AUDIT.CONFIG_CHANGE", null, "operation=set;audit_enabled=0;old_value=1;login_user=1000;result=1")]
    [InlineData("ADD_USER", "pid=9 uid=0 auid=1000 ses=3 msg='op=add-user acct=\"backup2\" exe=\"/usr/sbin/useradd\" hostname=? addr=? terminal=pts/0 res=success'", "ACCOUNT.USER_ADD", null, "target_user=backup2;operation=add-user;Image=/usr/sbin/useradd;ProcessId=9;uid=0")]
    [InlineData("ADD_GROUP", "pid=9 uid=0 auid=1000 ses=3 msg='op=add-group acct=\"ops\" exe=\"/usr/sbin/groupadd\" res=success'", "ACCOUNT.GROUP_ADD", null, "target_group=ops;operation=add-group")]
    public void Other_Audit_Records_Have_Their_Own_Event_And_Fields(string type, string body, string eventName, string? category, string fields)
    {
        DecodedLogResult result = Record(type, body);
        Assert.Equal((eventName, category), (result.EventName, result.LogSourceCategory));
        foreach (string[] field in fields.Split(';').Select(f => f.Split('=', 2)))
        {
            Assert.Equal(field[1], Field(result, field[0]));
        }
    }

    [Theory]
    [InlineData("SERVICE_STOP", "pid=1 uid=0 auid=4294967295 msg='unit=example-agent comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'", "SERVICE.STOP", "service_name=example-agent;result=success;Image=/usr/lib/systemd/systemd")]
    [InlineData("SERVICE_START", "pid=1 uid=0 msg='unit=example-agent res=success'", "SERVICE.START", "service_name=example-agent")]
    [InlineData("DAEMON_END", "op=terminate auid=1000 uid=0 pid=8801 res=success", "AUDIT.DAEMON_END", "operation=terminate;ProcessId=8801;login_user=1000")]
    [InlineData("UNKNOWN[1339]", "module=verity op=verify-data dev=7:0 sector=100 res=0", "AUDIT.DM_EVENT", "module=verity;operation=verify-data;result=0")]
    [InlineData("UNKNOWN[1420]", "ipe_op=EXECUTE ipe_hook=BPRM_CHECK enforcing=1 pid=5 comm=\"bash\" path=\"/tmp/a\" rule=\"DEFAULT action=DENY\"", "AUDIT.IPE_ACCESS", "TargetFilename=/tmp/a;policy_rule=DEFAULT action=DENY")]
    [InlineData("UNKNOWN[1999]", "pid=5 op=new res=1", "AUDIT.UNKNOWN[1999]", "operation=new")]
    [InlineData("INTEGRITY_DATA", "pid=5 uid=0 auid=1000 op=appraise_data cause=invalid-signature comm=\"bash\" name=\"/tmp/a\" res=0", "AUDIT.INTEGRITY_DATA", "reason=invalid-signature;object_name=/tmp/a")]
    [InlineData("SOFTWARE_UPDATE", "pid=5 uid=0 auid=1000 msg='op=install sw=\"tool-1.0-1.noarch\" sw_type=rpm key_enforce=0 gpg_res=0 exe=\"/usr/bin/rpm\" res=success'", "AUDIT.SOFTWARE_UPDATE", "package=tool-1.0-1.noarch;signature_good=0;operation=install")]
    [InlineData("DEL_USER", "pid=9 uid=0 auid=1000 msg='op=delete-user acct=\"backup2\" exe=\"/usr/sbin/userdel\" res=success'", "AUDIT.DEL_USER", "target_user=backup2;operation=delete-user")]
    public void Services_And_The_Audit_Daemon_Are_Read(string type, string body, string eventName, string fields)
    {
        DecodedLogResult result = Record(type, body);
        Assert.Equal((eventName, null), (result.EventName, result.LogSourceCategory));
        foreach (string[] field in fields.Split(';').Select(f => f.Split('=', 2)))
        {
            Assert.Equal(field[1], Field(result, field[0]));
        }
    }

    [Theory]
    [InlineData("type=EXECVE msg=audit(12/30/2026 09:14:02.120:77) : argc=3 a0=sh a1=-c a2=id -u a=b", "PROCESS.EXEC_ARGS", "sh -c id -u a=b")]
    [InlineData("type=PROCTITLE msg=audit(12/30/2026 09:14:02.120:77) : proctitle=env A=1 sh -c id ", "PROCESS.TITLE", "env A=1 sh -c id")]
    [InlineData("type=PROCTITLE msg=audit(30.12.2026 09:14:02.120:77) : proctitle=ls -l", "PROCESS.TITLE", "ls -l")]
    public void Records_With_A_Readable_Date_Are_Read(string line, string eventName, string command)
    {
        DecodedLogResult result = Pipeline.Decode(line);
        Assert.Equal(("AuditdExecDecoder", eventName, command, "77"), (result.DecoderName, result.EventName, Field(result, "CommandLine"), Field(result, "audit_serial")));
        Assert.Null(result.TimestampUtc);   // the line does not say its zone
    }

    // ---------------- Sysmon for Linux ----------------

    private static DecodedLogResult LinuxSysmon(int id, string data) => Pipeline.Decode(
        "Dec 30 09:14:02 web-01 sysmon: <Event><System><Provider Name=\"Linux-Sysmon\" Guid=\"{ff032593-a8d3-4f13-b0d6-01fc615a0f97}\"/><EventID>" + id +
        "</EventID><Channel>Linux-Sysmon/Operational</Channel><Computer>web-01</Computer></System><EventData>" + data + "</EventData></Event>");

    [Theory]
    [InlineData(1, "PROCESS.CREATE", "process_creation")]
    [InlineData(3, "NET.CONNECT", "network_connection")]
    [InlineData(11, "FILE.CREATE", "file_event")]
    public void Sysmon_For_Linux_Is_A_Linux_Log(int id, string eventName, string category)
    {
        DecodedLogResult result = LinuxSysmon(id, "<Data Name=\"Image\">/usr/bin/id</Data><Data Name=\"CommandLine\">id -u</Data><Data Name=\"User\">somchai</Data><Data Name=\"ParentImage\">-</Data><Data Name=\"TargetFilename\">/srv/a</Data>");
        Assert.Equal(("linux", "sysmon", category, eventName, "somchai"), (result.LogSourceProduct, result.LogSourceService, result.LogSourceCategory, result.EventName, result.UserId));
        Assert.Equal(("/usr/bin/id", "id -u", "/srv/a"), (Field(result, "Image"), Field(result, "CommandLine"), Field(result, "TargetFilename")));
        Assert.Null(Field(result, "ParentImage"));   // "-" means not known
    }

    // ---------------- headers of syslog ----------------

    [Fact]
    public void A_Header_Of_A_Relay_And_A_Priority_In_Words_Are_Read()
    {
        DecodedLogResult shell = Pipeline.Decode("Dec 30 09:14:03 192.0.2.40 2026-12-30T02:14:02.500Z esx-01 shell[262400]: [root]: esxcli software vib list");
        Assert.Equal(("esx-01", "192.0.2.40", "root", "esxcli software vib list"), (shell.Hostname, Field(shell, "relay_host"), shell.UserId, Field(shell, "CommandLine")));

        DecodedLogResult signIn = Pipeline.Decode("Dec 30 09:14:02 gw-01 auth.info sshd[77]: Accepted publickey for somchai from 192.0.2.10 port 50100 ssh2");
        Assert.Equal(("AUTH.LOGIN", "somchai", "192.0.2.10"), (signIn.EventName, signIn.UserId, signIn.ClientIp));
    }

    [Fact]
    public void A_Process_Title_Is_Decoded_And_Does_Not_Count_As_A_Start()
    {
        DecodedLogResult result = Record("PROCTITLE", "proctitle=" + Hex("sh\0-c\0id -u"));
        Assert.Equal(("PROCESS.TITLE", null), (result.EventName, result.LogSourceCategory));
        Assert.Equal("sh -c id -u", Field(result, "CommandLine")!.Replace('\0', ' '));
    }

    [Theory]
    [InlineData("auid=1000 uid=33", "33", "1000")]
    [InlineData("auid=4294967295 uid=33", "33", null)]
    [InlineData("auid=1000", "1000", "1000")]
    [InlineData("", null, null)]
    public void Arguments_Carry_The_User_When_The_Record_Names_One(string ids, string? user, string? loginUser)
    {
        DecodedLogResult result = Record("EXECVE", "argc=2 a0=\"id\" a1=\"-u\" " + ids);
        Assert.Equal(("id -u", user, loginUser), (result.Message, result.UserId, Field(result, "login_user")));
    }

    /// <summary>The text of a program stands inside msg='...': it must not replace the user that the kernel wrote around it.</summary>
    [Theory]
    [InlineData("pid=1 uid=1000 auid=1000 msg='op=x uid=0 auid=0 acct=\"a\" res=success'")]
    [InlineData("pid=1 uid=1000 auid=1000 msg='op=x UID=\"root\" acct=\"a\" res=success'\u001dUID=\"1000\" AUID=\"1000\"")]
    [InlineData("pid=1 uid=1000 auid=1000 msg='op=x acct=\"a'UID=root'b\" res=success'\u001dUID=\"1000\" AUID=\"1000\"")]
    public void Text_Of_A_Program_Cannot_Name_Another_User(string body)
    {
        DecodedLogResult result = Record("ADD_USER", body);
        Assert.Equal(("1000", "1000"), (result.UserId, Field(result, "login_user")));
    }

    [Theory]
    [InlineData("ABC")]          // odd number of digits
    [InlineData("41zz")]         // not hex
    [InlineData("(null)")]
    public void A_Value_That_Is_Not_Hex_Stays_As_It_Is(string value) =>
        Assert.Equal(value, Field(Record("PATH", "item=0 name=" + value + " nametype=CREATE"), "TargetFilename"));

    [Fact]
    public void Hostile_Hex_Is_Bounded_And_Harmless()
    {
        // Bytes that are no UTF-8, an endless value, and thousands of fields: an answer, no exception, and no attribute over the cap.
        foreach (string body in new[]
        {
            "proctitle=FFFEC0AF00", "proctitle=" + new string('4', 30_000), "proctitle=" + string.Concat(Enumerable.Repeat("0A0D1B", 2_000)),
            string.Concat(Enumerable.Range(0, 3_000).Select(i => $"k{i}=41 ")), "msg='", "msg=''", "proctitle=",
        })
        {
            TumLogEntry entry = Pipeline.DecodeToEntry("type=PROCTITLE" + Audit + body);
            Assert.All(entry.Attributes ?? [], a => Assert.InRange(a.Value.Length, 0, TumLogAttributes.MaxValueLength));
            Assert.InRange(entry.Attributes?.Count ?? 0, 0, 64);
        }
    }

    // ---------------- Kubernetes ----------------

    private static DecodedLogResult Kubernetes(string request, string more = "", string user = "dev")
    {
        DecodedLogResult result = Pipeline.Decode("{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"level\":\"Request\",\"auditID\":\"1\",\"stage\":\"ResponseComplete\",\"verb\":\"create\",\"user\":{\"username\":\"dev\"}," +
            "\"sourceIPs\":[\"192.0.2.50\"],\"objectRef\":{\"resource\":\"pods\",\"namespace\":\"shop\",\"name\":\"p\"}," + more + "\"responseStatus\":{\"code\":201},\"requestObject\":" + request + "}");
        Assert.Equal(("KubernetesAuditDecoder", user, "192.0.2.50"), (result.DecoderName, result.UserId, result.ClientIp));
        return result;
    }

    private const string RiskySpec = "{\"hostPID\":true,\"hostNetwork\":true,\"volumes\":[{\"name\":\"a\",\"emptyDir\":{}},{\"name\":\"b\",\"hostPath\":{\"path\":\"/var/run\"}},{\"hostPath\":{\"path\":\"/\"}}]," +
        "\"containers\":[{\"name\":\"a\"},{\"name\":\"b\",\"securityContext\":{\"privileged\":true,\"capabilities\":{\"add\":[\"SYS_ADMIN\",\"NET_RAW\"]}}}],\"initContainers\":[{\"securityContext\":{\"capabilities\":{\"add\":[\"SYS_ADMIN\"]}}}]}";

    [Theory]
    [InlineData("{\"spec\":", "}")]
    [InlineData("{\"spec\":{\"template\":{\"spec\":", "}}}")]
    [InlineData("{\"spec\":{\"jobTemplate\":{\"spec\":{\"template\":{\"spec\":", "}}}}}")]
    public void The_Risky_Settings_Of_A_Pod_Are_Fields(string before, string after)
    {
        DecodedLogResult result = Kubernetes(before + RiskySpec + after);
        Assert.Equal(("true", "true", "true", "/,/var/run", "NET_RAW,SYS_ADMIN"),
            (Field(result, "k8s_privileged"), Field(result, "k8s_host_pid"), Field(result, "k8s_host_network"), Field(result, "k8s_host_path"), Field(result, "k8s_added_capabilities")));
    }

    [Theory]
    [InlineData("[{\"apiGroups\":[\"*\"],\"resources\":[\"*\"],\"verbs\":[\"*\"]}]", "true")]
    [InlineData("[{\"resources\":[\"pods\"],\"verbs\":[\"*\"]},{\"resources\":[\"*\"],\"verbs\":[\"get\"]}]", null)]
    [InlineData("[1,{\"resources\":\"*\",\"verbs\":\"*\"}]", null)]
    public void A_Role_That_May_Do_Everything_Is_Marked(string rules, string? expected) =>
        Assert.Equal(expected, Field(Kubernetes("{\"rules\":" + rules + "}"), "k8s_role_allows_all"));

    [Fact]
    public void The_Role_Of_A_Binding_And_The_User_Acted_As_Are_Fields()
    {
        DecodedLogResult result = Kubernetes("{\"roleRef\":{\"kind\":\"ClusterRole\",\"name\":\"cluster-admin\"}}", "\"impersonatedUser\":{\"username\":\"system:admin\"},");
        Assert.Equal(("cluster-admin", "system:admin"), (Field(result, "k8s_role_ref"), Field(result, "k8s_impersonated_user")));
    }

    [Fact]
    public void The_Groups_Of_The_User_Acted_As_Are_A_Field()
    {
        DecodedLogResult result = Kubernetes("{}", "\"impersonatedUser\":{\"username\":\"a@example.com\",\"groups\":[\"system:masters\",5,\"x\"]},");
        Assert.Equal("system:masters,x", Field(result, "k8s_impersonated_groups"));
    }

    [Theory]
    [InlineData("allow", "AUTH.LOGIN")]
    [InlineData("deny", "AUTH.FAILED")]
    public void A_Sign_In_To_OpenShift_Is_Read(string decision, string eventName)
    {
        DecodedLogResult result = Kubernetes("{}", "\"annotations\":{\"authentication.openshift.io/decision\":\"" + decision + "\",\"authentication.openshift.io/username\":\"somchai\"},", "somchai");
        Assert.Equal((eventName, "somchai"), (result.EventName, result.UserId));
    }

    /// <summary>Azure wraps the event into properties.log: as an object, or as text.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void An_Event_In_The_Envelope_Of_Azure_Is_Read(bool asText)
    {
        const string Event = "{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"stage\":\"ResponseComplete\",\"verb\":\"get\",\"user\":{\"username\":\"dev\"},\"objectRef\":{\"resource\":\"pods\"}}";
        string log = asText ? "\"" + Event.Replace("\"", "\\\"", StringComparison.Ordinal) + "\"" : Event;
        DecodedLogResult result = Pipeline.Decode("{\"category\":\"kube-audit-admin\",\"properties\":{\"log\":" + log + ",\"pod\":\"p\"}}");
        Assert.Equal(("KubernetesAuditDecoder", "K8S.AUDIT.GET", "dev"), (result.DecoderName, result.EventName, result.UserId));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("\"spec\"")]
    [InlineData("{\"spec\":{\"hostPID\":false,\"hostNetwork\":\"true\",\"volumes\":{},\"containers\":[null,1,\"x\",[],{\"securityContext\":{\"privileged\":1,\"capabilities\":{\"add\":\"ALL\"}}}]}}")]
    [InlineData("{\"spec\":{\"containers\":{\"securityContext\":{\"privileged\":true}},\"volumes\":[{\"hostPath\":\"/\"},{\"hostPath\":{\"path\":5}}]},\"roleRef\":\"cluster-admin\"}")]
    [InlineData("{\"metadata\":{\"annotations\":{\"a\":\"{\\\"spec\\\":{\\\"hostPID\\\":true}}\"}}}")]
    public void Ordinary_Or_Odd_Requests_Have_None_Of_These_Fields(string request) =>
        Assert.DoesNotContain(Kubernetes(request).ExtractedFields.Keys, k => k.StartsWith("k8s_host", StringComparison.Ordinal) ||
            k is "k8s_privileged" or "k8s_added_capabilities" or "k8s_role_ref" or "k8s_impersonated_user");

    [Theory]
    [InlineData("{\"spec\":{\"type\":\"NodePort\"}}", "k8s_service_type", "NodePort")]
    [InlineData("{\"metadata\":{\"labels\":{\"pod-security.kubernetes.io/enforce\":\"privileged\"}}}", "k8s_pod_guard", "privileged")]
    [InlineData("{\"metadata\":{\"annotations\":{\"nginx.ingress.kubernetes.io/server-snippet\":\"x\"}}}", "k8s_ingress_snippet", "true")]
    [InlineData("{\"spec\":{\"containers\":[{\"image\":\"b:1\"}],\"initContainers\":[{\"image\":\"a:1\"}]}}", "k8s_image", "a:1,b:1")]
    [InlineData("{\"spec\":{\"template\":{\"spec\":{\"containers\":[{\"image\":\"a:1\"},{\"image\":5}]}}}}", "k8s_image", "a:1")]
    [InlineData("{\"reason\":\"Pulling\",\"message\":\"Pulling image \\\"a:1\\\"\"}", "k8s_image", "a:1")]
    public void The_Type_Of_A_Service_And_The_Images_Are_Fields(string request, string field, string expected) =>
        Assert.Equal(expected, Field(Kubernetes(request), field));

    [Theory]
    [InlineData("{\"spec\":{\"type\":5},\"message\":\"Pulling image \\\"\"}")]
    [InlineData("{\"spec\":{\"containers\":[{\"image\":null}]},\"message\":\"Pulled\"}")]
    public void Odd_Services_And_Images_Have_None_Of_These_Fields(string request) =>
        Assert.DoesNotContain(Kubernetes(request).ExtractedFields.Keys, k => k is "k8s_service_type" or "k8s_image");

    [Fact]
    public void Many_Containers_Cannot_Hide_The_Setting_That_Matters()
    {
        string containers = string.Join(',', Enumerable.Range(0, 400).Select(i => $"{{\"securityContext\":{{\"capabilities\":{{\"add\":[\"MADE_UP_NAME_{i}\"]}}}}}}"));
        string volumes = string.Join(',', Enumerable.Range(0, 100).Select(i => $"{{\"hostPath\":{{\"path\":\"/a/long/made/up/path/{i}\"}}}}"));
        TumLogEntry entry = Kubernetes("{\"spec\":{\"containers\":[" + containers + ",{\"securityContext\":{\"privileged\":true,\"capabilities\":{\"add\":[\"ALL\"]}}}],\"volumes\":[" + volumes + ",{\"hostPath\":{\"path\":\"/\"}}]}}").ToTumLogEntry(null);
        Assert.Equal("true", TumLogAttributes.Get(entry, "k8s_privileged"));
        Assert.StartsWith("ALL,", TumLogAttributes.Get(entry, "k8s_added_capabilities"), StringComparison.Ordinal);
        Assert.StartsWith("/,", TumLogAttributes.Get(entry, "k8s_host_path"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\\uD800")]   // half a character
    [InlineData("deep")]
    public void Broken_Or_Deep_Json_Does_Not_Throw(string kind)
    {
        string path = kind == "deep" ? string.Concat(Enumerable.Repeat("{\"spec\":", 2_000)) + "1" + new string('}', 2_000) : "{\"spec\":{\"volumes\":[{\"hostPath\":{\"path\":\"" + kind + "\"}}]}}";
        Assert.NotNull(Pipeline.Decode("{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"verb\":\"create\",\"stage\":\"ResponseComplete\",\"auditID\":\"1\",\"requestObject\":" + path + "}"));
    }

    // ---------------- lines of a syslog file ----------------

    [Theory]
    [InlineData("Jan  1 10:00:00 web-01 backup[123]: copied 4 files", "backup", "123", "copied 4 files")]
    [InlineData("Jan  1 10:00:00 web-01 kernel: usb 1-1: new device", "kernel", null, "usb 1-1: new device")]
    [InlineData("2027-01-01T10:00:00.123456+07:00 web-01 backup: copied", "backup", null, "copied")]
    [InlineData("2027-01-01T10:00:00+00:00 web-01 (cron)[7]: started", "(cron)", "7", "started")]
    public void A_Syslog_File_Line_That_No_Reader_Knows_Is_Linux_Syslog(string line, string program, string? pid, string text)
    {
        DecodedLogResult result = Pipeline.Decode(line);
        Assert.Equal(("linux", "syslog", "SYSLOG.EVENT", "web-01"), (result.LogSourceProduct, result.LogSourceService, result.EventName, result.Hostname));
        Assert.Equal((program, pid, text), (result.ApplicationName, Field(result, TumLogAttributes.ProcessId), result.Message));
        Assert.Null(Field(result, "syslog_severity"));   // the line does not say it
    }

    [Theory]
    [InlineData("2027-01-01T10:00:00Z web-01 backup: copied")]                 // "time word word: text" of an application
    [InlineData("2027-01-01T10:00:00.123Z web-01 backup: copied")]            // the agent's own journal header
    [InlineData("2027-01-01T10:00:00Z INFO chat[1]: hello")]
    [InlineData("Jan  1 10:00:00 ERROR shop: failed")]
    [InlineData("Jan  1 10:00:00 backup[1]: no host")]
    [InlineData("Jan  1 10:00:00 web-01 12345: no program")]
    [InlineData("Jan  1 10:00:00 web-01 no program at all")]
    [InlineData("note Jan  1 10:00:00 web-01 backup[1]: copied")]
    public void Lines_Of_Another_Form_Stay_Raw(string line) =>
        Assert.Equal(("RawFallback", "RAW.LOG"), (Pipeline.Decode(line).DecoderName, Pipeline.Decode(line).EventName));

    [Fact]
    public void A_Reader_That_Knows_The_Message_Still_Comes_First()
    {
        Assert.Equal("Pack:dnsmasq-query", Pipeline.Decode("Jan  1 10:00:00 gw dnsmasq[7]: query[A] www.lab.example from 192.0.2.50").DecoderName);
        Assert.NotEqual("SYSLOG.EVENT", Pipeline.Decode("Jan  1 10:00:00 gw sshd[7]: Failed password for root from 192.0.2.50 port 4711 ssh2").EventName);
    }
}
