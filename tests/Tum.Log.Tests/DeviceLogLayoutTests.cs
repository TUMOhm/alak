// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Log.Infrastructure.Decoders;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Layouts that real devices write and that the readers did not know (TS-374). All lines are made up.</summary>
public sealed class DeviceLogLayoutTests
{
    [Theory]
    [InlineData("2026-12-30T20:15:00.123456789+07:00 stdout F <38>Dec 30 20:15:00 gw sshd[1]: Failed password for root from 192.0.2.50 port 4000 ssh2", "AUTH.FAILED", "root")]
    [InlineData("{\"log\":\"<38>Dec 30 20:15:00 gw sshd[1]: Failed password for root from 192.0.2.50 port 4000 ssh2\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-30T20:15:00.123456789Z\"}", "AUTH.FAILED", "root")]
    [InlineData("<14>1 2026-12-30T20:15:00.184+07:00 srx-1 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.40 source-address=\"192.0.2.50\" source-port=\"59028\" destination-address=\"198.51.100.30\" destination-port=\"445\" service-name=\"None\" protocol-id=\"6\" policy-name=\"deny\" source-zone-name=\"trust\" destination-zone-name=\"untrust\"]", "FIREWALL.ACTION.BLOCK", null)]
    [InlineData("<4>Dec 30 20:15:00 fw kernel: [1.5] IPTABLES-DROP: IN=eth0 OUT= SRC=192.0.2.50 DST=192.0.2.1 LEN=60 PROTO=TCP SPT=4000 DPT=22", "FIREWALL.BLOCK", null)]
    [InlineData("<4>Dec 30 20:15:00 UDM kernel: [WAN_LOCAL-D-4000] DESCR=\"[WAN_LOCAL]Block All\" IN=eth8 OUT= SRC=192.0.2.50 DST=192.0.2.1 LEN=60 PROTO=TCP SPT=4000 DPT=22", "FIREWALL.BLOCK", null)]
    [InlineData("<4>Dec 30 20:15:00 UDM kernel: [LAN_IN-A-10] DESCR=\"[LAN_IN]Established\" IN=br0 OUT=eth8 SRC=192.0.2.50 DST=198.51.100.1 LEN=60 PROTO=TCP SPT=4000 DPT=443", "FIREWALL.ALLOW", null)]
    [InlineData("<4>Dec 30 20:15:00 fw kernel: [1.5] IN=eth0 OUT= SRC=192.0.2.50 DST=192.0.2.1 LEN=60 PROTO=TCP SPT=4000 DPT=22", "FIREWALL.TRAFFIC", null)]
    [InlineData("Dec 30 2026 20:15:00 UTC: %ASA-4-106023: Deny tcp src outside:192.0.2.50/4000 dst inside:198.51.100.5/22 by access-group \"out\" [0x0, 0x0]", "FIREWALL.ACTION.BLOCK", null)]
    [InlineData("<189>53: rtr-1: 2y10w: %SYS-5-CONFIG_I: Configured from console by somchai on vty0 (192.0.2.50)", "CONFIG.CHANGED", "somchai")]
    [InlineData("<14>1 2026-12-30T20:15:00.184+07:00 srx-1 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.40 source-address=\"192.0.2.50\" source-port=\"59028\" destination-address=\"198.51.100.30\" destination-port=\"445\" service-name=\"None\" protocol-id=\"6\" policy-name=\"deny\" source-zone-name=\"trust\" destination-zone-name=\"untrust\" username=\"N/A\"]", "FIREWALL.ACTION.BLOCK", null)]
    [InlineData("<189>date=2026-12-30 time=20:15:00 devname=\"FG-1\" devid=\"FGT60E0000000001\" log_id=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" srcip=192.0.2.50 srcport=51000 srcintf=\"lan\" dstip=198.51.100.20 dstport=445 dstintf=\"wan1\" proto=6 action=\"deny\" policyid=3 service=\"SMB\"", "FIREWALL.ACTION.BLOCK", null)]
    [InlineData("<12>Dec 30 20:15:00 balance1 Firewall: Denied CONN=lan MAC=00:00:5e:00:53:01 SRC=192.0.2.50 DST=198.51.100.1 LEN=60 PROTO=TCP SPT=4000 DPT=22", "FIREWALL.BLOCK", null)]
    public void A_Device_Line_Gives_Its_Event_Address_And_User(string line, string eventName, string? user)
    {
        var result = MoreLogSourcePacksTests.Pipeline.Decode(line);

        Assert.Equal((eventName, "192.0.2.50", user ?? ""), (result.EventName, result.ClientIp, result.UserId ?? ""));
        Assert.Equal(line, result.RawLog);
    }

    /// <summary>Check Point counts up to 4 (critical), syslog down to 0.</summary>
    [Theory]
    [InlineData("4", "Critical")]
    [InlineData("3", "Error")]
    [InlineData("2", "Warning")]
    [InlineData("1", "Information")]
    public void Check_Point_Rates_From_One_To_Four(string rated, string expected)
    {
        var result = MoreLogSourcePacksTests.Pipeline.Decode($"<134>1 2026-04-15T10:30:00Z cp-1 CheckPoint 13115 - [action:\"Detect\"; severity:\"{rated}\"; loguid:\"{{0x1,0x2,0x3,0x4}}\"; origin:\"192.0.2.250\"; time:\"1776249000\"; version:\"5\"; dst:\"198.51.100.10\"; product:\"IPS\"; proto:\"6\"; attack:\"Example\"; src:\"192.0.2.50\"]");

        Assert.Equal(("192.0.2.50", expected), (result.ClientIp, result.Severity));
    }

    [Fact]
    public void Ocsf_CloudTrail_Behind_A_Syslog_Header_Is_Read_As_CloudTrail()
    {
        const string record = """{"metadata":{"product":{"name":"CloudTrail","vendor_name":"AWS"},"version":"1.1.0"},"time":1798617900000,"cloud":{"region":"us-east-1","provider":"AWS"},"api":{"operation":"CreatePolicy","service":{"name":"iam.amazonaws.com"}},"actor":{"user":{"type":"IAMUser","name":"somchai"}},"src_endpoint":{"ip":"192.0.2.50"}}""";
        var result = MoreLogSourcePacksTests.Pipeline.Decode("<14>Dec 30 20:15:00 lake ocsf[1]: " + record);

        Assert.Equal(("aws", "CREATEPOLICY", "192.0.2.50", "somchai"), (result.LogSourceProduct, result.EventName, result.ClientIp, result.UserId));
    }

    [Theory]
    [InlineData("{\"Records\":[{\"a\":1},{\"a\":2}]}", 2)]
    [InlineData("{\"records\":[{\"a\":1}]}", 1)]
    [InlineData("{\"Records\":[]}", 1)]
    [InlineData("{\"Records\":[", 1)]
    [InlineData("{\"b\":1,\"Records\":[{\"a\":1},{\"a\":2}]}", 1)]
    [InlineData("user wrote {\"Records\":[1,2]}", 1)]
    public void Only_A_Whole_Batch_Is_Split(string raw, int logs)
    {
        var split = LogDecoderPipeline.SplitRecords(raw);

        Assert.Equal(logs, split.Count);
        Assert.Equal(raw.Contains("{\"a\":1}", System.StringComparison.Ordinal) && !raw.Contains("\"b\"", System.StringComparison.Ordinal) ? "{\"a\":1}" : raw, split[0]);
    }
}
