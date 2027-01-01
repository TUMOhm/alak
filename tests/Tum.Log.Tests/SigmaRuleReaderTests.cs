// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Rules as SigmaHQ writes them mean here what they mean in the Sigma specification.</summary>
public sealed class SigmaRuleReaderTests
{
    private static string Yaml(string detection, string logsource = "    product: windows") =>
        "title: Reader test\nid: 5d0f7a52-6c58-4d5c-9a0e-6f1f0a4a7d11\nlevel: high\nlogsource:\n" + logsource +
        "\ndetection:\n" + detection.Replace("\r\n", "\n") + "\n";

    private static string One(string criterion) => $"    selection:\n        {criterion}\n    condition: selection";

    // Every way to evaluate has to agree: with the keyword pre-filter, with the index only, and in the rule explanation.
    private static bool Matches(string yaml, TumLogEntry entry) => Matches(SigmaRuleParser.ParseYaml(yaml), entry);

    private static bool Matches(SigmaRule rule, TumLogEntry entry)
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, HybridLinearThreshold = 0, EnableKeywordPrefilter = true });
        engine.ReplaceRules(new[] { rule });
        bool hit = engine.Evaluate(entry).Count > 0;
        Assert.Equal(hit, engine.EvaluateIndexed(entry).Count > 0);
        var trace = SigmaExplainTracer.Trace(entry, new[] { rule }, engine.GetLogsourceRouting(), engine.GetEvaluationSettings(), engine.GetLogsourceRoutingLimits());
        Assert.Equal(hit, trace.MatchedRuleCount > 0);
        return hit;
    }

    private static TumLogEntry Entry(params (string Key, string Value)[] attributes) => new()
    {
        EventName = "PROCESS.CREATE",
        PayloadSanitized = "WindowsEvent " + string.Join(' ', attributes.Select(a => $"{a.Key}={a.Value}")) + " RecordID=7",
        Attributes = attributes.ToDictionary(a => a.Key, a => a.Value, StringComparer.OrdinalIgnoreCase)
    };

    private const string OrList = """
            selection_img:
                - Image|endswith:
                    - '\copy.exe'
                    - '\move.exe'
                - OriginalFileName: 'Copy.exe'
                  Company: 'Contoso'
            selection_cli:
                CommandLine|contains: 'blue'
            filter_main:
                - User: 'svc-deploy'
                - ParentImage|endswith: '\setup.exe'
        """;

    [Theory]
    [InlineData(@"C:\Tools\copy.exe", "x", "x", "bob", @"C:\shell.exe", true)]
    [InlineData(@"C:\Temp\move.exe", "x", "x", "bob", @"C:\shell.exe", true)]
    [InlineData(@"C:\Temp\a.exe", "Copy.exe", "Contoso", "bob", @"C:\shell.exe", true)]
    [InlineData(@"C:\Temp\a.exe", "Copy.exe", "Other", "bob", @"C:\shell.exe", false)]
    [InlineData(@"C:\Temp\a.exe", "x", "Contoso", "bob", @"C:\shell.exe", false)]
    [InlineData(@"C:\Temp\move.exe", "x", "x", "svc-deploy", @"C:\shell.exe", false)]
    [InlineData(@"C:\Temp\move.exe", "x", "x", "bob", @"C:\setup.exe", false)]
    public void A_List_Of_Field_Groups_Matches_When_Any_Group_Matches(
        string image, string original, string company, string user, string parent, bool expected)
    {
        var entry = Entry(("Image", image), ("OriginalFileName", original), ("Company", company), ("User", user),
            ("ParentImage", parent), ("CommandLine", "copy blue green"));

        foreach (string condition in new[]
                 {
                     "all of selection_* and not 1 of filter_main*",
                     "selection_img and selection_cli and not filter_main",
                     "2 of selection_* and not filter_main"
                 })
        {
            Assert.Equal(expected, Matches(Yaml(OrList + $"\n    condition: {condition}"), entry));
        }
    }

    [Fact]
    public void Quantifiers_Count_The_Selectors_As_Written()
    {
        // Both groups of selection_a match and selection_b does not: that is one of two selectors, not two.
        string yaml = Yaml("""
                selection_a:
                    - Image|endswith: '\a.exe'
                    - CommandLine|contains: 'aaa'
                selection_b:
                    CommandLine|contains: 'bbb'
                condition: 2 of selection_*
            """);
        Assert.False(Matches(yaml, Entry(("Image", @"C:\a.exe"), ("CommandLine", "aaa"))));
        Assert.True(Matches(yaml, Entry(("Image", @"C:\a.exe"), ("CommandLine", "bbb"))));
    }

    [Fact]
    public void Json_Lists_Read_Like_Yaml_Lists()
    {
        var rule = Assert.Single(SigmaRuleParser.ParseJson("""
            {"title":"t","level":"high","detection":{
              "selection":[{"Image|endswith":"\\a.exe"},{"Image|endswith":"\\b.exe","CommandLine|contains":"x1"}],
              "keywords":["alpha","bravo"],
              "condition":"selection or keywords"}}
            """));
        Assert.True(Matches(rule, Entry(("Image", @"C:\a.exe"))));
        Assert.True(Matches(rule, Entry(("Image", @"C:\b.exe"), ("CommandLine", "x1"))));
        Assert.False(Matches(rule, Entry(("Image", @"C:\b.exe"), ("CommandLine", "x2"))));
        Assert.True(Matches(rule, Entry(("Image", @"C:\c.exe"), ("CommandLine", "bravo"))));
    }

    [Fact]
    public void Keywords_And_Field_Groups_Can_Share_A_List()
    {
        string yaml = Yaml("""
                selection:
                    - 'blue: tool'
                    - Failed logon: x
                    -
                      Image|endswith: '\a.exe'
                      User: bob
                condition: selection
            """);
        Assert.True(Matches(yaml, new TumLogEntry { PayloadSanitized = "a blue: tool ran" }));
        Assert.True(Matches(yaml, new TumLogEntry { PayloadSanitized = "Failed logon: x" }));
        Assert.True(Matches(yaml, Entry(("Image", @"C:\a.exe"), ("User", "bob"))));
        Assert.False(Matches(yaml, Entry(("Image", @"C:\a.exe"), ("User", "eve"))));
    }

    [Theory]
    [InlineData("    selection:\n        - {Image: a}\n        - Image: b\n    condition: selection")]
    [InlineData("    selection:\n        - Image: a\n        - Image: b\n    condition: 3 of selection*")]
    public void A_List_That_Cannot_Be_Read_Is_Rejected(string detection)
    {
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, SigmaRuleCompatibilityValidator.ValidateYaml("r.yml", Yaml(detection)).Status);
        Assert.False(Matches(Yaml(detection), Entry(("Image", "b"))));
    }

    [Theory]
    [InlineData("CommandLine|endswith: ' /all'", true)]
    [InlineData("CommandLine|startswith: 'report'", true)]
    [InlineData("CommandLine: 'report /all'", true)]
    [InlineData("CommandLine|contains: 'RecordID=7'", false)]
    [InlineData("message|contains: 'RecordID=7'", true)]
    [InlineData(@"Image|endswith: '\\report.exe'", true)]
    [InlineData(@"Image|endswith: '\report.exe'", true)]
    [InlineData(@"Image|contains: '\\Tools\\'", true)]
    [InlineData(@"Image|contains: '\\\\Tools'", false)]
    [InlineData(@"Share|startswith: '\\\\host\share'", true)]
    [InlineData("Quote|contains: '(''abc'", true)]
    [InlineData("User|contains: 'AUTHORI'", true)]
    public void Command_Lines_Backslashes_And_Users_Compare_As_Sigma_Says(string criterion, bool expected)
    {
        var entry = Entry(("CommandLine", "report /all"), ("Image", @"C:\Tools\report.exe"), ("User", @"NT AUTHORITY\SYSTEM"),
            ("Share", @"\\host\share"), ("Quote", "Get('abc"));
        Assert.Equal(expected, Matches(Yaml(One(criterion)), entry));

        // The same value as an item of a list.
        int colon = criterion.IndexOf(": ", StringComparison.Ordinal);
        Assert.Equal(expected, Matches(Yaml(One($"{criterion[..colon]}:\n            - {criterion[(colon + 2)..]}")), entry));
    }

    [Fact]
    public void A_Command_Line_Cut_At_The_Attribute_Limit_Is_Still_Searched_To_The_End()
    {
        var entry = Entry(("CommandLine", "report " + new string('x', TumLogAttributes.MaxValueLength) + " /last"));
        entry.Attributes = TumLogAttributes.Normalize(entry.Attributes);
        Assert.True(Matches(Yaml(One("CommandLine|contains: ' /last'")), entry));
    }

    [Theory]
    [InlineData("cs-uri-query|contains: 'item='", true)]
    [InlineData("c-uri|contains: '/page'", true)]
    [InlineData("cs-uri-stem|endswith: '/page.aspx'", true)]
    [InlineData("cs-method: 'POST'", true)]
    [InlineData("sc-status: 200", true)]
    [InlineData("sc-status: 404", false)]
    [InlineData("c-useragent|contains: 'browser'", true)]
    [InlineData("cs-user-agent|contains: 'browser'", true)]
    [InlineData("cs-referer|contains: 'example'", true)]
    [InlineData("c-ip: '192.0.2.7'", true)]
    public void Web_Rules_Find_The_Fields_Under_Their_W3C_Names(string criterion, bool expected)
    {
        var entry = LogDecoderPipeline.CreateDefault().Decode(
            "192.0.2.7 - - [31/Dec/2026:10:00:00 +0000] \"POST /page.aspx?item=1 HTTP/1.1\" 200 12 \"https://example.org/\" \"browser/1.8\"").ToTumLogEntry();
        Assert.Equal(expected, Matches(Yaml(One(criterion), "    category: webserver"), entry));
    }

    private static TumLogEntry WindowsEvent(string channel, int id, string data) => LogDecoderPipeline.CreateDefault().Decode(
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='P'/><EventID>{id}</EventID>" +
        $"<TimeCreated SystemTime='2026-12-31T01:00:00Z'/><Channel>{channel}</Channel><Computer>pc</Computer></System><EventData>{data}</EventData></Event>").ToTumLogEntry();

    [Theory]
    [InlineData("powershell", "Microsoft-Windows-PowerShell/Operational", true)]
    [InlineData("powershell-classic", "Windows PowerShell", true)]
    [InlineData("windefend", "Microsoft-Windows-Windows Defender/Operational", true)]
    [InlineData("taskscheduler", "Microsoft-Windows-TaskScheduler/Operational", true)]
    [InlineData("microsoft-windows-powershell/operational", "Microsoft-Windows-PowerShell/Operational", true)]
    [InlineData("powershell", "Security", false)]
    [InlineData("windefend", "Microsoft-Windows-PowerShell/Operational", false)]
    public void Short_Service_Names_Mean_The_Windows_Channel(string service, string channel, bool expected)
    {
        string yaml = Yaml(One("EventID: 4104"), $"    product: windows\n    service: {service}");
        Assert.Equal(expected, Matches(yaml, WindowsEvent(channel, 4104, "<Data Name='Text'>x</Data>")));
    }

    [Theory]
    [InlineData("registry_set", 13, "SetValue", true)]
    [InlineData("registry_event", 13, "SetValue", true)]
    [InlineData("registry_delete", 13, "SetValue", false)]
    [InlineData("registry_add", 12, "CreateKey", true)]
    [InlineData("registry_delete", 12, "DeleteValue", true)]
    [InlineData("registry_event", 12, "DeleteKey", true)]
    [InlineData("registry_set", 12, "DeleteKey", false)]
    [InlineData("process_creation", 13, "SetValue", false)]
    public void Registry_Categories_Follow_The_Kind_Of_Change(string category, int id, string type, bool expected)
    {
        string yaml = Yaml(One(@"TargetObject|contains: '\Software'"), $"    product: windows\n    category: {category}");
        Assert.Equal(expected, Matches(yaml, WindowsEvent("Microsoft-Windows-Sysmon/Operational", id,
            $"<Data Name='EventType'>{type}</Data><Data Name='TargetObject'>HKU\\Software\\Example</Data>")));
    }

    [Theory]
    [InlineData("image_load", 7, true)]
    [InlineData("create_remote_thread", 8, true)]
    [InlineData("pipe_created", 17, true)]
    [InlineData("pipe_created", 18, true)]
    [InlineData("wmi_event", 20, true)]
    [InlineData("dns_query", 22, true)]
    [InlineData("image_load", 8, false)]
    [InlineData("process_creation", 7, false)]
    public void Sysmon_Events_Have_Their_Sigma_Category(string category, int id, bool expected)
    {
        string yaml = Yaml(One("RuleName: 'x'"), $"    product: windows\n    category: {category}");
        Assert.Equal(expected, Matches(yaml, WindowsEvent("Microsoft-Windows-Sysmon/Operational", id, "<Data Name='RuleName'>x</Data>")));
    }

    /// <summary>Only 4688 has its program under another name; other Security events keep it in ProcessName.</summary>
    [Theory]
    [InlineData(4663, "ProcessName", "ProcessName", true)]
    [InlineData(4688, "NewProcessName", "ProcessName", true)]
    [InlineData(4688, "NewProcessName", "Image", true)]
    [InlineData(4663, "ProcessName", "Image", false)]
    public void ProcessName_Reads_The_Program_Of_Every_Security_Event(int id, string data, string field, bool expected)
    {
        string yaml = Yaml(One($@"{field}|endswith: '\tool.exe'"), "    product: windows\n    service: security");
        Assert.Equal(expected, Matches(yaml, WindowsEvent("Security", id, $@"<Data Name='{data}'>C:\Users\alice\tool.exe</Data>")));
    }

    [Fact]
    public void Values_Under_UserData_Are_Fields()
    {
        var entry = LogDecoderPipeline.CreateDefault().Decode(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='P'/><EventID>1149</EventID>" +
            "<Channel>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</Channel><Computer>pc</Computer></System>" +
            "<UserData><EventXML xmlns='Event_NS'><Param1>alice</Param1><Param2/><Param3>203.0.113.9</Param3><Channel>Other</Channel></EventXML></UserData></Event>").ToTumLogEntry();
        Assert.True(Matches(Yaml(One("Param3: '203.0.113.9'"), "    product: windows"), entry));
        Assert.Contains("Param1=alice", entry.PayloadSanitized);
        Assert.Null(TumLogAttributes.Get(entry, "Param2"));
        Assert.Equal("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", TumLogAttributes.Get(entry, "channel"));
    }

    [Fact]
    public void An_Uploaded_Rule_Means_The_Same_After_A_Restart()
    {
        string dir = Path.Combine(Path.GetTempPath(), "sigma_reader_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(dir, "rules"));
        try
        {
            string yaml = Yaml("""
                    words:
                        - 'first word'
                        - 'it''s here'
                    groups:
                        - Image|endswith: '\alpha.exe'
                          CommandLine|contains: 'one'
                        - Image|endswith: '\beta.exe'
                    condition: words or groups
                """);
            var options = Options.Create(new SiemServerOptions { StorageDirectory = dir, RulesDirectory = Path.Combine(dir, "rules") });
            var before = new SigmaRuleEngine();
            var upload = new SigmaRuleLoaderService(before, options, NullLogger<SigmaRuleLoaderService>.Instance)
                .ImportFromFiles(new[] { ("rule.yml", (Stream)new MemoryStream(Encoding.UTF8.GetBytes(yaml))) });
            Assert.Empty(upload.Errors);

            var after = new SigmaRuleEngine();
            new SigmaRuleLoaderService(after, options, NullLogger<SigmaRuleLoaderService>.Instance).LoadAllRules();
            var words = new TumLogEntry { PayloadSanitized = "look, it's here" };
            foreach (var engine in new[] { before, after })
            {
                var rule = Assert.Single(engine.GetRules());
                Assert.True(Matches(rule, words));
                Assert.True(Matches(rule, Entry(("Image", @"C:\x\alpha.exe"), ("CommandLine", "one two"))));
                Assert.True(Matches(rule, Entry(("Image", @"C:\x\beta.exe"), ("CommandLine", "two"))));
                Assert.False(Matches(rule, Entry(("Image", @"C:\x\alpha.exe"), ("CommandLine", "two"))));
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void A_Rule_For_Look_Alike_Characters_Leaves_Ordinary_Text_Alone()
    {
        string special = Yaml(One("CommandLine|contains: '\uFF52eport'"));
        Assert.False(Matches(special, Entry(("CommandLine", "report /all"))));
        Assert.True(Matches(special, Entry(("CommandLine", "\uFF52eport /all"))));

        // The other way round stays: an ordinary rule sees through the disguise.
        Assert.True(Matches(Yaml(One("CommandLine|contains: 'report'")), Entry(("CommandLine", "\uFF52eport /all"))));
    }
}
