// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Log.Infrastructure.Decoders;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

public sealed class SigmaHqCompatFixesTests
{
    [Fact]
    public void SigmaFieldMap_ResolvesProviderName_AndMatchesWindowsEventXmlDecoder()
    {
        Assert.True(SigmaFieldMap.TryResolveStatic("Provider_Name", out string mapped));
        Assert.Equal("Attributes.provider", mapped);

        const string yaml = """
            title: Service Control Manager Event
            id: 11111111-1111-1111-1111-111111111101
            logsource:
                product: windows
                service: system
            detection:
                selection:
                    Provider_Name: 'Service Control Manager'
                    EventID: 7045
                condition: selection
            """;

        var validation = SigmaRuleCompatibilityValidator.ValidateYaml("test.yml", yaml);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, validation.Status);
        Assert.DoesNotContain(validation.Warnings, w => w.Code == "DynamicAttributeFallback" && w.Message.Contains("Provider_Name"));

        var decoder = new WindowsEventXmlDecoder();
        const string xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID>7045</EventID><Channel>System</Channel><Computer>WIN-01</Computer></System><EventData><Data Name='ServiceName'>EvilSvc</Data><Data Name='ImagePath'>C:\\temp\\evil.exe</Data></EventData></Event>";
        Assert.True(decoder.TryDecode(xml, out var decoded));
        var entry = decoded!.ToTumLogEntry();

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { validation.Rule! });

        Assert.Single(engine.EvaluateLinear(entry));
        Assert.Single(engine.Evaluate(entry));
    }

    [Fact]
    public void KubernetesAuditDecoder_MatchesSigmaHqApplicationCategory_InLinearAndHybrid()
    {
        const string yaml = """
            title: K8s HostPath Mount
            id: 11111111-1111-1111-1111-111111111102
            logsource:
                category: application
                product: kubernetes
                service: audit
            detection:
                selection:
                    k8s_verb: 'create'
                    k8s_resource: 'pods'
                condition: selection
            """;

        var validation = SigmaRuleCompatibilityValidator.ValidateYaml("k8s.yml", yaml);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, validation.Status);

        var decoder = new KubernetesAuditDecoder();
        const string json = "{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"verb\":\"create\",\"objectRef\":{\"resource\":\"pods\",\"namespace\":\"default\",\"name\":\"p1\"},\"user\":{\"username\":\"admin\"},\"responseStatus\":{\"code\":201}}";
        Assert.True(decoder.TryDecode(json, out var decoded));
        var entry = decoded!.ToTumLogEntry();

        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, HybridLinearThreshold = 0 });
        engine.ReplaceRules(new[] { validation.Rule! });

        Assert.Single(engine.EvaluateLinear(entry));
        Assert.Single(engine.Evaluate(entry));
    }

    [Fact]
    public void NginxAccessLogDecoder_MatchesWebserverAndNginxServiceRules()
    {
        const string yaml = """
            title: Nginx Suspicious Path
            id: 11111111-1111-1111-1111-111111111103
            logsource:
                service: nginx
            detection:
                selection:
                    request_path|contains: 'UNION'
                condition: selection
            """;

        var validation = SigmaRuleCompatibilityValidator.ValidateYaml("nginx.yml", yaml);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, validation.Status);

        var decoder = new NginxAccessLogDecoder();
        const string raw = "203.0.113.88 - - [26/Dec/2026:10:04:00 +0000] \"GET /api/users?id=1%20UNION%20SELECT HTTP/1.1\" 200 1234 \"-\" \"curl/8.0\"";
        Assert.True(decoder.TryDecode(raw, out var decoded));
        var entry = decoded!.ToTumLogEntry();

        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, HybridLinearThreshold = 0 });
        engine.ReplaceRules(new[] { validation.Rule! });

        Assert.Single(engine.EvaluateLinear(entry));
        Assert.Single(engine.Evaluate(entry));
    }

    [Fact]
    public void StatusField_SupportsStringValuesAndModifiers_WhileStatusCodeRemainsNumericOnly()
    {
        const string stringStatusYaml = """
            title: Azure AD Success Status
            id: 11111111-1111-1111-1111-111111111104
            logsource:
                product: azure
                service: auditlogs
            detection:
                selection:
                    Status: 'Success'
                condition: selection
            """;

        const string containsStatusYaml = """
            title: Azure MFA Denied
            id: 11111111-1111-1111-1111-111111111105
            logsource:
                product: azure
                service: signinlogs
            detection:
                selection:
                    Status|contains: 'MFA Denied'
                condition: selection
            """;

        const string numericStatusCodeInvalidYaml = """
            title: Invalid Numeric StatusCode Contains
            id: 11111111-1111-1111-1111-111111111106
            logsource:
                category: webserver
            detection:
                selection:
                    StatusCode|contains: '40'
                condition: selection
            """;

        var r1 = SigmaRuleCompatibilityValidator.ValidateYaml("s1.yml", stringStatusYaml);
        var r2 = SigmaRuleCompatibilityValidator.ValidateYaml("s2.yml", containsStatusYaml);
        var r3 = SigmaRuleCompatibilityValidator.ValidateYaml("s3.yml", numericStatusCodeInvalidYaml);

        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, r1.Status);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, r2.Status);
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, r3.Status);

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { r1.Rule!, r2.Rule! });

        var entry1 = new TumLogEntry
        {
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "azure",
                [TumLogAttributes.LogSourceService] = "auditlogs",
                ["Status"] = "Success"
            }
        };
        Assert.Single(engine.Evaluate(entry1));

        var entry2 = new TumLogEntry
        {
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "azure",
                [TumLogAttributes.LogSourceService] = "signinlogs",
                ["Status"] = "User MFA Denied request"
            }
        };
        Assert.Single(engine.Evaluate(entry2));
    }

    [Fact]
    public void QuotedKeywordModifiers_AndCaseInsensitiveRegex_ParseValidateAndMatch()
    {
        const string quotedAllYaml = """
            title: Quoted All Keyword Modifier
            id: 11111111-1111-1111-1111-111111111107
            logsource:
                product: java
            detection:
                keywords:
                    '|all':
                        - 'FileNotFoundException'
                        - '/../../..'
                condition: keywords
            """;

        const string regexIgnoreCaseYaml = """
            title: Case Insensitive Regex
            id: 11111111-1111-1111-1111-111111111108
            logsource:
                product: windows
                category: process_creation
            detection:
                selection:
                    CommandLine|re|i: 'hklm\\sam'
                condition: selection
            """;

        const string invalidIgnoreCaseWithoutReYaml = """
            title: Invalid i Without re
            id: 11111111-1111-1111-1111-111111111109
            logsource:
                product: windows
            detection:
                selection:
                    CommandLine|contains|i: 'foo'
                condition: selection
            """;

        var r1 = SigmaRuleCompatibilityValidator.ValidateYaml("all.yml", quotedAllYaml);
        var r2 = SigmaRuleCompatibilityValidator.ValidateYaml("rei.yml", regexIgnoreCaseYaml);
        var r3 = SigmaRuleCompatibilityValidator.ValidateYaml("bad_i.yml", invalidIgnoreCaseWithoutReYaml);

        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, r1.Status);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, r2.Status);
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, r3.Status);

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { r1.Rule!, r2.Rule! });

        var jvmEntry = new TumLogEntry
        {
            PayloadSanitized = "java.io.FileNotFoundException: /var/app/../../..etc/passwd",
            Attributes = new Dictionary<string, string> { [TumLogAttributes.LogSourceProduct] = "java" }
        };
        Assert.Single(engine.Evaluate(jvmEntry));

        var winEntry = new TumLogEntry
        {
            PayloadSanitized = "reg save HKLM\\SAM sam.hiv",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceCategory] = "process_creation"
            }
        };
        Assert.Single(engine.Evaluate(winEntry));
    }

    [Fact]
    public void EmptyStringComparison_ParsesAndEvaluatesFilterMainEmpty()
    {
        const string yaml = """
            title: Bash Execution Filter Empty
            id: 11111111-1111-1111-1111-111111111110
            logsource:
                product: windows
                category: process_creation
            detection:
                selection:
                    Image|endswith: '\bash.exe'
                filter_main_empty:
                    CommandLine: ''
                condition: selection and not filter_main_empty
            """;

        var res = SigmaRuleCompatibilityValidator.ValidateYaml("empty.yml", yaml);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, res.Status);

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { res.Rule! });

        var nonEmptyCli = new TumLogEntry
        {
            PayloadSanitized = "bash.exe script.sh",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceCategory] = "process_creation",
                [TumLogAttributes.Image] = "C:\\Windows\\System32\\bash.exe"
            }
        };
        Assert.Single(engine.Evaluate(nonEmptyCli));

        var emptyCli = new TumLogEntry
        {
            PayloadSanitized = "",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceCategory] = "process_creation",
                [TumLogAttributes.Image] = "C:\\Windows\\System32\\bash.exe"
            }
        };
        Assert.Empty(engine.Evaluate(emptyCli));
    }

    [Fact]
    public void WildcardsAndEscapes_MatchIdenticallyInLinearAndHybrid()
    {
        const string yaml1 = """
            title: Wildcard Presence
            id: 11111111-1111-1111-1111-111111111111
            logsource:
                product: kubernetes
                service: audit
            detection:
                selection:
                    hostPath: '*'
                condition: selection
            """;

        const string yaml2 = """
            title: Wildcard Question Mark EndsWith
            id: 11111111-1111-1111-1111-111111111112
            logsource:
                product: windows
                service: security
            detection:
                selection:
                    AccessMask|endswith: '1?'
                condition: selection
            """;

        const string yaml3 = """
            title: Escaped Asterisk Contains
            id: 11111111-1111-1111-1111-111111111113
            logsource:
                product: windows
                category: process_creation
            detection:
                selection:
                    CommandLine|contains: '\\\*.dll'
                condition: selection
            """;

        var r1 = SigmaRuleCompatibilityValidator.ValidateYaml("w1.yml", yaml1);
        var r2 = SigmaRuleCompatibilityValidator.ValidateYaml("w2.yml", yaml2);
        var r3 = SigmaRuleCompatibilityValidator.ValidateYaml("w3.yml", yaml3);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, r1.Status);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, r2.Status);
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, r3.Status);

        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, HybridLinearThreshold = 0 });
        engine.ReplaceRules(new[] { r1.Rule!, r2.Rule!, r3.Rule! });

        var k8sEntry = new TumLogEntry
        {
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "kubernetes",
                [TumLogAttributes.LogSourceService] = "audit",
                ["hostPath"] = "/var/run/docker.sock"
            }
        };
        Assert.Single(engine.EvaluateLinear(k8sEntry));
        Assert.Single(engine.Evaluate(k8sEntry));

        var winSecEntry = new TumLogEntry
        {
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceService] = "security",
                ["AccessMask"] = "0x10"
            }
        };
        Assert.Single(engine.EvaluateLinear(winSecEntry));
        Assert.Single(engine.Evaluate(winSecEntry));

        var winProcEntry = new TumLogEntry
        {
            PayloadSanitized = "cmd.exe /c del C:\\ProgramData\\*.dll",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceCategory] = "process_creation"
            }
        };
        Assert.Single(engine.EvaluateLinear(winProcEntry));
        Assert.Single(engine.Evaluate(winProcEntry));
    }

    [Fact]
    public void ProviderName_FallsBackToOriginalAttributeSpelling_WhenProviderAbsent()
    {
        var entry = new TumLogEntry
        {
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceService] = "system",
                ["Provider_Name"] = "Service Control Manager"
            }
        };

        Assert.True(SigmaFieldMap.TryGetValue(entry, "Provider_Name", out string? val));
        Assert.Equal("Service Control Manager", val);

        const string yaml = """
            title: ProviderName Fallback
            id: 11111111-1111-1111-1111-111111111114
            logsource:
                product: windows
                service: system
            detection:
                selection:
                    Provider_Name: 'Service Control Manager'
                condition: selection
            """;

        var rule = SigmaRuleParser.ParseYaml(yaml);
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { rule });
        Assert.Single(engine.Evaluate(entry));
    }

    [Fact]
    public void LogsourceIndex_ResolvesCompatibilityConstantsThroughAliases()
    {
        var routing = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string>
            {
                ["application"] = "app",
                ["tumlog"] = "local"
            },
            rawGlobalProducts: null);

        const string k8sYaml = """
            title: K8s Aliased Category
            id: 11111111-1111-1111-1111-111111111115
            logsource:
                product: kubernetes
                service: audit
                category: application
            detection:
                selection:
                    k8s_verb: 'create'
                condition: selection
            """;

        const string nginxYaml = """
            title: Nginx Aliased Global Product
            id: 11111111-1111-1111-1111-111111111116
            logsource:
                service: nginx
            detection:
                selection:
                    request_path|contains: 'admin'
                condition: selection
            """;

        var engine = new SigmaRuleEngine();
        engine.UpdateLogsourceRouting(routing);
        engine.ReplaceRules(
            new[] { SigmaRuleParser.ParseYaml(k8sYaml), SigmaRuleParser.ParseYaml(nginxYaml) });

        var k8sEntry = new TumLogEntry
        {
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "kubernetes",
                [TumLogAttributes.LogSourceService] = "audit",
                [TumLogAttributes.LogSourceCategory] = "kubernetes_audit",
                ["k8s_verb"] = "create"
            }
        };
        Assert.Single(engine.Evaluate(k8sEntry));

        var nginxEntry = new TumLogEntry
        {
            RequestPath = "/admin/login",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "tumlog",
                [TumLogAttributes.LogSourceService] = "webserver",
                [TumLogAttributes.LogSourceCategory] = "webserver"
            }
        };
        Assert.Single(engine.Evaluate(nginxEntry));
    }

    [Fact]
    public void WildcardExact_LongRepeatedPrefixWithTrailingMismatch_RejectsLinearly()
    {
        string pattern = "*" + new string('a', 1000) + "b";
        string input = new string('a', 1000);

        Assert.True(SigmaModifiers.TryCompileWildcard(pattern, SigmaMatch.Exact, normalizeLiterals: false, out var plan, out _));
        Assert.False(SigmaModifiers.WildcardMatchPlan(plan, input));
    }

    [Fact]
    public void Parser_DecodesEscapedSingleQuoteScalar_AndPreservesEmptyQuotes()
    {
        const string yaml = """
            title: Quote Decoding Test
            id: 11111111-1111-1111-1111-111111111117
            logsource:
                product: windows
            detection:
                sel_apos:
                    CommandLine: ''''
                sel_empty_sq:
                    CommandLine: ''
                sel_empty_dq:
                    CommandLine: ""
                condition: sel_apos
            """;

        var rule = SigmaRuleParser.ParseYaml(yaml);
        Assert.Equal("'", Assert.Single(rule.Selections["sel_apos"]["CommandLine"]));
        Assert.Equal(string.Empty, Assert.Single(rule.Selections["sel_empty_sq"]["CommandLine"]));
        Assert.Equal(string.Empty, Assert.Single(rule.Selections["sel_empty_dq"]["CommandLine"]));
    }

    [Fact]
    public void ExplainTracer_HonorsRegexIgnoreCaseAndWildcards_MatchingEngine()
    {
        const string yaml = """
            title: Explain Parity Regex IgnoreCase And Wildcards
            id: 11111111-1111-1111-1111-111111111118
            logsource:
                product: windows
                category: process_creation
            detection:
                sel_re:
                    CommandLine|re|i: 'hklm\\sam'
                sel_wc:
                    Image|endswith: '\cmd?.exe'
                condition: sel_re and sel_wc
            """;

        var rule = SigmaRuleParser.ParseYaml(yaml);
        var entry = new TumLogEntry
        {
            PayloadSanitized = "reg save HKLM\\SAM out.hiv",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceCategory] = "process_creation",
                [TumLogAttributes.Image] = "C:\\Windows\\System32\\cmd1.exe"
            }
        };

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { rule });
        Assert.Single(engine.Evaluate(entry));

        var trace = SigmaExplainTracer.Trace(
            entry,
            new[] { rule },
            SigmaLogsourceRoutingConfig.Empty,
            SigmaEngineRuntimeMode.Default);
        Assert.Equal(1, trace.MatchedRuleCount);
    }

    // SigmaHQ "Publicly Accessible RDP Service": matches unless the address is a private one (TS-364).
    private const string OnlyNegative = """
        title: Only Negative
        id: 11111111-1111-1111-1111-111111111119
        logsource:
            product: zeek
            service: rdp
        detection:
            inside:
                ClientIp|cidr: '10.0.0.0/8'
            condition: not inside
        """;

    [Theory]
    [InlineData(null, null, "8.8.8.8", 0)]
    [InlineData(null, null, null, 0)]
    [InlineData("zeek", null, "8.8.8.8", 0)]
    [InlineData("linux", "syslog", null, 0)]
    [InlineData("zeek", "rdp", "10.1.1.1", 0)]
    [InlineData("zeek", "rdp", "8.8.8.8", 1)]
    public void RuleThatMatchesWhenNothingIsFound_CountsOnlyForItsOwnLogSource(string? product, string? service, string? ip, int expected)
    {
        var entry = new TumLogEntry { PayloadSanitized = "an ordinary line", ClientIp = ip, Attributes = new Dictionary<string, string>() };
        if (product != null) entry.Attributes[TumLogAttributes.LogSourceProduct] = product;
        if (service != null) entry.Attributes[TumLogAttributes.LogSourceService] = service;

        AssertMatches(SigmaRuleParser.ParseYaml(OnlyNegative), entry, expected);
    }

    [Fact]
    public void RuleThatMatchesWhenNothingIsFound_WithoutALogSource_StillCountsForEveryLog()
    {
        var rule = SigmaRuleParser.ParseYaml(OnlyNegative.Replace("product: zeek", "product: tumlog").Replace("service: rdp", "service: app"));
        AssertMatches(rule, new TumLogEntry { PayloadSanitized = "an ordinary line", ClientIp = "8.8.8.8" }, 1);
    }

    [Theory]
    [InlineData(null, 0)]
    [InlineData("tool.exe -k", 0)]
    [InlineData("tool.exe", 1)]
    public void NullValue_MeansTheFieldIsMissing(string? commandLine, int expected)
    {
        var rule = SigmaRuleParser.ParseYaml("""
            title: Null In A Filter
            id: 11111111-1111-1111-1111-111111111120
            logsource:
                product: windows
                category: process_creation
            detection:
                selection:
                    Image|endswith: '\tool.exe'
                filter_flag:
                    CommandLine|contains: '-k'
                filter_null:
                    CommandLine: null
                condition: selection and not 1 of filter_*
            """);
        var entry = new TumLogEntry
        {
            PayloadSanitized = "the payload does not stand in for a missing command line",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceCategory] = "process_creation",
                [TumLogAttributes.Image] = "C:\\x\\tool.exe"
            }
        };
        if (commandLine != null) entry.Attributes["CommandLine"] = commandLine;

        AssertMatches(rule, entry, expected);
    }

    [Theory]
    [InlineData(null, 1)]
    [InlineData("AccessDenied", 0)]
    public void NullValue_InASelection_MatchesAnEventWithoutTheField(string? errorCode, int expected)
    {
        var rule = SigmaRuleParser.ParseYaml("""
            title: Null In A Selection
            id: 11111111-1111-1111-1111-111111111121
            logsource:
                product: aws
                service: cloudtrail
            detection:
                selection:
                    eventName: 'DeleteBucket'
                ok:
                    errorCode:
                        - 'Success'
                        - null
                condition: selection and ok
            """);
        var entry = new TumLogEntry
        {
            EventName = "DeleteBucket",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "aws",
                [TumLogAttributes.LogSourceService] = "cloudtrail"
            }
        };
        if (errorCode != null) entry.Attributes["errorCode"] = errorCode;

        AssertMatches(rule, entry, expected);
    }

    // The engine in every mode, and the explain view, must say the same.
    private static void AssertMatches(SigmaRule rule, TumLogEntry entry, int expected)
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(new[] { rule });
        Assert.Equal(expected, engine.EvaluateLinear(entry).Count);
        Assert.Equal(expected, engine.EvaluateIndexed(entry).Count);
        Assert.Equal(expected, engine.Evaluate(entry).Count);
        Assert.Equal(expected, SigmaExplainTracer.Trace(
            entry, new[] { rule }, SigmaLogsourceRoutingConfig.Empty, SigmaEngineRuntimeMode.Default).MatchedRuleCount);
    }
}
