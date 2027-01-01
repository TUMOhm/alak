// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// The connectors for Okta and Microsoft Entra: nothing lost and nothing stored twice over pages, refusals and restarts,
/// and records that the shipped rules match. The source is a stub written after the documentation of Okta and Microsoft.
/// </summary>
public sealed class PagedConnectorTests : IDisposable
{
    private const string Token = "tok_secret_123456789";
    private const string OktaLogs = "https://example.okta.com/api/v1/logs";
    private const string Audits = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits";
    private const string SignIns = "https://graph.microsoft.com/beta/auditLogs/signIns";

    private readonly string _dir = Directory.CreateTempSubdirectory("paged_connectors").FullName;
    private readonly Source _source = new();
    private readonly Clock _clock = new();
    private ServiceProvider? _server;

    public void Dispose()
    {
        _server?.Dispose();
        _source.Dispose();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 30, 9, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }

    /// <summary>Gives the prepared answers in order and keeps what was asked.</summary>
    private sealed class Source : HttpMessageHandler
    {
        public Queue<HttpResponseMessage> Answers { get; } = new();
        public List<string> Asked { get; } = [];
        public string? Authorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Asked.Add(Uri.UnescapeDataString(request.RequestUri!.AbsoluteUri));
            Authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(Answers.Dequeue());
        }
    }

    /// <summary>The server's own registrations; only the network and the clock are replaced. A second call is a restart.</summary>
    private ICloudConnectorsService Start()
    {
        _server?.Dispose();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Siem:StorageDirectory"] = _dir }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddSiemInfrastructure(configuration);
        services.Replace(ServiceDescriptor.Singleton<TimeProvider>(_clock));
        services.AddHttpClient(CloudConnectorsService.RestrictedHttpClientName).ConfigurePrimaryHttpMessageHandler(() => _source);
        _server = services.BuildServiceProvider(validateScopes: true);
        return _server.GetRequiredService<ICloudConnectorsService>();
    }

    private ICloudConnectorsService Connect(string id, string? endpoint = null)
    {
        var connectors = Start();
        endpoint ??= connectors.GetConnectors().Single(c => c.ConnectorId == id).EndpointUrl;
        connectors.UpdateConnector(id, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = endpoint, AccessToken = Token });
        return connectors;
    }

    private async Task<List<TumLogEntry>> Stored()
        => [.. await _server!.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(5_000)];

    private void Answer(string body, string? oktaNext = null)
    {
        var answer = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        if (oktaNext != null)
        {
            answer.Headers.Add("Link", [$"<{OktaLogs}?limit=200>; rel=\"self\"", $"<{oktaNext}>; rel=\"next\""]);
        }

        _source.Answers.Enqueue(answer);
    }

    private HttpResponseMessage Refuse(HttpStatusCode status)
    {
        var answer = new HttpResponseMessage(status) { Content = new StringContent("""{"error":"no"}""") };
        _source.Answers.Enqueue(answer);
        return answer;
    }

    private static string OktaEvent(string id, string type = "user.session.start", string more = "")
        => $$"""{"actor":{"id":"00u1","type":"User","alternateId":"somchai@example.com"},"client":{"ipAddress":"198.51.100.7"},"displayMessage":"An event","eventType":"{{type}}","outcome":{"result":"SUCCESS"},"published":"2026-12-30T08:05:00.000Z","severity":"INFO","legacyEventType":"core.event","uuid":"{{id}}","version":"0","target":null{{more}}}""";

    private static string SignIn(string id, string more = "")
        => $$"""{"id":"{{id}}","createdDateTime":"2026-12-30T08:05:00Z","userPrincipalName":"somchai@example.com","appDisplayName":"Microsoft Azure CLI","ipAddress":"198.51.100.7","clientAppUsed":"Mobile Apps and Desktop clients","isInteractive":true,"riskLevelDuringSignIn":"none","riskState":"none","status":{"errorCode":0,"failureReason":"Other.","additionalDetails":null},"location":{"countryOrRegion":"TH"}{{more}}}""";

    private static string Audit(string id, string activity, string target)
        => $$$"""{"id":"{{{id}}}","category":"RoleManagement","correlationId":"c","result":"success","resultReason":"","activityDisplayName":"{{{activity}}}","activityDateTime":"2026-12-30T08:05:00.7215374Z","loggedByService":"Core Directory","operationType":"Assign","initiatedBy":{"app":null,"user":{"id":"u","displayName":null,"userPrincipalName":"somchai@example.com","ipAddress":"198.51.100.7"}},"targetResources":[{"id":"t","displayName":"{{{target}}}","type":"Role","userPrincipalName":null,"modifiedProperties":[]}],"additionalDetails":[]}""";

    private static string Graph(string? next, params string[] items)
        => $$"""{"@odata.context":"x",{{(next == null ? "" : $"\"@odata.nextLink\":\"{next}\",")}}"value":[{{string.Join(',', items)}}]}""";

    public static TheoryData<string, string?, string, string, string, string> Attacks => new()
    {
        { CloudConnectorIds.OktaSystemLog, "https://example.okta.com", $"[{OktaEvent("1", "system.idp.lifecycle.create")}]", "okta/okta_account_attacked.yml", "okta", "okta" },
        { CloudConnectorIds.OktaSystemLog, "https://example.okta.com", $"[{OktaEvent("1", "user.mfa.okta_verify.deny_push")}]", "okta/okta_push_declined.yml", "okta", "okta" },
        { CloudConnectorIds.EntraAudit, null, Graph(null, Audit("1", "Add member to role", "Global Administrator")), "entra/entra_top_role_assigned.yml", "azure", "auditlogs" },
        { CloudConnectorIds.EntraAudit, null, Graph(null, Audit("1", "Update application – Certificates and secrets management", "app")), "entra/entra_app_credential_added.yml", "azure", "auditlogs" },
        { CloudConnectorIds.EntraSignIns, null, Graph(null, SignIn("1", ""","authenticationProtocol":"deviceCode" """)), "entra/entra_device_code_signin.yml", "azure", "signinlogs" },
        { CloudConnectorIds.EntraSignIns, null, Graph(null, SignIn("1", ""","userAgent":"azurehound/v2.1" """)), "entra/entra_attack_tool_signin.yml", "azure", "signinlogs" },
    };

    [Theory]
    [MemberData(nameof(Attacks))]
    public async Task A_Fetched_Record_Matches_The_Shipped_Rule(string connector, string? endpoint, string body, string rule, string product, string service)
    {
        var connectors = Connect(connector, endpoint);
        var engine = _server!.GetRequiredService<ISigmaRuleEngine>();
        engine.ReplaceRules([SigmaRuleParser.ParseYaml(File.ReadAllText(RulePath(rule)))]);
        Answer(body);

        var result = await connectors.SyncConnectorAsync(connector);

        Assert.True(result.Success, result.Message);
        var entry = Assert.Single(await Stored());
        Assert.Single(engine.Evaluate(entry));
        Assert.Equal((product, service), (TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct), TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService)));
        Assert.Equal(("198.51.100.7", new DateTime(2026, 12, 30, 8, 5, 0)), (entry.ClientIp, entry.TimestampUtc.UtcDateTime.AddTicks(-(entry.TimestampUtc.Ticks % TimeSpan.TicksPerSecond))));
    }

    private static string RulePath(string rule)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(dir!.FullName, "rules", "cloud", rule)))
        {
            dir = dir.Parent;
        }

        return Path.Combine(dir.FullName, "rules", "cloud", rule);
    }

    [Fact]
    public async Task Okta_Is_Read_Page_By_Page_And_Goes_On_There_After_A_Restart()
    {
        var connectors = Connect(CloudConnectorIds.OktaSystemLog, "https://example.okta.com");
        Answer($"[{OktaEvent("1")},{OktaEvent("2")}]", $"{OktaLogs}?after=a");
        Answer($"[{OktaEvent("3")}]", $"{OktaLogs}?after=b");
        Answer("[]", $"{OktaLogs}?after=c");

        var first = await connectors.SyncConnectorAsync(CloudConnectorIds.OktaSystemLog);

        Assert.Equal((true, 3), (first.Success, first.EventsIngested));
        Assert.Equal($"SSWS {Token}", _source.Authorization);
        Assert.Equal([$"{OktaLogs}?since=2026-12-29T09:00:00Z&sortOrder=ASCENDING&limit=200", $"{OktaLogs}?after=a", $"{OktaLogs}?after=b"], _source.Asked);

        connectors = Start();
        Answer($"[{OktaEvent("4")}]", $"{OktaLogs}?after=d");
        Answer("[]", $"{OktaLogs}?after=d");
        Assert.Equal(1, (await connectors.SyncConnectorAsync(CloudConnectorIds.OktaSystemLog)).EventsIngested);

        Assert.Equal([$"{OktaLogs}?after=c", $"{OktaLogs}?after=d"], _source.Asked.Skip(3));
        Assert.Equal(4, (await Stored()).Count);
    }

    [Fact]
    public async Task Entra_Is_Read_In_Windows_That_Overlap_For_Late_Records()
    {
        var connectors = Connect(CloudConnectorIds.EntraSignIns);
        Answer(Graph($"{SignIns}?$skiptoken=a", SignIn("2")));
        Answer(Graph($"{SignIns}?$skiptoken=b"));   // Graph may send an empty page in the middle
        Answer(Graph(null, SignIn("1")));

        Assert.Equal(2, (await connectors.SyncConnectorAsync(CloudConnectorIds.EntraSignIns)).EventsIngested);

        _clock.Now = _clock.Now.AddHours(1);
        connectors = Start();
        Answer(Graph(null, SignIn("4"), SignIn("2"), SignIn("late")));
        var second = await connectors.SyncConnectorAsync(CloudConnectorIds.EntraSignIns);

        Assert.Equal((true, 2), (second.Success, second.EventsIngested));
        Assert.Contains("1 were ingested before", second.Message, StringComparison.Ordinal);
        Assert.Equal($"Bearer {Token}", _source.Authorization);
        Assert.Equal(
            [
                $"{SignIns}?$filter=createdDateTime ge 2026-12-29T09:00:00Z and createdDateTime le 2026-12-30T09:00:00Z&$top=200",
                $"{SignIns}?$skiptoken=a", $"{SignIns}?$skiptoken=b",
                $"{SignIns}?$filter=createdDateTime ge 2026-12-30T07:00:00Z and createdDateTime le 2026-12-30T10:00:00Z&$top=200"
            ], _source.Asked);
        Assert.Equal(4, (await Stored()).Count);
    }

    [Theory]
    [InlineData(CloudConnectorIds.OktaSystemLog)]
    [InlineData(CloudConnectorIds.EntraAudit)]
    public async Task A_Source_That_Asks_To_Wait_Is_Left_Alone_Until_Then(string connector)
    {
        bool okta = connector == CloudConnectorIds.OktaSystemLog;
        string page2 = okta ? $"{OktaLogs}?after=a" : $"{Audits}?$skiptoken=a";
        void Page(string id, string? next) => Answer(okta ? $"[{OktaEvent(id)}]" : Graph(next, Audit(id, "Add user", "x")), okta ? next : null);
        var connectors = Connect(connector, okta ? OktaLogs : null);
        Page("1", page2);
        var refusal = Refuse(HttpStatusCode.TooManyRequests);
        if (okta)
        {
            refusal.Headers.Date = _clock.Now.AddMinutes(7);   // its clock is ahead of ours
            refusal.Headers.Add("X-Rate-Limit-Reset", _clock.Now.AddMinutes(7).AddSeconds(40).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        else
        {
            refusal.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(40));
        }

        var refused = await connectors.SyncConnectorAsync(connector);
        connectors = Start();
        _clock.Now = _clock.Now.AddSeconds(39);
        var early = await connectors.SyncConnectorAsync(connector);

        Assert.Equal((false, true, 429, 1), (refused.Success, refused.SourceFailed, refused.StatusCode, refused.EventsIngested));
        Assert.Contains("09:00:40", refused.Message, StringComparison.Ordinal);
        Assert.Equal((false, 429), (early.Success, early.StatusCode));
        Assert.Equal(2, _source.Asked.Count);

        _clock.Now = _clock.Now.AddSeconds(1);
        Page("2", null);
        Assert.Equal(1, (await connectors.SyncConnectorAsync(connector)).EventsIngested);
        Assert.Equal(page2, _source.Asked[^1]);
        Assert.Equal(2, (await Stored()).Count);
    }

    [Fact]
    public async Task An_Expired_Token_Loses_Nothing_And_Is_Not_Shown()
    {
        var connectors = Connect(CloudConnectorIds.EntraAudit);
        Answer(Graph($"{Audits}?$skiptoken=a", Audit("1", "Add user", "x")));
        Refuse(HttpStatusCode.Unauthorized);

        var expired = await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);

        Assert.Equal((false, 401, 1), (expired.Success, expired.StatusCode, expired.EventsIngested));
        Assert.Contains("expired", expired.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, expired.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, File.ReadAllText(Path.Combine(_dir, "cloud_connectors_config.json")), StringComparison.Ordinal);

        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = Audits, AccessToken = "tok_new" });
        Answer(Graph(null, Audit("2", "Add user", "x")));
        Assert.Equal(1, (await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit)).EventsIngested);
        Assert.Equal(("Bearer tok_new", $"{Audits}?$skiptoken=a"), (_source.Authorization, _source.Asked[^1]));
    }

    [Fact]
    public async Task A_Forgotten_Page_Address_Starts_The_Window_Again_Without_Doubles()
    {
        var connectors = Connect(CloudConnectorIds.EntraAudit);
        Answer(Graph($"{Audits}?$skiptoken=a", Audit("1", "Add user", "x")));
        Refuse(HttpStatusCode.BadRequest);
        await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);

        Answer(Graph(null, Audit("1", "Add user", "x"), Audit("2", "Add user", "x")));
        Assert.Equal(1, (await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit)).EventsIngested);

        Assert.Equal(_source.Asked[0], _source.Asked[^1]);
        Assert.Equal(2, (await Stored()).Count);
    }

    [Theory]
    [InlineData("https://evil.example.net/auditLogs")]
    [InlineData("https://graph.microsoft.com@evil.example.net/")]
    [InlineData("http://graph.microsoft.com/v1.0/auditLogs/directoryAudits")]
    [InlineData("http://169.254.169.254/latest")]
    [InlineData("/v1.0/auditLogs")]
    public async Task The_Token_Does_Not_Follow_A_Next_Page_On_Another_Host(string next)
    {
        var connectors = Connect(CloudConnectorIds.EntraAudit);
        Answer(Graph(next, Audit("1", "Add user", "x")));

        var result = await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);

        Assert.Equal((false, 503, 0), (result.Success, result.StatusCode, result.EventsIngested));
        Assert.Single(_source.Asked);
        Assert.Empty(await Stored());
    }

    [Fact]
    public async Task A_Test_Does_Not_Move_The_Position_And_Another_Address_Starts_Anew()
    {
        var connectors = Connect(CloudConnectorIds.OktaSystemLog, "https://example.okta.com");
        Answer($"[{OktaEvent("1")}]", $"{OktaLogs}?after=a");
        Assert.True((await connectors.TestConnectorAsync(CloudConnectorIds.OktaSystemLog)).Success);
        Answer("[]", $"{OktaLogs}?after=a");
        await connectors.SyncConnectorAsync(CloudConnectorIds.OktaSystemLog);
        Assert.Equal(_source.Asked[0], _source.Asked[1]);

        connectors.UpdateConnector(CloudConnectorIds.OktaSystemLog, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = "https://other.okta.com", AccessToken = Token });
        Answer("[]");
        await connectors.SyncConnectorAsync(CloudConnectorIds.OktaSystemLog);
        Assert.StartsWith("https://other.okta.com/api/v1/logs?since=2026-12-29T09:00:00Z", _source.Asked[^1], StringComparison.Ordinal);
    }

    [Fact]
    public void An_Address_With_A_Query_Or_Without_A_Token_Is_Refused()
    {
        var connectors = Start();

        Assert.Throws<ArgumentException>(() => connectors.UpdateConnector(CloudConnectorIds.EntraSignIns, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = SignIns + "?$top=5", AccessToken = Token }));
        Assert.Throws<ArgumentException>(() => connectors.UpdateConnector(CloudConnectorIds.EntraSignIns, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = SignIns }));
    }
}
