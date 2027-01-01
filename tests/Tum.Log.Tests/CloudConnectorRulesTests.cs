// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>What a connector pulls is stored once and evaluated by the detection rules, in the tenant that pulled it.</summary>
public sealed class CloudConnectorRulesTests : IDisposable
{
    private const string StopLogging = """
        {"eventVersion":"1.08","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/mallory","userName":"mallory"},
         "eventTime":"2026-12-30T08:15:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-east-1",
         "sourceIPAddress":"198.51.100.7","requestParameters":{"name":"audit 1-1017-00207-03-0"},"eventID":"e-1","eventType":"AwsApiCall"}
        """;

    private readonly string _dir = Directory.CreateTempSubdirectory("connector_rules").FullName;
    private readonly FeedHandler _feed = new();
    private readonly Alerts _alerts = new();
    private readonly List<ServiceProvider> _providers = [];

    public void Dispose()
    {
        _providers.ForEach(p => p.Dispose());
        _feed.Dispose();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private sealed class FeedHandler : HttpMessageHandler
    {
        public string Body { get; set; } = "{}";

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Body, Encoding.UTF8, "application/json") });
    }

    private sealed class Alerts : IAlertDispatcher
    {
        public ConcurrentQueue<(string? Tenant, AlertNotification Alert)> Sent { get; } = new();

        public void RegisterChannel(AlertChannelConfig channel) { }

        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Sent.Enqueue((TenantScope.Current, alert));
            return Task.FromResult(1);
        }

        public void Dispose() { }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    /// <summary>The server's own registrations; only the network and the alert channels are replaced.</summary>
    private ServiceProvider Server(bool tenancy = false)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:Tenancy:Enabled"] = tenancy ? "true" : "false",
            ["Sigma:Engine:Mode"] = "Indexed"   // rules are picked by their log source, as in an installation with many rules
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddSiemInfrastructure(configuration);
        services.Replace(ServiceDescriptor.Singleton<IAlertDispatcher>(_alerts));
        services.AddHttpClient(CloudConnectorsService.RestrictedHttpClientName).ConfigurePrimaryHttpMessageHandler(() => _feed);
        var provider = services.BuildServiceProvider(validateScopes: true);
        _providers.Add(provider);
        provider.GetRequiredService<ISigmaRuleEngine>().ReplaceRules([SigmaRuleParser.ParseYaml("""
            title: CloudTrail Logging Stopped
            id: 11111111-1111-1111-1111-1111111111c1
            level: critical
            logsource:
                product: aws
                service: cloudtrail
            detection:
                selection:
                    eventSource: cloudtrail.amazonaws.com
                    eventName: StopLogging
                condition: selection
            """)]);
        return provider;
    }

    private static ICloudConnectorsService Connect(IServiceProvider server, string id = CloudConnectorIds.AwsCloudTrail)
    {
        var connectors = server.GetRequiredService<ICloudConnectorsService>();
        connectors.UpdateConnector(id, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = "https://relay.example.com/feed" });
        return connectors;
    }

    private async Task<(string? Tenant, AlertNotification Alert)> RuleAlertAsync()
    {
        for (int i = 0; i < 100; i++)   // alerts are sent in the background
        {
            if (_alerts.Sent.FirstOrDefault(a => a.Alert.MatchedRules.Count > 0) is { Alert: not null } sent)
            {
                return sent;
            }

            await Task.Delay(50);
        }

        throw new Xunit.Sdk.XunitException("No rule raised an alert.");
    }

    private static Task<IReadOnlyList<TumLogEntry>> Stored(IServiceProvider server)
        => server.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(5_000);

    private static string Trail(params string[] records) => $$"""{"Records":[{{string.Join(',', records)}}]}""";

    private static string Record(int n) => JsonSerializer.Serialize(new { eventID = $"n-{n}", eventName = "DescribeInstances", eventTime = "2026-12-30T08:00:00Z" });

    [Fact]
    public async Task A_Synced_CloudTrail_Record_Is_Stored_Once_Whole_And_Raises_The_Rules_Alert()
    {
        var server = Server();
        _feed.Body = Trail(StopLogging);

        var result = await Connect(server).SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);

        Assert.Equal((true, 1), (result.Success, result.EventsIngested));
        Assert.Equal("CloudTrail Logging Stopped", (await RuleAlertAsync()).Alert.Title);

        var entry = Assert.Single(await Stored(server));
        Assert.Equal(("connector:aws-cloudtrail", "STOPLOGGING", "198.51.100.7", "mallory"), (entry.ApplicationName, entry.EventName, entry.ClientIp, entry.UserId));
        Assert.Equal(new DateTimeOffset(2026, 12, 30, 8, 15, 0, TimeSpan.Zero), entry.TimestampUtc);
        Assert.Contains("\"awsRegion\":\"us-east-1\"", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("1-1017-00207-03-0", entry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Equal(2, entry.PiiRedactedCount);   // the payload and the attribute, once each
    }

    [Fact]
    public async Task A_Second_Sync_Takes_Only_New_Records_Also_After_A_Restart()
    {
        var first = Server();
        _feed.Body = Trail(StopLogging);
        await Connect(first).SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);
        await RuleAlertAsync();

        var again = await first.GetRequiredService<ICloudConnectorsService>().SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);
        Assert.Equal((true, 0), (again.Success, again.EventsIngested));
        Assert.Contains("1 were ingested before", again.Message, StringComparison.Ordinal);
        Assert.Single(await Stored(first));
        await first.DisposeAsync();
        _providers.Remove(first);

        var restarted = Server();
        _feed.Body = Trail(StopLogging.Replace("\"us-east-1\"", "\"us-east-1\",\"relayedAt\":2", StringComparison.Ordinal), Record(2));   // same event id
        Assert.Equal(1, (await restarted.GetRequiredService<ICloudConnectorsService>().SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail)).EventsIngested);
        await Task.Delay(200);
        Assert.Single(_alerts.Sent, a => a.Alert.MatchedRules.Count > 0);
    }

    [Fact]
    public async Task A_Test_Ingests_Nothing()
    {
        var server = Server();
        _feed.Body = Trail(StopLogging);
        var connectors = Connect(server);

        var test = await connectors.TestConnectorAsync(CloudConnectorIds.AwsCloudTrail);

        Assert.Equal((true, 0), (test.Success, test.EventsIngested));
        Assert.True(Assert.Single(test.SampleItems).Length <= 300);
        Assert.Empty(await Stored(server));
        Assert.Equal(1, (await connectors.SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail)).EventsIngested);   // and the test did not mark it as seen
    }

    [Fact]
    public async Task A_Record_Lands_And_Alerts_In_The_Tenant_That_Pulled_It()
    {
        var server = Server(tenancy: true);
        _feed.Body = Trail(StopLogging);

        using (TenantScope.Use("tenant-a"))
        {
            Assert.Equal(1, (await Connect(server).SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail)).EventsIngested);
            Assert.Single(await Stored(server));
        }

        Assert.Equal("tenant-a", (await RuleAlertAsync()).Tenant);
        Assert.Empty(await Stored(server));
        using (TenantScope.Use("tenant-b"))
        {
            Assert.Empty(await Stored(server));
            Assert.Equal(1, (await Connect(server).SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail)).EventsIngested);   // what tenant-a has seen is its own
        }
    }

    [Fact]
    public async Task Records_Over_The_Limit_Are_Reported_And_Taken_By_The_Next_Sync()
    {
        var server = Server();
        var connectors = Connect(server);
        _feed.Body = Trail([.. Enumerable.Range(0, CloudConnectorsService.MaxItemsPerSync + 5).Select(Record), JsonSerializer.Serialize(new { eventID = "big", text = new string('x', 300_000) })]);

        var first = await connectors.SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);
        var second = await connectors.SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);

        Assert.Equal((CloudConnectorsService.MaxItemsPerSync, 5), (first.EventsIngested, second.EventsIngested));
        Assert.Contains("5 more are over the limit", first.Message, StringComparison.Ordinal);
        Assert.Contains("1 were left out", first.Message, StringComparison.Ordinal);
        Assert.Equal(10, first.SampleItems.Count);
    }

    [Fact]
    public async Task A_Record_Longer_Than_The_Decoders_Take_Is_Kept_Whole()
    {
        var server = Server();
        _feed.Body = Trail(JsonSerializer.Serialize(new { eventID = "long", eventName = "PutObject", eventTime = "2026-12-30T08:00:00Z", text = new string('x', 40_000) + " the end" }));

        await Connect(server).SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);

        var entry = Assert.Single(await Stored(server));
        Assert.Equal(("PUTOBJECT", 2026), (entry.EventName, entry.TimestampUtc.Year));
        Assert.Contains("the end", entry.PayloadSanitized, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(CloudConnectorIds.GitHubAudit, """[{"@timestamp":1798618500000,"action":"org.remove_member","actor":"octocat"}]""", "ORG.REMOVE_MEMBER", "octocat", "github")]
    [InlineData(CloudConnectorIds.GcpLogging, """{"entries":[{"insertId":"a","timestamp":"2026-12-30T08:15:00Z","protoPayload":{"methodName":"google.iam.v1.SetIamPolicy","authenticationInfo":{"principalEmail":"ops"}}}]}""", "GOOGLE.IAM.V1.SETIAMPOLICY", "ops", "gcp")]
    [InlineData(CloudConnectorIds.MicrosoftGraph, """{"value":[{"id":"1","createdDateTime":"2026-12-30T08:15:00Z","title":"Odd sign-in","severity":"high"}]}""", "CLOUD.MS_GRAPH_SECURITY.EVENT", null, "m365")]
    public async Task Other_Sources_Keep_Their_Time_Name_And_User(string connector, string body, string eventName, string? user, string product)
    {
        var server = Server();
        _feed.Body = body;

        Assert.Equal(1, (await Connect(server, connector).SyncConnectorAsync(connector)).EventsIngested);

        var entry = Assert.Single(await Stored(server));
        Assert.Equal((eventName, user, product), (entry.EventName, entry.UserId, TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct)));
        Assert.Equal(new DateTimeOffset(2026, 12, 30, 8, 15, 0, TimeSpan.Zero), entry.TimestampUtc);
    }

    [Fact]
    public async Task A_Container_Is_Ingested_Again_Only_When_Its_State_Changes()
    {
        var server = Server();
        var connectors = Connect(server, CloudConnectorIds.Docker);
        async Task<int> Sync(string state, string status)
        {
            _feed.Body = JsonSerializer.Serialize(new[] { new { Id = "abcdef1234567890", Image = "nginx", State = state, Status = status } });
            return (await connectors.SyncConnectorAsync(CloudConnectorIds.Docker)).EventsIngested;
        }

        Assert.Equal(1, await Sync("running", "Up 5 minutes"));
        Assert.Equal(0, await Sync("running", "Up 6 minutes"));
        Assert.Equal(1, await Sync("exited", "Exited (0)"));
    }

    [Theory]
    [InlineData("{}", true)]
    [InlineData("""{"Records":[]}""", true)]
    [InlineData("<html>sign in</html>", false)]
    public async Task A_Response_Without_Records_Counts_None(string body, bool success)
    {
        var server = Server();
        _feed.Body = body;

        var result = await Connect(server).SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);

        Assert.Equal((success, 0), (result.Success, result.EventsIngested));
        Assert.Empty(await Stored(server));
    }

    /// <summary>Fails to store "n-1", and stores "n-2" without being able to evaluate it.</summary>
    private sealed class FaultyPipeline : IEventIngestionPipeline
    {
        public List<string> Received { get; } = [];

        public Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<IngestBatchResult>> IngestBatchAsync(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
        {
            Received.AddRange(entries.Select(e => e.Attributes!["eventID"]));
            return Task.FromResult<IReadOnlyList<IngestBatchResult>>(entries.Select(e => e.Attributes!["eventID"] switch
            {
                "n-1" => new IngestBatchResult(null, new IOException("disk full")),
                "n-2" => new IngestBatchResult(null, new IOException("rules")) { SealedEntry = e },
                _ => new IngestBatchResult(new IngestLogResponse(), null)
            }).ToList());
        }

        public Task<IngestLogResponse> ResumeSealedAsync(TumLogEntry raw, TumLogEntry sealedEntry, CancellationToken cancellationToken = default)
            => Task.FromException<IngestLogResponse>(new IOException("rules"));
    }

    [Fact]
    public async Task A_Record_That_Fails_Is_Counted_And_Tried_Again_Without_The_Others()
    {
        var pipeline = new FaultyPipeline();
        await using var scoped = new ServiceCollection().AddSingleton<IEventIngestionPipeline>(pipeline).BuildServiceProvider();
        using var client = new HttpClient(_feed, disposeHandler: false);
        var service = new CloudConnectorsService(client, new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir }),
            Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<CloudConnectorsService>.Instance,
            scopes: scoped.GetRequiredService<IServiceScopeFactory>());
        service.UpdateConnector(CloudConnectorIds.AwsCloudTrail, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = "https://relay.example.com/feed" });
        _feed.Body = Trail(Record(1), Record(2), Record(3));

        var first = await service.SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);
        var second = await service.SyncConnectorAsync(CloudConnectorIds.AwsCloudTrail);

        Assert.Equal((true, 2), (first.Success, first.EventsIngested));
        Assert.Contains("1 could not be stored", first.Message, StringComparison.Ordinal);
        Assert.Contains("1 were stored, but the detection rules did not run", first.Message, StringComparison.Ordinal);
        Assert.Equal((false, 503, 0), (second.Success, second.StatusCode, second.EventsIngested));
        Assert.Equal(["n-1", "n-2", "n-3", "n-1"], pipeline.Received);
    }
}
