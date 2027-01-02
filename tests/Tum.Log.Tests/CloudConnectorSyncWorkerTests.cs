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
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Connectors that run unattended: the automatic sync and the sign-in as a Microsoft application. Okta, Microsoft Graph and
/// Microsoft's sign-in are stubs written after the vendors' documentation.
/// </summary>
public sealed class CloudConnectorSyncWorkerTests : IDisposable
{
    private const string Secret = "s3cr~et+/=&value_123456";
    private const string Directory1 = "aaaabbbb-0000-cccc-1111-dddd2222eeee";
    private const string App = "00001111-aaaa-2222-bbbb-3333cccc4444";
    private const string OktaHost = "example.okta.com";
    private const string Audits = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits";
    private const string Empty = """{"value":[]}""";

    private readonly string _dir = Directory.CreateTempSubdirectory("connector_worker").FullName;
    private readonly Stub _stub = new();
    private readonly Clock _clock = new();
    private readonly Lines _log = new();
    private ServiceProvider? _server;

    public void Dispose()
    {
        _server?.Dispose();
        _stub.Dispose();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 30, 9, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Lines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> All { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => All.Enqueue($"{formatter(state, exception)} {exception}");

        public void Dispose() { }
    }

    private sealed record Request(string Method, Uri Url, string? Authorization, string Body);

    /// <summary>Answers by host, and keeps what was asked.</summary>
    private sealed class Stub : HttpMessageHandler
    {
        public ConcurrentQueue<Request> Asked { get; } = new();
        public Func<Request, CancellationToken, Task<HttpResponseMessage>> Answer { get; set; } = (_, _) => Task.FromResult(Json("[]"));

        public IEnumerable<Request> To(string host) => Asked.Where(r => r.Url.Host == host);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            var asked = new Request(request.Method.Method, request.RequestUri!, request.Headers.Authorization?.ToString(), body);
            Asked.Enqueue(asked);
            return await Answer(asked, cancellationToken);
        }
    }

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK)
        => new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static string OktaEvent(string id)
        => $$"""[{"eventType":"user.session.start","displayMessage":"x","published":"2026-12-30T08:05:00.000Z","uuid":"{{id}}"}]""";

    private ICloudConnectorsService Start(bool tenancy = false, string? interval = null)
    {
        _server?.Dispose();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:Tenancy:Enabled"] = tenancy.ToString(),
            ["Siem:CloudConnectorSyncIntervalMinutes"] = interval
        }.Where(s => s.Value != null)).Build();
        var services = new ServiceCollection();
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Trace).AddProvider(_log));
        services.AddSingleton<IConfiguration>(configuration);
        services.AddSiemInfrastructure(configuration);
        services.Replace(ServiceDescriptor.Singleton<TimeProvider>(_clock));
        services.AddHttpClient(CloudConnectorsService.RestrictedHttpClientName).ConfigurePrimaryHttpMessageHandler(() => _stub);
        _server = services.BuildServiceProvider(validateScopes: true);
        return _server.GetRequiredService<ICloudConnectorsService>();
    }

    private CloudConnectorSyncWorker Worker() => _server!.GetServices<IHostedService>().OfType<CloudConnectorSyncWorker>().Single();

    private static void Okta(ICloudConnectorsService connectors, bool enabled = true)
        => connectors.UpdateConnector(CloudConnectorIds.OktaSystemLog, new UpdateCloudConnectorRequest { Enabled = enabled, EndpointUrl = $"https://{OktaHost}", AccessToken = "okta_token_123456" });

    private static UpdateCloudConnectorRequest SignIn(string? secret = Secret, string? directory = Directory1, string? app = App, string endpoint = Audits)
        => new() { Enabled = true, EndpointUrl = endpoint, DirectoryId = directory, ClientId = app, AccessToken = secret };

    private async Task<int> StoredCount() => (await _server!.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(5_000)).Count(e => e.ApplicationName.StartsWith("connector:", StringComparison.Ordinal));

    private static async Task Until(Func<bool> done)
    {
        for (int i = 0; i < 500 && !done(); i++)
        {
            await Task.Delay(20);
        }

        Assert.True(done());
    }

    [Fact]
    public async Task An_Enabled_Connector_Is_Synced_Without_A_Click_Again_And_Again_Until_The_Server_Stops()
    {
        var connectors = Start();
        Okta(connectors);
        int n = 0;
        _stub.Answer = (_, _) => Task.FromResult(Json(OktaEvent($"e{Interlocked.Increment(ref n)}")));
        using var worker = new CloudConnectorSyncWorker(connectors, () => [TenantIds.Default], TimeSpan.FromMilliseconds(20), NullLogger<CloudConnectorSyncWorker>.Instance);

        await worker.StartAsync(CancellationToken.None);
        await Until(() => Volatile.Read(ref n) >= 3);
        await worker.StopAsync(CancellationToken.None);

        Assert.True(worker.ExecuteTask!.IsCompletedSuccessfully);
        int asked = _stub.Asked.Count;
        await Task.Delay(100);
        Assert.Equal(asked, _stub.Asked.Count);
        Assert.True(await StoredCount() >= 2);
        Assert.All(_stub.Asked, r => Assert.Equal(OktaHost, r.Url.Host));   // the others are disabled
        Assert.NotNull(connectors.GetConnectors().Single(c => c.ConnectorId == CloudConnectorIds.OktaSystemLog).LastSyncUtc);
    }

    [Fact]
    public async Task Stopping_In_The_Middle_Of_A_Request_Is_Quick_And_Blames_Nobody()
    {
        var connectors = Start();
        Okta(connectors);
        _stub.Answer = async (_, stop) => { await Task.Delay(Timeout.Infinite, stop); return Json("[]"); };
        using var worker = new CloudConnectorSyncWorker(connectors, () => [TenantIds.Default], TimeSpan.FromMilliseconds(1), NullLogger<CloudConnectorSyncWorker>.Instance);

        await worker.StartAsync(CancellationToken.None);
        await Until(() => !_stub.Asked.IsEmpty);
        await worker.StopAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.True(worker.ExecuteTask!.IsCompleted && !worker.ExecuteTask.IsFaulted);
        Assert.Equal("Configured", connectors.GetConnectors().Single(c => c.ConnectorId == CloudConnectorIds.OktaSystemLog).Status);
    }

    [Theory]
    [InlineData("0", true)]
    [InlineData("-3", true)]
    [InlineData("5", false)]
    [InlineData(null, false)]
    public async Task Zero_Switches_The_Automatic_Sync_Off(string? interval, bool off)
    {
        Start(interval: interval);
        var worker = Worker();

        await worker.StartAsync(CancellationToken.None);
        // Off: it ends by itself, however busy the computer is. On: it is still there after a moment.
        await Task.WhenAny(worker.ExecuteTask!, Task.Delay(off ? 30_000 : 50));

        Assert.Equal(off, worker.ExecuteTask!.IsCompleted);
        await worker.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task A_Disabled_Connector_And_One_That_Waits_Are_Skipped()
    {
        var connectors = Start();
        Okta(connectors, enabled: false);
        await Worker().RunOnceAsync(CancellationToken.None);
        Assert.Empty(_stub.Asked);

        Okta(connectors);
        _stub.Answer = (_, _) =>
        {
            var busy = Json("{}", HttpStatusCode.TooManyRequests);
            busy.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(12));
            return Task.FromResult(busy);
        };
        await Worker().RunOnceAsync(CancellationToken.None);
        _clock.Now = _clock.Now.AddMinutes(11);
        await Worker().RunOnceAsync(CancellationToken.None);
        Assert.Single(_stub.Asked);

        _clock.Now = _clock.Now.AddMinutes(1);
        _stub.Answer = (_, _) => Task.FromResult(Json(OktaEvent("1")));
        await Worker().RunOnceAsync(CancellationToken.None);
        Assert.Equal((2, 1), (_stub.Asked.Count, await StoredCount()));
    }

    [Fact]
    public async Task A_Connector_That_Fails_Does_Not_Stop_The_Others()
    {
        var connectors = Start();
        Okta(connectors);
        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn("pasted_token_123", null, null));
        connectors.UpdateConnector(CloudConnectorIds.AwsCloudTrail, new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = "https://relay.example.com/trail" });
        _stub.Answer = (r, _) => r.Url.Host switch
        {
            OktaHost => Task.FromResult(Json(OktaEvent("1"))),
            "relay.example.com" => throw new InvalidOperationException("a bug"),
            _ => Task.FromException<HttpResponseMessage>(new HttpRequestException("down"))
        };

        await Worker().RunOnceAsync(CancellationToken.None);

        Assert.Equal(3, _stub.Asked.Count);
        Assert.Equal(1, await StoredCount());
        Assert.Contains(_log.All, l => l.Contains("aws-cloudtrail", StringComparison.Ordinal) && l.Contains("next round", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_Button_And_The_Worker_Do_Not_Sync_One_Connector_At_The_Same_Time()
    {
        var connectors = Start();
        Okta(connectors);
        int now = 0, most = 0;
        _stub.Answer = async (_, _) =>
        {
            most = Math.Max(most, Interlocked.Increment(ref now));
            await Task.Delay(50);
            Interlocked.Decrement(ref now);
            return Json(OktaEvent("same"));
        };

        await Task.WhenAll(Worker().RunOnceAsync(CancellationToken.None), connectors.SyncConnectorAsync("okta-system-log"), connectors.SyncConnectorAsync("OKTA-SYSTEM-LOG"));

        Assert.Equal((1, 3, 1), (most, _stub.Asked.Count, await StoredCount()));
    }

    [Fact]
    public async Task Each_Tenant_Is_Synced_With_Its_Own_Settings_Into_Its_Own_Store()
    {
        var connectors = Start(tenancy: true);
        foreach (string tenant in new[] { "tenant-a", "tenant-b" })
        {
            using var scope = TenantScope.Use(tenant);
            connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn($"secret-of-{tenant}", $"{tenant}.example.com"));
        }

        using (TenantScope.Use("tenant-c"))
        {
            Okta(connectors, enabled: false);
        }

        connectors = Start(tenancy: true);   // after a restart, before anybody of the tenants signs in
        _stub.Answer = (r, _) => Task.FromResult(r.Url.Host == "login.microsoftonline.com"
            ? Json($$"""{"token_type":"Bearer","expires_in":3599,"access_token":"token-for{{r.Url.Segments[1].TrimEnd('/')}}"}""")
            : Json($$"""{"value":[{"id":"1","activityDisplayName":"{{r.Authorization![7..]}}","activityDateTime":"2026-12-30T08:05:00Z"}]}"""));

        await Worker().RunOnceAsync(CancellationToken.None);

        Assert.Equal(4, _stub.Asked.Count);
        foreach (string tenant in new[] { "tenant-a", "tenant-b" })
        {
            Assert.Contains($"secret-of-{tenant}", Assert.Single(_stub.To("login.microsoftonline.com"), r => r.Url.AbsolutePath.StartsWith($"/{tenant}.", StringComparison.Ordinal)).Body, StringComparison.Ordinal);
            using var scope = TenantScope.Use(tenant);
            var entry = Assert.Single(await _server!.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(100), e => e.ApplicationName == "connector:entra-audit");
            Assert.Contains($"token-for{tenant}.example.com", entry.PayloadSanitized, StringComparison.Ordinal);
        }

        Assert.Equal(0, await StoredCount());   // the platform's own
    }

    private int _issued;

    private void MicrosoftAnswers(Func<Request, HttpResponseMessage>? graph = null)
        => _stub.Answer = (r, _) => Task.FromResult(r.Url.Host == "login.microsoftonline.com"
            ? Json($$"""{"token_type":"Bearer","expires_in":3599,"access_token":"issued-{{Interlocked.Increment(ref _issued)}}"}""")
            : graph?.Invoke(r) ?? Json(Empty));

    [Fact]
    public async Task The_Token_Is_Fetched_Once_And_Again_Shortly_Before_It_Ends()
    {
        var connectors = Start();
        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn());
        MicrosoftAnswers();

        await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);
        _clock.Now = _clock.Now.AddMinutes(54);
        await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);

        var asked = Assert.Single(_stub.To("login.microsoftonline.com"));
        Assert.Equal(("POST", $"https://login.microsoftonline.com/{Directory1}/oauth2/v2.0/token", null), (asked.Method, asked.Url.AbsoluteUri, asked.Authorization));
        Assert.Equal($"client_id={App}&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default&client_secret={Uri.EscapeDataString(Secret)}&grant_type=client_credentials", asked.Body);
        Assert.All(_stub.To("graph.microsoft.com"), r => Assert.Equal("Bearer issued-1", r.Authorization));

        _clock.Now = _clock.Now.AddMinutes(2);
        await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);
        Assert.Equal("Bearer issued-2", _stub.Asked.Last().Authorization);

        string file = File.ReadAllText(Path.Combine(_dir, "cloud_connectors_config.json"));
        Assert.DoesNotContain("issued-", file, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cr", file, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Refused_Token_Is_Renewed_Once()
    {
        var connectors = Start();
        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn());
        MicrosoftAnswers(r => r.Authorization == "Bearer issued-1" ? Json("{}", HttpStatusCode.Unauthorized) : Json(Empty));
        Assert.True((await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit)).Success);
        Assert.Equal(["Bearer issued-1", "Bearer issued-2"], _stub.To("graph.microsoft.com").Select(r => r.Authorization));

        _stub.Asked.Clear();
        MicrosoftAnswers(_ => Json("{}", HttpStatusCode.Unauthorized));
        var refused = await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);
        Assert.Equal((false, 401, true), (refused.Success, refused.StatusCode, refused.SourceFailed));
        Assert.Equal(3, _stub.Asked.Count);   // the kept token, one sign-in, the new token

        MicrosoftAnswers(_ => Json("{}", HttpStatusCode.Forbidden));
        Assert.Contains("admin consent", (await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit)).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(7000215, "wrong")]
    [InlineData(7000222, "expired")]
    [InlineData(700016, "application")]
    [InlineData(90002, "directory")]
    [InlineData(1, "AADSTS1)")]
    public async Task A_Refused_Secret_Is_Explained_And_Shown_Nowhere(int code, string expected)
    {
        var connectors = Start();
        string answers = JsonSerializer.Serialize(connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn()));
        _stub.Answer = (_, _) => Task.FromResult(Json($$"""{"error":"invalid_client","error_description":"AADSTS: {{Secret}}","error_codes":[{{code}}]}""", HttpStatusCode.Unauthorized));

        await Worker().RunOnceAsync(CancellationToken.None);
        var result = await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);

        Assert.Equal((false, 503), (result.Success, result.StatusCode));   // not 401: that would sign the operator out
        Assert.Contains(expected, result.Message, StringComparison.Ordinal);
        Assert.Empty(_stub.To("graph.microsoft.com"));
        answers += JsonSerializer.Serialize(result) + JsonSerializer.Serialize(connectors.GetConnectors());
        Assert.Contains("\"AccessTokenMasked\":\"****\"", answers, StringComparison.Ordinal);
        foreach (string text in _log.All.Append(answers).Append(File.ReadAllText(Path.Combine(_dir, "cloud_connectors_config.json"))))
        {
            Assert.DoesNotContain("s3cr", text, StringComparison.Ordinal);
            Assert.DoesNotContain("3456\"", text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("<html>")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"access_token":5}""")]
    public async Task An_Answer_Without_A_Token_Fails_The_Sync(string body)
    {
        var connectors = Start();
        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn());
        _stub.Answer = (_, _) => Task.FromResult(Json(body));

        Assert.Equal(503, (await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit)).StatusCode);
        Assert.Single(_stub.Asked);
    }

    [Theory]
    [InlineData(Directory1, App, Audits, true)]
    [InlineData("contoso.onmicrosoft.com", App, Audits, true)]
    [InlineData("common", App, Audits, false)]
    [InlineData("../evil", App, Audits, false)]
    [InlineData("a.com/../b.com", App, Audits, false)]
    [InlineData("evil.com?x=", App, Audits, false)]
    [InlineData("evil.com#", App, Audits, false)]
    [InlineData("a.com\\b.com", App, Audits, false)]
    [InlineData("%2e%2e.com", App, Audits, false)]
    [InlineData("user@evil.com", App, Audits, false)]
    [InlineData("evil.com:443", App, Audits, false)]
    [InlineData("a.com\nb.com", App, Audits, false)]
    [InlineData("..", App, Audits, false)]
    [InlineData(Directory1, "not-an-id", Audits, false)]
    [InlineData(Directory1, null, Audits, false)]
    [InlineData(null, App, Audits, false)]
    [InlineData(Directory1, App, "https://collector.example.net/auditLogs", false)]
    [InlineData(Directory1, App, "https://graph.microsoft.com.example.net/auditLogs", false)]
    [InlineData(Directory1, App, "https://graph.microsoft.com:8443/auditLogs", false)]
    public void The_Sign_In_Cannot_Be_Steered_Elsewhere(string? directory, string? app, string endpoint, bool accepted)
    {
        var connectors = Start();
        var refused = Record.Exception(() => connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn(Secret, directory, app, endpoint)));

        Assert.Equal(accepted, refused == null);
        Assert.True(accepted || refused is ArgumentException);
        Assert.DoesNotContain("s3cr", refused?.Message ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Secret_Is_Never_Sent_As_A_Token_Nor_A_Token_As_A_Secret()
    {
        var connectors = Start();
        MicrosoftAnswers();
        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn("pasted_token_123", null, null));
        await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);
        Assert.Equal("Bearer pasted_token_123", Assert.Single(_stub.Asked).Authorization);   // as before

        Assert.Throws<ArgumentException>(() => connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn(secret: null)));
        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn());
        Assert.Throws<ArgumentException>(() => connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn(null, null, null)));
        Assert.Throws<ArgumentException>(() => connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn(null, "other.example.com")));
        Assert.True(connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn(secret: null)).HasAccessToken);   // nothing changed: the saved one counts

        // A new secret does not go on with the token of the old one.
        await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);
        connectors.UpdateConnector(CloudConnectorIds.EntraAudit, SignIn("another-secret"));
        await connectors.SyncConnectorAsync(CloudConnectorIds.EntraAudit);
        Assert.Equal(2, _stub.To("login.microsoftonline.com").Count());
    }
}
