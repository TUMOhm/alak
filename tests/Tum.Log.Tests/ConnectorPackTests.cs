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
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>What a connector pack may describe, and what the host refuses to let it do.</summary>
public sealed class ConnectorPackTests : IDisposable
{
    private const string Token = "tok_secret_123456789";
    private readonly string _dir = Directory.CreateTempSubdirectory("connector_packs").FullName;
    private readonly RecordingHandler _handler = new();

    public void Dispose()
    {
        _handler.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public string Body { get; set; } = "[]";
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public Exception? Failure { get; set; }
        public Uri? Requested { get; private set; }
        public string? SentToken { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requested = request.RequestUri;
            SentToken = request.Headers.Authorization?.Parameter;
            return Failure != null
                ? Task.FromException<HttpResponseMessage>(Failure)
                : Task.FromResult(new HttpResponseMessage(Status) { Content = new StringContent(Body, Encoding.UTF8, "application/json") });
        }
    }

    private sealed class FeedPack : IConnectorPack
    {
        public string ConnectorId { get; init; } = "acme-feed";
        public string DisplayName => "Acme feed";
        public string Category => "Threat Intel";
        public string Description => "Test pack";
        public string DefaultEndpointUrl { get; init; } = string.Empty;
        public string DefaultTargetScope => string.Empty;
        public string ItemsProperty => "events";
        public string RequestBase { get; init; } = string.Empty;
        public ConnectorConfigSchema ConfigSchema { get; init; } = new()
        {
            Required = ["endpointUrl", "accessToken"],
            Properties = ConnectorConfigSchema.Standard().Properties.Where(p => p.Key != "targetScope").ToDictionary(p => p.Key, p => p.Value)
        };

        public string BuildRequestUrl(string endpointUrl, string targetScope)
            => (RequestBase.Length > 0 ? RequestBase : endpointUrl) + "/v1/events";

        public string? Summarize(JsonElement item)
        {
            string name = item.GetProperty("name").GetString()!;
            return name == "bad" ? throw new JsonException("pack") : $"acme {name}";
        }
    }

    private CloudConnectorsService Service(params IConnectorPack[]? packs) => new(
        new HttpClient(_handler, disposeHandler: false),
        new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir }),
        Options.Create(new SiemServerOptions { StorageDirectory = _dir }),
        NullLogger<CloudConnectorsService>.Instance,
        new TumPiiSanitizer(),
        packs: packs);

    private static UpdateCloudConnectorRequest Settings(string? token = Token, string? scope = null, bool enabled = true)
        => new() { Enabled = enabled, EndpointUrl = "https://feed.example.com", AccessToken = token, TargetScope = scope };

    [Fact]
    public async Task A_Registered_Pack_Is_Listed_Configured_And_Synced()
    {
        var service = Service(new FeedPack());
        _handler.Body = """{"events":[{"name":"login by 1-1017-00207-03-0"},{"name":"b"}]}""";

        var listed = Assert.Single(service.GetConnectors());
        Assert.Equal(["endpointUrl", "accessToken"], listed.ConfigSchema.Properties.Keys);
        service.UpdateConnector("acme-feed", Settings());
        var result = await service.SyncConnectorAsync("acme-feed");

        Assert.Equal((true, 2), (result.Success, result.EventsIngested));
        Assert.Equal("https://feed.example.com/v1/events", _handler.Requested!.AbsoluteUri);
        Assert.Equal(Token, _handler.SentToken);
        Assert.Equal(["acme login by 1-XXXX-XXXXX-XX-0", "acme b"], result.SampleItems);
    }

    [Theory]
    [InlineData("https://evil.example.net")]
    [InlineData("https://feed.example.com:8443")]
    [InlineData("http://feed.example.com")]
    [InlineData("https://feed.example.com@evil.example.net")]
    [InlineData("http://169.254.169.254")]
    public async Task A_Pack_Cannot_Send_The_Token_To_Another_Origin(string requestBase)
    {
        var service = Service(new FeedPack { RequestBase = requestBase });
        service.UpdateConnector("acme-feed", Settings());

        await Assert.ThrowsAsync<OidcFederationValidationException>(() => service.TestConnectorAsync("acme-feed"));
        Assert.Null(_handler.Requested);
    }

    [Theory]
    [InlineData("""{"events":["not an object"]}""")]
    [InlineData("""{"events":[{"title":"no name"}]}""")]
    [InlineData("""{"error":"no items at all"}""")]
    [InlineData("""{"events":[{"name":"ok"},{"name":"bad"}]}""")]
    public async Task A_Pack_That_Misreads_The_Response_Fails_Closed(string body)
    {
        var service = Service(new FeedPack());
        _handler.Body = body;
        service.UpdateConnector("acme-feed", Settings());

        var result = await service.SyncConnectorAsync("acme-feed");

        Assert.Equal((false, 503, 0), (result.Success, result.StatusCode, result.EventsIngested));
        Assert.Contains("acme-feed", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Settings_Are_Checked_Against_The_Schema()
    {
        var service = Service(new FeedPack());

        Assert.Contains("required", Assert.Throws<ArgumentException>(() => service.UpdateConnector("acme-feed", Settings(token: null))).Message, StringComparison.Ordinal);
        Assert.Contains("targetScope", Assert.Throws<ArgumentException>(() => service.UpdateConnector("acme-feed", Settings(scope: "x"))).Message, StringComparison.Ordinal);
        Assert.Contains("required", Assert.Throws<ArgumentException>(() => service.UpdateConnector("acme-feed", Settings() with { ClearAccessToken = true })).Message, StringComparison.Ordinal);
        string tooLong = new('k', 8193);
        Assert.DoesNotContain(tooLong, Assert.Throws<ArgumentException>(() => service.UpdateConnector("acme-feed", Settings(token: tooLong))).Message, StringComparison.Ordinal);

        service.UpdateConnector("acme-feed", Settings(token: null, enabled: false));   // a disabled connector may be incomplete
        service.UpdateConnector("acme-feed", Settings());
        Assert.True(service.UpdateConnector("acme-feed", Settings(token: null)).HasAccessToken);   // the saved token counts
    }

    [Theory]
    [InlineData("")]
    [InlineData("https://feed.example.com/TenantA")]
    public async Task A_Saved_Token_Does_Not_Follow_A_New_Endpoint(string savedEndpoint)
    {
        var service = Service(new FeedPack());
        service.UpdateConnector("acme-feed", Settings(enabled: false) with { EndpointUrl = savedEndpoint });

        var refused = Assert.Throws<ArgumentException>(() => service.UpdateConnector("acme-feed", Settings(token: null) with { EndpointUrl = "https://feed.example.com/tenanta" }));

        Assert.Contains("AccessToken", refused.Message, StringComparison.Ordinal);
        Assert.Equal(savedEndpoint, Assert.Single(service.GetConnectors()).EndpointUrl);
        service.UpdateConnector("acme-feed", Settings(token: "tok_of_the_new_operator") with { EndpointUrl = "https://feed.example.com/tenanta" });
        await service.TestConnectorAsync("acme-feed");
        Assert.Equal("tok_of_the_new_operator", _handler.SentToken);
    }

    [Theory]
    [InlineData("https://bucket.example.com/feed?X-Amz-Signature=abc")]
    [InlineData("https://bucket.example.com/feed?page=1&%73ig=abc")]
    public void An_Endpoint_May_Not_Carry_A_Credential(string endpoint)
    {
        string message = Assert.Throws<OidcFederationValidationException>(() => Service(new FeedPack()).UpdateConnector("acme-feed", Settings() with { EndpointUrl = endpoint })).Message;
        Assert.DoesNotContain("abc", message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Endpoint_Saved_With_A_Credential_Is_Neither_Shown_Nor_Used()
    {
        Service(new FeedPack()).UpdateConnector("acme-feed", Settings() with { EndpointUrl = "https://feed.example.com/a?page=1" });
        string path = Path.Combine(_dir, "cloud_connectors_config.json");
        File.WriteAllText(path, File.ReadAllText(path).Replace("page=1", "sig=abc", StringComparison.Ordinal));
        var service = Service(new FeedPack());

        var shown = Assert.Single(service.GetConnectors());
        Assert.Equal(("https://feed.example.com/a?sig=REDACTED", "Unavailable"), (shown.EndpointUrl, shown.Status));
        Assert.Contains("'sig'", shown.LastStatusMessage, StringComparison.Ordinal);
        Assert.Throws<OidcFederationValidationException>(() => service.UpdateConnector("acme-feed", Settings() with { EndpointUrl = shown.EndpointUrl }));   // the form, saved unchanged
        await Assert.ThrowsAsync<OidcFederationValidationException>(() => service.TestConnectorAsync("acme-feed"));
        Assert.Null(_handler.Requested);
        Assert.Equal("Configured", service.UpdateConnector("acme-feed", Settings() with { EndpointUrl = "https://feed.example.com/a" }).Status);
    }

    [Fact]
    public async Task A_Long_Item_Is_Masked_Whole_Or_Left_Out()
    {
        var service = Service(null);
        service.UpdateConnector("ms-graph-security", new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = "https://graph.microsoft.com/v1.0/security/alerts_v2" });
        string head = "eyJ" + new string('a', 30), claims = "eyJ" + new string('b', 6000), signature = new('c', 40);
        _handler.Body = JsonSerializer.Serialize(new { value = new object[] { new { auth = $"Bearer {head}.{claims}.{signature}" }, new { text = new string('x', 300_000) } } });

        var result = await service.TestConnectorAsync("ms-graph-security");

        Assert.True(result.Success);
        Assert.DoesNotContain("bbbb", result.SampleItems[0], StringComparison.Ordinal);
        Assert.Contains("left out", result.SampleItems[1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Network_Error_Does_Not_Tell_What_The_Name_Resolves_To()
    {
        var service = Service(new FeedPack());
        service.UpdateConnector("acme-feed", Settings());
        _handler.Failure = new HttpRequestException("'relay.corp' resolves to a private-network address");

        var result = await service.TestConnectorAsync("acme-feed");

        Assert.Equal((false, 503), (result.Success, result.StatusCode));
        Assert.DoesNotContain("private", result.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("private", Assert.Single(service.GetConnectors()).LastStatusMessage!, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("short_token_15c", "****")]
    [InlineData("tok_secret_123456789", "****6789")]
    public void A_Token_Is_Shown_By_Its_Last_Four_Characters_At_Most(string token, string shown)
        => Assert.Equal(shown, Service(new FeedPack()).UpdateConnector("acme-feed", Settings(token)).AccessTokenMasked);

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, 502)]
    [InlineData(HttpStatusCode.Forbidden, 502)]
    [InlineData(HttpStatusCode.Found, 502)]
    [InlineData(HttpStatusCode.BadRequest, 502)]
    [InlineData(HttpStatusCode.ServiceUnavailable, 502)]
    [InlineData(HttpStatusCode.OK, 200)]
    public async Task The_Sources_Status_Is_Not_Returned_As_Ours(HttpStatusCode upstream, int expected)
    {
        var service = Service(new FeedPack());
        service.UpdateConnector("acme-feed", Settings());
        _handler.Status = upstream;
        _handler.Body = """{"events":[]}""";
        var controller = new CloudConnectorsController(service);

        foreach (var answer in new[] { await controller.TestConnector("acme-feed"), await controller.SyncConnector("acme-feed") })
        {
            var result = Assert.IsType<Microsoft.AspNetCore.Mvc.ObjectResult>(answer, exactMatch: false);
            Assert.Equal(expected, result.StatusCode);
            Assert.Equal((int)upstream, Assert.IsType<CloudConnectorSyncResult>(result.Value).StatusCode);
        }
    }

    [Fact]
    public async Task A_Service_Without_An_Allowlist_Does_Not_Get_The_Platforms()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/";
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:CloudConnectorAllowedHosts:0"] = "127.0.0.1"
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddSiemInfrastructure(configuration);
        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpClientFactory>();

        var picked = new PickedClient();
        var tenant = new CloudConnectorsService(picked, new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir }),
            Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<CloudConnectorsService>.Instance, packs: [new FeedPack()]);
        tenant.UpdateConnector("acme-feed", Settings());
        await tenant.TestConnectorAsync("acme-feed");
        Assert.Equal(CloudConnectorsService.RestrictedHttpClientName, picked.Name);

        using var restricted = factory.CreateClient(CloudConnectorsService.RestrictedHttpClientName);
        await Assert.ThrowsAsync<HttpRequestException>(() => restricted.GetAsync(url));
        Assert.False(listener.Pending());

        // The platform's client reaches the allowlisted host, and stops reading at the limit.
        var serve = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync();
            using var stream = socket.GetStream();
            _ = await stream.ReadAsync(new byte[1024]);
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {CloudConnectorsService.MaxResponseBytes + 1}\r\n\r\n["));
            _ = await stream.ReadAsync(new byte[1]);   // until the client hangs up
        });
        using var platform = factory.CreateClient(CloudConnectorsService.HttpClientName);
        var tooLarge = await Assert.ThrowsAsync<HttpRequestException>(() => platform.GetAsync(url));
        Assert.Equal(HttpRequestError.ConfigurationLimitExceeded, tooLarge.HttpRequestError);
        try { await serve; } catch (IOException) { }
        Assert.True(platform.Timeout <= TimeSpan.FromSeconds(30));
    }

    private sealed class PickedClient : IHttpClientFactory
    {
        public string? Name { get; private set; }

        public HttpClient CreateClient(string name)
        {
            Name = name;
            return new HttpClient(new RecordingHandler { Body = """{"events":[]}""" });
        }
    }

    [Theory]
    [InlineData("64:ff9b::a9fe:a9fe", true, true)]      // NAT64 of 169.254.169.254
    [InlineData("2002:a9fe:a9fe::1", true, true)]       // 6to4 of the same
    [InlineData("::a9fe:a9fe", true, true)]             // IPv4-compatible
    [InlineData("64:ff9b::a00:1", false, true)]         // NAT64 of 10.0.0.1
    [InlineData("64:ff9b:1::a00:1", false, true)]
    [InlineData("2001:0:4136:e378:8000:63bf:3fff:fdd2", false, true)]   // Teredo
    [InlineData("fec0::1", false, true)]
    [InlineData("ff02::1", false, true)]
    [InlineData("224.0.0.1", false, true)]
    [InlineData("255.255.255.255", false, true)]
    [InlineData("::1", false, true)]
    [InlineData("64:ff9b::808:808", false, false)]      // NAT64 of a public address: an IPv6-only network needs it
    [InlineData("2606:4700::1111", false, false)]
    [InlineData("2001:4860:4860::8888", false, false)]
    [InlineData("8.8.8.8", false, false)]
    public void Addresses_That_Lead_Inside_Are_Recognized_In_Every_Form(string address, bool metadata, bool inside)
    {
        var ip = IPAddress.Parse(address);
        Assert.Equal((metadata, inside), (Tum.Siem.Infrastructure.OutboundHttpSecurity.IsBlockedMetadataOrLinkLocalAddress(ip), Tum.Siem.Infrastructure.OutboundHttpSecurity.IsPrivateOrLoopbackAddress(ip)));
    }

    [Fact]
    public async Task A_Pack_Does_Not_Run_Before_Its_Required_Settings_Are_Saved()
    {
        var service = Service(new FeedPack { DefaultEndpointUrl = "https://feed.example.com" });

        var result = await service.TestConnectorAsync("acme-feed");

        Assert.Equal((false, 400), (result.Success, result.StatusCode));
        Assert.Contains("required", result.Message, StringComparison.Ordinal);
        Assert.Null(_handler.Requested);
    }

    [Fact]
    public async Task A_Pack_That_Stops_Taking_A_Token_Is_Not_Sent_The_Saved_One()
    {
        Service(new FeedPack()).UpdateConnector("acme-feed", Settings());
        var standard = ConnectorConfigSchema.Standard().Properties;
        var upgraded = Service(new FeedPack
        {
            ConfigSchema = new ConnectorConfigSchema { Required = ["endpointUrl"], Properties = new Dictionary<string, ConnectorFieldSchema> { ["endpointUrl"] = standard["endpointUrl"] } }
        });
        _handler.Body = """{"events":[]}""";

        Assert.True((await upgraded.TestConnectorAsync("acme-feed")).Success);
        Assert.Null(_handler.SentToken);

        // The form has no token field any more, so saving drops the old token instead of refusing a new endpoint because of it.
        Assert.False(upgraded.UpdateConnector("acme-feed", Settings(token: null) with { EndpointUrl = "https://new.example.com" }).HasAccessToken);
    }

    [Fact]
    public async Task A_Docker_Error_Object_Is_Not_Reported_As_A_Container()
    {
        var service = Service(null);
        _handler.Body = """{"message":"page not found"}""";
        service.UpdateConnector("docker", new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = "https://docker.example.com" });

        Assert.Equal(["""{"message":"page not found"}"""], (await service.TestConnectorAsync("docker")).SampleItems);
    }

    [Theory]
    [InlineData("tum-sec", true)]
    [InlineData("", false)]
    [InlineData("tum-sec/.github", true)]
    [InlineData("/owner/repo/", true)]
    [InlineData("a/b/c", false)]
    [InlineData("../user", false)]
    [InlineData("org?x=1", false)]
    public void A_GitHub_Scope_Is_An_Org_Or_A_Repository(string scope, bool valid)
    {
        var service = Service(null);
        void Save() => service.UpdateConnector("github-audit", new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = "https://api.github.com", TargetScope = scope });

        if (valid)
        {
            Save();
        }
        else
        {
            Assert.Throws<ArgumentException>(Save);
        }
    }

    [Theory]
    [InlineData("https://api.github.com", "api", "/orgs/api/audit-log?per_page=25")]
    [InlineData("https://api.github.com", "api/github", "/repos/api/github/events")]
    [InlineData("https://api.github.com/v3", "v3", "/v3/orgs/v3/audit-log?per_page=25")]
    [InlineData("https://api.github.com/orgs/tum-sec/audit-log", "tum-sec", "/orgs/tum-sec/audit-log")]
    [InlineData("https://api.github.com/enterprises/tum/audit-log", "tum", "/enterprises/tum/audit-log")]
    [InlineData("https://api.github.com/repos/tum/socs/events", "tum/socs", "/repos/tum/socs/events")]
    public async Task A_GitHub_Scope_Is_Added_Unless_The_Endpoint_Path_Has_It(string endpoint, string scope, string expected)
    {
        var service = Service(null);
        service.UpdateConnector("github-audit", new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = endpoint, TargetScope = scope });
        await service.TestConnectorAsync("github-audit");

        Assert.Equal(expected, _handler.Requested!.PathAndQuery);
    }

    [Fact]
    public async Task GitHub_Without_A_Scope_Needs_The_Full_Address()
    {
        var service = Service(null);
        UpdateCloudConnectorRequest Without(string endpoint, bool enabled = true) => new() { Enabled = enabled, EndpointUrl = endpoint };

        Assert.Throws<ArgumentException>(() => service.UpdateConnector("github-audit", Without("https://api.github.com")));
        service.UpdateConnector("github-audit", Without("https://api.github.com", enabled: false));
        Assert.Equal(400, (await service.TestConnectorAsync("github-audit")).StatusCode);
        Assert.Null(_handler.Requested);

        service.UpdateConnector("github-audit", Without("https://api.github.com/enterprises/tum/audit-log"));
        Assert.True((await service.TestConnectorAsync("github-audit")).Success);
        Assert.Equal("/enterprises/tum/audit-log", _handler.Requested!.AbsolutePath);
    }

    private WebApplication Host(params IConnectorPack[] packs)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Auth:SigningKey"] = "connector-pack-test-signing-key-32-bytes!!!!",
            ["Auth:AdminPassword"] = "ConnectorAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(CloudConnectorsController).Assembly);
        foreach (var pack in packs)
        {
            builder.Services.AddSingleton(pack);
        }

        return builder.Build();
    }

    [Fact]
    public async Task The_Api_Lists_A_Registered_Pack_And_Enforces_Its_Schema()
    {
        await using var app = Host(new FeedPack());
        app.UseSiemPipeline();
        await app.StartAsync();
        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
        var login = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "ConnectorAdmin!2026" })).Content.ReadFromJsonAsync<LoginResponse>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

        string listed = await client.GetStringAsync("/api/integrations/connectors");
        var refused = await client.PutAsJsonAsync("/api/integrations/connectors/acme-feed", Settings(token: null));
        var saved = await client.PutAsJsonAsync("/api/integrations/connectors/acme-feed", Settings());
        string savedBody = await saved.Content.ReadAsStringAsync();
        await app.StopAsync();

        Assert.Contains("\"acme-feed\"", listed, StringComparison.Ordinal);
        Assert.Contains("\"writeOnly\":true", listed, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        Assert.DoesNotContain(Token, savedBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Two_Packs_With_One_Id_Stop_The_Server_From_Starting()
    {
        await using var app = Host(new FeedPack(), new FeedPack());
        Assert.Contains("acme-feed", Assert.Throws<InvalidOperationException>(() => app.UseSiemPipeline()).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Settings_Of_A_Pack_That_Is_Not_Installed_Are_Kept_But_Not_Listed()
    {
        Service(new FeedPack()).UpdateConnector("acme-feed", Settings());

        var without = Service(null);
        Assert.Equal(BuiltInConnectorPack.All.Count, without.GetConnectors().Count);
        Assert.Throws<ArgumentException>(() => without.UpdateConnector("acme-feed", Settings()));

        Assert.True(Assert.Single(Service(new FeedPack()).GetConnectors()).HasAccessToken);
    }

    [Fact]
    public void Invalid_Packs_Stop_Startup()
    {
        Assert.Throws<InvalidOperationException>(() => Service(new FeedPack(), new FeedPack()));
        Assert.Throws<InvalidOperationException>(() => Service(new FeedPack { ConnectorId = "Acme Feed" }));
        Assert.Throws<InvalidOperationException>(() => Service(new FeedPack { ConfigSchema = new ConnectorConfigSchema { Required = ["region"] } }));

        // A secret the host would store and return in plain text, and a token it would show while typing.
        Assert.Throws<InvalidOperationException>(() => Service(new FeedPack { ConfigSchema = OneField("targetScope", writeOnly: true) }));
        Assert.Throws<InvalidOperationException>(() => Service(new FeedPack { ConfigSchema = OneField("accessToken", writeOnly: false) }));
        static ConnectorConfigSchema OneField(string name, bool writeOnly) => new()
        {
            Properties = new Dictionary<string, ConnectorFieldSchema> { [name] = new() { WriteOnly = writeOnly } }
        };
    }
}
