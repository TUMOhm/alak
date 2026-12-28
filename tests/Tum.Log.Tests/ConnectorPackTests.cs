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
        public Uri? Requested { get; private set; }
        public string? SentToken { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requested = request.RequestUri;
            SentToken = request.Headers.Authorization?.Parameter;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Body, Encoding.UTF8, "application/json") });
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
        Assert.Equal(5, without.GetConnectors().Count);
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
