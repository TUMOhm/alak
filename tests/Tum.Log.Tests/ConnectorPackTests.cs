// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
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
        public string DefaultEndpointUrl => string.Empty;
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

        public string? Summarize(JsonElement item) => $"acme {item.GetProperty("name").GetString()}";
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
        string tooLong = new('k', 8193);
        Assert.DoesNotContain(tooLong, Assert.Throws<ArgumentException>(() => service.UpdateConnector("acme-feed", Settings(token: tooLong))).Message, StringComparison.Ordinal);

        service.UpdateConnector("acme-feed", Settings(token: null, enabled: false));   // a disabled connector may be incomplete
        service.UpdateConnector("acme-feed", Settings());
        Assert.True(service.UpdateConnector("acme-feed", Settings(token: null)).HasAccessToken);   // the saved token counts
    }

    [Theory]
    [InlineData("tum-sec", true)]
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
    }
}
