// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>The whole way through the real server: an agent reports, an administrator starts, the agent is asked and gets the files.</summary>
public sealed class AgentUpdateEndpointTests : IAsyncLifetime
{
    private const string Password = "AgentUpdateAdmin!2027";
    private readonly string _dir = Directory.CreateTempSubdirectory("alak-agent-update-").FullName;
    private WebApplication? _app;
    private HttpClient _client = null!;
    private EnrollAgentResponse _agent = null!;

    public async Task InitializeAsync()
    {
        string release = Directory.CreateDirectory(Path.Combine(_dir, "release")).FullName;
        string hash = new('a', 64);
        await File.WriteAllTextAsync(Path.Combine(release, "agent-manifest.json"),
            $$"""{"version":"9999.0.1","artifacts":{"linux-x64":{"url":"https://x/alak-agent-linux","sha256":"{{hash}}","size":1} } }""");
        await File.WriteAllTextAsync(Path.Combine(release, "agent-manifest.json.sig"), "sig");
        await File.WriteAllTextAsync(Path.Combine(release, "alak-agent-linux"), "program");

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:AgentUpdateDirectory"] = release,
            ["Siem:RulesDirectory"] = "nonexistent_rules_agent_update",
            ["Auth:SigningKey"] = "agent-update-signing-key-32-bytes-minimum!!!!!",
            ["Auth:AdminPassword"] = Password
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(UsersController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        _agent = _app.Services.GetRequiredService<IAgentFleetService>().EnrollAgent(new EnrollAgentRequest { Hostname = "pc1", OsPlatform = "linux" });
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private async Task<HttpResponseMessage> AsAgent(HttpMethod method, string path, object? body = null, string? token = null)
    {
        using var request = new HttpRequestMessage(method, $"/api/agents/{_agent.Agent.AgentId}/{path}") { Content = body == null ? null : JsonContent.Create(body) };
        request.Headers.Add("X-Agent-Token", token ?? _agent.EnrollmentToken);
        return await _client.SendAsync(request);
    }

    private async Task<JsonElement> Heartbeat() =>
        (await (await AsAgent(HttpMethod.Post, "heartbeat", new { agentVersion = "3.0.0", updateRuntime = "linux-x64" })).EnsureSuccessStatusCode().Content.ReadFromJsonAsync<JsonElement>()).GetProperty("update");

    [Fact]
    public async Task Started_In_The_Console_Offered_To_The_Agent_And_Downloaded_With_Its_Token()
    {
        Assert.Equal(JsonValueKind.Null, (await Heartbeat()).ValueKind);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.GetAsync("/api/agents/update")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.PostAsync("/api/agents/update/start", null)).StatusCode);

        var login = await _client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = Password });
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await login.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<LoginResponse>())!.Token);
        var started = await (await _client.PostAsync("/api/agents/update/start", null)).EnsureSuccessStatusCode().Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("9999.0.1", started.GetProperty("version").GetString());
        Assert.Equal("outdated", started.GetProperty("agents")[0].GetProperty("state").GetString());
        Assert.Equal(HttpStatusCode.Conflict, (await _client.PostAsync("/api/agents/update/start", null)).StatusCode);

        Assert.Equal("9999.0.1", (await Heartbeat()).GetProperty("version").GetString());
        Assert.Equal("program", await (await AsAgent(HttpMethod.Get, "update/linux-x64")).EnsureSuccessStatusCode().Content.ReadAsStringAsync());
        Assert.Equal("sig", await (await AsAgent(HttpMethod.Get, "update/agent-manifest.json.sig")).EnsureSuccessStatusCode().Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.NotFound, (await AsAgent(HttpMethod.Get, "update/win-x64")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await AsAgent(HttpMethod.Get, "update/linux-x64", token: "wrong")).StatusCode);

        var stopped = await (await _client.PostAsync("/api/agents/update/stop", null)).EnsureSuccessStatusCode().Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains("admin", stopped.GetProperty("rollout").GetProperty("stoppedReason").GetString(), StringComparison.Ordinal);
        Assert.Equal(JsonValueKind.Null, (await Heartbeat()).ValueKind);
    }
}
