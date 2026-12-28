// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Infrastructure;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Middleware;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>HTTP ingest latency, slow-request and client-timeout counters (<c>GET /api/diagnostics/ingest</c>).</summary>
public sealed class IngestLatencyMetricsTests
{
    [Fact]
    public void Percentiles_Are_Measured_Values_And_Counters_Outlive_The_Window()
    {
        var metrics = new IngestLatencyMetrics();
        metrics.Record("/v1/logs", TimeSpan.FromSeconds(6), 200, clientAborted: true);
        metrics.Record("/v1/logs", TimeSpan.FromSeconds(1), 503, clientAborted: false);
        for (int i = 0; i < IngestLatencyMetrics.WindowSize; i++)
        {
            metrics.Record("/v1/logs", TimeSpan.FromMilliseconds(i % 100 + 1), 200, clientAborted: false);
        }

        var one = Assert.Single(metrics.Snapshot().Endpoints);
        Assert.Equal(IngestLatencyMetrics.WindowSize + 2, one.Requests);
        Assert.Equal(IngestLatencyMetrics.WindowSize, one.WindowRequests);
        Assert.Equal((1L, 1L, 2L, 1L, 6000d), (one.ClientTimeouts, one.ServerErrors, one.SlowerThan1s, one.SlowerThan5s, one.MaxMs));
        Assert.InRange(one.P50Ms, 49, 51);
        Assert.InRange(one.P95Ms, 94, 96);
        Assert.InRange(one.P99Ms, 98, 100);
    }

    [Theory]
    [InlineData("POST", "/api/logs/ingest", true, "/api/logs/ingest")]
    [InlineData("POST", "/API/Logs/Ingest/Batch/", true, "/api/logs/ingest/batch")]
    [InlineData("POST", "/v1/logs", true, "/v1/logs")]
    [InlineData("POST", "/api/agents/pc-01/events", true, "/api/agents/{agentId}/events")]
    [InlineData("POST", "/v1/logs", false, null)]              // refused callers must not skew the numbers
    [InlineData("GET", "/api/logs/query", true, null)]
    [InlineData("POST", "/api/agents/pc-01/heartbeat", true, null)]
    public async Task Only_Authenticated_Ingest_Requests_Are_Counted(string method, string path, bool authenticated, string? expected)
    {
        var metrics = new IngestLatencyMetrics();
        await new IngestLatencyMiddleware(_ => Task.CompletedTask, metrics).InvokeAsync(Request(method, path, authenticated));

        Assert.Equal(expected, metrics.Snapshot().Endpoints.SingleOrDefault()?.Endpoint);
    }

    [Fact]
    public async Task A_Client_That_Gives_Up_Counts_As_A_Timeout_Even_When_The_Handler_Throws()
    {
        var metrics = new IngestLatencyMetrics();
        using var aborted = new CancellationTokenSource();
        var context = Request("POST", "/api/logs/ingest", authenticated: true);
        context.RequestAborted = aborted.Token;
        var middleware = new IngestLatencyMiddleware(_ =>
        {
            aborted.Cancel();
            throw new OperationCanceledException(aborted.Token);
        }, metrics);

        await Assert.ThrowsAsync<OperationCanceledException>(() => middleware.InvokeAsync(context));

        var one = Assert.Single(metrics.Snapshot().Endpoints);
        Assert.Equal((1L, 1L, 0L), (one.Requests, one.ClientTimeouts, one.ServerErrors));
    }

    [Fact]
    public async Task Endpoint_Reports_Real_Ingest_To_Administrators_Only()
    {
        string storageDir = Path.Combine(Path.GetTempPath(), "tum-ingest-latency-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(storageDir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = storageDir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_ingest_latency_test",
            ["Siem:NtpCheckEnabled"] = "false",
            ["Auth:SigningKey"] = "ingest-latency-integration-signing-key-32-bytes!!",
            ["Auth:AdminPassword"] = "LatencyAdmin!2026",
            ["Auth:AnalystPassword"] = "LatencyAnalyst!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(DiagnosticsController).Assembly);

        await using var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();
        try
        {
            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            using (var anonymous = await client.GetAsync("/api/diagnostics/ingest"))
            {
                Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
            }

            await SignInAsync(client, "analyst", "LatencyAnalyst!2026");
            using (var analyst = await client.GetAsync("/api/diagnostics/ingest"))
            {
                Assert.Equal(HttpStatusCode.Forbidden, analyst.StatusCode);
            }

            await SignInAsync(client, "admin", "LatencyAdmin!2026");

            // The retry guidance in LOG_INGESTION.md rests on this: the server keeps the sender's logId.
            using (var ingest = await client.PostAsJsonAsync("/api/logs/ingest", new { logId = "sender-chosen-id-1", eventName = "APP.TEST", payloadSanitized = "hello" }))
            {
                Assert.Equal(HttpStatusCode.OK, ingest.StatusCode);
                Assert.Equal("sender-chosen-id-1", (await ingest.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("logId").GetString());
            }

            var report = await client.GetFromJsonAsync<IngestLatencyReport>("/api/diagnostics/ingest");
            var one = Assert.Single(report!.Endpoints);
            Assert.Equal(("/api/logs/ingest", 1L, 0L, 0L), (one.Endpoint, one.Requests, one.ClientTimeouts, one.ServerErrors));
            Assert.True(one.P99Ms > 0);
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
            try { Directory.Delete(storageDir, recursive: true); } catch (IOException) { /* a file still closing; temp is cleaned by the OS */ }
        }
    }

    private static DefaultHttpContext Request(string method, string path, bool authenticated)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Path = path;
        context.User = new ClaimsPrincipal(authenticated ? new ClaimsIdentity("test") : new ClaimsIdentity());
        return context;
    }

    private static async Task SignInAsync(HttpClient client, string username, string password)
    {
        client.DefaultRequestHeaders.Authorization = null;
        using var response = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        string token = (body.TryGetProperty("token", out var t) ? t : body.GetProperty("accessToken")).GetString()!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
    }
}
