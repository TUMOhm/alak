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
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Every AI analysis and what followed from it can be traced in the ledger, by the tenant it belongs to.</summary>
public sealed class AiDecisionLedgerTests : IAsyncLifetime
{
    private const string Question = "is the accounting server involved?";
    private const string Answer = """
        {"summary":"Web shell traffic.","attackClassification":"Web Shell","severityAssessment":"High","confidence":"High",
         "containment":[{"action":"block-indicator","target":"203.0.113.66","reason":"C2"},{"action":"revoke-session","target":"svc-report","reason":"stolen"}]}
        """;

    private readonly string _dir = Directory.CreateTempSubdirectory("ai_decisions_").FullName;
    private readonly string _adminPassword = "Admin!A1" + Guid.NewGuid().ToString("N");
    private WebApplication _model = null!;
    private WebApplication _app = null!;
    private HttpClient _admin = null!;

    public async Task InitializeAsync()
    {
        var model = WebApplication.CreateBuilder();
        model.WebHost.UseUrls("http://127.0.0.1:0");
        _model = model.Build();
        _model.MapPost("/api/chat", () => Results.Json(new { message = new { role = "assistant", content = Answer } }));
        await _model.StartAsync();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_ai_decisions",
            ["Siem:Tenancy:Enabled"] = "true",
            ["Auth:SigningKey"] = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"),
            ["Auth:AdminPassword"] = _adminPassword
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(AiDecisionsController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        _admin = await LoginAsync("admin", _adminPassword);
    }

    public async Task DisposeAsync()
    {
        _admin?.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
        await _model.DisposeAsync();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private async Task<HttpClient> LoginAsync(string user, string password)
    {
        var client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password })).Content.ReadFromJsonAsync<LoginResponse>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
        return client;
    }

    private async Task<HttpClient> UserAsync(string name, string tenant, params string[] permissions)
    {
        string password = "User!A1" + Guid.NewGuid().ToString("N");
        var created = await _admin.PostAsJsonAsync("/api/users", new CreateUserRequest
        {
            Username = name, Password = password, Role = AdminUserRoles.SocAnalyst, TenantId = tenant, IsActive = true, Permissions = permissions
        });
        Assert.True(created.IsSuccessStatusCode, await created.Content.ReadAsStringAsync());
        return await LoginAsync(name, password);
    }

    private async Task<AiThreatAnalysisResponse> AnalyzeAsync(HttpClient who)
    {
        var saved = await who.PutAsJsonAsync("/api/ai/config", new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = _model.Urls.First(), Model = "m" });
        Assert.True(saved.IsSuccessStatusCode, await saved.Content.ReadAsStringAsync());
        var analyzed = await who.PostAsJsonAsync("/api/ai/analyze", new AnalyzeAttackRequest
        {
            Mode = "event", CustomQuestion = Question, Event = new AnalyzeInlineEventDto { EventName = "HTTP.REQUEST", ClientIp = "203.0.113.66", PayloadSanitized = "POST /upload" }
        });
        Assert.True(analyzed.IsSuccessStatusCode, await analyzed.Content.ReadAsStringAsync());
        return (await analyzed.Content.ReadFromJsonAsync<AiThreatAnalysisResponse>())!;
    }

    [Fact]
    public async Task An_Auditor_Follows_An_Analysis_From_The_Rules_To_The_Outcome()
    {
        using var lead = await UserAsync("a-lead", "tenant-a", SiemPermissions.AiAnalyze, SiemPermissions.AiConfigure, SiemPermissions.AlertsRead, SiemPermissions.AlertsManage,
            SiemPermissions.IncidentsRead, SiemPermissions.IncidentsWrite, SiemPermissions.LogsIngest);
        using var auditor = await UserAsync("a-auditor", "tenant-a", SiemPermissions.AuditRead, SiemPermissions.AuditExport);
        using var other = await UserAsync("b-auditor", "tenant-b", SiemPermissions.AuditRead, SiemPermissions.AuditExport);
        var rules = await lead.PutAsJsonAsync("/api/ai/guardrails", new GuardrailPackDto
        {
            Rules = [new GuardrailRuleDto { Id = "note", Stage = GuardrailStages.PreLlm, Effect = GuardrailEffects.Warn, Match = new() { ["destination"] = "^local$" } }]
        });
        Assert.True(rules.IsSuccessStatusCode, await rules.Content.ReadAsStringAsync());

        var analysis = await AnalyzeAsync(lead);
        Assert.Equal(2, analysis.ContainmentProposals.Count);
        Assert.All(analysis.ContainmentProposals, p => Assert.Equal(analysis.AnalysisId, p.AnalysisId));

        // A sender cannot put an event into the record.
        TumLogEntry Forged() => new() { EventName = "CONTAINMENT.APPROVED", UserId = "someone-else", CorrelationId = AiDecisionTrailDto.CorrelationPrefix + analysis.AnalysisId, PayloadSanitized = "forged" };
        Assert.Equal(HttpStatusCode.OK, (await lead.PostAsJsonAsync("/api/logs/ingest", Forged())).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await lead.PostAsJsonAsync("/api/logs/ingest/batch", new[] { Forged() })).StatusCode);

        var approved = await lead.PostAsJsonAsync($"/api/containment/proposals/{analysis.ContainmentProposals[0].Id}/approve", new { justification = "Confirmed in the WAF log" });
        Assert.Equal(HttpStatusCode.OK, approved.StatusCode);

        string url = "/api/ai/decisions/" + analysis.AnalysisId;
        Assert.Equal(HttpStatusCode.Forbidden, (await lead.GetAsync(url)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await other.GetAsync(url)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await auditor.GetAsync("/api/ai/decisions/not-an-id")).StatusCode);

        var trail = (await auditor.GetFromJsonAsync<AiDecisionTrailDto>(url))!;
        Assert.True(trail.ChainIntact);
        Assert.Equal(["GUARDRAIL.WARN", "AI.ANALYSIS", "CONTAINMENT.PROPOSED", "CONTAINMENT.APPROVED", "CONTAINMENT.OUTCOME"], trail.Entries.Select(e => e.EventName));
        Assert.All(trail.Entries, e => Assert.Equal("a-lead", e.Actor));
        string recorded = trail.Entries[1].Detail;
        Assert.Contains("promptSha256=" + analysis.PromptSha256, recorded, StringComparison.Ordinal);
        Assert.Contains("answerSha256=" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(analysis.RawModelOutput))).ToLowerInvariant(), recorded, StringComparison.Ordinal);
        Assert.DoesNotContain("accounting", recorded, StringComparison.Ordinal);
        Assert.DoesNotContain("Web shell", recorded, StringComparison.OrdinalIgnoreCase);
        Assert.All(analysis.ContainmentProposals, p => Assert.Contains(p.Id, trail.Entries[2].Detail, StringComparison.Ordinal));

        // Someone edits the record of the analysis on disk.
        string file = Directory.GetFiles(Path.Combine(_dir, "tenants", "tenant-a"), "tumlog_*.jsonl").Single(f => ReadShared(f).Contains("AI.ANALYSIS", StringComparison.Ordinal));
        using (var stream = new FileStream(file, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
        {
            stream.Write(Encoding.UTF8.GetBytes(ReadShared(file).Replace("recommendedContainment=2", "recommendedContainment=0", StringComparison.Ordinal)));
        }

        Assert.False((await auditor.GetFromJsonAsync<AiDecisionTrailDto>(url))!.ChainIntact);
    }

    [Fact]
    public async Task An_Auditor_Reads_The_Guardrail_History()
    {
        using var lead = await UserAsync("a-lead", "tenant-a", SiemPermissions.AiAnalyze, SiemPermissions.AiConfigure, SiemPermissions.AlertsRead, SiemPermissions.AlertsManage, SiemPermissions.LogsIngest);
        using var auditor = await UserAsync("a-auditor", "tenant-a", SiemPermissions.AuditRead, SiemPermissions.AuditExport);
        using var other = await UserAsync("b-auditor", "tenant-b", SiemPermissions.AuditRead, SiemPermissions.AuditExport);
        const string url = "/api/ai/decisions/guardrails";
        var rules = await lead.PutAsJsonAsync("/api/ai/guardrails", new GuardrailPackDto
        {
            Rules = [new GuardrailRuleDto { Id = "watch-accounting", Stage = GuardrailStages.PreLlm, Effect = GuardrailEffects.Warn, Match = new() { ["text"] = "accounting" } }]
        });
        Assert.True(rules.IsSuccessStatusCode, await rules.Content.ReadAsStringAsync());
        await AnalyzeAsync(lead);

        // A sender cannot add a verdict, whichever correlation id it claims.
        foreach (string correlation in new[] { "my-own", AiDecisionTrailDto.RulesCorrelation })
        {
            var forged = await lead.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "GUARDRAIL.DENY", CorrelationId = correlation, PayloadSanitized = "forged" });
            Assert.Equal(HttpStatusCode.OK, forged.StatusCode);
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await lead.GetAsync(url)).StatusCode);
        Assert.Empty((await other.GetFromJsonAsync<AiDecisionTrailDto>(url))!.Entries);
        var history = (await auditor.GetFromJsonAsync<AiDecisionTrailDto>(url))!;
        Assert.True(history.ChainIntact);
        Assert.Equal(["GUARDRAIL.WARN", "GUARDRAIL.RULES_CHANGED"], history.Entries.Select(e => e.EventName));
        Assert.Contains("watch-accounting", history.Entries[0].Detail, StringComparison.Ordinal);
    }

    private static string ReadShared(string path)
    {
        using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
        return reader.ReadToEnd();
    }

    [Fact]
    public async Task What_The_Ledger_Refuses_Is_Neither_Answered_Nor_Proposed()
    {
        string? refuse = "AI.ANALYSIS";
        var ledger = GuardrailTests.RefusingLedger.Over(
            new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(_dir, "refusable") }),
            e => e.EventName == refuse ? Task.FromException<TamperProofReceipt>(new IOException("ledger refused")) : null);
        var ai = new AiThreatAnalyzerService(_app.Services.GetRequiredService<IHttpClientFactory>(), ledger, new TumPiiSanitizer(),
            Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_dir, "refusable-config") }), new ConfigurationBuilder().Build());
        await ai.UpdateConfigAsync(new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = _model.Urls.First(), Model = "m" });
        var containment = new ContainmentApprovalService(ledger);
        var controller = new AiController(ai, containment);
        var request = new AnalyzeAttackRequest { Mode = "event", Event = new AnalyzeInlineEventDto { EventName = "HTTP.REQUEST", PayloadSanitized = "POST /upload" } };

        foreach (string refused in new[] { "AI.ANALYSIS", "CONTAINMENT.PROPOSED" })
        {
            refuse = refused;
            Assert.Equal(StatusCodes.Status503ServiceUnavailable, Assert.IsType<ObjectResult>(await controller.Analyze(request, default)).StatusCode);
            Assert.Empty(containment.List());
        }

        refuse = null;
        Assert.IsType<OkObjectResult>(await controller.Analyze(request, default));
        Assert.Equal(2, containment.List().Count);
    }
}
