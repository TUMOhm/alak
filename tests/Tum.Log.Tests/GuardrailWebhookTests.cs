// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Operations;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>A tenant's own policy service: signed questions, answers that only tighten, and no answer counts as a denial.</summary>
public sealed class GuardrailWebhookTests : IDisposable
{
    private const string Url = "https://policy.example.test/decide?token=abc";
    private const string Attacker = "45.83.64.9";
    private const string Reason = "agreed in the change meeting";
    private readonly string _key = Guid.NewGuid().ToString("N");
    private readonly string _dir = Directory.CreateTempSubdirectory("policy_").FullName;
    private readonly TamperProofLogChain _ledger;
    private readonly Service _service = new();

    public GuardrailWebhookTests() => _ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(_dir, "ledger") });

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    /// <summary>Plays the policy service, and the SOAR automation at any other address.</summary>
    private sealed class Service : HttpMessageHandler, IHttpClientFactory
    {
        public List<(HttpRequestMessage Request, string Body)> Asked { get; } = [];
        public List<string> Sent { get; } = [];
        public Func<string, CancellationToken, Task<HttpResponseMessage>> Answer { get; set; } = (_, _) => Json("""{"effect":"allow"}""");
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        public static Task<HttpResponseMessage> Json(string body, HttpStatusCode status = HttpStatusCode.OK)
            => Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = await request.Content!.ReadAsStringAsync(cancellationToken);
            if (request.RequestUri!.Host != "policy.example.test")
            {
                Sent.Add(body);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            Asked.Add((request, body));
            return await Answer(body, cancellationToken);
        }
    }

    private SiemServerOptions Options(string? key) => new() { StorageDirectory = _dir, GuardrailWebhookSigningKey = key, SoarWebhookSigningKey = "soar-webhook-signing-key-0123456789abcdef" };

    private GuardrailService Guardrails(string? key) => new(_ledger, Microsoft.Extensions.Options.Options.Create(Options(key)), NullLogger<GuardrailService>.Instance, _service);

    private static GuardrailWebhookDto Hook(params string[] stages) => new() { Url = Url, Stages = [.. stages], TimeoutMs = GuardrailService.MinTimeoutMs };

    private async Task<GuardrailService> With(GuardrailWebhookDto hook, params GuardrailRuleDto[] rules)
    {
        var guardrails = Guardrails(_key);
        await guardrails.SavePackAsync(TenantIds.Default, new GuardrailPackDto { Webhook = hook, Rules = [.. rules] }, "admin");
        return guardrails;
    }

    private static Dictionary<string, IReadOnlyList<string>> Fields(params (string Name, string Value)[] fields)
        => fields.ToDictionary(f => f.Name, f => (IReadOnlyList<string>)[f.Value]);

    private static async Task<GuardrailVerdict> Decide(GuardrailService guardrails, string stage, params (string, string)[] fields)
        => await guardrails.RecordAsync(TenantIds.Default, stage, guardrails.Evaluate(TenantIds.Default, stage, Fields(fields)), Fields(fields), "analyst", "context", "corr-1");

    private async Task<string[]> Recorded(string prefix) => [.. (await _ledger.GetRecentEntriesAsync(100)).Where(e => e.EventName.StartsWith(prefix, StringComparison.Ordinal)).Select(e => e.EventName + " " + e.PayloadSanitized)];

    [Fact]
    public async Task A_Question_Is_Signed_And_Never_Carries_The_Text()
    {
        var guardrails = await With(Hook(GuardrailStages.PreLlm));
        var verdict = await Decide(guardrails, GuardrailStages.PreLlm, ("text", "project falcon"), ("destination", "external"));

        Assert.Equal(GuardrailEffects.None, verdict.Effect);
        var (request, body) = Assert.Single(_service.Asked);
        long timestamp = long.Parse(Assert.Single(request.Headers.GetValues(SoarHeaders.Timestamp)));
        Assert.Equal(SoarPlaybookService.Sign(_key, timestamp, body), Assert.Single(request.Headers.GetValues(SoarHeaders.Signature)));
        Assert.DoesNotContain("falcon", body, StringComparison.Ordinal);
        var question = JsonDocument.Parse(body).RootElement;
        Assert.Equal(("default", "pre-llm", "corr-1", "none"), (question.GetProperty("tenant").GetString(), question.GetProperty("stage").GetString(), question.GetProperty("correlationId").GetString(), question.GetProperty("rulesEffect").GetString()));
        var fields = question.GetProperty("fields");
        Assert.Equal(("external", 64, "14"), (fields.GetProperty("destination").GetString(), fields.GetProperty("textSha256").GetString()!.Length, fields.GetProperty("textLength").GetString()));
        Assert.Equal(question.GetProperty("requestId").GetString(), Assert.Single(request.Headers.GetValues(SoarHeaders.Delivery)));

        await Decide(guardrails, GuardrailStages.PreAction, ("action", "block-ip"));
        Assert.Single(_service.Asked);   // only at the stages it is there for
    }

    [Theory]
    [InlineData("allow", GuardrailEffects.Warn, GuardrailEffects.Warn)]
    [InlineData("warn", GuardrailEffects.RequireApproval, GuardrailEffects.RequireApproval)]
    [InlineData("require_approval", GuardrailEffects.Warn, GuardrailEffects.RequireApproval)]
    [InlineData("deny", GuardrailEffects.Warn, GuardrailEffects.Deny)]
    public async Task The_Stricter_Of_The_Rules_And_The_Answer_Counts(string answer, string rule, string expected)
    {
        _service.Answer = (_, _) => Service.Json($$"""{"effect":"{{answer}}","reason":"office \"hours\"\nonly"}""");
        var guardrails = await With(Hook(GuardrailStages.PreAction), new GuardrailRuleDto { Id = "note", Stage = GuardrailStages.PreAction, Effect = rule, Match = new() { ["action"] = "block" } });
        var verdict = await Decide(guardrails, GuardrailStages.PreAction, ("action", "block-ip"));

        Assert.Equal(expected, verdict.Effect);
        Assert.Contains("rule note", verdict.Reason, StringComparison.Ordinal);
        Assert.Equal(answer != "allow", verdict.Reason!.Contains($"answered {answer}: office 'hours'", StringComparison.Ordinal));
        Assert.DoesNotContain("\n", verdict.Reason, StringComparison.Ordinal);
        Assert.StartsWith("GUARDRAIL." + expected.ToUpperInvariant(), Assert.Single((await Recorded("GUARDRAIL.")).Where(e => !e.StartsWith("GUARDRAIL.RULES", StringComparison.Ordinal))), StringComparison.Ordinal);
    }

    public static TheoryData<string> NoAnswer => ["timeout", "error", "redirect", "not json", "no effect", "unknown effect", "wrong stage", "too long"];

    private static Task<HttpResponseMessage> Bad(string kind, CancellationToken cancellationToken) => kind switch
    {
        "timeout" => Task.Delay(Timeout.Infinite, cancellationToken).ContinueWith<HttpResponseMessage>(_ => throw new TaskCanceledException(), TaskScheduler.Default),
        "error" => Service.Json("""{"effect":"allow"}""", HttpStatusCode.InternalServerError),
        "redirect" => Service.Json("""{"effect":"allow"}""", HttpStatusCode.Redirect),
        "not json" => Service.Json("allow"),
        "no effect" => Service.Json("{}"),
        "unknown effect" => Service.Json("""{"effect":"ALLOW"}"""),
        "wrong stage" => Service.Json("""{"effect":"require_approval"}"""),
        _ => Service.Json("""{"effect":"allow","reason":" """ + new string('x', 20_000) + "\"}")
    };

    [Theory]
    [MemberData(nameof(NoAnswer))]
    public async Task No_Valid_Answer_Denies_Unless_The_Tenant_Chose_Otherwise_And_Is_Always_Recorded(string kind)
    {
        _service.Answer = (_, ct) => Bad(kind, ct);
        var guardrails = await With(Hook(GuardrailStages.PreLlm));
        Assert.True((await Decide(guardrails, GuardrailStages.PreLlm, ("text", "x"))).Denied);
        Assert.Contains("no valid answer", Assert.Single(await Recorded("GUARDRAIL.DENY")), StringComparison.Ordinal);

        await guardrails.SavePackAsync(TenantIds.Default, new GuardrailPackDto { Webhook = Hook(GuardrailStages.PreLlm) with { OnError = "allow" }, Justification = Reason }, "admin");
        Assert.Equal(GuardrailEffects.Warn, (await Decide(guardrails, GuardrailStages.PreLlm, ("text", "x"))).Effect);
        Assert.Single(await Recorded("GUARDRAIL.WARN"));
    }

    [Fact]
    public async Task Without_A_Key_It_Cannot_Be_Saved_And_A_Saved_One_Denies()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => Guardrails(null).SavePackAsync(TenantIds.Default, new GuardrailPackDto { Webhook = Hook(GuardrailStages.PreLlm) }, "admin"));
        Assert.Throws<ArgumentException>(() => Guardrails("too short"));
        await With(Hook(GuardrailStages.PreLlm));
        Assert.True((await Decide(Guardrails(null), GuardrailStages.PreLlm, ("text", "x"))).Denied);
        Assert.Empty(_service.Asked);
    }

    [Theory]
    [InlineData("http://policy.example.test/")]
    [InlineData("https://user:pw@policy.example.test/")]
    [InlineData("https://policy.example.test/#x")]
    [InlineData("/decide")]
    [InlineData("")]
    public async Task An_Unsafe_Address_Is_Refused(string url)
        => await Assert.ThrowsAsync<ArgumentException>(() => With(Hook(GuardrailStages.PreLlm) with { Url = url }));

    [Fact]
    public async Task Bad_Settings_Are_Refused()
    {
        foreach (var bad in new[] { Hook(), Hook("post-tool"), Hook("pre-llm", "pre-llm"), Hook("pre-llm") with { OnError = "warn" }, Hook("pre-llm") with { TimeoutMs = 1 }, Hook("pre-llm") with { TimeoutMs = 60_000 } })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => With(bad));
        }
    }

    [Fact]
    public async Task Taking_The_Service_Away_Is_A_Governance_Conflict()
    {
        var full = Hook(GuardrailStages.PreLlm, GuardrailStages.PreAction);
        var guardrails = await With(full);
        foreach (var (next, conflict) in new (GuardrailWebhookDto?, string)[]
                 {
                     (null, "no longer asked."), (full with { Url = "https://other.example.test/" }, "Another policy service"),
                     (Hook(GuardrailStages.PreLlm), "no longer asked at pre-action"), (full with { OnError = "allow" }, "goes ahead")
                 })
        {
            var refused = await Assert.ThrowsAsync<GovernanceConflictException>(() => guardrails.SavePackAsync(TenantIds.Default, new GuardrailPackDto { Webhook = next }, "admin"));
            Assert.Contains(conflict, Assert.Single(refused.Conflicts), StringComparison.Ordinal);
        }

        guardrails.GetPack(TenantIds.Default).Webhook!.Stages.Clear();   // a caller's copy
        await guardrails.SavePackAsync(TenantIds.Default, new GuardrailPackDto { Webhook = full with { TimeoutMs = 5_000 } }, "admin");
        Assert.False(guardrails.AsksPolicyService("tenant-b", GuardrailStages.PreLlm));
    }

    private SoarPlaybookService Soar(GuardrailService guardrails, SoarAutoBlockDto? auto = null)
    {
        var soar = new SoarPlaybookService(_ledger, _service, Microsoft.Extensions.Options.Options.Create(Options(_key)), NullLogger<SoarPlaybookService>.Instance, guardrails: guardrails) { UnblockSettles = TimeSpan.Zero };
        soar.UpsertPlaybook(new SoarPlaybookDto
        {
            Id = "block-source", Name = "Block the source", Trigger = new SoarTriggerDto { RuleIds = ["web-sqli"] }, WebhookUrl = "https://soar.example.test/hook",
            Steps = [new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.ClientIp }], AutoBlock = auto
        }, "admin");
        return soar;
    }

    private static AlertNotification Alert() => new() { Title = "SQLi", SeverityBand = RiskSeverityBand.High, RiskScore = 90, ClientIp = Attacker, StandardAction = "BLOCK", MatchedRules = [new SigmaMatchResult { RuleId = "web-sqli" }] };

    [Fact]
    public async Task An_Automatic_Block_The_Service_Holds_Back_Waits_For_An_Analyst()
    {
        _service.Answer = (body, _) => Service.Json(body.Contains("post-action", StringComparison.Ordinal) ? "{}" : """{"effect":"require_approval","reason":"office hours"}""");
        var soar = Soar(await With(Hook(GuardrailStages.PreAction, GuardrailStages.PostAction)), new SoarAutoBlockDto { Mode = SoarAutoBlockModes.On, MinDetections = 1, NeverBlock = ["198.51.100.0/24"] });
        await soar.OnAlertAsync(Alert());

        var held = Assert.Single(soar.GetRuns());
        Assert.Equal((SoarRunStatuses.AwaitingApproval, SoarAutoDecisions.Held), (held.Status, held.AutoDecision));
        Assert.Contains("office hours", held.AutoReason, StringComparison.Ordinal);
        Assert.Empty(_service.Sent);
        Assert.Empty(soar.GetBlocks());

        Assert.Equal(SoarRunStatuses.Completed, (await soar.ApproveAsync(held.Id, "analyst", Reason)).Status);   // that answers it
        Assert.Single(_service.Sent);
        var after = JsonDocument.Parse(_service.Asked[^1].Body).RootElement;
        Assert.Equal(("post-action", "succeeded"), (after.GetProperty("stage").GetString(), after.GetProperty("fields").GetProperty("outcome").GetString()));
        Assert.Contains(await Recorded("GUARDRAIL.WARN"), e => e.Contains("stage=post-action", StringComparison.Ordinal));   // no answer afterwards stops nothing
    }

    private sealed class Executor(bool succeeds) : IContainmentExecutor
    {
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default) => Task.FromResult(new ContainmentExecutionResult(succeeds, "done"));
    }

    [Fact]
    public async Task A_Rule_After_The_Action_Sees_The_Outcome_And_Can_Only_Record()
    {
        GuardrailRuleDto After(string effect) => new() { Id = "failed", Stage = GuardrailStages.PostAction, Effect = effect, Match = new() { ["outcome"] = "^failed$" } };
        await Assert.ThrowsAsync<ArgumentException>(() => With(Hook(GuardrailStages.PostAction), After(GuardrailEffects.Deny)));
        var guardrails = await With(Hook(GuardrailStages.PreAction), After(GuardrailEffects.Warn));
        foreach (bool succeeds in new[] { true, false })
        {
            var service = new ContainmentApprovalService(_ledger, new Executor(succeeds), guardrails: guardrails);
            var proposed = await service.RegisterAsync(new AiThreatAnalysisResponse { ContainmentProposals = [new ContainmentProposalDto { Action = ContainmentActionKinds.RevokeSession, Target = "svc-report", Reason = "r" }] }, "analyst");
            await service.ApproveAsync(proposed.ContainmentProposals[0].Id, "analyst", Reason);
            Assert.Equal(succeeds ? 0 : 1, (await Recorded("GUARDRAIL.WARN")).Length);
        }
    }

    [Fact]
    public async Task The_Client_Of_The_Server_Reaches_No_Private_Address_Unless_The_Operator_Lists_The_Host()
    {
        async Task<Exception> Try(params string[] allowed)
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton(Microsoft.Extensions.Options.Options.Create(new SiemServerOptions { GuardrailWebhookAllowedHosts = [.. allowed] }));
            Tum.Siem.Infrastructure.DependencyInjection.AddGuardrailWebhookHttpClient(services);
            await using var provider = services.BuildServiceProvider();
            using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient(GuardrailWebhook.HttpClientName);
            return await Assert.ThrowsAnyAsync<HttpRequestException>(() => client.GetAsync("https://127.0.0.1:1/"));
        }

        Assert.Contains("not allowlisted", (await Try()).Message, StringComparison.Ordinal);
        Assert.DoesNotContain("not allowlisted", (await Try("127.0.0.1")).Message, StringComparison.Ordinal);   // tried, and nothing listens there
    }
}
