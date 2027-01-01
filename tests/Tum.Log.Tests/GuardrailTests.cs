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
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>A tenant's own rules before AI calls and containment steps: they only tighten, and they fail closed.</summary>
public sealed class GuardrailTests : IDisposable
{
    private const string Attacker = "45.83.64.9";
    private const string Justification = "confirmed by the analyst";

    private sealed class Outbound : HttpMessageHandler, IHttpClientFactory
    {
        public List<string> Bodies { get; } = [];
        public List<bool> LocalOnly { get; } = [];
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LocalOnly.Add(request.Options.TryGetValue(AiThreatAnalyzerService.LocalOnlyOption, out bool local) && local);
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"message\":{\"role\":\"assistant\",\"content\":\"{\\\"summary\\\":\\\"ok\\\"}\"}}", Encoding.UTF8, "application/json")
            };
        }
    }

    /// <summary>The real ledger, except that it refuses guardrail verdicts.</summary>
    public class RefusingLedger : DispatchProxy
    {
        private ITamperProofLogStorage _inner = null!;
        public static Func<TumLogEntry, Task?> Verdicts { get; } = e => e is { ApplicationName: "TUM-SIEM-GUARDRAILS", EventName: not ("GUARDRAIL.RULES_CHANGED" or "GUARDRAIL.GOVERNANCE_OVERRIDE") } ? throw new IOException("ledger refused") : null;
        private Func<TumLogEntry, Task?> _intercept = Verdicts;

        public static ITamperProofLogStorage Over(ITamperProofLogStorage inner, Func<TumLogEntry, Task?>? intercept = null)
        {
            var proxy = Create<ITamperProofLogStorage, RefusingLedger>();
            ((RefusingLedger)(object)proxy)._inner = inner;
            ((RefusingLedger)(object)proxy)._intercept = intercept ?? Verdicts;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => (args?.FirstOrDefault() is TumLogEntry entry ? _intercept(entry) : null) ?? targetMethod!.Invoke(_inner, args);
    }

    public interface IRoutedLedger : ITamperProofLogStorage, ILedgerStorageTargetProvider;

    /// <summary>The same over a ledger per tenant.</summary>
    public class RefusingRoutedLedger : DispatchProxy
    {
        private ITamperProofLogStorage _inner = null!;
        private Func<TumLogEntry, Task?> _intercept = null!;

        public static IRoutedLedger Over(ITamperProofLogStorage inner, Func<TumLogEntry, Task?> intercept)
        {
            var proxy = Create<IRoutedLedger, RefusingRoutedLedger>();
            ((RefusingRoutedLedger)(object)proxy)._inner = inner;
            ((RefusingRoutedLedger)(object)proxy)._intercept = intercept;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            object? result = (args?.FirstOrDefault() is TumLogEntry entry ? _intercept(entry) : null) ?? targetMethod!.Invoke(_inner, args);
            return targetMethod!.Name == nameof(ILedgerStorageTargetProvider.ResolveStorageForTarget) ? RefusingLedger.Over((ITamperProofLogStorage)result!, _intercept) : result;
        }
    }

    private readonly string _dir = Directory.CreateTempSubdirectory("guardrails_").FullName;
    private readonly Outbound _out = new();
    private readonly TamperProofLogChain _ledger;
    private readonly IOptions<SiemServerOptions> _options;

    public GuardrailTests()
    {
        _ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(_dir, "ledger") });
        _options = Options.Create(new SiemServerOptions { StorageDirectory = _dir, SoarWebhookSigningKey = "soar-webhook-signing-key-0123456789abcdef" });
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private GuardrailService Guardrails(ITamperProofLogStorage? ledger = null) => new(ledger ?? _ledger, _options, NullLogger<GuardrailService>.Instance);

    private static GuardrailRuleDto Rule(string id, string stage, string effect, params (string Field, string Pattern)[] match)
        => new() { Id = id, Stage = stage, Effect = effect, Match = match.ToDictionary(m => m.Field, m => m.Pattern) };

    private static GuardrailPackDto Pack(params GuardrailRuleDto[] rules) => new() { Rules = [.. rules] };

    private async Task<GuardrailService> WithRules(params GuardrailRuleDto[] rules)
    {
        var service = Guardrails();
        await service.SavePackAsync(TenantIds.Default, Pack(rules), "admin");
        return service;
    }

    private async Task<List<TumLogEntry>> Recorded(string eventName)
        => (await _ledger.GetRecentEntriesAsync(200)).Where(e => e.EventName == eventName).ToList();

    private static Dictionary<string, IReadOnlyList<string>> Fields(string field, params string[] values) => new() { [field] = values };

    [Fact]
    public void Invalid_Rules_Are_Refused_With_The_Reason()
    {
        const string llm = GuardrailStages.PreLlm;
        const string action = GuardrailStages.PreAction;
        var service = Guardrails();
        void Refused(string reason, params GuardrailRuleDto[] rules)
            => Assert.Contains(reason, Assert.Throws<ArgumentException>(() => service.DryRun(TenantIds.Default, new GuardrailDryRunRequest { Pack = Pack(rules), Stage = llm })).Message, StringComparison.Ordinal);

        Refused("only tighten", Rule("r-allow", llm, "allow", ("text", "x")));
        Refused("only tighten", Rule("r-approval", llm, GuardrailEffects.RequireApproval, ("text", "x")));   // an AI call has no approval step
        Refused("only tighten", Rule("r-none", action, GuardrailEffects.None, ("target", "x")));
        Refused("stage must be", Rule("r-stage", "post-llm", GuardrailEffects.Deny, ("text", "x")));
        Refused("unknown field", Rule("r-field", llm, GuardrailEffects.Deny, ("target", "x")));
        Refused("at least one field", Rule("r-empty", llm, GuardrailEffects.Deny));
        Refused("rule id", Rule("Bad Id", llm, GuardrailEffects.Deny, ("text", "x")));
        Refused("rule id", Rule("abc\n", llm, GuardrailEffects.Deny, ("text", "x")));
        Refused("used twice", Rule("r-twice", llm, GuardrailEffects.Deny, ("text", "x")), Rule("r-twice", llm, GuardrailEffects.Warn, ("text", "y")));
        Refused("must be 1-", Rule("r-blank", llm, GuardrailEffects.Deny, ("text", " ")));
        Refused("must be 1-", Rule("r-long", llm, GuardrailEffects.Deny, ("text", new string('a', GuardrailService.MaxPatternLength + 1))));
        foreach (string pattern in new[] { "(", "(?=a)b", @"(a)\1", "((a{1000}){1000}){1000}" })
        {
            Refused("not a usable regular expression", Rule("r-regex", llm, GuardrailEffects.Deny, ("text", pattern)));
        }

        Refused("at most", Enumerable.Range(0, GuardrailService.MaxRules + 1).Select(i => Rule($"r-{i}", llm, GuardrailEffects.Deny, ("text", "x"))).ToArray());
    }

    [Fact]
    public async Task A_Pattern_That_Would_Backtrack_Forever_Just_Works()
    {
        var service = await WithRules(Rule("nested", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("text", "^(a+)+$")));

        Assert.Equal(GuardrailVerdict.NoMatch, service.Evaluate(TenantIds.Default, GuardrailStages.PreLlm, Fields("text", new string('a', 20_000) + "!")));
        Assert.True(service.Evaluate(TenantIds.Default, GuardrailStages.PreLlm, Fields("text", "b", "AAA")).Denied);   // any value, whatever the case
    }

    [Fact]
    public async Task All_Fields_Of_A_Rule_Must_Match_And_The_Strictest_Rule_Wins()
    {
        var service = await WithRules(
            Rule("note-blocks", GuardrailStages.PreAction, GuardrailEffects.Warn, ("action", "^block-ip$")),
            Rule("office-range", GuardrailStages.PreAction, GuardrailEffects.RequireApproval, ("action", "^block-ip$"), ("target", @"^45\.83\.")));

        GuardrailVerdict Of(string action, string target) => service.Evaluate(TenantIds.Default, GuardrailStages.PreAction,
            new Dictionary<string, IReadOnlyList<string>> { ["action"] = [action], ["target"] = [target] });

        Assert.Equal(GuardrailEffects.None, Of("isolate-host", Attacker).Effect);
        Assert.Equal(GuardrailEffects.Warn, Of("block-ip", "8.8.8.8").Effect);
        var both = Of("block-ip", Attacker);
        Assert.Equal(GuardrailEffects.RequireApproval, both.Effect);
        Assert.Equal(["note-blocks", "office-range"], both.RuleIds);
        Assert.Equal(GuardrailEffects.None, service.Evaluate(TenantIds.Default, GuardrailStages.PreLlm, Fields("text", "block-ip")).Effect);   // another stage
    }

    [Fact]
    public async Task Rules_Survive_A_Restart_And_An_Unreadable_File_Denies_Until_They_Are_Saved_Again()
    {
        await WithRules(Rule("falcon", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("text", "falcon")));
        Assert.Equal("falcon", Assert.Single(Guardrails().GetPack(TenantIds.Default).Rules).Id);
        Assert.Contains("rules=1", Assert.Single(await Recorded("GUARDRAIL.RULES_CHANGED")).PayloadSanitized, StringComparison.Ordinal);

        string path = Path.Combine(_dir, GuardrailService.FileName);
        await File.WriteAllTextAsync(path, (await File.ReadAllTextAsync(path)).Replace("\"effect\"", "\"efect\"", StringComparison.Ordinal));
        var broken = Guardrails();
        Assert.Throws<InvalidOperationException>(() => broken.GetPack(TenantIds.Default));
        Assert.True(broken.Evaluate(TenantIds.Default, GuardrailStages.PreLlm, Fields("text", "harmless")).Denied);

        await broken.SavePackAsync(TenantIds.Default, Pack() with { Justification = Justification }, "admin");
        Assert.Equal(GuardrailVerdict.NoMatch, broken.Evaluate(TenantIds.Default, GuardrailStages.PreLlm, Fields("text", "harmless")));
    }

    [Fact]
    public async Task What_Is_At_The_Path_But_Cannot_Be_Read_Is_Not_The_Same_As_No_Rules()
    {
        Directory.CreateDirectory(Path.Combine(_dir, GuardrailService.FileName));
        Assert.True(Guardrails().Evaluate(TenantIds.Default, GuardrailStages.PreLlm, Fields("text", "harmless")).Denied);
        Assert.False(Guardrails().Evaluate("tenant-new", GuardrailStages.PreLlm, Fields("text", "harmless")).Denied);

        // Nor can a caller loosen saved rules through the object it saved.
        var pack = Pack(Rule("falcon", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("text", "falcon")));
        var service = Guardrails();
        await service.SavePackAsync("tenant-new", pack, "admin");
        pack.Rules[0].Effect = GuardrailEffects.Warn;
        Assert.True(service.Evaluate("tenant-new", GuardrailStages.PreLlm, Fields("text", "falcon")).Denied);

        // And what is shown stays what is enforced, whatever a caller does with the pack it got.
        service.GetPack("tenant-new").Rules[0].Match.Clear();
        var shown = Assert.Single(service.GetPack("tenant-new").Rules);
        Assert.Equal((GuardrailEffects.Deny, "falcon"), (shown.Effect, shown.Match["text"]));
    }

    [Fact]
    public async Task Of_Two_Edits_From_The_Same_Version_Only_One_Is_Saved()
    {
        var service = Guardrails();
        string start = service.VersionOf(service.GetPack(TenantIds.Default));
        GuardrailPackDto Edit(int i) => Pack(Rule($"rule-{i}", GuardrailStages.PreLlm, GuardrailEffects.Warn, ("text", "x")));
        var saves = Enumerable.Range(0, 5).Select(i => Task.Run(() => service.SavePackAsync(TenantIds.Default, Edit(i), "admin", expectedVersion: start))).ToList();
        await Task.WhenAll(saves.Select(s => s.ContinueWith(_ => { }, TaskScheduler.Default)));
        var saved = Assert.Single(saves, s => s.IsCompletedSuccessfully);
        Assert.All(saves.Where(s => s != saved), s => Assert.IsType<GuardrailRulesChangedException>(s.Exception!.InnerException));
        Assert.Equal((await saved).Rules[0].Id, Assert.Single(service.GetPack(TenantIds.Default).Rules).Id);

        // The version belongs to the content, so it is the same after a restart; an unreadable file has one too.
        Assert.Equal(service.VersionOf(service.GetPack(TenantIds.Default)), service.VersionOf(Guardrails().GetPack(TenantIds.Default)));
        await File.WriteAllTextAsync(Path.Combine(_dir, GuardrailService.FileName), "{broken");
        var broken = Guardrails();
        await Assert.ThrowsAsync<GuardrailRulesChangedException>(() => broken.SavePackAsync(TenantIds.Default, Edit(9), "admin", expectedVersion: start));
        await broken.SavePackAsync(TenantIds.Default, Edit(9) with { Justification = "The file on disk was damaged." }, "admin", expectedVersion: broken.VersionOf(null));
    }

    [Fact]
    public async Task Rules_Belong_To_One_Tenant_And_A_Bad_Tenant_Id_Is_No_Path()
    {
        var service = Guardrails();
        await service.SavePackAsync("tenant-a", Pack(Rule("falcon", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("text", "falcon"))), "admin-a");

        Assert.True(service.Evaluate("tenant-a", GuardrailStages.PreLlm, Fields("text", "falcon")).Denied);
        Assert.False(service.Evaluate("tenant-b", GuardrailStages.PreLlm, Fields("text", "falcon")).Denied);
        Assert.False(service.Evaluate(TenantIds.Default, GuardrailStages.PreLlm, Fields("text", "falcon")).Denied);
        Assert.True(File.Exists(Path.Combine(_dir, "tenants", "tenant-a", GuardrailService.FileName)));
        Assert.Throws<InvalidOperationException>(() => service.GetPack("../outside"));
    }

    private async Task<AiThreatAnalyzerService> Analyzer(IGuardrailService guardrails)
    {
        var ai = new AiThreatAnalyzerService(_out, _ledger, new TumPiiSanitizer(), _options, new ConfigurationBuilder().Build(), guardrails: guardrails);
        await ai.UpdateConfigAsync(new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = "http://localhost:11434", Model = "m" });
        return ai;
    }

    private static AnalyzeAttackRequest Event(string payload, string? question = null)
        => new() { Mode = "event", CustomQuestion = question, Event = new AnalyzeInlineEventDto { EventName = "HTTP.REQUEST", ClientIp = Attacker, PayloadSanitized = payload } };

    [Fact]
    public async Task A_Denied_Ai_Call_Sends_Nothing_And_The_Ledger_Names_The_Rule_But_Not_The_Data()
    {
        var ai = await Analyzer(await WithRules(
            Rule("falcon", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("text", @"project\s+falcon")),
            Rule("local-note", GuardrailStages.PreLlm, GuardrailEffects.Warn, ("destination", "^local$"), ("purpose", "^analysis$"))));

        foreach (var request in new[] { Event("GET /Project Falcon/plan"), Event("GET /", "what about project falcon?") })
        {
            var refused = await Assert.ThrowsAsync<AiProviderValidationException>(() => ai.AnalyzeAsync(request, "analyst"));
            Assert.Contains("falcon", refused.Message, StringComparison.Ordinal);
        }

        await Assert.ThrowsAsync<AiProviderValidationException>(() => ai.ProposeHuntQueryAsync("who opened project falcon?", DateTimeOffset.UtcNow));
        Assert.Empty(_out.Bodies);

        var denials = await Recorded("GUARDRAIL.DENY");
        Assert.Equal(3, denials.Count);
        Assert.All(denials, d => Assert.DoesNotContain("project", d.PayloadSanitized, StringComparison.OrdinalIgnoreCase));

        await ai.AnalyzeAsync(Event("GET /index.html"), "analyst");   // only the warning applies
        Assert.Single(_out.Bodies);
        Assert.Equal("analyst", Assert.Single(await Recorded("GUARDRAIL.WARN")).UserId);
    }

    [Fact]
    public async Task A_Call_Allowed_As_Local_Cannot_End_Up_Outside()
    {
        var guardrails = await WithRules(Rule("falcon-inside", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("text", "falcon"), ("destination", "^external$")));
        var ai = await Analyzer(guardrails);
        // https and a transfer basis: without the rule this call may go to a public address.
        await ai.UpdateConfigAsync(new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = "https://localhost:11434", Model = "m", CrossBorderBasis = "PDPA s.29 (test)" });

        await ai.AnalyzeAsync(Event("GET /falcon"));
        await ai.ProposeHuntQueryAsync("who opened falcon?", DateTimeOffset.UtcNow);
        await ai.AnalyzeAsync(Event("GET /index.html"));

        Assert.Equal([true, true, false], _out.LocalOnly);   // the mark is enforced against the address when the connection opens
    }

    /// <summary>Someone saves other rules right after the first check of a call.</summary>
    private sealed class ReplacedAfterFirstCheck(GuardrailService inner, GuardrailPackDto next) : IGuardrailService
    {
        private bool _replaced;
        public GuardrailPackDto GetPack(string tenantId) => inner.GetPack(tenantId);
        public bool AsksPolicyService(string tenantId, string stage) => inner.AsksPolicyService(tenantId, stage);
        public string AutonomyOf(string tenantId) => inner.AutonomyOf(tenantId);
        public string VersionOf(GuardrailPackDto? pack) => inner.VersionOf(pack);
        public Task<GuardrailPackDto> SavePackAsync(string tenantId, GuardrailPackDto pack, string actor, CancellationToken cancellationToken = default, string? expectedVersion = null) => inner.SavePackAsync(tenantId, pack, actor, cancellationToken, expectedVersion);
        public GuardrailVerdict DryRun(string tenantId, GuardrailDryRunRequest request) => inner.DryRun(tenantId, request);
        public Task<GuardrailVerdict> RecordAsync(string tenantId, string stage, GuardrailVerdict verdict, IReadOnlyDictionary<string, IReadOnlyList<string>> fields, string? actor, string context, string? correlationId = null) => inner.RecordAsync(tenantId, stage, verdict, fields, actor, context, correlationId);
        public GuardrailVerdict Evaluate(string tenantId, string stage, IReadOnlyDictionary<string, IReadOnlyList<string>> fields)
        {
            var verdict = inner.Evaluate(tenantId, stage, fields);
            if (!_replaced)
            {
                _replaced = true;
                inner.SavePackAsync(tenantId, next with { Justification = Justification }, "admin").GetAwaiter().GetResult();
            }

            return verdict;
        }
    }

    [Fact]
    public async Task Rules_Replaced_During_The_Check_Do_Not_Open_The_Way_Outside()
    {
        var first = await WithRules(Rule("same", GuardrailStages.PreLlm, GuardrailEffects.Warn, ("destination", "^local$")));
        var ai = await Analyzer(new ReplacedAfterFirstCheck(first, Pack(Rule("same", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("destination", "^external$")))));
        await ai.UpdateConfigAsync(new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = "https://localhost:11434", Model = "m", CrossBorderBasis = "PDPA s.29 (test)" });

        await ai.AnalyzeAsync(Event("GET /index.html"));

        Assert.Equal([true], _out.LocalOnly);
    }

    [Fact]
    public async Task A_Trial_Whose_Verdict_Is_Refused_Leaves_Nothing_Behind_When_The_Run_Was_Rejected_Meanwhile()
    {
        SoarPlaybookService soar = null!;
        async Task<TamperProofReceipt> RejectThenRefuse()
        {
            await soar.RejectAsync(Assert.Single(soar.GetRuns()).Id, "analyst", Justification);
            throw new IOException("ledger refused");
        }

        var guardrails = Guardrails(RefusingLedger.Over(_ledger, e => e.EventName == "GUARDRAIL.WARN" ? RejectThenRefuse() : null));
        await guardrails.SavePackAsync(TenantIds.Default, Pack(Rule("note", GuardrailStages.PreAction, GuardrailEffects.Warn, ("action", "block"))), "admin");
        soar = Soar(guardrails, Playbook(new SoarAutoBlockDto { Mode = SoarAutoBlockModes.Trial, MinDetections = 1 }));
        await soar.OnAlertAsync(Alert());

        Assert.Equal(SoarRunStatuses.Rejected, Assert.Single(soar.GetRuns()).Status);
        Assert.Empty(soar.GetBlocks());
    }

    /// <summary>A playbook endpoint that answers, with a refusal, when the test says so.</summary>
    private sealed class SlowRefusal : HttpMessageHandler, IHttpClientFactory
    {
        public TaskCompletionSource Called { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Answer { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Called.TrySetResult();
            await Answer.Task;
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        }
    }

    /// <summary>A trial whose verdict the ledger refuses, after <paramref name="meanwhile"/> has run.</summary>
    private async Task<SoarPlaybookService> RefusedTrial(Func<SoarPlaybookService, string, Task> meanwhile, ITamperProofLogStorage? ledger = null, IHttpClientFactory? webhook = null)
    {
        SoarPlaybookService soar = null!;
        int verdicts = 0;
        async Task<TamperProofReceipt> Refuse()
        {
            await meanwhile(soar, Assert.Single(soar.GetRuns()).Id);
            throw new IOException("ledger refused");
        }

        var guardrails = Guardrails(RefusingLedger.Over(_ledger, e => e.EventName == "GUARDRAIL.WARN" && ++verdicts == 1 ? Refuse() : null));
        await guardrails.SavePackAsync(TenantIds.Default, Pack(Rule("note", GuardrailStages.PreAction, GuardrailEffects.Warn, ("action", "block"))), "admin");
        soar = Soar(guardrails, Playbook(new SoarAutoBlockDto { Mode = SoarAutoBlockModes.Trial, MinDetections = 1 }), ledger, webhook);
        await soar.OnAlertAsync(Alert());
        return soar;
    }

    [Fact]
    public async Task A_Refused_Trial_Does_Not_Come_Back_When_The_Approved_Block_Is_Refused()
    {
        var webhook = new SlowRefusal();
        Task<SoarRunDto> approving = null!;
        var soar = await RefusedTrial(async (s, id) =>
        {
            approving = s.ApproveAsync(id, "analyst", Justification);
            await webhook.Called.Task.WaitAsync(TimeSpan.FromSeconds(30));
        }, webhook: webhook);

        webhook.Answer.SetResult();
        Assert.Equal(SoarRunStatuses.Failed, (await approving).Status);
        Assert.Empty(soar.GetBlocks());
        Assert.Equal(SoarAutoDecisions.Held, Assert.Single(soar.GetRuns()).AutoDecision);
    }

    [Fact]
    public async Task A_Rejection_Answers_With_The_Automatic_Decision_As_It_Is_Now()
    {
        var recording = new TaskCompletionSource<TamperProofReceipt>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<SoarRunDto> rejecting = null!;
        var soar = await RefusedTrial((s, id) =>
        {
            rejecting = s.RejectAsync(id, "analyst", Justification);
            return Task.CompletedTask;
        }, RefusingLedger.Over(_ledger, e => e.EventName == "SOAR.REJECTED" ? recording.Task : null));

        recording.SetResult(new TamperProofReceipt());
        var answer = await rejecting;
        Assert.Equal((SoarRunStatuses.Rejected, SoarAutoDecisions.Held), (answer.Status, answer.AutoDecision));
        Assert.Equal(Assert.Single(soar.GetRuns()), answer);
    }

    [Fact]
    public async Task A_Rejection_That_Is_Not_Recorded_Keeps_What_Was_Learned_Meanwhile()
    {
        var recording = new TaskCompletionSource<TamperProofReceipt>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<SoarRunDto> rejecting = null!;
        var soar = await RefusedTrial((s, id) =>
        {
            rejecting = s.RejectAsync(id, "analyst", Justification);
            return Task.CompletedTask;
        }, RefusingLedger.Over(_ledger, e => e.EventName == "SOAR.REJECTED" ? recording.Task : null));

        recording.SetException(new IOException("ledger refused"));
        await Assert.ThrowsAsync<IOException>(() => rejecting);
        var run = Assert.Single(soar.GetRuns());
        Assert.Equal((SoarRunStatuses.AwaitingApproval, SoarAutoDecisions.Held, null, null), (run.Status, run.AutoDecision, run.DecidedBy, run.Justification));
        Assert.Contains("ledger refused", run.AutoReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Verdict_The_Ledger_Refuses_Denies()
    {
        var guardrails = Guardrails(RefusingLedger.Over(_ledger));
        await guardrails.SavePackAsync(TenantIds.Default, Pack(Rule("note", GuardrailStages.PreLlm, GuardrailEffects.Warn, ("text", "index"))), "admin");
        var ai = await Analyzer(guardrails);

        await Assert.ThrowsAsync<AiProviderValidationException>(() => ai.AnalyzeAsync(Event("GET /index.html")));
        Assert.Empty(_out.Bodies);

        await guardrails.SavePackAsync(TenantIds.Default, Pack(Rule("note", GuardrailStages.PreAction, GuardrailEffects.Warn, ("action", "block"))) with { Justification = Justification }, "admin");
        var soar = Soar(guardrails, Playbook(new SoarAutoBlockDto { Mode = SoarAutoBlockModes.Trial, MinDetections = 1 }));
        await soar.OnAlertAsync(Alert());
        var run = Assert.Single(soar.GetRuns());
        Assert.Equal(SoarAutoDecisions.Held, run.AutoDecision);
        Assert.Contains("ledger refused", run.AutoReason, StringComparison.Ordinal);
        Assert.Equal(SoarRunStatuses.AwaitingApproval, run.Status);
        Assert.Empty(soar.GetBlocks());
    }

    private SoarPlaybookService Soar(GuardrailService guardrails, SoarPlaybookDto playbook, ITamperProofLogStorage? ledger = null, IHttpClientFactory? webhook = null)
    {
        var soar = new SoarPlaybookService(ledger ?? _ledger, webhook ?? _out, _options, NullLogger<SoarPlaybookService>.Instance, guardrails: guardrails) { UnblockSettles = TimeSpan.Zero };
        soar.UpsertPlaybook(playbook, "admin");
        return soar;
    }

    private static SoarPlaybookDto Playbook(SoarAutoBlockDto? auto = null) => new()
    {
        Id = "block-source",
        Name = "Block the source",
        Trigger = new SoarTriggerDto { RuleIds = ["web-sqli"] },
        Steps = [new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.ClientIp }],
        WebhookUrl = "https://soar.example.test/hook",
        AutoBlock = auto
    };

    private static AlertNotification Alert(string ip = Attacker)
        => new() { Title = "SQLi", SeverityBand = RiskSeverityBand.High, RiskScore = 90, ClientIp = ip, StandardAction = "BLOCK", MatchedRules = [new SigmaMatchResult { RuleId = "web-sqli" }] };

    [Fact]
    public async Task A_Denied_Block_Is_Not_Sent_Even_When_Approved_But_An_Unblock_Is()
    {
        var guardrails = await WithRules();
        var soar = Soar(guardrails, Playbook());
        await soar.OnAlertAsync(Alert());
        string blocked = Assert.Single(soar.GetRuns()).Id;
        await soar.ApproveAsync(blocked, "analyst", Justification);
        Assert.Single(_out.Bodies);

        await guardrails.SavePackAsync(TenantIds.Default, Pack(Rule("never", GuardrailStages.PreAction, GuardrailEffects.Deny, ("client-ip", "."))), "admin");
        await soar.OnAlertAsync(Alert("45.84.1.1"));
        var refused = await soar.ApproveAsync(Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).Id, "analyst", Justification);
        Assert.Equal(SoarRunStatuses.Failed, refused.Status);
        Assert.Contains("never", Assert.Single(refused.Results).Detail, StringComparison.Ordinal);
        Assert.Single(_out.Bodies);
        Assert.Single(soar.GetBlocks());

        Assert.NotNull((await soar.ReleaseBlockAsync(blocked, "analyst")).ReleasedAtUtc);
        Assert.Contains(SoarActionKinds.UnblockIp, _out.Bodies[^1], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(SoarAutoBlockModes.On, GuardrailEffects.RequireApproval, SoarAutoDecisions.Held, 0)]
    [InlineData(SoarAutoBlockModes.On, GuardrailEffects.Deny, SoarAutoDecisions.Held, 0)]
    [InlineData(SoarAutoBlockModes.On, GuardrailEffects.Warn, SoarAutoDecisions.Blocked, 1)]
    [InlineData(SoarAutoBlockModes.Trial, GuardrailEffects.Warn, SoarAutoDecisions.WouldBlock, 0)]
    public async Task An_Automatic_Block_Follows_The_Rules(string mode, string effect, string decision, int sent)
    {
        var soar = Soar(await WithRules(Rule("range", GuardrailStages.PreAction, effect, ("target", @"^45\.83\."))),
            Playbook(new SoarAutoBlockDto { Mode = mode, MinDetections = 1, NeverBlock = ["203.0.113.0/24"] }));

        await soar.OnAlertAsync(Alert());

        Assert.Equal(decision, Assert.Single(soar.GetRuns()).AutoDecision);
        Assert.Equal(sent, _out.Bodies.Count);
        Assert.Single(await Recorded("GUARDRAIL." + effect.ToUpperInvariant()));
        if (effect == GuardrailEffects.RequireApproval)
        {
            Assert.Equal(SoarRunStatuses.Completed, (await soar.ApproveAsync(Assert.Single(soar.GetRuns()).Id, "analyst", Justification)).Status);
            Assert.Single(_out.Bodies);
        }
    }

    [Theory]
    [InlineData(GuardrailEffects.RequireApproval, SoarRunStatuses.Completed, 1)]
    [InlineData(GuardrailEffects.Deny, SoarRunStatuses.Failed, 0)]
    public async Task An_Automatic_Block_That_A_New_Rule_Stops_Waits_For_An_Analyst(string effect, string approved, int sent)
    {
        var guardrails = await WithRules();
        async Task<TamperProofReceipt> SaveRuleFirst(TumLogEntry entry)
        {
            await guardrails.SavePackAsync(TenantIds.Default, Pack(Rule("late", GuardrailStages.PreAction, effect, ("action", "block"))), "admin");
            return await _ledger.AppendEntryAsync(entry);
        }

        var soar = Soar(guardrails, Playbook(new SoarAutoBlockDto { Mode = SoarAutoBlockModes.On, MinDetections = 1, NeverBlock = ["203.0.113.0/24"] }),
            RefusingLedger.Over(_ledger, e => e.EventName == "SOAR.AUTO_BLOCK" ? SaveRuleFirst(e) : null));
        await soar.OnAlertAsync(Alert());

        var run = Assert.Single(soar.GetRuns());
        Assert.Equal((SoarRunStatuses.AwaitingApproval, SoarAutoDecisions.Held, "guardrail rule late", null), (run.Status, run.AutoDecision, run.AutoReason, run.DecidedBy));
        Assert.Empty(soar.GetBlocks());
        Assert.Empty(_out.Bodies);

        Assert.Equal(approved, (await soar.ApproveAsync(run.Id, "analyst", Justification)).Status);
        Assert.Equal(sent, _out.Bodies.Count);
    }

    [Fact]
    public async Task A_Rejection_That_Is_Not_Recorded_Yet_Is_Not_Evicted()
    {
        var recording = new TaskCompletionSource<TamperProofReceipt>(TaskCreationOptions.RunContinuationsAsynchronously);
        var soar = Soar(await WithRules(), Playbook(), RefusingLedger.Over(_ledger, e => e.EventName == "SOAR.REJECTED" ? recording.Task : null));
        await soar.OnAlertAsync(Alert());
        string id = Assert.Single(soar.GetRuns()).Id;
        var rejecting = soar.RejectAsync(id, "analyst", Justification);
        for (int i = 0; i < SoarPlaybookService.MaxRuns; i++)
        {
            await soar.OnAlertAsync(Alert());
        }

        Assert.Contains(soar.GetRuns(), r => r.Id == id);
        recording.SetException(new IOException("ledger refused"));
        await Assert.ThrowsAsync<IOException>(() => rejecting);
        Assert.Equal(SoarRunStatuses.AwaitingApproval, soar.GetRuns().Single(r => r.Id == id).Status);
    }

    private sealed class Executor : IContainmentExecutor
    {
        public int Calls { get; private set; }
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult(new ContainmentExecutionResult(true, "done"));
        }
    }

    [Fact]
    public async Task An_Action_The_Ai_Proposed_Is_Checked_When_It_Is_Approved()
    {
        var executor = new Executor();
        var service = new ContainmentApprovalService(_ledger, executor, guardrails: await WithRules(
            Rule("no-ai-revoke", GuardrailStages.PreAction, GuardrailEffects.Deny, ("source", "^ai$"), ("action", "revoke")),
            Rule("ask", GuardrailStages.PreAction, GuardrailEffects.RequireApproval, ("source", "^ai$"))));
        var proposals = (await service.RegisterAsync(new AiThreatAnalysisResponse
        {
            ContainmentProposals =
            [
                new ContainmentProposalDto { Action = ContainmentActionKinds.RevokeSession, Target = "svc-report", Reason = "r" },
                new ContainmentProposalDto { Action = ContainmentActionKinds.IsolateHost, Target = "web-01", Reason = "r" }
            ]
        }, "analyst")).ContainmentProposals;

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ApproveAsync(proposals[0].Id, "analyst", Justification));
        Assert.Equal(0, executor.Calls);
        await service.ApproveAsync(proposals[1].Id, "analyst", Justification);   // the approval that the rule asks for
        Assert.Equal(1, executor.Calls);
        await service.RejectAsync(proposals[0].Id, "analyst", Justification);    // still pending, and a rejection is never held back
    }

    private sealed class Tenants : ITenantContext
    {
        public string TenantId { get; set; } = TenantIds.Default;
    }

    private static AiThreatAnalysisResponse Proposes(string target)
        => new() { ContainmentProposals = [new ContainmentProposalDto { Action = ContainmentActionKinds.RevokeSession, Target = target, Reason = "r" }] };

    [Fact]
    public async Task The_Rules_Of_The_Tenant_That_Proposed_Decide_Whoever_Approves()
    {
        var tenants = new Tenants();
        var options = new TumLogOptions { StorageDirectory = Path.Combine(_dir, "routed") };
        var routed = new TenantRoutedLedger(new TamperProofLogChain(options), options, tenants);
        var guardrails = Guardrails(routed);
        await guardrails.SavePackAsync("tenant-a", Pack(Rule("never", GuardrailStages.PreAction, GuardrailEffects.Deny, ("action", "revoke"))), "admin-a");
        var executor = new Executor();
        var service = new ContainmentApprovalService(routed, executor, guardrails: guardrails);

        tenants.TenantId = "tenant-a";
        string id = Assert.Single((await service.RegisterAsync(Proposes("svc-report"), "a")).ContainmentProposals).Id;
        tenants.TenantId = "tenant-b";
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ApproveAsync(id, "b", Justification));

        Assert.Equal(0, executor.Calls);
        Assert.Contains(await routed.ResolveStorageForTarget("tenant-a").GetRecentEntriesAsync(50), e => e.EventName == "GUARDRAIL.DENY");
    }

    [Fact]
    public async Task A_Decision_And_A_Late_Outcome_Stay_In_The_Ledger_Of_The_Tenant_That_Proposed()
    {
        var tenants = new Tenants();
        bool refuse = true;
        var options = new TumLogOptions { StorageDirectory = Path.Combine(_dir, "routed") };
        var routed = new TenantRoutedLedger(new TamperProofLogChain(options), options, tenants);
        var service = new ContainmentApprovalService(RefusingRoutedLedger.Over(routed, e => refuse && e.EventName == "CONTAINMENT.OUTCOME" ? throw new IOException("ledger refused") : null), new Executor());

        string first = Assert.Single((await service.RegisterAsync(Proposes("svc-report"), "p")).ContainmentProposals).Id;
        tenants.TenantId = "tenant-b";
        string second = Assert.Single((await service.RegisterAsync(Proposes("svc-other"), "b")).ContainmentProposals).Id;
        await service.RejectAsync(first, "b", Justification);
        Assert.Equal(1, service.PendingAuditRecords);
        refuse = false;
        await service.RejectAsync(second, "b", Justification);   // writes what is waiting first

        Assert.Equal(0, service.PendingAuditRecords);
        async Task<string[]> Of(string tenant, string id)
            => [.. (await routed.ResolveStorageForTarget(tenant).GetRecentEntriesAsync(50)).Where(e => e.PayloadSanitized.Contains("proposal=" + id, StringComparison.Ordinal)).Select(e => e.EventName).Order()];
        string[] both = ["CONTAINMENT.OUTCOME", "CONTAINMENT.REJECTED"];
        Assert.Equal(both, await Of(TenantIds.Default, first));
        Assert.Empty(await Of("tenant-b", first));
        Assert.Equal(both, await Of("tenant-b", second));
    }

    [Fact]
    public async Task An_Approval_During_A_Rejection_That_Fails_Is_Still_Checked()
    {
        var recording = new TaskCompletionSource<TamperProofReceipt>(TaskCreationOptions.RunContinuationsAsynchronously);
        var ledger = RefusingLedger.Over(_ledger, e => e.EventName == "CONTAINMENT.REJECTED" ? recording.Task : null);
        var service = new ContainmentApprovalService(ledger, new Executor(), guardrails: await WithRules(Rule("never", GuardrailStages.PreAction, GuardrailEffects.Deny, ("action", "revoke"))));
        string id = Assert.Single((await service.RegisterAsync(Proposes("svc-report"), "analyst")).ContainmentProposals).Id;

        var rejecting = service.RejectAsync(id, "one", Justification);
        Assert.Equal(ContainmentStatuses.Rejected, Assert.Single(service.List()).Status);
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => service.ApproveAsync(id, "two", Justification));
        Assert.Contains("guardrail rule never", refused.Message, StringComparison.Ordinal);

        recording.SetException(new IOException("ledger refused"));
        await Assert.ThrowsAsync<IOException>(() => rejecting);
        Assert.Equal(ContainmentStatuses.Pending, Assert.Single(service.List()).Status);
    }

    [Fact]
    public async Task The_Api_Needs_Both_Permissions_Keeps_Tenants_Apart_And_Reaches_The_Ai_Gate()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        string adminPassword = "Auto!" + Guid.NewGuid().ToString("N");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = Path.Combine(_dir, "server"),
            ["Siem:RulesDirectory"] = "nonexistent_rules_guardrails",
            ["Siem:SoarWebhookSigningKey"] = _options.Value.SoarWebhookSigningKey,
            ["Siem:Tenancy:Enabled"] = "true",
            ["Auth:SigningKey"] = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"),
            ["Auth:AdminPassword"] = adminPassword
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(GuardrailsController).Assembly);
        await using var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();

        async Task<HttpClient> LoginAsync(string user, string password)
        {
            var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var login = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password })).Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
            return client;
        }

        using var admin = await LoginAsync("admin", adminPassword);
        async Task<HttpClient> UserAsync(string name, string tenant, params string[] permissions)
        {
            string password = "User!A1" + Guid.NewGuid().ToString("N");
            var created = await admin.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = name, Password = password, Role = AdminUserRoles.SocAnalyst, TenantId = tenant, IsActive = true, Permissions = permissions
            });
            Assert.True(created.IsSuccessStatusCode, await created.Content.ReadAsStringAsync());
            return await LoginAsync(name, password);
        }

        const string url = "/api/ai/guardrails";
        var pack = Pack(Rule("falcon", GuardrailStages.PreLlm, GuardrailEffects.Deny, ("text", "falcon")));
        using var onlyAi = await UserAsync("only-ai", TenantIds.Default, SiemPermissions.AiAnalyze, SiemPermissions.AiConfigure);
        using var onlyAlerts = await UserAsync("only-alerts", TenantIds.Default, SiemPermissions.AlertsRead, SiemPermissions.AlertsManage);
        Assert.Equal(HttpStatusCode.Forbidden, (await onlyAi.PutAsJsonAsync(url, pack)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await onlyAlerts.PutAsJsonAsync(url, pack)).StatusCode);

        using var tenant = await UserAsync("tenant-a-lead", "tenant-a", SiemPermissions.AiAnalyze, SiemPermissions.AiConfigure, SiemPermissions.AlertsRead, SiemPermissions.AlertsManage);
        Assert.Equal(HttpStatusCode.OK, (await tenant.PutAsJsonAsync(url, pack)).StatusCode);
        Assert.Single((await tenant.GetFromJsonAsync<GuardrailPackDto>(url))!.Rules);
        Assert.Empty((await admin.GetFromJsonAsync<GuardrailPackDto>(url))!.Rules);

        // A save from an older version is refused and says so; without a version it replaces, as before.
        async Task<HttpResponseMessage> SaveFromAsync(string version, GuardrailPackDto next)
        {
            using var request = new HttpRequestMessage(HttpMethod.Put, url) { Content = JsonContent.Create(next) };
            Assert.True(request.Headers.TryAddWithoutValidation("If-Match", version));
            return await tenant.SendAsync(request);
        }

        string first = (await tenant.GetAsync(url)).Headers.ETag!.ToString();
        var second = await SaveFromAsync("W/" + first, Pack() with { Justification = "The rule is not needed any more." });
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(HttpStatusCode.PreconditionFailed, (await SaveFromAsync(first, Pack())).StatusCode);
        Assert.Equal((await tenant.GetAsync(url)).Headers.ETag, second.Headers.ETag);
        Assert.Equal(HttpStatusCode.OK, (await SaveFromAsync(second.Headers.ETag!.ToString(), pack)).StatusCode);

        // A misspelt property is refused and the saved rules stay.
        using var misspelt = new StringContent("{\"rules\":[{\"id\":\"x1\",\"stage\":\"pre-llm\",\"efect\":\"deny\",\"match\":{\"text\":\"a\"}}]}", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.BadRequest, (await tenant.PutAsync(url, misspelt)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await tenant.PutAsJsonAsync(url, Pack(Rule("x1", GuardrailStages.PreLlm, "allow", ("text", "a"))))).StatusCode);
        Assert.Equal("falcon", Assert.Single((await tenant.GetFromJsonAsync<GuardrailPackDto>(url))!.Rules).Id);

        var tried = await tenant.PostAsJsonAsync(url + "/dry-run", new GuardrailDryRunRequest { Stage = GuardrailStages.PreLlm, Fields = new() { ["text"] = "Falcon" } });
        Assert.Equal(GuardrailEffects.Deny, (await tried.Content.ReadFromJsonAsync<GuardrailVerdict>())!.Effect);

        // The registered services use the rules: port 9 answers nobody, so only the rule can explain a 400.
        async Task<HttpResponseMessage> AnalyzeAsync(HttpClient who)
        {
            var saved = await who.PutAsJsonAsync("/api/ai/config", new UpdateAiProviderConfigRequest { Enabled = true, Provider = "ollama", BaseUrl = "http://127.0.0.1:9", Model = "m", TimeoutSeconds = 5 });
            Assert.True(saved.IsSuccessStatusCode, await saved.Content.ReadAsStringAsync());
            return await who.PostAsJsonAsync("/api/ai/analyze", Event("GET /falcon"));
        }

        var denied = await AnalyzeAsync(tenant);
        Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
        Assert.Contains("guardrail rule falcon", await denied.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.NotEqual(HttpStatusCode.BadRequest, (await AnalyzeAsync(admin)).StatusCode);

        // And the registered playbook service.
        Assert.Equal(HttpStatusCode.OK, (await tenant.PutAsJsonAsync(url, Pack(Rule("ask", GuardrailStages.PreAction, GuardrailEffects.RequireApproval, ("action", "block"))) with { Justification = Justification })).StatusCode);
        var soar = app.Services.GetRequiredService<SoarPlaybookService>();
        soar.UpsertPlaybook(Playbook(new SoarAutoBlockDto { Mode = SoarAutoBlockModes.On, MinDetections = 1, NeverBlock = ["203.0.113.0/24"] }), "admin");
        using (TenantScope.Use("tenant-a"))
        {
            await soar.OnAlertAsync(Alert());
        }

        Assert.Equal("guardrail rule ask", Assert.Single(soar.GetRuns()).AutoReason);
        await app.StopAsync();
    }
}
