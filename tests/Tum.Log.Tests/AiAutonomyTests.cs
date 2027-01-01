// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>How much the AI may do on its own, and the written reason that loosening a guardrail takes.</summary>
public sealed class AiAutonomyTests : IDisposable
{
    private const string Reason = "agreed in the change meeting";
    private readonly string _dir = Directory.CreateTempSubdirectory("autonomy_").FullName;
    private readonly TamperProofLogChain _ledger;
    private readonly GuardrailService _guardrails;
    private readonly IncidentManagementService _incidents;

    public AiAutonomyTests()
    {
        _ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(_dir, "ledger") });
        var options = Options.Create(new SiemServerOptions { StorageDirectory = _dir });
        _guardrails = new GuardrailService(_ledger, options, NullLogger<GuardrailService>.Instance);
        _incidents = new IncidentManagementService(options, NullLogger<IncidentManagementService>.Instance);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static GuardrailRuleDto Rule(string id, string effect = GuardrailEffects.Deny, string pattern = "falcon", string? description = null)
        => new() { Id = id, Stage = GuardrailStages.PreAction, Effect = effect, Description = description, Match = new() { ["target"] = pattern } };

    private Task<GuardrailPackDto> Save(string autonomy, string? justification = null, params GuardrailRuleDto[] rules)
        => _guardrails.SavePackAsync(TenantIds.Default, new GuardrailPackDto { Autonomy = autonomy, Justification = justification, Rules = [.. rules] }, "admin");

    private async Task<TumLogEntry[]> Recorded(string prefix)
        => [.. (await _ledger.GetRecentEntriesAsync(100)).Where(e => e.EventName.StartsWith(prefix, StringComparison.Ordinal))];

    private static AiThreatAnalysisResponse Analysis(string severity = "High", bool grounded = true, string logId = "log-1") => new()
    {
        AnalysisId = Guid.NewGuid().ToString("N"),
        SeverityAssessment = severity,
        AttackClassification = "Web Shell",
        Summary = "A web shell was uploaded.",
        EvidenceRefs = [new AiEvidenceReference { LogId = logId, Claim = "upload", Grounded = grounded }],
        HasUngroundedClaims = !grounded,
        ContainmentProposals = [new ContainmentProposalDto { Action = ContainmentActionKinds.IsolateHost, Target = "web-01", Reason = "r" }]
    };

    [Theory]
    [InlineData("the level goes up", "observe becomes suggest")]
    [InlineData("a rule goes", "Rule one is removed")]
    [InlineData("an effect is weaker", "deny becomes warn")]
    [InlineData("a pattern differs", "Rule one applies to something else")]
    public async Task A_Change_That_Loosens_Needs_A_Written_Reason_Which_The_Ledger_Keeps(string change, string conflict)
    {
        await Save(AiAutonomyLevels.Observe, null, Rule("one"));
        Task<GuardrailPackDto> Loosen(string? why) => change switch
        {
            "the level goes up" => Save(AiAutonomyLevels.Suggest, why, Rule("one")),
            "a rule goes" => Save(AiAutonomyLevels.Observe, why, Rule("two")),
            "an effect is weaker" => Save(AiAutonomyLevels.Observe, why, Rule("one", GuardrailEffects.Warn)),
            _ => Save(AiAutonomyLevels.Observe, why, Rule("one", pattern: "falcon-only-this"))
        };

        var refused = await Assert.ThrowsAsync<GovernanceConflictException>(() => Loosen(null));
        Assert.Contains(conflict, Assert.Single(refused.Conflicts), StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentException>(() => Loosen("short"));
        Assert.Equal(AiAutonomyLevels.Observe, _guardrails.AutonomyOf(TenantIds.Default));
        Assert.Equal(GuardrailEffects.Deny, Assert.Single(_guardrails.GetPack(TenantIds.Default).Rules).Effect);

        var saved = await Loosen(Reason);
        Assert.Null(saved.Justification);
        Assert.DoesNotContain(Reason, await File.ReadAllTextAsync(Path.Combine(_dir, GuardrailService.FileName)), StringComparison.Ordinal);
        string sealedAs = Assert.Single(await Recorded("GUARDRAIL.GOVERNANCE_OVERRIDE")).PayloadSanitized;
        Assert.Contains(conflict, sealedAs, StringComparison.Ordinal);
        Assert.Contains(Reason, sealedAs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tightening_Needs_No_Reason()
    {
        Assert.Equal(AiAutonomyLevels.Suggest, _guardrails.AutonomyOf(TenantIds.Default));   // as before there was a setting
        await Save(AiAutonomyLevels.Suggest, null, Rule("one", GuardrailEffects.Warn));
        await Save(AiAutonomyLevels.Observe, null, Rule("one", description: "stricter"), Rule("two"));
        Assert.Empty(await Recorded("GUARDRAIL.GOVERNANCE_OVERRIDE"));
        await Assert.ThrowsAsync<ArgumentException>(() => Save("full", Reason));
    }

    [Fact]
    public async Task Rules_That_Cannot_Be_Read_Leave_The_Ai_The_Least()
    {
        await Save(AiAutonomyLevels.Assist, Reason);
        await File.WriteAllTextAsync(Path.Combine(_dir, GuardrailService.FileName), "{");
        var broken = new GuardrailService(_ledger, Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<GuardrailService>.Instance);
        Assert.Equal(AiAutonomyLevels.Observe, broken.AutonomyOf(TenantIds.Default));
        await Assert.ThrowsAsync<GovernanceConflictException>(() => broken.SavePackAsync(TenantIds.Default, new GuardrailPackDto(), "admin"));
    }

    [Fact]
    public async Task The_Api_Lists_The_Conflicts()
    {
        await Save(AiAutonomyLevels.Observe);
        var controller = new GuardrailsController(_guardrails) { ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() } };
        var refused = Assert.IsType<ProblemDetails>(Assert.IsType<ConflictObjectResult>(await controller.Put(new GuardrailPackDto { Autonomy = AiAutonomyLevels.Assist }, default)).Value);
        Assert.Contains("observe becomes assist", JsonSerializer.Serialize(refused.Extensions["conflicts"]), StringComparison.Ordinal);
        Assert.IsType<OkObjectResult>(await controller.Put(new GuardrailPackDto { Autonomy = AiAutonomyLevels.Assist, Justification = Reason }, default));
    }

    [Fact]
    public async Task Observe_Withholds_What_The_Ai_Recommends_And_Says_So()
    {
        await Save(AiAutonomyLevels.Observe);
        var service = new ContainmentApprovalService(_ledger, guardrails: _guardrails, incidents: _incidents);
        var analysis = Analysis();
        var answer = await service.RegisterAsync(analysis, "analyst");

        Assert.Empty(answer.ContainmentProposals);
        Assert.Equal(1, answer.ContainmentWithheld);
        Assert.Empty(service.List());
        Assert.Empty(_incidents.ListIncidents().Items);
        Assert.Equal(AiDecisionTrailDto.CorrelationPrefix + analysis.AnalysisId, Assert.Single(await Recorded("CONTAINMENT.")).CorrelationId);
    }

    [Fact]
    public async Task Suggest_Proposes_And_Opens_No_Case()
    {
        var service = new ContainmentApprovalService(_ledger, guardrails: _guardrails, incidents: _incidents);
        var answer = await service.RegisterAsync(Analysis(), "analyst");
        Assert.Equal(ContainmentStatuses.Pending, Assert.Single(answer.ContainmentProposals).Status);
        Assert.Null(answer.IncidentId);
        Assert.Empty(_incidents.ListIncidents().Items);
    }

    [Fact]
    public async Task Assist_Opens_One_Case_And_Containment_Still_Waits_For_A_Person()
    {
        await Save(AiAutonomyLevels.Assist, Reason);
        var service = new ContainmentApprovalService(_ledger, guardrails: _guardrails, incidents: _incidents);
        var answer = await service.RegisterAsync(Analysis(), "analyst");

        Assert.Equal(ContainmentStatuses.Pending, Assert.Single(answer.ContainmentProposals).Status);
        var opened = Assert.Single(_incidents.ListIncidents().Items);
        Assert.Equal((answer.IncidentId, "High", ContainmentApprovalService.CaseActor), (opened.IncidentId, opened.Severity, opened.CreatedBy));
        Assert.Equal(["log-1"], opened.RelatedLogIds);
        Assert.Equal(["AI.CASE_OPENED", "AI.CASE_OPENING"], (await Recorded("AI.CASE")).Select(e => e.EventName).Order());

        Assert.Equal(opened.IncidentId, (await service.RegisterAsync(Analysis("Critical"), "analyst")).IncidentId);   // the same event
        Assert.Single(_incidents.ListIncidents().Items);
    }

    [Theory]
    [InlineData("Medium", true)]
    [InlineData("Unknown", true)]
    [InlineData("Critical", false)]
    public async Task Assist_Opens_No_Case_For_What_Is_Minor_Or_Not_Backed_By_Evidence(string severity, bool grounded)
    {
        await Save(AiAutonomyLevels.Assist, Reason);
        var service = new ContainmentApprovalService(_ledger, guardrails: _guardrails, incidents: _incidents);
        Assert.Null((await service.RegisterAsync(Analysis(severity, grounded), "analyst")).IncidentId);
        Assert.Empty(_incidents.ListIncidents().Items);
    }

    [Fact]
    public async Task No_Case_Without_A_Ledger_Entry_And_A_Case_That_Fails_Leaves_The_Answer()
    {
        await Save(AiAutonomyLevels.Assist, Reason);
        var refusing = GuardrailTests.RefusingLedger.Over(_ledger, e => e.EventName == "AI.CASE_OPENING" ? Task.FromException<TamperProofReceipt>(new IOException("ledger refused")) : null);
        await Assert.ThrowsAsync<AiDecisionNotRecordedException>(() =>
            new ContainmentApprovalService(refusing, guardrails: _guardrails, incidents: _incidents).RegisterAsync(Analysis(), "analyst"));
        Assert.Empty(_incidents.ListIncidents().Items);

        var tooMany = Analysis() with { AttackClassification = "x", Summary = new string('y', 5_000) };
        var answer = await new ContainmentApprovalService(_ledger, guardrails: _guardrails, incidents: _incidents).RegisterAsync(tooMany, "analyst");
        Assert.NotNull(answer.IncidentId);   // a long summary is cut, not refused
    }
}
