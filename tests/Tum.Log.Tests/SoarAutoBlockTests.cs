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
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Operations;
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

/// <summary>Opt-in automatic temporary IP blocks: trial, the checks before a block, its end, and who may switch it on.</summary>
public sealed class SoarAutoBlockTests : IDisposable
{
    private const string Key = "soar-webhook-signing-key-0123456789abcdef";
    private const string Attacker = "45.83.64.9";

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 28, 4, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Hook : HttpMessageHandler, IHttpClientFactory
    {
        public List<string> Bodies { get; } = [];
        public Func<string, HttpStatusCode> Answer { get; set; } = _ => HttpStatusCode.OK;
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            return new HttpResponseMessage(Answer(Bodies[^1]));
        }
    }

    private sealed class Channels : IAlertDispatcher
    {
        public List<AlertNotification> Sent { get; } = [];
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Sent.Add(alert);
            return Task.FromResult(1);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private readonly string _dir = Directory.CreateTempSubdirectory("soar_auto_").FullName;
    private readonly Clock _clock = new();
    private readonly Hook _hook = new();
    private readonly Channels _channels = new();
    private readonly ITamperProofLogStorage _ledger;

    public SoarAutoBlockTests() => _ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(_dir, "ledger") });

    public void Dispose()
    {
        (_ledger as IDisposable)?.Dispose();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static SoarPlaybookDto Playbook(string mode = SoarAutoBlockModes.On, int detections = 1, int perHour = 10) => new()
    {
        Id = "sqli-auto",
        Name = "Block SQLi source",
        Trigger = new SoarTriggerDto { RuleIds = ["web-sqli"] },
        Steps = [new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.ClientIp }],
        WebhookUrl = "https://soar.example.test/hook",
        AutoBlock = new SoarAutoBlockDto { Mode = mode, MinDetections = detections, MaxPerHour = perHour, NeverBlock = ["45.83.65.0/24", "2a00:1450::1"] }
    };

    private static AlertNotification Alert(string ip = Attacker) => new()
    {
        Title = "SQLi", SeverityBand = RiskSeverityBand.High, ClientIp = ip, StandardAction = "BLOCK", MatchedRules = [new SigmaMatchResult { RuleId = "web-sqli" }]
    };

    private (SoarPlaybookService Soar, SoarTriggerDispatcher Dispatcher) Build(ITamperProofLogStorage? ledger = null, string? key = Key, OtActuationLock? ot = null)
    {
        var soar = new SoarPlaybookService(ledger ?? _ledger, _hook, Options.Create(new SiemServerOptions { StorageDirectory = _dir, SoarWebhookSigningKey = key }),
            NullLogger<SoarPlaybookService>.Instance, _clock, ot);
        return (soar, new SoarTriggerDispatcher(_channels, soar, NullLogger<SoarTriggerDispatcher>.Instance));
    }

    private async Task<List<string>> LedgerEventsAsync() => (await _ledger.GetRecentEntriesAsync(100)).Select(e => e.EventName).ToList();

    [Fact]
    public async Task A_Source_Detected_Often_Enough_Is_Blocked_Then_Unblocked_When_It_Expires()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(detections: 3), "admin");

        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());
        Assert.Empty(_hook.Bodies);
        await dispatcher.DispatchAlertAsync(Alert());

        string sent = Assert.Single(_hook.Bodies);
        Assert.Contains("\"action\":\"block-ip\"", sent, StringComparison.Ordinal);
        Assert.Contains($"\"target\":\"{Attacker}\"", sent, StringComparison.Ordinal);
        Assert.Contains("\"expiresAtUtc\":\"2026-12-28T04:15:00", sent, StringComparison.Ordinal);
        var run = Assert.Single(soar.GetRuns(SoarRunStatuses.Completed));
        Assert.Equal((SoarAutoDecisions.Blocked, SoarPlaybookService.AutoActor), (run.AutoDecision, run.DecidedBy));
        Assert.Contains(_channels.Sent, a => a.StandardAction == "SOAR_AUTO_BLOCK:" + run.Id && a.Title.Contains("blocked automatically for 15 min", StringComparison.Ordinal));
        Assert.Contains("SOAR.AUTO_BLOCK", await LedgerEventsAsync());

        _clock.Now = _clock.Now.AddMinutes(14);
        Assert.Equal(0, await soar.ReleaseExpiredAsync());
        _clock.Now = _clock.Now.AddMinutes(1);
        Assert.Equal(1, await soar.ReleaseExpiredAsync());
        Assert.Equal(0, await soar.ReleaseExpiredAsync());

        Assert.Equal(2, _hook.Bodies.Count);
        Assert.Contains("\"action\":\"unblock-ip\"", _hook.Bodies[1], StringComparison.Ordinal);
        Assert.Contains($"\"deliveryId\":\"{run.Id}.release\"", _hook.Bodies[1], StringComparison.Ordinal);
        Assert.Equal("expiry", Assert.Single(soar.GetBlocks()).ReleasedBy);
        Assert.Contains("SOAR.RELEASED", await LedgerEventsAsync());
    }

    [Fact]
    public async Task Detections_Outside_The_Window_Or_From_Another_Source_Do_Not_Add_Up()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(detections: 2), "admin");

        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert("45.83.64.10"));
        _clock.Now = _clock.Now.AddMinutes(11);
        await dispatcher.DispatchAlertAsync(Alert());

        Assert.Empty(_hook.Bodies);
        Assert.All(soar.GetRuns(), r => Assert.Equal((SoarRunStatuses.AwaitingApproval, (string?)null), (r.Status, r.AutoDecision)));
    }

    [Fact]
    public async Task Repeats_That_Deduplication_Folds_Still_Count()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(detections: 3), "admin");
        var dedup = new AlertDeduplicationService(Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_dir, "dedup") }), timeProvider: _clock);
        var front = new AlertDeduplicatingDispatcher(dispatcher, dedup, null, soar.OnRepeatedAlertAsync);

        for (int i = 0; i < 3; i++)
        {
            await front.DispatchAlertAsync(Alert());
        }

        Assert.Equal(SoarAutoDecisions.Blocked, Assert.Single(soar.GetRuns()).AutoDecision);
        Assert.Single(_hook.Bodies);
    }

    [Fact]
    public async Task A_Trial_Blocks_Nothing_And_Leaves_The_Decision_To_An_Analyst()
    {
        var (soar, dispatcher) = Build(key: null);
        soar.UpsertPlaybook(Playbook(SoarAutoBlockModes.Trial), "admin");

        await dispatcher.DispatchAlertAsync(Alert());

        Assert.Empty(_hook.Bodies);
        var run = Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval));
        Assert.Equal(SoarAutoDecisions.WouldBlock, run.AutoDecision);
        Assert.True(Assert.Single(soar.GetBlocks()).Trial);
        Assert.Contains("SOAR.AUTO_WOULD_BLOCK", await LedgerEventsAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => soar.ReleaseBlockAsync(run.Id, "analyst"));

        await soar.RejectAsync(run.Id, "analyst", "Our own scanner, not an attack");
        _clock.Now = _clock.Now.AddMinutes(16);
        await soar.ReleaseExpiredAsync();
        Assert.Empty(_hook.Bodies);
        Assert.Contains(await _ledger.GetRecentEntriesAsync(100), e => e.EventName == "SOAR.REJECTED" && e.PayloadSanitized!.Contains("auto=would-block", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("10.1.2.3", "not a public IP")]
    [InlineData("127.0.0.1", "not a public IP")]
    [InlineData("0.0.0.0", "not a public IP")]
    [InlineData("web-frontend", "not a public IP")]
    [InlineData("45.83.65.77", "never-block list")]
    [InlineData("::ffff:45.83.65.77", "never-block list")]
    [InlineData("2a00:1450:0:0:0:0:0:1", "never-block list")]
    [InlineData("45.83.66.5", "protected OT asset")]
    public async Task A_Protected_Or_Internal_Source_Waits_For_An_Analyst(string ip, string reason)
    {
        var (soar, dispatcher) = Build(ot: new OtActuationLock(["45.83.66.0/24"]));
        soar.UpsertPlaybook(Playbook(), "admin");

        await dispatcher.DispatchAlertAsync(Alert(ip));

        Assert.Empty(_hook.Bodies);
        var run = Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval));
        Assert.Equal(SoarAutoDecisions.Held, run.AutoDecision);
        Assert.Contains(reason, run.AutoReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Above_The_Hourly_Limit_Runs_Wait_For_An_Analyst()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(perHour: 2), "admin");

        for (int i = 1; i <= 3; i++)
        {
            await dispatcher.DispatchAlertAsync(Alert($"45.83.64.{i}"));
        }

        Assert.Equal(2, _hook.Bodies.Count);
        Assert.Contains("limit of 2", Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).AutoReason, StringComparison.Ordinal);

        // Still counted after a restart and after the blocks have ended.
        _clock.Now = _clock.Now.AddMinutes(20);
        await soar.ReleaseExpiredAsync();
        var (_, restarted) = Build();
        int before = _hook.Bodies.Count;
        await restarted.DispatchAlertAsync(Alert("45.83.64.4"));
        Assert.Equal(before, _hook.Bodies.Count);

        _clock.Now = _clock.Now.AddMinutes(41);
        await restarted.DispatchAlertAsync(Alert("45.83.64.5"));
        Assert.Equal(before + 1, _hook.Bodies.Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_Change_By_An_Administrator_Wins_Over_A_Waiting_Run(bool delete)
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(detections: 2), "admin");
        await dispatcher.DispatchAlertAsync(Alert());

        if (delete)
        {
            soar.DeletePlaybook("sqli-auto", "admin");
        }
        else
        {
            soar.UpsertPlaybook(Playbook(SoarAutoBlockModes.Trial, detections: 2), "admin");
        }

        await soar.OnRepeatedAlertAsync(Alert());

        Assert.Empty(_hook.Bodies);
        Assert.Equal(SoarRunStatuses.AwaitingApproval, Assert.Single(soar.GetRuns()).Status);
    }

    [Fact]
    public async Task Nothing_Is_Blocked_Without_A_Ledger_Record()
    {
        var ledger = System.Reflection.DispatchProxy.Create<ITamperProofLogStorage, SoarPlaybookTests.FlakyLedger>();
        var control = (SoarPlaybookTests.FlakyLedger)(object)ledger;
        control.Inner = _ledger;
        var (soar, dispatcher) = Build(ledger);
        soar.UpsertPlaybook(Playbook(), "admin");

        control.FailAppends = true;
        await dispatcher.DispatchAlertAsync(Alert());

        Assert.Empty(_hook.Bodies);
        Assert.Empty(soar.GetBlocks());
        var run = Assert.Single(soar.GetRuns());
        Assert.Equal((SoarRunStatuses.AwaitingApproval, SoarAutoDecisions.Held), (run.Status, run.AutoDecision));
    }

    [Fact]
    public async Task A_Refused_Unblock_Is_Reported_Once_And_Tried_Again()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        string id = Assert.Single(soar.GetRuns()).Id;

        _hook.Answer = _ => HttpStatusCode.ServiceUnavailable;
        Assert.Null((await soar.ReleaseBlockAsync(id, "analyst")).ReleasedAtUtc);
        Assert.Equal(0, await soar.ReleaseExpiredAsync());
        Assert.Single(_channels.Sent, a => a.SeverityBand == RiskSeverityBand.Critical && a.Title.Contains("still blocked", StringComparison.Ordinal));

        _hook.Answer = _ => HttpStatusCode.OK;
        Assert.Equal(1, await soar.ReleaseExpiredAsync());
        var block = Assert.Single(soar.GetBlocks());
        Assert.Equal(2, block.ReleaseFailures);
        Assert.NotNull(block.ReleasedAtUtc);
        await Assert.ThrowsAsync<KeyNotFoundException>(() => soar.ReleaseBlockAsync(id, "analyst"));
    }

    [Fact]
    public async Task A_Block_With_An_Unknown_Outcome_Still_Ends_After_A_Restart()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        _hook.Answer = _ => throw new HttpRequestException("connection reset");
        await dispatcher.DispatchAlertAsync(Alert());
        Assert.Contains(_channels.Sent, a => a.Title.Contains($"Automatic block of {Attacker} failed", StringComparison.Ordinal));

        _hook.Answer = _ => HttpStatusCode.OK;
        _clock.Now = _clock.Now.AddMinutes(16);
        Assert.Equal(1, await Build().Soar.ReleaseExpiredAsync());
        Assert.Contains("unblock-ip", _hook.Bodies[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Analysts_Block_Is_Never_Ended_By_Automation()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());   // already blocked, so this one waits
        var waiting = Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval));
        Assert.Contains("already blocked", waiting.AutoReason, StringComparison.Ordinal);

        await soar.ApproveAsync(waiting.Id, "analyst", "Confirmed attacker, block for good");
        Assert.DoesNotContain("expiresAtUtc", _hook.Bodies[^1], StringComparison.Ordinal);
        _clock.Now = _clock.Now.AddMinutes(90);
        Assert.Equal(0, await soar.ReleaseExpiredAsync());
        await dispatcher.DispatchAlertAsync(Alert());   // must not start a temporary block that would end the analyst's

        Assert.DoesNotContain(_hook.Bodies, b => b.Contains("unblock-ip", StringComparison.Ordinal));
        Assert.Equal(2, _hook.Bodies.Count);
        Assert.NotNull((await soar.ReleaseBlockAsync(waiting.Id, "analyst")).ReleasedAtUtc);
    }

    [Fact]
    public async Task A_Failure_The_Automation_Reports_For_An_Unblock_Is_Raised()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        string id = Assert.Single(soar.GetRuns()).Id;
        await soar.ReleaseBlockAsync(id, "analyst");

        long ts = _clock.Now.ToUnixTimeSeconds();
        string body = $"{{\"deliveryId\":\"{id}.release\",\"status\":\"failed\",\"detail\":\"rule locked\"}}";
        var run = await soar.RecordCallbackAsync(id, ts.ToString(System.Globalization.CultureInfo.InvariantCulture), SoarPlaybookService.Sign(Key, ts, body), body);

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Contains(_channels.Sent, a => a.SeverityBand == RiskSeverityBand.Critical && a.Title.Contains($"{Attacker} is still blocked", StringComparison.Ordinal));
    }

    public static TheoryData<string, SoarPlaybookDto> UnsafePlaybooks()
    {
        var p = Playbook();
        var a = p.AutoBlock!;
        return new TheoryData<string, SoarPlaybookDto>
        {
            { "autoBlock.mode", p with { AutoBlock = a with { Mode = "ON!" } } },
            { "always need an analyst", p with { Steps = [.. p.Steps, new SoarStepDto { Action = SoarActionKinds.RevokeSessions, Target = SoarTargets.User }] } },
            { "always need an analyst", p with { Steps = [new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.Host }] } },
            { "named rule ids", p with { Trigger = new SoarTriggerDto { MinSeverity = "High" } } },
            { "must be 1-60", p with { AutoBlock = a with { Minutes = 61 } } },
            { "maxPerHour 1-100", p with { AutoBlock = a with { MaxPerHour = 0 } } },
            { "CIDR", p with { AutoBlock = a with { NeverBlock = ["office"] } } },
            { "neverBlock list", p with { AutoBlock = a with { NeverBlock = [] } } },
            { "analyst approval", p with { RequiresApproval = false } }
        };
    }

    [Theory]
    [MemberData(nameof(UnsafePlaybooks))]
    public void An_Unsafe_Automatic_Playbook_Is_Refused(string message, SoarPlaybookDto playbook)
        => Assert.Contains(message, Assert.Throws<ArgumentException>(() => Build().Soar.UpsertPlaybook(playbook, "admin")).Message, StringComparison.Ordinal);

    [Fact]
    public void Blocking_Automatically_Needs_A_Signing_Key()
        => Assert.Contains("SoarWebhookSigningKey", Assert.Throws<ArgumentException>(() => Build(key: null).Soar.UpsertPlaybook(Playbook(), "admin")).Message, StringComparison.Ordinal);

    [Fact]
    public async Task Switching_It_On_Takes_The_Approval_Permission_And_Tenants_Cannot_Release_Each_Others_Blocks()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        string adminPassword = "Auto!" + Guid.NewGuid().ToString("N");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = Path.Combine(_dir, "server"),
            ["Siem:RulesDirectory"] = "nonexistent_rules_soar",
            ["Siem:SoarWebhookSigningKey"] = Key,
            ["Siem:Tenancy:Enabled"] = "true",
            ["Auth:SigningKey"] = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"),
            ["Auth:AdminPassword"] = adminPassword
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(SoarController).Assembly);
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

        using var manager = await UserAsync("manager", TenantIds.Default, SiemPermissions.AlertsRead, SiemPermissions.AlertsManage);
        Assert.Equal(HttpStatusCode.Forbidden, (await manager.PutAsJsonAsync("/api/soar/playbooks/sqli-auto", Playbook())).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await manager.PutAsJsonAsync("/api/soar/playbooks/sqli-auto", Playbook(SoarAutoBlockModes.Trial))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/api/soar/playbooks/sqli-auto", Playbook())).StatusCode);

        // The webhook host does not resolve, so the block's outcome is unknown and it stays registered.
        using (TenantScope.Use("tenant-a"))
        {
            await app.Services.GetRequiredService<SoarPlaybookService>().OnAlertAsync(Alert());
        }

        // A SOC analyst has no alerts:read by default, but must see what they are asked to approve.
        using var analyst = await UserAsync("soc_a", "tenant-a", SiemPermissions.IncidentsWrite);
        var seen = Assert.Single((await analyst.GetFromJsonAsync<List<SoarRunDto>>("/api/soar/runs"))!);
        Assert.Null(seen.Definition.WebhookUrl);
        Assert.Equal(Attacker, Assert.Single((await analyst.GetFromJsonAsync<List<SoarBlockDto>>("/api/soar/blocks"))!).Ip);
        Assert.NotNull(Assert.Single((await admin.GetFromJsonAsync<List<SoarRunDto>>("/api/soar/runs"))!).Definition.WebhookUrl);
        using var auditor = await UserAsync("audit_a", "tenant-a", SiemPermissions.IncidentsRead);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.GetAsync("/api/soar/runs")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.GetAsync("/api/soar/blocks")).StatusCode);

        using var other = await UserAsync("soc_b", "tenant-b", SiemPermissions.AlertsRead, SiemPermissions.IncidentsWrite);
        Assert.Empty((await other.GetFromJsonAsync<List<SoarBlockDto>>("/api/soar/blocks"))!);
        var block = Assert.Single((await admin.GetFromJsonAsync<List<SoarBlockDto>>("/api/soar/blocks"))!);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.PostAsync($"/api/soar/blocks/{block.RunId}/release", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await manager.PostAsync($"/api/soar/blocks/{block.RunId}/release", null)).StatusCode);
        Assert.Equal(HttpStatusCode.BadGateway, (await admin.PostAsync($"/api/soar/blocks/{block.RunId}/release", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync("/api/soar/blocks/none/release", null)).StatusCode);
        await app.StopAsync();
    }
}
