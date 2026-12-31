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
using Tum.Siem.Server.Cli;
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
        public string LastUrl { get; private set; } = string.Empty;
        public Func<string, HttpStatusCode> Answer { get; set; } = _ => HttpStatusCode.OK;
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = await request.Content!.ReadAsStringAsync(cancellationToken);
            lock (Bodies)
            {
                Bodies.Add(body);
                LastUrl = request.RequestUri!.ToString();
            }

            return new HttpResponseMessage(Answer(body));
        }
    }

    private sealed class Channels : IAlertDispatcher
    {
        public List<AlertNotification> Sent { get; } = [];
        public void RegisterChannel(AlertChannelConfig channel) { }
        public List<string?> Tenants { get; } = [];
        public bool Down { get; set; }
        public Action<AlertNotification>? OnSend { get; set; }
        public Task Answer { get; set; } = Task.CompletedTask;
        public async Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            OnSend?.Invoke(alert);
            if (Down || alert.RiskScore < 70)
            {
                return 0;   // the default minimum of a real channel
            }

            Sent.Add(alert);
            Tenants.Add(TenantScope.Current);
            await Answer;
            return 1;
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
        Title = "SQLi", SeverityBand = RiskSeverityBand.High, RiskScore = 90, ClientIp = ip, StandardAction = "BLOCK", MatchedRules = [new SigmaMatchResult { RuleId = "web-sqli" }]
    };

    private (SoarPlaybookService Soar, SoarTriggerDispatcher Dispatcher) Build(ITamperProofLogStorage? ledger = null, string? key = Key, OtActuationLock? ot = null)
    {
        var soar = new SoarPlaybookService(ledger ?? _ledger, _hook, Options.Create(new SiemServerOptions { StorageDirectory = _dir, SoarWebhookSigningKey = key }),
            NullLogger<SoarPlaybookService>.Instance, _clock, ot) { UnblockSettles = TimeSpan.Zero };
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
    public async Task Channels_That_Do_Not_Answer_Hold_Up_No_Playbook()
    {
        var (soar, dispatcher) = Build();
        var notify = new SoarStepDto { Action = SoarActionKinds.Notify, Target = SoarTargets.ClientIp };
        soar.UpsertPlaybook(Playbook() with { Id = "a-notify", Steps = [notify], AutoBlock = null, WebhookUrl = null, RequiresApproval = false }, "admin");
        soar.UpsertPlaybook(Playbook(), "admin");
        soar.UpsertPlaybook(Playbook() with { Id = "z-second" }, "admin");
        var answer = new TaskCompletionSource();
        _channels.Answer = answer.Task;

        var dispatch = dispatcher.DispatchAlertAsync(Alert());
        for (int i = 0; i < 200 && soar.GetRuns().Count < 3; i++)
        {
            await Task.Delay(25);
        }

        Assert.False(dispatch.IsCompleted);
        Assert.Single(_hook.Bodies);   // blocked once, while every channel still waits
        Assert.Equal(3, soar.GetRuns().Count);
        Assert.Equal(SoarAutoDecisions.Held, Assert.Single(soar.GetRuns(), r => r.PlaybookId == "z-second").AutoDecision);

        answer.SetResult();
        Assert.Equal(1, await dispatch);
        Assert.Equal(SoarRunStatuses.Completed, Assert.Single(soar.GetRuns(), r => r.PlaybookId == "a-notify").Status);
        Assert.Contains(_channels.Sent, a => a.StandardAction.StartsWith("SOAR_AUTO_BLOCK:", StringComparison.Ordinal));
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
    [InlineData("045.83.64.9", "not a public IP")]      // octal for one parser, decimal for another
    [InlineData("0100.20.30.40", "not a public IP")]
    [InlineData("45.83.2377", "not a public IP")]
    [InlineData("760430089", "not a public IP")]
    [InlineData("2a00:1450::5%1", "not a public IP")]
    [InlineData("64:ff9b::2d53:414d", "not a public IP")]   // 45.83.65.77 inside IPv6
    [InlineData("2002:2d53:414d::1", "not a public IP")]
    [InlineData("100::1", "not a public IP")]
    [InlineData("2001:2::1", "not a public IP")]
    [InlineData("3fff::1", "not a public IP")]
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

        // In force again, and tried again under a new delivery id: an automation may drop one that it has seen.
        Assert.Null(Assert.Single(soar.GetBlocks()).ReleasedAtUtc);
        Assert.Equal(1, await soar.ReleaseExpiredAsync());
        Assert.Contains($"\"deliveryId\":\"{id}.release.{Attacker}.1\"", _hook.Bodies[^1], StringComparison.Ordinal);
        await CallbackAsync(soar, id, $"{id}.release.{Attacker}.1", "failed");
        Assert.Equal(2, Assert.Single(soar.GetBlocks()).ReleaseFailures);
        Assert.Single(_channels.Sent, a => a.SeverityBand == RiskSeverityBand.Critical);   // reported once
    }

    private static bool Is(string body, string action) => body.Contains($"\"action\":\"{action}\"", StringComparison.Ordinal);

    private int Sent(string action) => _hook.Bodies.Count(b => Is(b, action));

    [Theory]
    [InlineData("::ffff:45.83.64.9", "45.83.64.9")]
    [InlineData("2A00:1450:0:0:0:0:0:5", "2a00:1450::5")]
    public async Task Block_And_Unblock_Name_The_Same_Canonical_Address(string logged, string canonical)
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert(logged));
        _clock.Now = _clock.Now.AddMinutes(16);
        await soar.ReleaseExpiredAsync();

        Assert.Equal(2, _hook.Bodies.Count);
        Assert.All(_hook.Bodies, b => Assert.Contains($"\"target\":\"{canonical}\"", b, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("010.1.2.3")]
    [InlineData("0.0.0.0/0")]
    [InlineData("45.83.64.0/24")]
    [InlineData("45.83.64.10 45.83.64.11")]
    [InlineData("web01.example.internal")]
    public async Task Anything_But_One_Plain_Address_Is_Not_Sent_Even_When_Approved(string target)
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert(target));

        var run = await soar.ApproveAsync(Assert.Single(soar.GetRuns()).Id, "analyst", "Confirmed attacker in the log");

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Empty(_hook.Bodies);
    }

    private Task<SoarRunDto> CallbackAsync(SoarPlaybookService soar, string runId, string deliveryId, string status)
    {
        long ts = _clock.Now.ToUnixTimeSeconds();
        string body = $"{{\"deliveryId\":\"{deliveryId}\",\"status\":\"{status}\"}}";
        return soar.RecordCallbackAsync(runId, ts.ToString(System.Globalization.CultureInfo.InvariantCulture), SoarPlaybookService.Sign(Key, ts, body), body);
    }

    private static string DeliveryOf(string body) => System.Text.Json.JsonDocument.Parse(body).RootElement.GetProperty("deliveryId").GetString()!;

    [Theory]
    [InlineData(true, "succeeded")]
    [InlineData(true, "failed")]
    [InlineData(false, "succeeded")]
    [InlineData(false, "failed")]
    public async Task A_Report_That_Overtakes_The_Webhooks_Answer_Is_Kept(bool automatic, string status)
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(automatic ? Playbook() : Playbook() with { AutoBlock = null }, "admin");
        _hook.Answer = b =>
        {
            string delivery = DeliveryOf(b), runId = delivery.Split('.')[0];
            CallbackAsync(soar, runId, delivery, status).GetAwaiter().GetResult();
            CallbackAsync(soar, runId, delivery, status).GetAwaiter().GetResult();   // redelivered: no second record
            Assert.Throws<InvalidOperationException>(() => CallbackAsync(soar, runId, delivery, status == "failed" ? "succeeded" : "failed").GetAwaiter().GetResult());
            Assert.Throws<KeyNotFoundException>(() => CallbackAsync(soar, runId, runId + ".9", status).GetAwaiter().GetResult());
            return HttpStatusCode.OK;
        };

        await dispatcher.DispatchAlertAsync(Alert());
        if (!automatic)
        {
            await soar.ApproveAsync(Assert.Single(soar.GetRuns()).Id, "analyst", "Confirmed attacker in the log");
        }

        var run = Assert.Single(soar.GetRuns());
        Assert.Equal(status, Assert.Single(run.Results).CallbackStatus);
        Assert.Equal(status == "succeeded" ? SoarRunStatuses.Completed : SoarRunStatuses.Failed, run.Status);
        Assert.Equal(status == "failed", Assert.Single(soar.GetBlocks()).Unconfirmed);
        Assert.Single(await LedgerEventsAsync(), e => e == "SOAR.CALLBACK");
    }

    [Theory]
    [InlineData("succeeded")]
    [InlineData("failed")]
    public async Task A_Report_On_A_Step_Is_Taken_While_A_Later_Step_Runs(string status)
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook() with { AutoBlock = null, Steps = [.. Playbook().Steps, new SoarStepDto { Action = SoarActionKinds.Notify, Target = SoarTargets.ClientIp }] }, "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        string runId = Assert.Single(soar.GetRuns()).Id;
        _channels.OnSend = _ => CallbackAsync(soar, runId, runId + ".0", status).GetAwaiter().GetResult();

        var run = await soar.ApproveAsync(runId, "analyst", "Confirmed attacker in the log");

        Assert.Equal(2, run.Results.Count);
        Assert.Equal(status, run.Results[0].CallbackStatus);
        Assert.Equal(status == "succeeded" ? SoarRunStatuses.Completed : SoarRunStatuses.Failed, run.Status);
    }

    [Fact]
    public async Task An_Unblock_Whose_Failure_Is_Reported_Before_The_Answer_Leaves_The_Block_In_Force()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        string runId = Assert.Single(soar.GetRuns()).Id;
        _hook.Answer = b =>
        {
            try
            {
                CallbackAsync(soar, runId, DeliveryOf(b), "failed").GetAwaiter().GetResult();
            }
            catch (KeyNotFoundException)
            {
                // An automation whose report is refused still answers the webhook.
            }

            return HttpStatusCode.OK;
        };
        _clock.Now = _clock.Now.AddMinutes(16);
        await soar.ReleaseExpiredAsync();

        Assert.Null(Assert.Single(soar.GetBlocks()).ReleasedAtUtc);
        _hook.Answer = _ => HttpStatusCode.OK;
        await soar.ReleaseExpiredAsync();
        Assert.Equal(2, Sent("unblock-ip"));   // tried again
        Assert.NotNull(Assert.Single(soar.GetBlocks()).ReleasedAtUtc);
    }

    [Theory]
    [InlineData(HttpStatusCode.OK)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task An_Approved_Block_Is_Sent_After_An_Unblock_That_Is_On_Its_Way(HttpStatusCode unblock)
    {
        var (soar, dispatcher) = Build(Hooked(out _));
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());
        string waiting = Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).Id;
        string first = Assert.Single(soar.GetBlocks()).RunId;

        _clock.Now = _clock.Now.AddMinutes(16);
        Task<SoarRunDto>? approval = null;
        _hook.Answer = b =>
        {
            if (!Is(b, "unblock-ip"))
            {
                return HttpStatusCode.OK;
            }

            approval = soar.ApproveAsync(waiting, "analyst", "Confirmed attacker, block for good");
            Assert.False(approval.IsCompleted);   // the ledger answers at once, so it stopped at the address
            Assert.Equal(1, Sent("block-ip"));
            return unblock;
        };
        await soar.ReleaseExpiredAsync();
        Assert.Equal(SoarRunStatuses.Completed, (await approval!).Status);
        await soar.ReleaseExpiredAsync();

        Assert.True(Is(_hook.Bodies[^1], "block-ip"));
        Assert.Equal((2, 1), (Sent("block-ip"), Sent("unblock-ip")));
        Assert.Equal(waiting, Assert.Single(soar.GetBlocks(), b => b.ReleasedAtUtc == null).RunId);

        if (unblock == HttpStatusCode.OK)
        {
            await CallbackAsync(soar, first, first + ".release", "failed");   // too late: the analyst's block is in force
            Assert.Equal(waiting, Assert.Single(soar.GetBlocks(), b => b.ReleasedAtUtc == null).RunId);
            Assert.DoesNotContain(_channels.Sent, a => a.Title.Contains("still blocked", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task An_Approved_Block_Is_Stored_Before_It_Is_Sent()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());
        var waiting = soar.GetRuns(SoarRunStatuses.AwaitingApproval).Select(r => r.Id).ToList();
        string tmp = Path.Combine(_dir, "soar_blocks.json.tmp");

        Directory.CreateDirectory(tmp);
        var refused = await soar.ApproveAsync(waiting[0], "analyst", "Confirmed attacker, block for good");
        Assert.Contains("could not be stored", Assert.Single(refused.Results).Detail, StringComparison.Ordinal);
        Assert.Equal(1, Sent("block-ip"));
        Directory.Delete(tmp);

        SoarBlockDto? afterRestart = null;
        _hook.Answer = _ =>
        {
            afterRestart = Build().Soar.GetBlocks().Single(b => b.Automatic);
            return HttpStatusCode.Forbidden;
        };
        await soar.ApproveAsync(waiting[1], "analyst", "Confirmed attacker, block for good");
        Assert.Null(afterRestart!.ExpiresAtUtc);   // a restart now must not end the analyst's block

        // The automation refused it, so the temporary block keeps its end.
        Assert.Equal(_clock.Now.AddMinutes(15), Assert.Single(soar.GetBlocks()).ExpiresAtUtc);
    }

    [Fact]
    public async Task A_Run_That_Blocks_Two_Addresses_Releases_Both()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook() with
        {
            AutoBlock = null, Steps = [.. Playbook().Steps, new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.User }]
        }, "admin");
        var alert = Alert();
        alert.LogEntry = new TumLogEntry { UserId = "45.83.64.10" };
        await dispatcher.DispatchAlertAsync(alert);
        string id = Assert.Single(soar.GetRuns()).Id;
        await soar.ApproveAsync(id, "analyst", "Confirmed attacker, block for good");

        Assert.Equal(["45.83.64.10", Attacker], soar.GetBlocks().Select(b => b.Ip).Order());
        Assert.NotNull((await soar.ReleaseBlockAsync(id, "analyst")).ReleasedAtUtc);
        Assert.All(soar.GetBlocks(), b => Assert.NotNull(b.ReleasedAtUtc));
        Assert.Contains(_hook.Bodies, b => b.Contains($"\"deliveryId\":\"{id}.release\"", StringComparison.Ordinal));
        Assert.Contains(_hook.Bodies, b => b.Contains($"\"deliveryId\":\"{id}.release.45.83.64.10\"", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_Playbook_Changed_While_The_Ledger_Is_Written_Blocks_Nothing(bool delete)
    {
        var (soar, dispatcher) = Build(Hooked(out var control));
        soar.UpsertPlaybook(Playbook(), "admin");
        control.OnAppend = e =>
        {
            if (e.EventName == "SOAR.AUTO_BLOCK")
            {
                control.OnAppend = null;
                _ = delete ? (object)soar.DeletePlaybook("sqli-auto", "admin") : soar.UpsertPlaybook(Playbook() with { Enabled = false }, "admin");
            }
        };

        await dispatcher.DispatchAlertAsync(Alert());

        Assert.Empty(_hook.Bodies);
        Assert.Empty(soar.GetBlocks());
        var run = Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval));
        Assert.Equal((SoarAutoDecisions.Held, "the playbook changed after the alert"), (run.AutoDecision, run.AutoReason));
        Assert.Contains("SOAR.AUTO_HELD", await LedgerEventsAsync());
    }

    public class HookedLedger : System.Reflection.DispatchProxy
    {
        public ITamperProofLogStorage Inner { get; set; } = null!;
        public Action<TumLogEntry>? OnAppend { get; set; }

        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(ITamperProofLogStorage.AppendEntryAsync))
            {
                OnAppend?.Invoke((TumLogEntry)args![0]!);
            }

            object? result = targetMethod.Invoke(Inner, args);
            (result as Task)?.Wait();   // answers at once, so a call runs on until something else makes it wait
            return result;
        }
    }

    private ITamperProofLogStorage Hooked(out HookedLedger control)
    {
        var ledger = System.Reflection.DispatchProxy.Create<ITamperProofLogStorage, HookedLedger>();
        control = (HookedLedger)(object)ledger;
        control.Inner = _ledger;
        return ledger;
    }

    /// <summary>A temporary block of the attacker and runs that wait for an analyst.</summary>
    private async Task<(string Temporary, List<string> Waiting)> BlockedWithWaitingRunsAsync(SoarPlaybookService soar, SoarTriggerDispatcher dispatcher, int waiting)
    {
        soar.UpsertPlaybook(Playbook(), "admin");
        for (int i = 0; i <= waiting; i++)
        {
            await dispatcher.DispatchAlertAsync(Alert());
        }

        return (Assert.Single(soar.GetBlocks()).RunId, soar.GetRuns(SoarRunStatuses.AwaitingApproval).Select(r => r.Id).ToList());
    }

    private const string Reason = "Confirmed attacker, block for good";

    [Fact]
    public async Task An_Approved_Block_Waits_Until_The_Firewall_Has_Finished_An_Accepted_Unblock()
    {
        var (soar, dispatcher) = Build(Hooked(out _));
        soar.UnblockSettles = TimeSpan.FromMinutes(5);
        var (first, waiting) = await BlockedWithWaitingRunsAsync(soar, dispatcher, 1);
        await soar.ReleaseBlockAsync(first, "analyst");

        var approval = soar.ApproveAsync(waiting[0], "analyst", Reason);
        Assert.False(approval.IsCompleted);
        Assert.Equal(1, Sent("block-ip"));
        await CallbackAsync(soar, first, first + ".release", "succeeded");
        await approval.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(2, Sent("block-ip"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("failed")]
    public async Task An_Approved_Block_With_An_Unknown_Outcome_Is_Kept_Until_It_Is_Settled(string? report)
    {
        var (soar, dispatcher) = Build();
        var (first, waiting) = await BlockedWithWaitingRunsAsync(soar, dispatcher, 1);
        _hook.Answer = _ => throw new HttpRequestException("connection reset");
        var run = await soar.ApproveAsync(waiting[0], "analyst", Reason);
        _hook.Answer = _ => HttpStatusCode.OK;
        _clock.Now = _clock.Now.AddMinutes(16);

        Assert.Equal(0, await soar.ReleaseExpiredAsync());   // it may be in force, so the temporary block must not end it
        Assert.True(Assert.Single(soar.GetBlocks(), b => b.RunId == run.Id).Unconfirmed);
        if (report == null)
        {
            Assert.NotNull((await soar.ReleaseBlockAsync(run.Id, "analyst")).ReleasedAtUtc);
        }
        else
        {
            await CallbackAsync(soar, run.Id, Assert.Single(run.Results).DeliveryId!, report);
            Assert.DoesNotContain(soar.GetBlocks(), b => b.RunId == run.Id);
        }

        Assert.Equal(1, await soar.ReleaseExpiredAsync());
        Assert.NotNull(Assert.Single(soar.GetBlocks(), b => b.RunId == first).ReleasedAtUtc);
    }

    [Fact]
    public async Task A_Refused_Approval_That_Could_Not_Be_Stored_Is_Stored_Later()
    {
        var (soar, dispatcher) = Build();
        var (_, waiting) = await BlockedWithWaitingRunsAsync(soar, dispatcher, 1);
        string tmp = Path.Combine(_dir, "soar_blocks.json.tmp");
        _hook.Answer = _ =>
        {
            Directory.CreateDirectory(tmp);
            return HttpStatusCode.Forbidden;
        };
        await soar.ApproveAsync(waiting[0], "analyst", Reason);
        _hook.Answer = _ => HttpStatusCode.OK;
        Directory.Delete(tmp);
        await soar.ReleaseExpiredAsync();

        _clock.Now = _clock.Now.AddMinutes(16);
        Assert.Equal(1, await Build().Soar.ReleaseExpiredAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_Refused_Approval_Does_Not_Undo_One_That_Was_Confirmed_Meanwhile(bool confirmed)
    {
        var (soar, dispatcher) = Build();
        var (_, waiting) = await BlockedWithWaitingRunsAsync(soar, dispatcher, 2);
        _hook.Answer = _ => HttpStatusCode.Forbidden;
        var refused = await soar.ApproveAsync(waiting[0], "analyst", Reason);
        _hook.Answer = _ =>
        {
            if (confirmed)
            {
                CallbackAsync(soar, refused.Id, Assert.Single(refused.Results).DeliveryId!, "succeeded").GetAwaiter().GetResult();
            }

            return HttpStatusCode.Forbidden;
        };
        await soar.ApproveAsync(waiting[1], "analyst", Reason);
        _hook.Answer = _ => HttpStatusCode.OK;
        _clock.Now = _clock.Now.AddMinutes(16);

        Assert.Equal(confirmed ? 0 : 1, await soar.ReleaseExpiredAsync());
    }

    [Fact]
    public async Task An_Approved_Block_That_Cannot_Be_Stored_Is_Not_Sent()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook() with { AutoBlock = null }, "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        Directory.CreateDirectory(Path.Combine(_dir, "soar_blocks.json.tmp"));

        var run = await soar.ApproveAsync(Assert.Single(soar.GetRuns()).Id, "analyst", Reason);
        Assert.Contains("block the address by hand", Assert.Single(run.Results).Detail, StringComparison.Ordinal);
        Assert.Empty(_hook.Bodies);
        Assert.Empty(soar.GetBlocks());
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, 0)]
    [InlineData(HttpStatusCode.Forbidden, 1)]   // refused, so the cancellation holds again
    public async Task An_Earlier_Cancellation_Does_Not_End_A_Later_Approved_Block(HttpStatusCode answer, int released)
    {
        var (soar, dispatcher) = Build();
        var (first, waiting) = await BlockedWithWaitingRunsAsync(soar, dispatcher, 1);
        _hook.Answer = _ => HttpStatusCode.ServiceUnavailable;
        Assert.Null((await soar.ReleaseBlockAsync(first, "analyst")).ReleasedAtUtc);
        soar.UpsertPlaybook(Playbook() with { WebhookUrl = "https://other.example.test/hook" }, "admin");

        _hook.Answer = _ => answer;
        await soar.ApproveAsync(waiting[0], "analyst", Reason);
        _hook.Answer = _ => HttpStatusCode.OK;

        Assert.Equal(released, await soar.ReleaseExpiredAsync());
    }

    [Fact]
    public async Task An_Approved_Block_Also_Waits_For_An_Unblock_Accepted_After_A_Restart()
    {
        var (before, dispatcher) = Build();
        await BlockedWithWaitingRunsAsync(before, dispatcher, 0);
        var (soar, restarted) = Build();
        soar.UnblockSettles = TimeSpan.FromSeconds(2);
        await soar.ReleaseBlockAsync(Assert.Single(soar.GetBlocks()).RunId, "analyst");
        soar.UpsertPlaybook(Playbook() with { AutoBlock = null }, "admin");
        await restarted.DispatchAlertAsync(Alert());

        var approval = soar.ApproveAsync(Assert.Single(soar.GetRuns()).Id, "analyst", Reason);
        Assert.False(approval.IsCompleted);
        await approval.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(2, Sent("block-ip"));
    }

    [Fact]
    public async Task A_Failed_Unblock_Is_Reported_Again_When_No_Channel_Took_It()
    {
        var (soar, dispatcher) = Build();
        var (id, _) = await BlockedWithWaitingRunsAsync(soar, dispatcher, 0);
        await soar.ReleaseBlockAsync(id, "analyst");
        _channels.Down = true;
        await CallbackAsync(soar, id, id + ".release", "failed");
        _channels.Down = false;
        _hook.Answer = _ => HttpStatusCode.ServiceUnavailable;
        await soar.ReleaseExpiredAsync();
        await soar.ReleaseExpiredAsync();

        Assert.Single(_channels.Sent, a => a.SeverityBand == RiskSeverityBand.Critical);
    }

    [Fact]
    public async Task A_Playbook_Switched_Off_During_Its_Notify_Step_Blocks_Nothing()
    {
        var (soar, dispatcher) = Build();
        soar.AttachNotifier(_channels);
        var p = Playbook() with { Steps = [new SoarStepDto { Action = SoarActionKinds.Notify, Target = SoarTargets.ClientIp }, .. Playbook().Steps] };
        soar.UpsertPlaybook(p, "admin");
        _channels.OnSend = a =>
        {
            if (a.StandardAction == "SOAR_NOTIFY")
            {
                soar.UpsertPlaybook(p with { Enabled = false }, "admin");
            }
        };

        using (TenantScope.Use(TenantIds.Default))
        {
            await dispatcher.DispatchAlertAsync(Alert());
        }

        Assert.Empty(_hook.Bodies);
        Assert.Empty(soar.GetBlocks());
        Assert.Equal(SoarAutoDecisions.Held, Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).AutoDecision);
    }

    [Fact]
    public async Task A_Cancelled_Block_Stays_Listed_For_An_Hour_After_Its_End()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook() with { AutoBlock = null }, "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        string id = Assert.Single(soar.GetRuns()).Id;
        await soar.ApproveAsync(id, "analyst", "Confirmed attacker, block for good");
        _clock.Now = _clock.Now.AddHours(2);
        await soar.ReleaseBlockAsync(id, "analyst");

        Assert.Equal("analyst", Assert.Single(soar.GetBlocks()).ReleasedBy);
        _clock.Now = _clock.Now.AddMinutes(61);
        Assert.Empty(soar.GetBlocks());
    }

    [Fact]
    public async Task Approved_Blocks_Are_Never_Forgotten_To_Make_Room()
    {
        var existing = Enumerable.Range(0, 5000).Select(i => new
        {
            block = new { runId = "r" + i, playbookId = "manual", ip = $"45.84.{i / 250}.{i % 250 + 1}", blockedAtUtc = _clock.Now }, tenantId = TenantIds.Default, webhookUrl = "https://soar.example.test/hook"
        });
        File.WriteAllText(Path.Combine(_dir, "soar_blocks.json"), System.Text.Json.JsonSerializer.Serialize(existing));
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook() with { AutoBlock = null }, "admin");
        await dispatcher.DispatchAlertAsync(Alert());

        var run = await soar.ApproveAsync(Assert.Single(soar.GetRuns()).Id, "analyst", "Confirmed attacker, block for good");

        Assert.Contains("Cancel some first", Assert.Single(run.Results).Detail, StringComparison.Ordinal);
        Assert.Empty(_hook.Bodies);
        Assert.Equal(5000, soar.GetBlocks().Count);
    }

    [Fact]
    public async Task An_Expiry_Waits_For_An_Approval_That_Is_On_Its_Way()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());
        string waiting = Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).Id;

        _hook.Answer = _ =>
        {
            _clock.Now = _clock.Now.AddMinutes(16);
            soar.ReleaseExpiredAsync().GetAwaiter().GetResult();
            return HttpStatusCode.OK;
        };
        await soar.ApproveAsync(waiting, "analyst", "Confirmed attacker, block for good");
        await soar.ReleaseExpiredAsync();

        Assert.Equal(0, Sent("unblock-ip"));
    }

    [Fact]
    public async Task An_Approved_Block_That_Only_The_Callback_Confirms_Has_No_End_Either()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());
        string id = Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).Id;
        _hook.Answer = _ => throw new HttpRequestException("timeout");
        var run = await soar.ApproveAsync(id, "analyst", "Confirmed attacker, block for good");

        long ts = _clock.Now.ToUnixTimeSeconds();
        string body = $"{{\"deliveryId\":\"{Assert.Single(run.Results).DeliveryId}\",\"status\":\"succeeded\"}}";
        await soar.RecordCallbackAsync(id, ts.ToString(System.Globalization.CultureInfo.InvariantCulture), SoarPlaybookService.Sign(Key, ts, body), body);
        _hook.Answer = _ => HttpStatusCode.OK;
        _clock.Now = _clock.Now.AddMinutes(16);
        await soar.ReleaseExpiredAsync();

        Assert.Equal(0, Sent("unblock-ip"));
        Assert.Null(Assert.Single(soar.GetBlocks(), b => b.RunId == id).ExpiresAtUtc);
    }

    [Fact]
    public async Task An_Unblock_Never_Overtakes_Its_Block()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        _hook.Answer = b =>
        {
            if (Is(b, "block-ip"))
            {
                Assert.Null(soar.ReleaseBlockAsync(soar.GetBlocks()[0].RunId, "analyst").GetAwaiter().GetResult().ReleasedAtUtc);
            }

            return HttpStatusCode.OK;
        };

        await dispatcher.DispatchAlertAsync(Alert());
        Assert.Equal(0, Sent("unblock-ip"));
        Assert.Equal(1, await soar.ReleaseExpiredAsync());   // due at once, not after 15 minutes
        Assert.True(Is(_hook.Bodies[^1], "unblock-ip"));
    }

    [Fact]
    public async Task Two_Webhooks_For_One_Firewall_Do_Not_End_An_Analysts_Block()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        soar.UpsertPlaybook(Playbook() with { Id = "manual", AutoBlock = null, WebhookUrl = "https://soar.example.test/other" }, "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        await soar.ApproveAsync(Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).Id, "analyst", "Confirmed attacker, block for good");

        _clock.Now = _clock.Now.AddMinutes(16);
        await soar.ReleaseExpiredAsync();
        await dispatcher.DispatchAlertAsync(Alert());

        Assert.Equal((2, 0), (Sent("block-ip"), Sent("unblock-ip")));
        Assert.All(soar.GetBlocks(), b => Assert.Null(b.ExpiresAtUtc));
        foreach (var block in soar.GetBlocks())
        {
            Assert.NotNull((await soar.ReleaseBlockAsync(block.RunId, "analyst")).ReleasedAtUtc);
        }
    }

    [Fact]
    public async Task A_Refused_Block_Is_Not_Presented_As_In_Force()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        _hook.Answer = _ => HttpStatusCode.Forbidden;

        await dispatcher.DispatchAlertAsync(Alert());
        await dispatcher.DispatchAlertAsync(Alert());

        Assert.Contains("did not confirm", Assert.Single(soar.GetRuns(SoarRunStatuses.AwaitingApproval)).AutoReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Notify_Step_Before_The_Block_Reaches_Channels_With_The_Default_Threshold()
    {
        var (soar, dispatcher) = Build();
        soar.AttachNotifier(_channels);
        var p = Playbook();
        soar.UpsertPlaybook(p with { Steps = [new SoarStepDto { Action = SoarActionKinds.Notify, Target = SoarTargets.ClientIp }, .. p.Steps] }, "admin");

        await dispatcher.DispatchAlertAsync(Alert());

        Assert.Equal(1, Sent("block-ip"));
    }

    [Fact]
    public async Task An_Analyst_Can_Unblock_When_The_Disk_Refuses_Writes()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        Directory.CreateDirectory(Path.Combine(_dir, "soar_blocks.json.tmp"));

        Assert.NotNull((await soar.ReleaseBlockAsync(Assert.Single(soar.GetBlocks()).RunId, "analyst")).ReleasedAtUtc);
        Assert.Equal(1, Sent("unblock-ip"));
    }

    [Fact]
    public async Task An_Unblock_That_Keeps_Failing_Follows_A_Changed_Webhook_And_Slows_Down()
    {
        var (soar, dispatcher) = Build();
        soar.UpsertPlaybook(Playbook(), "admin");
        await dispatcher.DispatchAlertAsync(Alert());
        _clock.Now = _clock.Now.AddMinutes(16);
        _hook.Answer = _ => HttpStatusCode.Gone;
        for (int i = 0; i < 40; i++)
        {
            await soar.ReleaseExpiredAsync();
            _clock.Now = _clock.Now.AddSeconds(30);
        }

        Assert.InRange(Sent("unblock-ip"), 11, 14);
        soar.UpsertPlaybook(Playbook() with { WebhookUrl = "https://soar.example.test/new" }, "admin");
        _hook.Answer = _ => HttpStatusCode.OK;
        _clock.Now = _clock.Now.AddMinutes(5);
        Assert.Equal(1, await soar.ReleaseExpiredAsync());
        Assert.EndsWith("/new", _hook.LastUrl, StringComparison.Ordinal);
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
            { "CIDR", p with { AutoBlock = a with { NeverBlock = ["198.51.100"] } } },
            { "CIDR", p with { AutoBlock = a with { NeverBlock = ["0100.0.0.0/8"] } } },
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

        // Playbooks act on every tenant's alerts, so only the platform may change them.
        using var tenantAdmin = await UserAsync("admin_b", "tenant-b", SiemPermissions.AlertsRead, SiemPermissions.AlertsManage, SiemPermissions.IncidentsWrite);
        Assert.Equal(HttpStatusCode.Forbidden, (await tenantAdmin.PutAsJsonAsync("/api/soar/playbooks/sqli-auto", Playbook())).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await tenantAdmin.DeleteAsync("/api/soar/playbooks/sqli-auto")).StatusCode);

        // Nor may a tenant end a block that another one also needs. The notice about a failed unblock goes to its tenant.
        var service = app.Services.GetRequiredService<SoarPlaybookService>();
        service.AttachNotifier(_channels);
        var register = (List<SoarPlaybookService.StoredBlock>)typeof(SoarPlaybookService).GetField("_blocks", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(service)!;
        register.Add(new(new SoarBlockDto { RunId = "b1", PlaybookId = "manual", Ip = block.Ip, BlockedAtUtc = DateTimeOffset.UtcNow }, "tenant-b", "https://soar.example.test/hook"));
        Assert.Equal(HttpStatusCode.Conflict, (await other.PostAsync("/api/soar/blocks/b1/release", null)).StatusCode);
        register.RemoveAll(b => b.Block.RunId == "b1");
        await service.ReleaseExpiredAsync();
        Assert.Equal("tenant-a", Assert.Single(_channels.Tenants));

        // One tenant's blocks do not use up another tenant's hourly limit.
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/api/soar/playbooks/sqli-auto", Playbook(perHour: 1))).StatusCode);
        using (TenantScope.Use("tenant-b"))
        {
            await app.Services.GetRequiredService<SoarPlaybookService>().OnAlertAsync(Alert("45.83.64.10"));
        }

        Assert.Equal("45.83.64.10", Assert.Single((await other.GetFromJsonAsync<List<SoarBlockDto>>("/api/soar/blocks"))!).Ip);

        // The webhook address can carry a token: a tenant sees it neither in the lists nor in the answer to a decision.
        using (TenantScope.Use("tenant-b"))
        {
            await app.Services.GetRequiredService<SoarPlaybookService>().OnAlertAsync(Alert("45.83.64.10"));
        }

        string waiting = Assert.Single((await other.GetFromJsonAsync<List<SoarRunDto>>("/api/soar/runs?status=awaiting-approval"))!).Id;
        var rejected = await other.PostAsJsonAsync($"/api/soar/runs/{waiting}/reject", new { justification = "Already blocked by hand" });
        Assert.Equal(HttpStatusCode.OK, rejected.StatusCode);
        foreach (string text in new[] { await rejected.Content.ReadAsStringAsync(), await other.GetStringAsync("/api/soar/runs"), await other.GetStringAsync("/api/soar/playbooks") })
        {
            Assert.DoesNotContain("example.test/hook", text, StringComparison.Ordinal);
        }

        Assert.Contains("example.test/hook", await admin.GetStringAsync("/api/soar/playbooks"), StringComparison.Ordinal);

        // The command line goes through the same API: same permissions, same tenants.
        async Task<(int Exit, string Output)> CliAsync(HttpClient who, params string[] args)
        {
            var output = new StringWriter();
            int exit = await BlocksCommand.RunAsync(args, output, output,
                name => name == BlocksCommand.UrlEnvVar ? app.Urls.First() : name == DiagnoseCommand.TokenEnvVar ? who.DefaultRequestHeaders.Authorization!.Parameter : null);
            return (exit, output.ToString());
        }

        var list = await CliAsync(other, "list");
        Assert.Equal(0, list.Exit);
        Assert.Contains("45.83.64.10 ", list.Output, StringComparison.Ordinal);
        Assert.Contains("not confirmed", list.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(Attacker + " ", list.Output, StringComparison.Ordinal);   // tenant-a's
        Assert.Contains("\"ip\": \"45.83.64.10\"", (await CliAsync(other, "list", "--json")).Output, StringComparison.Ordinal);
        Assert.Equal((1, "HTTP 502"), await FailsWithAsync(other, "45.83.64.10", "HTTP 502"));
        Assert.Equal((1, "HTTP 403"), await FailsWithAsync(other, block.RunId, "HTTP 403"));
        Assert.Equal((1, "HTTP 403"), await FailsWithAsync(manager, block.RunId, "HTTP 403"));
        Assert.Equal((1, "No block of"), await FailsWithAsync(other, Attacker, "No block of"));

        async Task<(int, string)> FailsWithAsync(HttpClient who, string target, string expected)
        {
            var (exit, output) = await CliAsync(who, "release", target);
            return (exit, output.Contains(expected, StringComparison.Ordinal) ? expected : output);
        }

        await app.StopAsync();
    }

    [Fact]
    public async Task The_Command_Line_Releases_Every_Block_Of_An_Address_And_Never_Sends_A_Token_In_The_Clear()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = builder.Build();
        var released = new List<string>();
        app.MapGet("/siem/api/soar/blocks", () => new[]
        {
            new SoarBlockDto { RunId = "r1", Ip = "2a00:1450::5" }, new SoarBlockDto { RunId = "r2", Ip = "2a00:1450::5" },
            new SoarBlockDto { RunId = "r3", Ip = "8.1.2.3" }, new SoarBlockDto { RunId = "r4", Ip = "2a00:1450::5", Trial = true }
        });
        app.MapPost("/siem/api/soar/blocks/{id}/release", (string id) => released.Add(id));
        await app.StartAsync();

        async Task<int> RunAsync(string? token, params string[] args)
            => await BlocksCommand.RunAsync(args, TextWriter.Null, TextWriter.Null, name => name == DiagnoseCommand.TokenEnvVar ? token : null);
        string url = app.Urls.First() + "/siem/";

        Assert.Equal(0, await RunAsync("t", "release", "2A00:1450:0:0::5", "--url", url));
        Assert.Equal(["r1", "r2"], released);
        Assert.Equal(1, await RunAsync("t", "release", "010.1.2.3", "--url", url));   // not 8.1.2.3
        Assert.Equal(2, released.Count);

        Assert.Equal(2, await RunAsync("t", "list", "--url", "http://siem.example.test"));
        Assert.Equal(2, await RunAsync(null, "list", "--url", url));
        Assert.Equal(2, await RunAsync("t", "list"));
        Assert.Equal(2, await RunAsync("t", "release", "--url", url));
        Assert.Equal(2, await RunAsync("t", "release", "r1", "r3", "--url", url));
        Assert.Equal(2, await RunAsync("t", "list", "--url", "https://siem.example.test", "--cert-sha256", ""));
        Assert.Equal(2, await RunAsync("t", "list", "--insecure", "--url", url));
        await app.StopAsync();
    }
}
