// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Services;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Remote diagnostics: what an agent accepts, what the server hands out, and that every doubt ends in a refusal.</summary>
public sealed class RemoteDiagnosticsTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 30, 4, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Directory.CreateTempSubdirectory("tum-diag-").FullName;
    private readonly Clock _clock = new() { Now = T0 };
    private readonly Alerts _alerts = new();
    private readonly Ledger _ledger;
    private readonly AgentFleetService _fleet;
    private readonly ECDsa _serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public RemoteDiagnosticsTests()
    {
        _ledger = new Ledger(Path.Combine(_dir, "ledger"));
        _fleet = new AgentFleetService(Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<AgentFleetService>.Instance, _clock, tenants: new ScopeTenant());
    }

    public void Dispose()
    {
        _serverKey.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; }
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class ScopeTenant : ITenantContext
    {
        public string TenantId => TenantScope.Current ?? TenantIds.Default;
    }

    private sealed class Alerts : IAlertDispatcher
    {
        public List<(string? Tenant, AlertNotification Alert)> Sent { get; } = [];
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Sent.Add((TenantScope.Current, alert));
            return Task.FromResult(1);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class Ledger(string dir) : ITamperProofLogStorage
    {
        private readonly TamperProofLogChain _chain = new(new TumLogOptions { StorageDirectory = dir });
        public List<TumLogEntry> Entries { get; } = [];
        public Action? BeforeAppend { get; set; }

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            BeforeAppend?.Invoke();
            Entries.Add(entry);
            return _chain.AppendEntryAsync(entry, cancellationToken);
        }

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => _chain.VerifyChainIntegrityAsync(cancellationToken);
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default) => _chain.GetRecentEntriesAsync(count, cancellationToken);
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default) => _chain.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
    }

    // ---- The agent ----

    private RemoteDiagnostics Agent(SiemServerClient? client = null) => RemoteDiagnostics.TryCreate(AgentConfig(_serverKey), client ?? new SiemServerClient(AgentConfig(_serverKey)), _clock)!;

    private static AgentOptions AgentConfig(ECDsa key) => new()
    {
        ServerUrl = "http://localhost:1",
        AgentId = "agt-1",
        AgentToken = "t",
        RemoteDiagnostics = true,
        RemoteDiagnosticsPublicKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())
    };

    private static DiagnosticsCommandPayload Good(DateTimeOffset now) => new()
    {
        RequestId = new string('a', 32),
        AgentId = "agt-1",
        TenantId = "acme",
        Checks = DiagnosticsChecks.All,
        IssuedAtUtc = now,
        ExpiresAtUtc = now.AddMinutes(5)
    };

    private AgentDiagnosticsEnvelope Sign(DiagnosticsCommandPayload command, ECDsa? key = null, string context = RemoteDiagnosticsService.SignatureContext)
        => Sign(JsonSerializer.Serialize(command, new JsonSerializerOptions(JsonSerializerDefaults.Web)), key, context);

    private AgentDiagnosticsEnvelope Sign(string payload, ECDsa? key = null, string context = RemoteDiagnosticsService.SignatureContext) => new()
    {
        RequestId = new string('a', 32),
        Payload = payload,
        Signature = Convert.ToBase64String((key ?? _serverKey).SignData(Encoding.UTF8.GetBytes(context + payload), HashAlgorithmName.SHA256))
    };

    [Fact]
    public void An_Agent_Accepts_A_Good_Request_Once()
    {
        using RemoteDiagnostics agent = Agent();
        AgentDiagnosticsEnvelope envelope = Sign(Good(T0));
        Assert.Null(agent.Check(envelope, out AgentDiagnosticsCommand? command));
        Assert.Equal(DiagnosticsChecks.All, command!.Checks);
        Assert.Equal("replayed", agent.Check(envelope, out command));
        Assert.Null(command);

        // After a restart the id is forgotten, and the start time refuses it instead.
        _clock.Now = T0.AddSeconds(1);
        using RemoteDiagnostics restarted = Agent();
        Assert.Equal("issued-before-start", restarted.Check(envelope, out _));
    }

    [Fact]
    public void An_Agent_Refuses_Everything_Else()
    {
        using RemoteDiagnostics agent = Agent();
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DiagnosticsCommandPayload good = Good(T0);
        AgentDiagnosticsEnvelope signed = Sign(good);
        string text = signed.Payload!;
        void Refuses(string reason, AgentDiagnosticsEnvelope? envelope)
        {
            Assert.Equal(reason, agent.Check(envelope, out AgentDiagnosticsCommand? command));
            Assert.Null(command);
        }

        Refuses("bad-signature", Sign(good, otherKey));
        Refuses("bad-signature", Sign(good, context: string.Empty));   // signed by the right key for another purpose
        Refuses("bad-signature", signed with { Payload = text.Replace("acme", "beta", StringComparison.Ordinal) });
        Refuses("bad-signature", signed with { Signature = "not base64" });
        Refuses("bad-signature", signed with { Signature = Convert.ToBase64String(new byte[64]) });
        Refuses("malformed", signed with { Signature = null });
        Refuses("malformed", new AgentDiagnosticsEnvelope());
        Refuses("malformed", null);
        Refuses("malformed", Sign(new string(' ', 5000)));
        Refuses("malformed", Sign("[]"));
        Refuses("malformed", Sign(text.Replace("\"checks\"", "\"command\":\"whoami\",\"checks\"", StringComparison.Ordinal)));
        Refuses("malformed", Sign(good with { Checks = [] }));
        Refuses("wrong-agent", Sign(good with { AgentId = "agt-2" }));
        Refuses("lifetime-too-long", Sign(good with { ExpiresAtUtc = T0.AddMinutes(5).AddSeconds(1) }));
        Refuses("expired", Sign(good with { IssuedAtUtc = T0.AddMinutes(-4), ExpiresAtUtc = T0 }));
        Refuses("issued-before-start", Sign(good with { IssuedAtUtc = T0.AddSeconds(-1), ExpiresAtUtc = T0.AddMinutes(1) }));
        Refuses("not-yet-valid", Sign(good with { IssuedAtUtc = T0.AddMinutes(2), ExpiresAtUtc = T0.AddMinutes(3) }));
        Refuses("unknown-check", Sign(good with { Checks = ["disk", "run-command"] }));
        Assert.Null(agent.Check(signed, out _));   // none of them used the id up
    }

    [Fact]
    public void The_Checks_Say_What_Is_Wrong()
    {
        string readable = Path.Combine(_dir, "app.log");
        File.WriteAllText(readable, "secret line");
        string missing = Path.Combine(_dir, "gone.log");
        AgentOptions options = AgentConfig(_serverKey);
        options.ServerUrl = "http://user:secret@siem.example.test:5000";
        options.LogFiles = [readable, missing, _dir];
        options.WindowsEventChannels = ["Application", "No-Such-Channel/Operational"];
        using var client = new SiemServerClient(options);
        client.NoteEventDelivery(delivered: true);
        using RemoteDiagnostics agent = RemoteDiagnostics.TryCreate(options, client, _clock)!;

        List<AgentDiagnosticsFinding> found = agent.Run(DiagnosticsChecks.All);
        Assert.Equal(DiagnosticsChecks.All.Order(), found.Select(f => f.Check).Distinct().Order());
        Assert.Contains(found, f => f is { Code: "version", Status: "ok" } && f.Value == AgentCliSupport.GetAgentVersion());
        Assert.Contains(found, f => f is { Code: "not-encrypted", Status: "problem", Value: "http://siem.example.test:5000" });
        Assert.Contains(found, f => f is { Code: "events-delivered", Status: "ok" });
        Assert.Contains(found, f => f.Subject == readable && f.Code == "readable");
        Assert.Contains(found, f => f.Subject == missing && f is { Code: "not-found", Status: "problem" });
        Assert.Contains(found, f => f.Subject == _dir && f.Status == "problem");
        Assert.DoesNotContain(found, f => $"{f.Subject} {f.Value}".Contains("secret", StringComparison.Ordinal));
        if (OperatingSystem.IsWindows())
        {
            Assert.Contains(found, f => f.Subject == "Application" && f.Code == "readable");
            Assert.Contains(found, f => f.Subject == options.WindowsEventChannels[1] && f is { Code: "not-found", Status: "problem" });
        }

        Assert.Equal(("disk-nearly-full", "problem"), (RemoteDiagnostics.DiskFinding("/", 5, 100).Code, RemoteDiagnostics.DiskFinding("/", 5, 100).Status));
        Assert.Equal(("disk-free", "ok"), (RemoteDiagnostics.DiskFinding("/", 50, 100).Code, RemoteDiagnostics.DiskFinding("/", 50, 100).Status));
        client.NoteEventDelivery(delivered: false);
        options.LogFiles = [];
        options.EnableWindowsEventLog = options.EnableJournald = false;
        Assert.Contains(agent.Run(["log-sources"]), f => f is { Code: "no-log-sources", Status: "problem" });
    }

    [Fact]
    public void An_Agent_Stays_Off_Without_Its_Own_Switch_And_Key()
    {
        Assert.False(new AgentOptions().RemoteDiagnostics);
        AgentOptions options = AgentConfig(_serverKey);
        using var client = new SiemServerClient(options);
        Assert.Empty(options.Validate(requireServerCredentials: false));
        options.RemoteDiagnostics = false;
        Assert.Null(RemoteDiagnostics.TryCreate(options, client));

        options.RemoteDiagnostics = true;
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        foreach (string? key in new[] { null, "", "not a key", Convert.ToBase64String(new byte[91]), Convert.ToBase64String(p384.ExportSubjectPublicKeyInfo()) })
        {
            options.RemoteDiagnosticsPublicKey = key;
            Assert.Null(RemoteDiagnostics.TryCreate(options, client));
            Assert.Contains(options.Validate(requireServerCredentials: false), e => e.Contains("RemoteDiagnosticsPublicKey", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task A_Check_That_Hangs_Is_Not_Started_Again()
    {
        using RemoteDiagnostics agent = Agent();
        using var disk = new ManualResetEventSlim();
        int started = 0;
        List<AgentDiagnosticsFinding> Hang()
        {
            Interlocked.Increment(ref started);
            disk.Wait();
            return [];
        }

        Assert.Equal("timed-out", (await agent.RunAsync(Hang, TimeSpan.FromMilliseconds(500))).Refusal);
        Assert.Equal("still-running", (await agent.RunAsync(Hang, TimeSpan.FromMilliseconds(500))).Refusal);
        Assert.Equal(1, started);

        disk.Set();
        AgentDiagnosticsResult answer = new() { Refusal = "still-running" };
        for (int i = 0; i < 100 && answer.Refusal == "still-running"; i++)
        {
            await Task.Delay(50);
            answer = await agent.RunAsync(() => [new AgentDiagnosticsFinding { Status = "ok", Code = "version" }], TimeSpan.FromSeconds(20));
        }

        Assert.Null(answer.Refusal);
    }

    [Fact]
    public void An_Agent_That_Asks_Too_Rarely_Does_Not_Start()
    {
        AgentOptions options = AgentConfig(_serverKey);
        options.HeartbeatIntervalSeconds = 240;
        Assert.Empty(options.Validate(requireServerCredentials: false));
        options.HeartbeatIntervalSeconds = 241;
        Assert.Contains(options.Validate(requireServerCredentials: false), e => e.Contains("HeartbeatIntervalSeconds", StringComparison.Ordinal));
        options.RemoteDiagnostics = false;
        Assert.Empty(options.Validate(requireServerCredentials: false));
    }

    [Fact]
    public void A_Journal_That_Did_Not_Answer_Is_Not_Called_Readable()
    {
        Assert.True(new SystemdJournaldReader(runJournalctl: (_, _, _) => ([], 0)).CanRead());
        Assert.False(new SystemdJournaldReader(runJournalctl: (_, _, _) => ([], SystemdJournaldReader.TimedOut)).CanRead());
    }

    // ---- The server ----

    private RemoteDiagnosticsService Server(bool enabled = true) => new(
        Options.Create(new RemoteDiagnosticsOptions { Enabled = enabled }),
        Options.Create(new SiemServerOptions { StorageDirectory = _dir }),
        _fleet, _ledger, NullLogger<RemoteDiagnosticsService>.Instance, new ScopeTenant(), _alerts, _clock);

    private AgentSummaryDto Enroll(string tenant, string host = "web-1")
    {
        using var scope = TenantScope.Use(tenant);
        return _fleet.EnrollAgent(new EnrollAgentRequest { Hostname = host }).Agent;
    }

    private static readonly DiagnosticsResultRequest Healthy = new() { Findings = [new DiagnosticsFindingDto { Check = "disk", Status = "ok", Code = "disk-free", Subject = "/\nforged", Value = "5 GB" }] };

    [Fact]
    public async Task A_Request_Goes_Out_Once_And_Every_Step_Is_On_The_Ledger()
    {
        using RemoteDiagnosticsService server = Server();
        AgentSummaryDto agent = Enroll("acme");
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.RequestAsync(agent.AgentId, "ann"));   // never asked for work
        Assert.Null(server.TakeNext(agent));
        Assert.Equal([agent.AgentId], server.GetStatus().ListeningAgentIds);

        DiagnosticsRequestDto request = await server.RequestAsync(agent.AgentId, "ann");
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.RequestAsync(agent.AgentId, "ann"));   // one at a time
        Assert.False(await server.CompleteAsync(agent, request.RequestId, Healthy));   // not handed out yet
        Assert.Null(server.TakeNext(Enroll("acme", "web-2")));
        SignedDiagnosticsCommand command = server.TakeNext(agent)!;
        Assert.Null(server.TakeNext(agent));

        // The real agent accepts it with the key that the page shows.
        AgentOptions options = AgentConfig(_serverKey);
        options.AgentId = agent.AgentId;
        options.RemoteDiagnosticsPublicKey = server.GetStatus().PublicKey;
        using var client = new SiemServerClient(options);
        using RemoteDiagnostics real = RemoteDiagnostics.TryCreate(options, client, _clock)!;
        Assert.Null(real.Check(new AgentDiagnosticsEnvelope { Payload = command.Payload, Signature = command.Signature }, out _));

        Assert.False(await server.CompleteAsync(Enroll("acme", "web-3"), request.RequestId, Healthy));   // another agent's answer
        Assert.True(await server.CompleteAsync(agent, request.RequestId, Healthy));
        Assert.True(await server.CompleteAsync(agent, request.RequestId, new DiagnosticsResultRequest { Refusal = "expired" }));   // sent again: the first stands
        DiagnosticsRequestDto done = Assert.Single(server.GetStatus().Requests);
        Assert.Equal(DiagnosticsStates.Done, done.State);
        Assert.DoesNotContain('\n', Assert.Single(done.Findings).Subject!);
        Assert.Equal(["DIAGNOSTICS_REQUESTED", "DIAGNOSTICS_ANSWERED"], _ledger.Entries.Select(e => e.EventName));
        Assert.Equal("ann", _ledger.Entries[0].UserId);
        Assert.Contains(agent.AgentId, _ledger.Entries[0].PayloadSanitized, StringComparison.Ordinal);

        using RemoteDiagnosticsService restarted = Server();
        Assert.Equal(DiagnosticsStates.Done, Assert.Single(restarted.GetStatus().Requests).State);
        Assert.Equal(server.GetStatus().PublicKey, restarted.GetStatus().PublicKey);
    }

    [Fact]
    public async Task No_Ledger_No_Request_And_An_Old_One_Is_Not_Handed_Out()
    {
        using RemoteDiagnosticsService server = Server();
        AgentSummaryDto agent = Enroll("acme");
        server.TakeNext(agent);
        _ledger.BeforeAppend = () => throw new IOException("ledger unavailable");
        await Assert.ThrowsAsync<IOException>(() => server.RequestAsync(agent.AgentId, "ann"));
        Assert.Null(server.TakeNext(agent));

        // Paused while the ledger was being written.
        _ledger.BeforeAppend = () => { _ledger.BeforeAppend = null; server.PauseAsync("bob").GetAwaiter().GetResult(); };
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.RequestAsync(agent.AgentId, "ann"));
        await server.ResumeAsync("bob");
        Assert.Null(server.TakeNext(agent));

        await server.RequestAsync(agent.AgentId, "ann");
        _clock.Now += RemoteDiagnosticsService.Lifetime;
        Assert.Null(server.TakeNext(agent));
        Assert.Equal(DiagnosticsStates.Expired, server.GetStatus().Requests[0].State);
        await server.RequestAsync(agent.AgentId, "ann");   // the expired one is not in the way
        Assert.NotNull(server.TakeNext(agent));
        _clock.Now += RemoteDiagnosticsService.Lifetime + TimeSpan.FromMinutes(2);
        Assert.False(await server.CompleteAsync(agent, server.GetStatus().Requests[0].RequestId, Healthy));   // far too late
    }

    [Fact]
    public async Task A_Pause_Stops_And_Withdraws_And_Survives_A_Restart()
    {
        AgentSummaryDto acme = Enroll("acme"), beta = Enroll("beta");
        using (RemoteDiagnosticsService server = Server())
        {
            server.TakeNext(acme);
            server.TakeNext(beta);
            await server.RequestAsync(acme.AgentId, "ann");
            await server.RequestAsync(beta.AgentId, "ann");
            _ledger.BeforeAppend = () => throw new IOException("ledger unavailable");
            using (TenantScope.Use("acme"))
            {
                await server.PauseAsync("ann");   // holds although it could not be recorded
            }

            _ledger.BeforeAppend = null;
            Assert.Null(server.TakeNext(acme));
            Assert.NotNull(server.TakeNext(beta));
        }

        using RemoteDiagnosticsService restarted = Server();
        restarted.TakeNext(acme);
        await Assert.ThrowsAsync<InvalidOperationException>(() => restarted.RequestAsync(acme.AgentId, "ann"));
        Assert.Equal("acme", Assert.Single(restarted.GetStatus().TenantPauses).TenantId);
        await restarted.ResumeAsync("root");   // a platform operator does not lift a tenant's own pause
        Assert.Single(restarted.GetStatus().TenantPauses);

        await restarted.PauseAsync("root");
        using (TenantScope.Use("beta"))
        {
            Assert.Equal(TenantIds.Default, restarted.GetStatus().Pause!.TenantId);
            await Assert.ThrowsAsync<InvalidOperationException>(() => restarted.ResumeAsync("bea"));   // nor a tenant the platform's
        }

        await restarted.ResumeAsync("root");
        using (TenantScope.Use("acme"))
        {
            await restarted.ResumeAsync("ann");
            Assert.Equal(DiagnosticsStates.Cancelled, Assert.Single(restarted.GetStatus().Requests).State);
            await restarted.RequestAsync(acme.AgentId, "ann");
        }

        File.WriteAllText(Path.Combine(_dir, "remote-diagnostics.json"), "{ damaged");
        using RemoteDiagnosticsService damaged = Server();
        Assert.Equal("state-unreadable", damaged.GetStatus().Pause!.Reason);
        damaged.TakeNext(beta);
        await Assert.ThrowsAsync<InvalidOperationException>(() => damaged.RequestAsync(beta.AgentId, "ann"));
    }

    [Fact]
    public async Task A_Pause_While_The_Ledger_Is_Written_Stops_That_Request_Even_After_A_Resume()
    {
        using RemoteDiagnosticsService server = Server();
        AgentSummaryDto acme = Enroll("acme");
        server.TakeNext(acme);
        _ledger.BeforeAppend = () =>
        {
            _ledger.BeforeAppend = null;
            server.PauseAsync("root").GetAwaiter().GetResult();
            server.ResumeAsync("root").GetAwaiter().GetResult();
        };
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.RequestAsync(acme.AgentId, "ann"));
        Assert.Null(server.TakeNext(acme));

        await server.RequestAsync(acme.AgentId, "ann");
        Assert.NotNull(server.TakeNext(acme));
    }

    [Fact]
    public async Task The_Limit_Of_The_Default_Tenant_Does_Not_Pause_The_Others()
    {
        using RemoteDiagnosticsService server = Server();
        AgentSummaryDto beta = Enroll("beta");
        server.TakeNext(beta);
        await server.RequestAsync(beta.AgentId, "bea");
        for (int i = 0; i <= RemoteDiagnosticsService.MinHourlyAgents; i++)
        {
            AgentSummaryDto own = Enroll(TenantIds.Default, $"own-{i}");
            server.TakeNext(own);
            Task<DiagnosticsRequestDto> asked = server.RequestAsync(own.AgentId, "root");
            if (i == RemoteDiagnosticsService.MinHourlyAgents)
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() => asked);
            }
            else
            {
                await asked;
            }
        }

        Assert.Equal("limit", server.GetStatus().Pause!.Reason);
        Assert.NotNull(server.TakeNext(beta));   // its waiting request was not withdrawn
        using (TenantScope.Use("beta"))
        {
            Assert.Null(server.GetStatus().Pause);
            await server.ResumeAsync("bea");
        }

        Assert.NotNull(server.GetStatus().Pause);
    }

    [Fact]
    public void A_Relative_Storage_Directory_Is_The_Fleets()
    {
        string name = "tum-diag-" + Guid.NewGuid().ToString("N");
        string expected = Path.Combine(AppContext.BaseDirectory, name);
        Directory.CreateDirectory(expected);
        try
        {
            using var server = new RemoteDiagnosticsService(Options.Create(new RemoteDiagnosticsOptions { Enabled = true }),
                Options.Create(new SiemServerOptions { StorageDirectory = name }), _fleet, _ledger, NullLogger<RemoteDiagnosticsService>.Instance);
            Assert.True(File.Exists(Path.Combine(expected, "keys", "diagnostics-signing.p8")));
        }
        finally
        {
            Directory.Delete(expected, recursive: true);
        }
    }

    [Fact]
    public async Task Too_Many_Agents_In_An_Hour_Pause_The_Tenant_And_Alert()
    {
        using RemoteDiagnosticsService server = Server();
        AgentSummaryDto beta = Enroll("beta");
        server.TakeNext(beta);
        var agents = Enumerable.Range(0, RemoteDiagnosticsService.MinHourlyAgents + 1).Select(i => Enroll("acme", $"web-{i}")).ToList();
        async Task AskAsync(AgentSummaryDto agent)
        {
            server.TakeNext(agent);
            DiagnosticsRequestDto request = await server.RequestAsync(agent.AgentId, "ann");
            Assert.NotNull(server.TakeNext(agent));
            Assert.True(await server.CompleteAsync(agent, request.RequestId, Healthy));
        }

        foreach (AgentSummaryDto agent in agents.SkipLast(1))
        {
            await AskAsync(agent);
        }

        await AskAsync(agents[0]);   // the same agent again does not count
        Assert.Empty(_alerts.Sent);
        await Assert.ThrowsAsync<InvalidOperationException>(() => AskAsync(agents[^1]));
        Assert.Equal(("acme", "DIAGNOSTICS_LIMIT_REACHED"), Assert.Single(_alerts.Sent) is var (tenant, alert) ? (tenant, alert.StandardAction) : default);
        Assert.Contains(_ledger.Entries, e => e.EventName == "DIAGNOSTICS_LIMIT_REACHED");
        await Assert.ThrowsAsync<InvalidOperationException>(() => AskAsync(agents[0]));   // now paused, for this tenant only
        await server.RequestAsync(beta.AgentId, "ann");

        await server.ResumeAsync("root");
        await AskAsync(agents[^1]);
    }

    [Fact]
    public async Task Switched_Off_Nothing_Happens_And_No_Key_Is_Made()
    {
        using RemoteDiagnosticsService server = Server(enabled: false);
        AgentSummaryDto agent = Enroll("acme");
        Assert.Null(server.TakeNext(agent));
        Assert.False(server.GetStatus().Enabled);
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.RequestAsync(agent.AgentId, "ann"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.ResumeAsync("ann"));
        Assert.False(await server.CompleteAsync(agent, "x", Healthy));
        Assert.False(Directory.Exists(Path.Combine(_dir, "keys")));
    }

    [Theory]
    [InlineData("shell", "ok", "x")]
    [InlineData("disk", "fine", "x")]
    [InlineData("disk", "ok", "<b>")]
    [InlineData("disk", "ok", "free\n")]
    public async Task A_Malformed_Answer_Is_Not_Stored(string check, string status, string code)
    {
        using RemoteDiagnosticsService server = Server();
        AgentSummaryDto agent = Enroll("acme");
        server.TakeNext(agent);
        DiagnosticsRequestDto request = await server.RequestAsync(agent.AgentId, "ann");
        server.TakeNext(agent);
        await Assert.ThrowsAsync<ArgumentException>(() => server.CompleteAsync(agent, request.RequestId, new DiagnosticsResultRequest { Findings = [new DiagnosticsFindingDto { Check = check, Status = status, Code = code }] }));
        await Assert.ThrowsAsync<ArgumentException>(() => server.CompleteAsync(agent, request.RequestId, new DiagnosticsResultRequest()));
        await Assert.ThrowsAsync<ArgumentException>(() => server.CompleteAsync(agent, request.RequestId, new DiagnosticsResultRequest { Refusal = "Because I said so" }));
        Assert.Equal(DiagnosticsStates.Sent, server.GetStatus().Requests[0].State);
    }

    // ---- Both, over HTTP ----

    [Fact]
    public async Task An_Operator_Checks_Their_Own_Tenants_Agent_Over_Http()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        string password = "Aa1!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = Path.Combine(_dir, "server"),
            ["Siem:RulesDirectory"] = "nonexistent_rules_diag",
            ["Siem:Tenancy:Enabled"] = "true",
            ["Siem:RemoteDiagnostics:Enabled"] = "true",
            ["Auth:SigningKey"] = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
            ["Auth:AdminPassword"] = password
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(UsersController).Assembly);
        await using WebApplication app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();
        string url = app.Urls.First();
        async Task<HttpClient> LoginAsync(string user)
        {
            var http = new HttpClient { BaseAddress = new Uri(url) };
            var login = await (await http.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password })).Content.ReadFromJsonAsync<LoginResponse>();
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
            return http;
        }

        using HttpClient root = await LoginAsync("admin");
        foreach ((string name, string role, string tenant) in new[] { ("ann", AdminUserRoles.Administrator, "acme"), ("bea", AdminUserRoles.Administrator, "beta"), ("vic", AdminUserRoles.SocAnalyst, "acme") })
        {
            (await root.PostAsJsonAsync("/api/users", new CreateUserRequest { Username = name, Password = password, Role = role, TenantId = tenant, IsActive = true, Permissions = name == "vic" ? [Tum.Siem.Domain.Authorization.SiemPermissions.AgentsRead] : null })).EnsureSuccessStatusCode();
        }

        using HttpClient ann = await LoginAsync("ann"), bea = await LoginAsync("bea"), vic = await LoginAsync("vic");
        EnrollAgentResponse enrolled;
        using (TenantScope.Use("acme"))
        {
            enrolled = app.Services.GetRequiredService<Tum.Siem.Application.Ports.Endpoint.IAgentFleetService>().EnrollAgent(new EnrollAgentRequest { Hostname = "WEB-1" });
        }

        string ask = $"/api/agents/{enrolled.Agent.AgentId}/diagnostics";
        async Task<DiagnosticsStatusDto> StatusAsync(HttpClient http) => (await http.GetFromJsonAsync<DiagnosticsStatusDto>("/api/agents/diagnostics"))!;
        var options = new AgentOptions
        {
            ServerUrl = url, AgentId = enrolled.Agent.AgentId, AgentToken = enrolled.EnrollmentToken, MaxRetryAttempts = 0,
            RemoteDiagnostics = true, RemoteDiagnosticsPublicKey = (await StatusAsync(ann)).PublicKey, LogFiles = [Path.Combine(_dir, "gone.log")]
        };
        using var client = new SiemServerClient(options);
        using RemoteDiagnostics agent = RemoteDiagnostics.TryCreate(options, client)!;
        await agent.PollAsync();

        Assert.Equal(HttpStatusCode.NotFound, (await bea.PostAsync(ask, null)).StatusCode);   // another tenant's agent
        Assert.Equal(HttpStatusCode.Forbidden, (await vic.PostAsync(ask, null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await vic.PostAsync("/api/agents/diagnostics/pause", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await ann.PostAsync(ask, null)).StatusCode);
        using (var stranger = new HttpClient { BaseAddress = new Uri(url) })
        {
            stranger.DefaultRequestHeaders.Add("X-Agent-Token", "wrong");
            Assert.Equal(HttpStatusCode.Unauthorized, (await stranger.PostAsync(ask + "/next", null)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await stranger.PostAsJsonAsync(ask + "/x/result", Healthy)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await stranger.PostAsync("/api/agents/diagnostics/pause", null)).StatusCode);
        }

        await agent.PollAsync();
        DiagnosticsRequestDto done = Assert.Single((await StatusAsync(vic)).Requests);
        Assert.Equal((DiagnosticsStates.Done, "ann", "acme"), (done.State, done.RequestedBy, done.TenantId));
        Assert.Contains(done.Findings, f => f is { Check: "log-sources", Code: "not-found", Status: "problem" });
        Assert.Empty((await StatusAsync(bea)).Requests);
        Assert.Empty((await StatusAsync(bea)).ListeningAgentIds);
        Assert.Single((await StatusAsync(root)).Requests);

        // An agent that pinned another key refuses, and the operator sees why.
        options.RemoteDiagnosticsPublicKey = Convert.ToBase64String(_serverKey.ExportSubjectPublicKeyInfo());
        using RemoteDiagnostics misled = RemoteDiagnostics.TryCreate(options, client)!;
        Assert.Equal(HttpStatusCode.Accepted, (await ann.PostAsync(ask, null)).StatusCode);
        await misled.PollAsync();
        DiagnosticsRequestDto refused = (await StatusAsync(ann)).Requests[0];
        Assert.Equal((DiagnosticsStates.Refused, "bad-signature"), (refused.State, refused.Refusal));

        Assert.Equal(HttpStatusCode.OK, (await ann.PostAsync("/api/agents/diagnostics/pause", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await ann.PostAsync(ask, null)).StatusCode);
        Assert.Null((await StatusAsync(bea)).Pause);
        Assert.Equal(HttpStatusCode.OK, (await ann.PostAsync("/api/agents/diagnostics/resume", null)).StatusCode);
        Assert.Null((await StatusAsync(ann)).Pause);
    }
}
