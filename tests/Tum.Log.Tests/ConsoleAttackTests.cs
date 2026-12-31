// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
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
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Attacks on the server's own console, sent over HTTP to a running server with the shipped rules.</summary>
public sealed class ConsoleAttackTests : IAsyncLifetime
{
    private sealed class RecordingAlerts : IAlertDispatcher
    {
        public ConcurrentQueue<AlertNotification> Alerts { get; } = new();
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Alerts.Enqueue(alert);
            return Task.FromResult(1);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "console_" + Guid.NewGuid().ToString("N"));
    private readonly string _password = "Aa1!" + Guid.NewGuid().ToString("N");
    private readonly RecordingAlerts _alerts = new();
    private WebApplication? _app;
    private HttpClient? _client;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = Rules(),
            ["Auth:SigningKey"] = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"),
            ["Auth:AdminPassword"] = _password
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.Replace(ServiceDescriptor.Singleton<IAlertDispatcher>(_alerts));
        builder.Services.AddMvcCore().AddApplicationPart(typeof(CanaryTokensController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
    }

    public async Task DisposeAsync()
    {
        _client?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static string Rules()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "rules", "web", "console_scan.yml")))
            {
                return Path.Combine(dir.FullName, "rules");
            }
        }

        throw new DirectoryNotFoundException("rules");
    }

    private Task<HttpResponseMessage> SignIn(string user, string password) =>
        _client!.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password });

    /// <summary>Alerts leave in the background: waits for the title, or for a while when none is expected.</summary>
    private async Task<bool> Alerted(string title, int seconds = 10)
    {
        for (int i = 0; i < seconds * 10; i++)
        {
            if (_alerts.Alerts.Any(a => a.Title == title || a.MatchedRules.Any(m => m.RuleTitle == title)))
            {
                return true;
            }

            await Task.Delay(100);
        }

        return false;
    }

    [Fact]
    public async Task Guessing_The_Console_Password_Raises_The_Brute_Force_Alert()
    {
        for (int i = 0; i < 9; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await SignIn("admin", "wrong" + i)).StatusCode);
        }

        Assert.False(await Alerted("Authentication Failure Burst From One Source", 1));
        await SignIn("admin", "wrong9");
        Assert.True(await Alerted("Authentication Failure Burst From One Source"));
    }

    [Fact]
    public async Task A_Scan_Of_The_Console_Raises_The_Alert()
    {
        foreach (string path in new[] { "/wp-login.php", "/.git/config", "/phpmyadmin/", "/actuator/health" })
        {
            await _client!.GetAsync(path);
            await _client.GetAsync(path);   // the same address again is not another one
        }

        Assert.False(await Alerted("Many Different Attacks On The ALAK Console From One Source", 1));
        await _client!.GetAsync("/cgi-bin/test");
        Assert.True(await Alerted("Many Different Attacks On The ALAK Console From One Source"));
    }

    [Fact]
    public async Task One_Injection_In_The_Address_Raises_The_Alert()
    {
        await _client!.GetAsync("/api/status?id=1%20UNION%20SELECT%20password%20FROM%20users");
        Assert.True(await Alerted("Web SQL Injection UNION SELECT Technique"));
    }

    [Fact]
    public async Task Ordinary_Use_Raises_Nothing()
    {
        foreach (string path in new[] { "/", "/index.html", "/assets/index-a1b2.js", "/favicon.ico", "/health", "/api/status", "/.well-known/appspecific/com.chrome.devtools.json", "/rules?tab=sigma&page=2", "/api/alerts/recent" })
        {
            await _client!.GetAsync(path);
        }

        var login = await (await SignIn("admin", _password)).Content.ReadFromJsonAsync<LoginResponse>();
        _client!.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
        for (int i = 0; i < 6; i++)
        {
            await _client.GetAsync($"/api/logs/search?q=UNION%20SELECT%20{i}%20FROM%20users");   // an analyst searches for an attack
        }

        await Task.Delay(1000);
        Assert.DoesNotContain(_alerts.Alerts, a => a.ApplicationName != "TUM-OpenSIEM-SelfMonitor");   // it reports a full disk of the test machine
        Assert.Equal(0, ScansInLedger());
    }

    [Fact]
    public async Task A_Flood_Of_Attacks_Does_Not_Fill_The_Ledger()
    {
        for (int i = 0; i < 100; i++)
        {
            await _client!.GetAsync($"/{i}.php");
        }

        Assert.InRange(ScansInLedger(), 5, 60);   // 30 a minute from one address; the run may touch two minutes
    }

    /// <summary>60 a minute: 130 at once are too many even when they fall into two windows.</summary>
    [Fact]
    public async Task Sign_Ins_From_One_Address_Are_Limited()
    {
        var answers = await Task.WhenAll(Enumerable.Range(0, 130).Select(i => SignIn("admin", "wrong" + i)));

        Assert.InRange(answers.Count(a => a.StatusCode == HttpStatusCode.TooManyRequests), 10, 70);
        Assert.InRange(answers.Count(a => a.StatusCode == HttpStatusCode.Unauthorized), 60, 120);
    }

    private int ScansInLedger() => Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories).Sum(file =>
    {
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Split('\n').Count(line => line.Contains("\"CONSOLE.SCAN\"", StringComparison.Ordinal));
    });
}
