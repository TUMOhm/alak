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
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>The update button leaves a request for the helper on the host, and only for a checked, newer version.</summary>
public sealed class UpdateButtonTests : IAsyncLifetime
{
    private const string Password = "UpdateButtonAdmin!2026";
    private const string Newer = "9999.0.1";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "update_button_" + Guid.NewGuid().ToString("N"));
    private readonly string _box;
    private string _answer = $$"""{"tag_name":"v{{Newer}}","body":"What is new","published_at":"2027-01-01T00:00:00Z"}""";
    private int _calls;
    private WebApplication? _app;
    private HttpClient _client = null!;

    public UpdateButtonTests() => _box = Path.Combine(_dir, "box");

    private sealed class Stub(Func<string> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(answer()) });
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_box);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:UpdateDirectory"] = _box,
            ["Siem:RulesDirectory"] = "nonexistent_rules_update_button",
            ["Auth:SigningKey"] = "update-button-signing-key-32-bytes-minimum!!!!",
            ["Auth:AdminPassword"] = Password
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddHttpClient(UpdateService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => new Stub(() => { _calls++; return _answer; }));
        builder.Services.AddMvcCore().AddApplicationPart(typeof(UsersController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        _client = await LoginAsync("admin", Password);
    }

    private async Task<HttpClient> LoginAsync(string user, string password)
    {
        var client = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        var response = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password });
        response.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await response.Content.ReadFromJsonAsync<LoginResponse>())!.Token);
        return client;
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

    private void HelperIsAlive() => File.WriteAllText(Path.Combine(_box, "helper"), "");

    private Task<HttpResponseMessage> Start(string version = Newer, string password = Password)
        => _client.PostAsJsonAsync("/api/settings/update/start", new StartUpdateRequest(version, password));

    private async Task<JsonElement> Status() => await _client.GetFromJsonAsync<JsonElement>("/api/settings/update");

    private async Task<JsonElement> Check()
        => (await (await _client.PostAsync("/api/settings/update/check", null)).EnsureSuccessStatusCode().Content.ReadFromJsonAsync<JsonElement>()).GetProperty("release");

    private string Ledger() => string.Join('\n', Directory.GetFiles(_dir, "*.jsonl", SearchOption.AllDirectories).Select(f =>
    {
        using var reader = new StreamReader(new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        return reader.ReadToEnd();
    }));

    [Fact]
    public async Task A_Checked_Version_And_The_Password_Leave_One_Request_And_A_Ledger_Entry()
    {
        HelperIsAlive();
        File.WriteAllText(Path.Combine(_box, "result"), new string('b', 32) + " 9999.0.0 updated");
        Assert.Equal(0, _calls);   // GitHub is not contacted before somebody asks
        Assert.Equal(Newer, (await Check()).GetProperty("version").GetString());

        Assert.Equal(HttpStatusCode.Accepted, (await Start()).StatusCode);

        Assert.Matches(@"\A[0-9a-f]{32} 9999\.0\.1\z", File.ReadAllText(Path.Combine(_box, "request")));
        Assert.Equal(Newer, (await Status()).GetProperty("updatingTo").GetString());
        Assert.Matches("(?s)to=9999.0.0 result=updated.*SYSTEM.UPDATE_REQUESTED", Ledger());   // the last result is never lost
        Assert.DoesNotContain(Password, Ledger());
        Assert.Equal(HttpStatusCode.Conflict, (await Start()).StatusCode);   // one at a time
    }

    [Fact]
    public async Task Without_Check_Helper_Or_Password_Nothing_Is_Requested()
    {
        HelperIsAlive();
        Assert.Equal(HttpStatusCode.Conflict, (await Start()).StatusCode);   // not checked
        await Check();
        Assert.Equal(HttpStatusCode.Forbidden, (await Start(password: "wrong")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Start(password: "")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await Start(version: "9999.0.2")).StatusCode);   // not the one that was checked

        File.SetLastWriteTimeUtc(Path.Combine(_box, "helper"), DateTime.UtcNow.AddMinutes(-3));
        Assert.False((await Status()).GetProperty("helperReady").GetBoolean());
        Assert.Equal(HttpStatusCode.Conflict, (await Start()).StatusCode);

        Assert.False(File.Exists(Path.Combine(_box, "request")));
        Assert.Equal(HttpStatusCode.OK, (await _client.GetAsync("/api/auth/me")).StatusCode);   // the own session survives the password check
    }

    [Fact]
    public async Task An_Older_Or_Unusable_Release_Is_Never_Offered()
    {
        _answer = """{"tag_name":"v0.0.1"}""";
        Assert.Equal(JsonValueKind.Null, (await Check()).ValueKind);
        foreach (string answer in new[] { """{"tag_name":"v9999.0.1-rc.1"}""", """{"tag_name":"v9999.0.1;reboot"}""", "{}", "[]", "<html>" })
        {
            _answer = answer;
            Assert.Equal(HttpStatusCode.BadGateway, (await _client.PostAsync("/api/settings/update/check", null)).StatusCode);
        }
    }

    [Fact]
    public async Task The_Result_Is_Shown_And_Recorded_Once()
    {
        var service = _app!.Services.GetRequiredService<UpdateService>();
        File.WriteAllText(Path.Combine(_box, "result"), new string('a', 32) + " 9999.0.1 rolled-back\n");

        await service.RecordResultAsync(CancellationToken.None);
        await service.RecordResultAsync(CancellationToken.None);

        Assert.Equal("rolled-back", (await Status()).GetProperty("lastResult").GetProperty("code").GetString());
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(Ledger(), "to=9999.0.1 result=rolled-back"));

        File.WriteAllText(Path.Combine(_box, "result"), "<script> 1 2");
        Assert.Equal(JsonValueKind.Null, (await Status()).GetProperty("lastResult").ValueKind);
    }

    [Fact]
    public async Task Only_Settings_Administrators_Reach_It()
    {
        using var anonymous = new HttpClient { BaseAddress = _client.BaseAddress };
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/settings/update")).StatusCode);

        var created = await _client.PostAsJsonAsync("/api/users", new { username = "reader", password = "ReaderUser!2026", fullName = "Reader", role = "SOCAnalyst", department = "SOC" });
        Assert.True(created.IsSuccessStatusCode, await created.Content.ReadAsStringAsync());
        using var reader = await LoginAsync("reader", "ReaderUser!2026");
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.GetAsync("/api/settings/update")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsJsonAsync("/api/settings/update/start", new StartUpdateRequest(Newer, "ReaderUser!2026"))).StatusCode);
    }
}
