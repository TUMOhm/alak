// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Server.Serialization;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Server.Cli;

/// <summary>
/// Lists and cancels SOAR IP blocks on a running server, for when the console cannot be used. It calls the same API, so
/// permissions, tenants and the ledger work as they do there.
/// Exit codes: 0 done; 1 refused, failed or nothing to release; 2 usage error.
/// </summary>
public static class BlocksCommand
{
    public const string Name = "blocks";
    public const string UrlEnvVar = "ALAK_SIEM_URL";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    private const string Usage = """
        Usage:
          dotnet Tum.Siem.Server.dll blocks list [--json] [connection options]
          dotnet Tum.Siem.Server.dll blocks release <run-id | ip> [connection options]

        Cancelling by address cancels every block of that address that you may see, with
        any other address that the same run blocked.

        Connection options:
          --url <base-url>      The running server (or set ALAK_SIEM_URL).
          --ca-cert <pem>       Trust a custom CA certificate bundle (PEM) for an https:// URL.
          --cert-sha256 <hex>   Pin the SHA-256 fingerprint (64 hex chars) of the server certificate.

        Set your bearer token in ALAK_SIEM_TOKEN. It is sent over https://, or over http:// to this machine only.

        Exit codes:
          0  Done
          1  The server refused or could not be reached, an address is still blocked, or there was nothing to release
          2  Invalid command-line arguments
        """;

    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        Func<string, string?>? getEnvironmentVariable = null,
        CancellationToken cancellationToken = default)
    {
        Func<string, string?> env = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        string? url = AlakSettings.Read(env, UrlEnvVar), caCert = null;
        byte[]? pin = null;
        bool json = false;
        var words = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-h" or "--help":
                    await stdout.WriteLineAsync(Usage).ConfigureAwait(false);
                    return 0;
                case "--json":
                    json = true;
                    break;
                case "--url" when i + 1 < args.Length:
                    url = args[++i];
                    break;
                case "--ca-cert" when i + 1 < args.Length && !string.IsNullOrWhiteSpace(args[i + 1]):
                    caCert = args[++i];
                    break;
                case "--cert-sha256" when i + 1 < args.Length && DiagnoseCommand.TryParseSha256Fingerprint(args[i + 1], out pin):
                    i++;
                    break;
                case var word when !word.StartsWith('-') && !string.IsNullOrWhiteSpace(word):
                    words.Add(word);
                    break;
                default:
                    return await UsageErrorAsync($"Unknown, incomplete or invalid argument '{args[i]}'.").ConfigureAwait(false);
            }
        }

        string? target = words is ["release", var t] && !json ? t : null;
        if (target == null && words is not ["list"])
        {
            return await UsageErrorAsync("Say 'list' or 'release <run-id | ip>'.").ConfigureAwait(false);
        }

        if (!Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var server) || (server.Scheme != Uri.UriSchemeHttps && server.Scheme != Uri.UriSchemeHttp))
        {
            return await UsageErrorAsync($"Set --url or {UrlEnvVar} to the server's http(s):// address.").ConfigureAwait(false);
        }

        if (server.Scheme == Uri.UriSchemeHttp && (!server.IsLoopback || caCert != null || pin != null))
        {
            return await UsageErrorAsync("Use an https:// URL: http:// is only for this machine, and has no certificate to check.").ConfigureAwait(false);
        }

        if (AlakSettings.Read(env, DiagnoseCommand.TokenEnvVar)?.Trim() is not { Length: > 0 } token)
        {
            return await UsageErrorAsync($"Set your bearer token in {DiagnoseCommand.TokenEnvVar}.").ConfigureAwait(false);
        }

        try
        {
            using var client = await DiagnoseCommand.CreateHttpClientAsync(caCert, pin, cancellationToken).ConfigureAwait(false);
            client.BaseAddress = new Uri(server.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/api/soar/");
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            return target == null
                ? await ListAsync(client, json, stdout, cancellationToken).ConfigureAwait(false)
                : await ReleaseAsync(client, target, stdout, stderr, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            await stderr.WriteLineAsync($"Failed: {LogText.Sanitize(ex.Message)}").ConfigureAwait(false);
            return 1;
        }

        async Task<int> UsageErrorAsync(string message)
        {
            await stderr.WriteLineAsync($"{LogText.Sanitize(message)}{Environment.NewLine}{Usage}").ConfigureAwait(false);
            return 2;
        }
    }

    private static async Task<int> ListAsync(HttpClient client, bool json, TextWriter stdout, CancellationToken cancellationToken)
    {
        var blocks = await GetBlocksAsync(client, cancellationToken).ConfigureAwait(false);
        if (json)
        {
            await stdout.WriteLineAsync(ServerAotJson.Serialize(blocks, Json)).ConfigureAwait(false);
            return 0;
        }

        foreach (var b in blocks)
        {
            string state = b.Trial ? "trial, nothing was blocked"
                : b.ReleasedAtUtc is { } released ? $"ended {released:u} ({LogText.Sanitize(b.ReleasedBy)})"
                : (b.ExpiresAtUtc is { } end ? $"until {end:u}" : "no end") + (b.Unconfirmed ? ", not confirmed" : "") +
                  (b.ReleaseFailures > 0 ? $", {b.ReleaseFailures} failed unblocks" : "");
            await stdout.WriteLineAsync($"{LogText.Sanitize(b.Ip),-39}  {LogText.Sanitize(b.RunId),-32}  {LogText.Sanitize(b.PlaybookId)}  since {b.BlockedAtUtc:u}  {state}").ConfigureAwait(false);
        }

        await stdout.WriteLineAsync($"{blocks.Count(IsActive)} in force").ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> ReleaseAsync(HttpClient client, string target, TextWriter stdout, TextWriter stderr, CancellationToken cancellationToken)
    {
        List<string> runIds = [target];
        if (target.Contains('.', StringComparison.Ordinal) || target.Contains(':', StringComparison.Ordinal))
        {
            // The server lists one spelling per address. IPv4 is compared as typed: 010.1.2.3 would parse as 8.1.2.3.
            string ip = target.Contains(':', StringComparison.Ordinal) && IPAddress.TryParse(target, out var v6) ? v6.ToString() : target;
            runIds = (await GetBlocksAsync(client, cancellationToken).ConfigureAwait(false)).Where(b => IsActive(b) && b.Ip == ip).Select(b => b.RunId).Distinct().ToList();
            if (runIds.Count == 0)
            {
                await stderr.WriteLineAsync($"No block of {LogText.Sanitize(ip)} is in force.").ConfigureAwait(false);
                return 1;
            }
        }

        int exit = 0;
        foreach (string runId in runIds)
        {
            using var response = await client.PostAsync($"blocks/{Uri.EscapeDataString(runId)}/release", null, cancellationToken).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                await stdout.WriteLineAsync($"Released {LogText.Sanitize(target)} (all of run {LogText.Sanitize(runId)}).").ConfigureAwait(false);
            }
            else
            {
                exit = 1;
                await stderr.WriteLineAsync($"Run {LogText.Sanitize(runId)}: {await ProblemAsync(response, cancellationToken).ConfigureAwait(false)}").ConfigureAwait(false);
            }
        }

        return exit;
    }

    private static bool IsActive(SoarBlockDto block) => !block.Trial && block.ReleasedAtUtc == null;

    private static async Task<List<SoarBlockDto>> GetBlocksAsync(HttpClient client, CancellationToken cancellationToken)
    {
        using var response = await client.GetAsync("blocks", cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(await ProblemAsync(response, cancellationToken).ConfigureAwait(false));
        }

        return ServerAotJson.Deserialize<List<SoarBlockDto>>(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false), Json) ?? [];
    }

    private static async Task<string> ProblemAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        string text = $"HTTP {(int)response.StatusCode} {response.StatusCode}";
        try
        {
            using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            return body.RootElement.TryGetProperty("detail", out var detail) ? $"{text}: {LogText.Sanitize(detail.GetString())}" : text;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return text;   // no problem details, e.g. an answer from a proxy
        }
    }
}
