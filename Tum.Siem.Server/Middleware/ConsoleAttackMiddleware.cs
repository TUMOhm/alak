// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.RateLimiting;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Tum.Log.Core.Interfaces;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Server.Middleware;

/// <summary>
/// Hands attacks on this server's own console to the detection rules, as if another web server had sent its log: refused
/// sign-ins, and requests without a session whose address looks like an attack or a scan. Everything else is left out, so
/// people who search for an attack string in the console raise no alert. The number of events per address and in all is
/// limited, because each one is written to the ledger and a stranger decides how many requests to send.
/// </summary>
public sealed partial class ConsoleAttackMiddleware : IDisposable
{
    public const string ApplicationName = "alak-console";
    private const int MaxTargetLength = 2048;

    // This server has no such addresses: hidden files, scripts of other platforms, and well-known admin pages.
    [GeneratedRegex(@"/\.(?!well-known/)[a-z]|\.(php\d?|aspx?|jspx?|cgi|sql|bak|old|ini)(/|$)|/(wp-|phpmyadmin|cgi-bin|actuator|server-status|xmlrpc|solr/|manager/html|_ignition|hnap1)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex ScanPathRegex();

    private readonly RequestDelegate _next;
    private readonly ILogger<ConsoleAttackMiddleware> _logger;
    private readonly PartitionedRateLimiter<string> _limit = PartitionedRateLimiter.CreateChained(
        PartitionedRateLimiter.Create<string, string>(ip => RateLimitPartition.GetFixedWindowLimiter(ip, _ => PerMinute(30))),
        PartitionedRateLimiter.Create<string, string>(_ => RateLimitPartition.GetFixedWindowLimiter("all", _ => PerMinute(300))));

    public ConsoleAttackMiddleware(RequestDelegate next, ILogger<ConsoleAttackMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context, IEventIngestionPipeline pipeline, ILogDecoderPipeline decoders, ITumThreatDetector detector)
    {
        try
        {
            await _next(context).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                await ReportAsync(context, pipeline, decoders, detector).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not hand a request to the console to the detection rules.");
            }
        }
    }

    private async Task ReportAsync(HttpContext context, IEventIngestionPipeline pipeline, ILogDecoderPipeline decoders, ITumThreatDetector detector)
    {
        string path = context.Request.Path.Value ?? "/";
        bool refusedSignIn = context.Response.StatusCode == StatusCodes.Status401Unauthorized &&
                             path.Equals("/api/auth/login", StringComparison.OrdinalIgnoreCase);
        string target = context.Features.Get<IHttpRequestFeature>()?.RawTarget is { Length: > 0 } raw ? raw : path + context.Request.QueryString;
        if (target.Length > MaxTargetLength)
        {
            target = target[..MaxTargetLength];
        }

        if (!refusedSignIn && (context.User.Identity?.IsAuthenticated == true || !LooksLikeAttack(path, target, detector)))
        {
            return;
        }

        IPAddress? remote = context.Connection.RemoteIpAddress;
        string ip = (remote?.IsIPv4MappedToIPv6 == true ? remote.MapToIPv4() : remote)?.ToString() ?? "0.0.0.0";
        using var lease = _limit.AttemptAcquire(ip);
        if (!lease.IsAcquired)
        {
            return;
        }

        TumLogEntry entry;
        if (refusedSignIn)
        {
            string user = context.Items.TryGetValue(WebAuditMiddleware.AuditActorUsernameKey, out object? name) ? Clean(name as string, 128) : string.Empty;
            entry = new TumLogEntry
            {
                EventName = "AUTH.FAILED",
                StandardAction = "AUTH.FAILED",
                UserId = user.Length > 0 ? user : null,
                PayloadSanitized = $"invalid_credentials: sign-in to the ALAK console refused for '{user}'"
            };
        }
        else
        {
            string time = DateTimeOffset.UtcNow.ToString("dd/MMM/yyyy:HH:mm:ss +0000", CultureInfo.InvariantCulture);
            entry = decoders.DecodeToEntry(
                $"{ip} - - [{time}] \"{Clean(context.Request.Method, 16)} {Clean(target, MaxTargetLength)} HTTP/1.1\" {context.Response.StatusCode} 0 \"-\" \"{Clean(context.Request.Headers.UserAgent, 200)}\"");
            entry.EventName = "CONSOLE.SCAN";
        }

        entry.TimestampUtc = DateTimeOffset.UtcNow;
        entry.ApplicationName = ApplicationName;
        entry.ClientIp = ip;
        entry.Severity = "Warning";
        entry.Category = LogCategory.SecurityThreat;
        await pipeline.IngestAsync(entry, CancellationToken.None).ConfigureAwait(false);   // not the client's token: hanging up must not hide the attack
    }

    private static bool LooksLikeAttack(string path, string target, ITumThreatDetector detector)
    {
        // Sign-in with an identity provider: the address carries a one-time code that must not reach the log.
        if (path.StartsWith("/oauth2/", StringComparison.OrdinalIgnoreCase) || path.StartsWith("/api/auth/", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return ScanPathRegex().IsMatch(path) ||
               target.Contains("169.254.169.254", StringComparison.Ordinal) ||
               (target.AsSpan().ContainsAny('?', '%', '\\') || target.Contains("..", StringComparison.Ordinal)) && detector.InspectPayload(target).Count > 0;
    }

    private static string Clean(string? text, int max)
    {
        string cleaned = string.Create((text ?? string.Empty).Length, text ?? string.Empty, static (span, source) =>
        {
            for (int i = 0; i < span.Length; i++)
            {
                span[i] = char.IsControl(source[i]) || source[i] == '"' ? '_' : source[i];
            }
        }).Trim();
        return cleaned.Length > max ? cleaned[..max] : cleaned;
    }

    private static FixedWindowRateLimiterOptions PerMinute(int permits) =>
        new() { PermitLimit = permits, Window = TimeSpan.FromMinutes(1), QueueLimit = 0, AutoReplenishment = true };

    public void Dispose() => _limit.Dispose();
}
