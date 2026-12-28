// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using Microsoft.AspNetCore.Http;

namespace Tum.Siem.Server.Middleware;

/// <summary>
/// Times the HTTP ingest endpoints from the first middleware to the finished response, and counts the requests whose
/// client gave up first. It only observes: no request is delayed, refused or changed.
/// </summary>
public sealed class IngestLatencyMiddleware(RequestDelegate next, IngestLatencyMetrics metrics)
{
    public async Task InvokeAsync(HttpContext context)
    {
        string? endpoint = EndpointName(context.Request);
        if (endpoint == null)
        {
            await next(context);
            return;
        }

        long started = Stopwatch.GetTimestamp();
        try
        {
            await next(context);
        }
        finally
        {
            // Anonymous callers are refused before any ingest work, and must not be able to skew the numbers.
            if (context.User.Identity?.IsAuthenticated == true)
            {
                metrics.Record(endpoint, Stopwatch.GetElapsedTime(started), context.Response.StatusCode, context.RequestAborted.IsCancellationRequested);
            }
        }
    }

    /// <summary>A fixed name per endpoint (agent ids are not part of it), or null when the request is not an ingest call.</summary>
    private static string? EndpointName(HttpRequest request)
    {
        if (!HttpMethods.IsPost(request.Method))
        {
            return null;
        }

        string path = (request.Path.Value ?? "").TrimEnd('/').ToLowerInvariant();
        return path switch
        {
            "/api/logs/ingest" or "/api/logs/ingest/batch" or "/v1/logs" => path,
            _ when path.StartsWith("/api/agents/", StringComparison.Ordinal) && path.EndsWith("/events", StringComparison.Ordinal) => "/api/agents/{agentId}/events",
            _ => null
        };
    }
}

/// <summary>Counters since start plus the latest latencies, per ingest endpoint. Covers the whole server, not one tenant.</summary>
public sealed class IngestLatencyMetrics
{
    /// <summary>Requests the percentiles are computed over (at 275 requests a second, about the last 15 s).</summary>
    // ponytail: exact percentiles over a fixed ring; a time-bucketed histogram if a longer window is ever needed.
    internal const int WindowSize = 4096;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Series> _series = new(StringComparer.Ordinal);

    public void Record(string endpoint, TimeSpan elapsed, int statusCode, bool clientAborted)
        => _series.GetOrAdd(endpoint, static _ => new Series()).Record(elapsed.TotalMilliseconds, statusCode, clientAborted);

    public IngestLatencyReport Snapshot() => new()
    {
        Endpoints = _series.OrderBy(s => s.Key, StringComparer.Ordinal).Select(s => s.Value.Snapshot(s.Key)).ToList(),
        Gen2Collections = GC.CollectionCount(2),
        GcPauseTotalMs = Math.Round(GC.GetTotalPauseDuration().TotalMilliseconds, 1),
        ThreadPoolQueueLength = ThreadPool.PendingWorkItemCount,
        TimestampUtc = DateTimeOffset.UtcNow
    };

    private sealed class Series
    {
        private readonly object _sync = new();
        private readonly double[] _window = new double[WindowSize];
        private long _requests, _aborted, _failed, _over1s, _over5s;
        private double _max;

        public void Record(double ms, int statusCode, bool clientAborted)
        {
            lock (_sync)
            {
                _window[_requests++ % WindowSize] = ms;
                _max = Math.Max(_max, ms);
                if (ms >= 1_000) _over1s++;
                if (ms >= 5_000) _over5s++;
                if (clientAborted) _aborted++;
                else if (statusCode >= 500) _failed++;
            }
        }

        public IngestEndpointLatency Snapshot(string endpoint)
        {
            double[] sorted;
            IngestEndpointLatency counters;
            lock (_sync)
            {
                sorted = _window[..(int)Math.Min(_requests, WindowSize)];
                counters = new IngestEndpointLatency
                {
                    Endpoint = endpoint,
                    Requests = _requests,
                    ClientTimeouts = _aborted,
                    ServerErrors = _failed,
                    SlowerThan1s = _over1s,
                    SlowerThan5s = _over5s,
                    MaxMs = Math.Round(_max, 2)
                };
            }

            Array.Sort(sorted);
            return counters with
            {
                WindowRequests = sorted.Length,
                P50Ms = Percentile(sorted, 0.50),
                P95Ms = Percentile(sorted, 0.95),
                P99Ms = Percentile(sorted, 0.99)
            };
        }

        /// <summary>Nearest-rank percentile: always a latency that was really measured.</summary>
        private static double Percentile(double[] sorted, double p)
            => sorted.Length == 0 ? 0 : Math.Round(sorted[Math.Max(0, (int)Math.Ceiling(p * sorted.Length) - 1)], 2);
    }
}

/// <summary>Answer to <c>GET /api/diagnostics/ingest</c>.</summary>
public sealed record IngestLatencyReport
{
    public IReadOnlyList<IngestEndpointLatency> Endpoints { get; init; } = Array.Empty<IngestEndpointLatency>();

    /// <summary>Full garbage collections and total GC pause since the server started, to tell a GC stall from a slow disk.</summary>
    public int Gen2Collections { get; init; }
    public double GcPauseTotalMs { get; init; }
    public long ThreadPoolQueueLength { get; init; }
    public DateTimeOffset TimestampUtc { get; init; }
}

/// <summary>One ingest endpoint. Counters and <see cref="MaxMs"/> run since the server started; percentiles cover the last <see cref="WindowRequests"/> requests.</summary>
public sealed record IngestEndpointLatency
{
    public string Endpoint { get; init; } = "";
    public long Requests { get; init; }

    /// <summary>The client closed the connection before the answer: its own timeout, or it went away.</summary>
    public long ClientTimeouts { get; init; }
    public long ServerErrors { get; init; }
    public long SlowerThan1s { get; init; }
    public long SlowerThan5s { get; init; }
    public double MaxMs { get; init; }
    public int WindowRequests { get; init; }
    public double P50Ms { get; init; }
    public double P95Ms { get; init; }
    public double P99Ms { get; init; }
}
