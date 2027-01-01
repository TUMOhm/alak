// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// "Silent sensor" tamper detection: an agent that has reported before and then stops heartbeating for longer than
/// the SLA (Siem:SelfDefense:SensorSilenceMinutes, default 10) raises one High alert per silence episode, the usual
/// first sign of an attacker stopping or blinding the sensor. The episode ends when heartbeats resume.
/// It also sends the alert for a single collector that stopped while the agent goes on (<see cref="CheckCollectorsAsync"/>).
/// </summary>
public sealed class SensorSilenceMonitor : BackgroundService
{
    private readonly IAgentFleetService _fleet;
    private readonly IAlertDispatcher _alerts;
    private readonly ILogger<SensorSilenceMonitor> _logger;
    private readonly TimeProvider _time;
    private readonly TimeSpan _sla;
    private readonly TimeSpan _interval;
    /// <summary>Delivery attempts per silence episode before it is given up (and logged).</summary>
    public const int MaxDeliveryAttempts = 3;

    private readonly Dictionary<string, (DateTimeOffset Episode, int Count)> _attempts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _reported = new(StringComparer.OrdinalIgnoreCase);   // agent -> heartbeat it went silent after

    private readonly Dictionary<(string AgentId, string Collector), (int Count, DateTimeOffset Last)> _collectorAttempts = new();

    /// <summary>
    /// Longer than the five minutes in which the dispatcher folds a repeated alert, or a second attempt would never leave.
    /// ponytail: the default window; with a longer one set by the administrator, later attempts are folded.
    /// </summary>
    private static readonly TimeSpan CollectorRetryInterval = TimeSpan.FromMinutes(6);

    public SensorSilenceMonitor(IAgentFleetService fleet, IAlertDispatcher alerts, IConfiguration configuration, ILogger<SensorSilenceMonitor> logger, TimeProvider? timeProvider = null)
    {
        _fleet = fleet ?? throw new ArgumentNullException(nameof(fleet));
        _alerts = alerts ?? throw new ArgumentNullException(nameof(alerts));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _sla = TimeSpan.FromMinutes(Math.Max(1, configuration.GetValue("Siem:SelfDefense:SensorSilenceMinutes", 10)));
        _interval = TimeSpan.FromSeconds(Math.Max(5, configuration.GetValue("Siem:SelfDefense:CheckIntervalSeconds", 60)));
    }

    /// <summary>Raises an alert for each agent that newly went silent; returns those agents.</summary>
    public async Task<IReadOnlyList<AgentSummaryDto>> CheckAsync(CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _time.GetUtcNow();
        var newlySilent = new List<AgentSummaryDto>();
        var agents = _fleet.GetFleetSummary().Agents;

        foreach (var agent in agents)
        {
            if (agent.LastHeartbeatUtc is not { } last)
            {
                continue;   // never reported: pending enrollment, not a silenced sensor
            }

            bool silent = now - last > _sla;
            if (!silent)
            {
                _reported.Remove(agent.AgentId);   // heartbeats resumed: a later silence is a new episode
                _attempts.Remove(agent.AgentId);
                continue;
            }

            if (_reported.TryGetValue(agent.AgentId, out var reportedFor) && reportedFor == last)
            {
                continue;   // this episode was already alerted
            }

            newlySilent.Add(agent);
            int delivered = await _alerts.DispatchAlertAsync(new AlertNotification
            {
                Title = $"Sensor silent: {agent.Hostname} ({agent.AgentId})",   // per sensor: duplicate hostnames get separate storm buckets
                Description = $"Agent {agent.AgentId} ({agent.Hostname}) last heartbeat {last:u}, {(now - last).TotalMinutes:F0} min ago (SLA {_sla.TotalMinutes:F0} min). Check whether the agent was stopped, uninstalled or its host isolated.",
                RiskScore = 75,
                SeverityBand = RiskSeverityBand.High,
                ClientIp = string.IsNullOrWhiteSpace(agent.IpAddress) ? "0.0.0.0" : agent.IpAddress!,
                ApplicationName = "TUM-Agent",
                StandardAction = "SENSOR_SILENT",
                MitreTechniques = ["T1562.001 - Impair Defenses: Disable or Modify Tools"]
            }, cancellationToken).ConfigureAwait(false);

            // The episode closes only once a channel accepted the alert. A 0 (failed webhook, no enabled channel,
            // thresholds above 75) is retried on the next checks up to MaxDeliveryAttempts, then given up loudly.
            // With the agent id in the title a storm-shield hold-back needs more than 5 attempts in 60 s: out of reach.
            int attempts = _attempts.TryGetValue(agent.AgentId, out var tried) && tried.Episode == last ? tried.Count + 1 : 1;
            if (delivered > 0 || attempts >= MaxDeliveryAttempts)
            {
                _reported[agent.AgentId] = last;
                _attempts.Remove(agent.AgentId);
                if (delivered == 0)
                {
                    _logger.LogWarning("SENSOR_SILENT alert for agent {AgentId} ({Hostname}) reached no channel after {Attempts} attempts; giving up for this silence episode.", agent.AgentId, agent.Hostname, attempts);
                }
            }
            else
            {
                _attempts[agent.AgentId] = (last, attempts);
            }
        }

        // Forget agents that no longer exist.
        // Both maps: an agent deleted while its first delivery is still being retried exists only in _attempts.
        var fleetIds = new HashSet<string>(agents.Select(a => a.AgentId), StringComparer.OrdinalIgnoreCase);
        foreach (var gone in _reported.Keys.Concat(_attempts.Keys).Where(id => !fleetIds.Contains(id)).Distinct(StringComparer.OrdinalIgnoreCase).ToList())
        {
            _reported.Remove(gone);
            _attempts.Remove(gone);
        }

        return newlySilent;
    }

    /// <summary>
    /// Alerts, in the agent's tenant, on each collector that the fleet service found to have stopped. That state is saved
    /// with the agent, so a server restart neither repeats nor loses an alert; only the count of attempts starts again.
    /// </summary>
    public async Task CheckCollectorsAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<AgentCollectorAlert> pending = _fleet.GetPendingCollectorAlerts();
        foreach (var gone in _collectorAttempts.Keys.Except(pending.Select(p => (p.Agent.AgentId, p.Collector))).ToList())
        {
            _collectorAttempts.Remove(gone);
        }

        foreach ((AgentSummaryDto agent, string collector, string detail) in pending)
        {
            (int Count, DateTimeOffset Last) tried = _collectorAttempts.GetValueOrDefault((agent.AgentId, collector));
            if (tried.Count > 0 && _time.GetUtcNow() - tried.Last < CollectorRetryInterval)
            {
                continue;
            }

            int delivered;
            using (TenantScope.Use(agent.TenantId))
            {
                delivered = await _alerts.DispatchAlertAsync(new AlertNotification
                {
                    Title = $"Sensor collector stopped: {collector} on {agent.Hostname} ({agent.AgentId})",
                    Description = $"Agent {agent.AgentId} ({agent.Hostname}) still reports, but its collector '{collector}' worked before and has not for about a minute ({detail}). What it watched is not seen until it runs again. Check whether someone stopped it on purpose.",
                    RiskScore = 75,
                    SeverityBand = RiskSeverityBand.High,
                    ClientIp = string.IsNullOrWhiteSpace(agent.IpAddress) ? "0.0.0.0" : agent.IpAddress!,
                    ApplicationName = "TUM-Agent",
                    StandardAction = "SENSOR_COLLECTOR_STOPPED",
                    MitreTechniques = ["T1562.001 - Impair Defenses: Disable or Modify Tools"]
                }, cancellationToken).ConfigureAwait(false);
            }

            int attempts = tried.Count + 1;
            if (delivered == 0 && attempts < MaxDeliveryAttempts)
            {
                _collectorAttempts[(agent.AgentId, collector)] = (attempts, _time.GetUtcNow());
                continue;
            }

            _collectorAttempts.Remove((agent.AgentId, collector));
            _fleet.CompleteCollectorAlert(agent.AgentId, collector);
            if (delivered == 0)
            {
                _logger.LogWarning("SENSOR_COLLECTOR_STOPPED alert for {Collector} on agent {AgentId} reached no channel after {Attempts} attempts; giving up until it has run again.",
                    LogText.Sanitize(collector), LogText.Sanitize(agent.AgentId), attempts);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_interval, _time, stoppingToken).ConfigureAwait(false);
                await CheckAsync(stoppingToken).ConfigureAwait(false);
                await CheckCollectorsAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Sensor silence check failed; retrying at the next interval.");
            }
        }
    }
}
