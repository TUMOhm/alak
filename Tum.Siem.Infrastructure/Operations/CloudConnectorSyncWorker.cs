// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Syncs every enabled connector of every tenant, as the button in the console does. The service itself keeps two syncs
/// of one connector apart and sends nothing to a source that asked to wait.
/// ponytail: a round ends with its slowest connector, and the next starts one interval later; give each connector its own
/// loop if slow sources hold up the others.
/// </summary>
public sealed class CloudConnectorSyncWorker(
    ICloudConnectorsService connectors,
    Func<IReadOnlyList<string>> tenants,
    TimeSpan interval,
    ILogger<CloudConnectorSyncWorker> logger) : BackgroundService
{
    private const int AtOnce = 4;
    private static readonly TimeSpan FirstDelay = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (interval <= TimeSpan.Zero)
        {
            logger.LogInformation("Automatic sync of cloud connectors is switched off (Siem:CloudConnectorSyncIntervalMinutes).");
            return;
        }

        try
        {
            await Task.Delay(interval < FirstDelay ? interval : FirstDelay, stoppingToken).ConfigureAwait(false);
            while (true)
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
                await Task.Delay(interval, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    internal Task RunOnceAsync(CancellationToken stoppingToken)
        => Parallel.ForEachAsync(Enabled(), new ParallelOptions { MaxDegreeOfParallelism = AtOnce, CancellationToken = stoppingToken }, async (target, _) =>
        {
            try
            {
                using var scope = TenantScope.Use(target.Tenant);
                var result = await connectors.SyncConnectorAsync(target.Connector, stoppingToken).ConfigureAwait(false);
                if (!result.Success && result.StatusCode != 429 && !stoppingToken.IsCancellationRequested)
                {
                    logger.LogWarning("Automatic sync of cloud connector '{ConnectorId}' of tenant '{TenantId}' failed: {Reason}",
                        target.Connector, LogText.Sanitize(target.Tenant), LogText.Sanitize(result.Message));
                }
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning(ex, "Automatic sync of cloud connector '{ConnectorId}' of tenant '{TenantId}' failed; trying again at the next round.",
                    target.Connector, LogText.Sanitize(target.Tenant));
            }
        });

    private List<(string Tenant, string Connector)> Enabled()
    {
        var enabled = new List<(string, string)>();
        IReadOnlyList<string> all;
        try
        {
            all = tenants();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "The tenants could not be listed for the sync of cloud connectors; trying again at the next round.");
            return enabled;
        }

        foreach (string tenant in all)
        {
            try
            {
                using var scope = TenantScope.Use(tenant);
                enabled.AddRange(connectors.GetConnectors().Where(c => c.Enabled).Select(c => (tenant, c.ConnectorId)));
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "The cloud connectors of tenant '{TenantId}' could not be read; trying again at the next round.", LogText.Sanitize(tenant));
            }
        }

        return enabled;
    }
}
