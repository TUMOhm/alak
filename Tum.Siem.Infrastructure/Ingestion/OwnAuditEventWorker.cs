// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Tenancy;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// Runs the detection rules on the audit events that this server writes about itself when somebody weakens it. Services
/// seal those straight into the ledger, past the ingestion pipeline, so without this no rule would ever see them.
/// </summary>
public sealed class OwnAuditEventWorker(TenantRoutedLedger ledger, IServiceScopeFactory scopes, ILogger<OwnAuditEventWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var (tenant, entry) in ledger.OwnAuditEvents.ReadAllAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                using var tenantScope = TenantScope.Use(tenant);
                await using var scope = scopes.CreateAsyncScope();   // the pipeline lives for one event, this worker as long as the server
                await scope.ServiceProvider.GetRequiredService<IEventIngestionPipeline>().ResumeSealedAsync(entry, entry, stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                logger.LogError(ex, "The rules could not be run on the audit event {EventName}", entry.EventName);
            }
        }
    }
}
