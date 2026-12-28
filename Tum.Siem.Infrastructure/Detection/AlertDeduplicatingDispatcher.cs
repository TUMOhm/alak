// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// <see cref="IAlertDispatcher"/> decorator enforcing per-tenant scoped suppression/allowlist rules
/// and time-window alert deduplication before outbound channel delivery and SOAR triggers.
/// </summary>
public sealed class AlertDeduplicatingDispatcher : IAlertDispatcher
{
    private readonly IAlertDispatcher _inner;
    private readonly IAlertDeduplicationService _dedupService;
    private readonly ITenantContext? _tenants;
    private readonly Func<AlertNotification, CancellationToken, Task>? _onDuplicate;

    public AlertDeduplicatingDispatcher(
        IAlertDispatcher inner,
        IAlertDeduplicationService dedupService,
        ITenantContext? tenants = null,
        Func<AlertNotification, CancellationToken, Task>? onDuplicate = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _dedupService = dedupService ?? throw new ArgumentNullException(nameof(dedupService));
        _tenants = tenants;
        _onDuplicate = onDuplicate;
    }

    public void RegisterChannel(AlertChannelConfig channel) => _inner.RegisterChannel(channel);

    public async Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alert);

        string tenantId = _tenants?.TenantId ?? TenantIds.Default;
        var evaluation = _dedupService.Evaluate(tenantId, alert);
        if (!evaluation.ShouldDispatch)
        {
            // Folded for people, but still a detection for whoever counts them. Suppressed alerts count nowhere.
            if (evaluation.IsDuplicate && _onDuplicate != null)
            {
                await _onDuplicate(alert, cancellationToken).ConfigureAwait(false);
            }

            return 0;
        }

        return await _inner.DispatchAlertAsync(alert, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose() => _inner.Dispose();

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}
