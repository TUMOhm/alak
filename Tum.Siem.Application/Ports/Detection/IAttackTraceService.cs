// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>Follows one event through the history to the other computers, accounts and addresses it is joined with.</summary>
public interface IAttackTraceService
{
    /// <summary>Null when the event is not in the history.</summary>
    Task<AttackTrace?> TraceAsync(string logId, int hours, CancellationToken cancellationToken = default);
}
