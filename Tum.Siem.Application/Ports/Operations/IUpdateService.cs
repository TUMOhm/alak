// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>A published version, as GitHub describes it.</summary>
public sealed record PublishedRelease(string Version, string Url, string Notes, DateTimeOffset? PublishedAtUtc);

/// <summary>How the last update ended. <see cref="Code"/> is one of the codes in <c>scripts/updater.sh</c>.</summary>
public sealed record UpdateResult(string Version, string Code);

/// <summary>What the console shows about updates.</summary>
public sealed record UpdateStatus(string CurrentVersion, bool HelperReady, string? UpdatingTo, UpdateResult? LastResult);

/// <summary>Finds a new version and asks the helper on the host to install it.</summary>
public interface IUpdateService
{
    UpdateStatus GetStatus();

    /// <summary>Asks GitHub for the newest release. Null when this is already the newest version.</summary>
    /// <exception cref="System.Net.Http.HttpRequestException">GitHub did not give a usable answer.</exception>
    Task<PublishedRelease?> CheckAsync(CancellationToken cancellationToken);

    /// <summary>Leaves the request for the helper, after writing it to the ledger.</summary>
    /// <exception cref="InvalidOperationException">There is nothing to update to, no helper, or an update is running.</exception>
    Task RequestAsync(string version, string actor, CancellationToken cancellationToken);
}
