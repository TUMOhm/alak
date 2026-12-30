// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;

namespace Tum.Siem.Application.Contracts.Operations;

/// <summary>A published version, as GitHub describes it.</summary>
public sealed record PublishedRelease(string Version, string Url, string Notes, DateTimeOffset? PublishedAtUtc);

/// <summary>How the last update ended. <see cref="Code"/> is one of the codes in <c>scripts/updater.sh</c>.</summary>
public sealed record UpdateResult(string Version, string Code);

/// <summary>What the console shows about updates.</summary>
public sealed record UpdateStatus(string CurrentVersion, bool HelperReady, string? UpdatingTo, UpdateResult? LastResult);
