// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>One step of a traced way. <paramref name="Rule"/> is null for a sign-in, which shows how somebody moved.</summary>
/// <param name="Likely">Joined by an address, by a name that the logs write differently, or through somebody else on the same computer; otherwise the log itself names the computer or the account.</param>
/// <param name="Via">The clue that led here, such as <c>user somchai</c>.</param>
public sealed record AttackTraceStep(DateTimeOffset AtUtc, string LogId, string EventName, string? Rule, string? Level, string? Computer, string? User, string? FromIp, string? ToIp, bool Likely, string Via);

/// <param name="Shared">Addresses and computers that too many people use to follow everybody there.</param>
/// <param name="Incomplete">Not every event of the time was read, or more clues were left: the way may be longer.</param>
public sealed record AttackTrace(string LogId, DateTimeOffset FromUtc, DateTimeOffset ToUtc, IReadOnlyList<string> Computers, IReadOnlyList<AttackTraceStep> Steps, IReadOnlyList<string> Shared, int EventsRead, bool Incomplete);
