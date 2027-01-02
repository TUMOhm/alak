// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Query;
using Tum.Trust.Security.Infrastructure.Sigma;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>One step of a traced way. <paramref name="Rule"/> is null for a sign-in, which shows how somebody moved.</summary>
/// <param name="Likely">Joined by an address, by a name that the logs write differently, or through somebody else on the same computer; otherwise the log itself names the computer or the account.</param>
/// <param name="Via">The clue that led here, such as <c>user somchai</c>.</param>
public sealed record AttackTraceStep(DateTimeOffset AtUtc, string LogId, string EventName, string? Rule, string? Level, string? Computer, string? User, string? FromIp, string? ToIp, bool Likely, string Via);

/// <param name="Shared">Addresses and computers that too many people use to follow everybody there.</param>
/// <param name="Incomplete">Not every event of the time was read, or more clues were left: the way may be longer.</param>
public sealed record AttackTrace(string LogId, DateTimeOffset FromUtc, DateTimeOffset ToUtc, IReadOnlyList<string> Computers, IReadOnlyList<AttackTraceStep> Steps, IReadOnlyList<string> Shared, int EventsRead, bool Incomplete);

/// <summary>
/// Follows one event through the sealed history: what else did its computer, its account and its address do, on which other
/// computers, and so on from there. Only signs (a rule matches) and sign-ins become steps and give new clues. No AI.
/// The rules run in an engine of their own, so that looking back does not count into the live counting rules.
/// </summary>
public sealed class AttackTraceService
{
    public const int MaxDepth = 6;
    public const int MaxClues = 15;
    public const int MaxSteps = 300;
    private const int PageSize = 10_000;   // the most one query returns
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(20);

    private readonly SemaphoreSlim _turns = new(2);   // a trace may read much: two at a time
    private readonly ILogQueryStore _store;
    private readonly ITamperProofLogStorage _ledger;
    private readonly ISigmaRuleEngine _rules;

    public AttackTraceService(ILogQueryStore store, ITamperProofLogStorage ledger, ISigmaRuleEngine rules)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
    }

    private readonly record struct Clue(string Kind, string Name)
    {
        public override string ToString() => $"{Kind} {Name}";
    }

    /// <summary>Null when the event is not in the history.</summary>
    public async Task<AttackTrace?> TraceAsync(string logId, int hours, CancellationToken cancellationToken = default)
    {
        await _turns.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await TraceOneAsync(logId, hours, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _turns.Release();
        }
    }

    private async Task<AttackTrace?> TraceOneAsync(string logId, int hours, CancellationToken cancellationToken)
    {
        var clock = Stopwatch.StartNew();
        var found = await _store.QueryAsync(new EventQueryRequest { Query = "*", LogIds = [logId], Limit = 1 }, cancellationToken).ConfigureAwait(false);
        // Without a columnar store a query sees the newest events only: read the ledger itself then.
        bool ledger = found.Backend == LogQueryBackends.InMemoryRecent;
        TumLogEntry? start = found.Items.FirstOrDefault(e => e.LogId == logId) ??
            (ledger ? _ledger.ReadSealedEntries().TakeWhile(_ => clock.Elapsed < Budget).FirstOrDefault(e => e.LogId == logId) : null);
        if (start == null)
        {
            return null;
        }

        var span = TimeSpan.FromHours(Math.Clamp(hours, 1, 24 * 7));
        DateTimeOffset from = start.TimestampUtc - span, to = start.TimestampUtc + span;
        var state = new SigmaRuleEngine();
        var live = _rules.GetDiagnosticSnapshot();
        state.ReplaceRules(live.Rules);
        state.UpdateEngineConfiguration(live.Routing, live.RuntimeMode);

        var read = new HashSet<string>(StringComparer.Ordinal);
        var steps = new Dictionary<string, AttackTraceStep>(StringComparer.Ordinal);
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var names = new Dictionary<string, string>(StringComparer.Ordinal);   // a person, and how the first log wrote the name
        var weak = new HashSet<string>(StringComparer.OrdinalIgnoreCase);   // clues that are themselves only likely
        var shared = new List<string>();
        bool incomplete = false;
        var told = await OnOnePathAsync(start, from, to, ledger, clock, cancellationToken).ConfigureAwait(false);
        var next = CluesOf(start).ToList();
        known.UnionWith(next.Select(c => c.ToString()));
        Name(start);

        for (int depth = 0; depth < MaxDepth && (next.Count > 0 || (depth == 0 && told.Count > 0)); depth++)
        {
            var (events, cut) = await ReadAsync(next, depth == 0 ? told : [], from, to, ledger, clock, cancellationToken).ConfigureAwait(false);
            incomplete |= cut;
            var level = next;
            next = [];
            foreach (Clue address in level.Where(c => c.Kind == "address").ToList())
            {
                var those = events.Where(e => Is(AttackPathTracker.Address(e.ClientIp), address.Name)).ToList();
                if (those.Select(e => AttackPathTracker.UserOf(e) ?? Host(e)).Where(w => !string.IsNullOrEmpty(w)).Distinct(StringComparer.OrdinalIgnoreCase).Count() > AttackPathTracker.MaxSharers)
                {
                    shared.Add(address.Name);
                    level.Remove(address);
                    continue;
                }

                // The agent of a computer tells its address, so the address leads to that computer.
                var owners = those.Where(ByAgent).Select(e => Host(e)!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (owners.Count == 1)
                {
                    Follow(new Clue("computer", owners[0]), true);
                }
            }

            var seen = new List<(TumLogEntry Entry, SigmaMatchResult? Sign, Clue Via)>();
            // In order of time, so that the counting rules see what they saw then.
            foreach (TumLogEntry entry in events.OrderBy(e => e.TimestampUtc))
            {
                cancellationToken.ThrowIfCancellationRequested();
                Clue? via = Via(entry, level) ?? (told.Contains(entry.LogId) ? new Clue("alert", AttackPathTracker.EventName) : null);
                if (via == null || read.Contains(entry.LogId))
                {
                    continue;
                }

                if (clock.Elapsed > Budget)
                {
                    incomplete = true;
                    break;
                }

                read.Add(entry.LogId);
                SigmaMatchResult? sign = state.Evaluate(entry).Where(m => AttackPathTracker.PointsOf(m.Level) > 0).MaxBy(m => m.Level);
                bool signIn = entry.EventName == StandardEventAction.AuthLogin || entry.StandardAction == StandardEventAction.AuthLogin;
                // Everybody signs in to a server all day: only the sign-ins of a followed account or address show a way.
                if ((sign == null && !(signIn && via.Value.Kind != "computer") && entry.LogId != logId) || entry.EventName == AttackPathTracker.EventName)
                {
                    continue;
                }

                seen.Add((entry, sign, via.Value));
            }

            // A server that many people use does not join them with each other.
            var busy = seen.Where(s => s.Via.Kind == "computer").GroupBy(s => s.Via)
                .Where(g => g.Select(s => AttackPathTracker.PersonOf(s.Entry)).OfType<string>().Distinct().Count() > AttackPathTracker.MaxSharers).Select(g => g.Key).ToHashSet();
            shared.AddRange(busy.Select(c => c.Name));
            foreach (var (entry, sign, via) in seen)
            {
                string? person = AttackPathTracker.PersonOf(entry);
                bool other = via.Kind == "computer" && person != null && !known.Contains(new Clue("user", person).ToString());
                if (other && busy.Contains(via) && entry.LogId != logId)
                {
                    continue;
                }

                if (steps.Count >= MaxSteps)
                {
                    incomplete = true;
                    break;
                }

                bool likely = via.Kind == "address" || weak.Contains(via.ToString()) || (via.Kind == "user" && !Is(AttackPathTracker.UserOf(entry), names[via.Name]));
                steps[entry.LogId] = new AttackTraceStep(entry.TimestampUtc, entry.LogId, entry.EventName, sign?.RuleTitle, sign?.Level.ToString(),
                    Host(entry), AttackPathTracker.UserOf(entry), AttackPathTracker.Address(entry.ClientIp), To(entry), likely, via.ToString());
                Name(entry);
                foreach (Clue clue in CluesOf(entry))
                {
                    Follow(clue, likely || (other && clue.Kind != "computer"));
                }
            }
        }

        incomplete |= next.Count > 0;
        // The same sign again and again on one computer is one step, at the time it began.
        var way = steps.Values.OrderBy(s => s.AtUtc)
            .GroupBy(s => (s.Rule, s.EventName, s.Computer, s.User, s.FromIp, s.ToIp)).Select(g => g.FirstOrDefault(s => s.LogId == logId) ?? g.First())
            .OrderBy(s => s.AtUtc).ToList();
        return new AttackTrace(logId, from, to, way.Select(s => s.Computer).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList(), way, shared, read.Count, incomplete);

        void Name(TumLogEntry entry)
        {
            if (AttackPathTracker.PersonOf(entry) is { } person)
            {
                names.TryAdd(person, AttackPathTracker.UserOf(entry)!);
            }
        }

        void Follow(Clue clue, bool likely)
        {
            if (known.Contains(clue.ToString()))
            {
                return;
            }

            if (known.Count >= MaxClues)
            {
                incomplete = true;
                return;
            }

            known.Add(clue.ToString());
            next.Add(clue);
            if (likely)
            {
                weak.Add(clue.ToString());
            }
        }
    }

    /// <summary>The events of the path alert that this event is, or is part of: it was joined before names were masked.</summary>
    private async Task<HashSet<string>> OnOnePathAsync(TumLogEntry start, DateTimeOffset from, DateTimeOffset to, bool ledger, Stopwatch clock, CancellationToken cancellationToken)
    {
        IEnumerable<TumLogEntry> alerts = start.EventName == AttackPathTracker.EventName ? [start]
            : ledger ? _ledger.ReadSealedEntries().TakeWhile(_ => clock.Elapsed < Budget).Where(e => e.EventName == AttackPathTracker.EventName)
            : (await _store.QueryAsync(new EventQueryRequest { Query = "event:" + AttackPathTracker.EventName, FromUtc = from, ToUtc = to, Limit = PageSize }, cancellationToken).ConfigureAwait(false)).Items;
        return alerts.Select(e => (TumLogAttributes.Get(e, AttackPathTracker.EventsAttribute) ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries))
            .Where(ids => ids.Contains(start.LogId) || start.EventName == AttackPathTracker.EventName).SelectMany(ids => ids).ToHashSet(StringComparer.Ordinal);
    }

    private async Task<(List<TumLogEntry> Events, bool Cut)> ReadAsync(List<Clue> clues, HashSet<string> told, DateTimeOffset from, DateTimeOffset to, bool ledger, Stopwatch clock, CancellationToken cancellationToken)
    {
        var events = new List<TumLogEntry>();
        if (ledger)
        {
            foreach (TumLogEntry entry in _ledger.ReadSealedEntries())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (clock.Elapsed > Budget || events.Count >= PageSize * 5)
                {
                    return (events, true);
                }

                if (entry.TimestampUtc >= from && entry.TimestampUtc <= to && (told.Contains(entry.LogId) || Via(entry, clues) != null))
                {
                    events.Add(entry);
                }
            }

            return (events, false);
        }

        bool cut = false;
        if (told.Count > 0)
        {
            events.AddRange((await _store.QueryAsync(new EventQueryRequest { Query = "*", LogIds = told.ToList(), Limit = told.Count }, cancellationToken).ConfigureAwait(false)).Items);
        }

        foreach (Clue clue in clues)
        {
            string name = clue.Name.Replace("\"", "", StringComparison.Ordinal);
            string query = clue.Kind switch { "computer" => $"host:\"{name}\"", "user" => $"user:\"*{name}*\" OR account:\"*{name}*\"", _ => $"ip:\"{name}\" OR ip:\"::ffff:{name}\" OR dstip:\"{name}\" OR dstip:\"::ffff:{name}\"" };
            if (clock.Elapsed > Budget)
            {
                return (events, true);
            }

            var page = await _store.QueryAsync(new EventQueryRequest { Query = query, FromUtc = from, ToUtc = to, Limit = PageSize }, cancellationToken).ConfigureAwait(false);
            events.AddRange(page.Items);
            if (page.TotalMatched > page.Items.Count)
            {
                // Too much for one page, which holds the newest: read also what is nearest to the event itself.
                cut = true;
                TimeSpan near = (to - from) / 2 * ((double)PageSize / page.TotalMatched);
                DateTimeOffset middle = from + (to - from) / 2;
                page = await _store.QueryAsync(new EventQueryRequest { Query = query, FromUtc = middle - near, ToUtc = middle + near, Limit = PageSize }, cancellationToken).ConfigureAwait(false);
                events.AddRange(page.Items);
            }
        }

        return (events.DistinctBy(e => e.LogId).ToList(), cut);
    }

    private static IEnumerable<Clue> CluesOf(TumLogEntry entry)
    {
        if (Host(entry) is { } host)
        {
            yield return new Clue("computer", host);
        }

        if (AttackPathTracker.PersonOf(entry) is { } person)
        {
            yield return new Clue("user", person);
        }

        if (AttackPathTracker.Address(entry.ClientIp) is { } from && !ByAgent(entry))
        {
            yield return new Clue("address", from);
        }

        if (To(entry) is { } to)
        {
            yield return new Clue("address", to);
        }
    }

    /// <summary>The clue an event belongs to; a name in the log is worth more than an address.</summary>
    private static Clue? Via(TumLogEntry entry, List<Clue> clues)
    {
        Clue? best = null;
        foreach (Clue clue in clues)
        {
            if (clue.Kind switch { "computer" => Is(Host(entry), clue.Name), "user" => AttackPathTracker.PersonOf(entry) == clue.Name, _ => Is(AttackPathTracker.Address(entry.ClientIp), clue.Name) || Is(To(entry), clue.Name) })
            {
                if (clue.Kind == "user")
                {
                    return clue;
                }

                best = best is { Kind: "computer" } ? best : clue;
            }
        }

        return best;
    }

    private static bool Is(string? value, string name) => string.Equals(value?.Trim(), name, StringComparison.OrdinalIgnoreCase);

    private static string? Text(string? value) => AttackPathTracker.Clean(value);

    private static string? Host(TumLogEntry entry) => Text(TumLogAttributes.Get(entry, TumLogAttributes.Hostname));

    private static string? To(TumLogEntry entry) => AttackPathTracker.Address(TumLogAttributes.Get(entry, TumLogAttributes.DestinationIp));

    private static bool ByAgent(TumLogEntry entry) => Host(entry) != null && TumLogAttributes.Get(entry, "agent_id") != null;
}
