// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>One sign on a path. <paramref name="Likely"/>: joined by an address that belongs to the computer, or by a name that the logs write differently.</summary>
public sealed record AttackPathStep(DateTimeOffset At, string LogId, string Rule, SigmaRuleLevel Level, string? Host, string? User, string? FromIp, string? ToIp, bool Likely);

/// <summary>The signs about one computer, user or address, in the order they happened.</summary>
public sealed record AttackPath(string Kind, string Name, double Points, IReadOnlyList<AttackPathStep> Steps)
{
    /// <summary>One line for each step: time, from where to where, by whom, what the rule saw.</summary>
    public string Describe() => string.Join("\n", Steps.Select(s =>
    {
        string?[] way = [s.FromIp, s.Host, s.ToIp];
        string where = string.Join(" -> ", way.Where(w => w != null));
        return $"{s.At.UtcDateTime:yyyy-MM-dd HH:mm:ss}Z {where}{(s.User != null ? $" ({s.User})" : "")}: {s.Rule} [{s.Level}]{(s.Likely ? " (likely)" : "")}";
    }));
}

/// <summary>
/// Joins signs that are too weak alone. Each rule that matches gives points by its level to the computer, the user and the
/// address that the event names. Repeats of one kind of sign count once, so much of the same never adds up; several different
/// kinds within <see cref="Window"/> do, and raise one alert that carries the whole path across devices. Rules and points only, no AI.
/// ponytail: in memory per instance (capped at <see cref="MaxEntities"/>, oldest evicted); a restart forgets the open paths.
/// </summary>
public sealed class AttackPathTracker
{
    /// <summary>The event that a path is sealed as, and its attribute with the ids of the events on the path.</summary>
    public const string EventName = "ATTACK.PATH", EventsAttribute = "path_events";
    public const double Threshold = 90;
    /// <summary>Different kinds of signs (techniques) a path needs, whatever its points.</summary>
    public const int MinKinds = 3;
    /// <summary>What was only noted or already stopped (level low) gives no more than this together.</summary>
    public const double MaxLowPoints = 24;
    public const int MaxEntities = 100_000;
    public const int MaxSteps = 200;
    /// <summary>An address with more users or computers than this is a proxy, a VPN or a router: it joins nobody.</summary>
    public const int MaxSharers = 4;
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);

    // Accounts that exist on every computer: the same name on two of them is not the same person.
    private static readonly HashSet<string> EverywhereAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        "root", "admin", "administrator", "system", "local service", "network service", "anonymous logon", "anonymous", "guest", "user",
        "nobody", "daemon", "www-data", "apache", "nginx", "postgres", "mysql", "oracle", "ubuntu", "ec2-user", "debian", "test", "unknown", "n/a", "none", "null",
        // mailboxes of a role, which every company has
        "info", "sales", "support", "contact", "office", "mail", "noreply", "no-reply", "postmaster", "webmaster", "billing", "service", "help", "helpdesk", "hr", "it", "security"
    };

    private sealed class Entity
    {
        public readonly Dictionary<(string Kind, string? Host, string? ToIp), AttackPathStep> Steps = new();
        public readonly HashSet<string> Sharers = new(StringComparer.OrdinalIgnoreCase);
        public string? Name;   // as the first log wrote it
        public DateTimeOffset LastSeen;
        public DateTimeOffset? AlertedUntil;
    }

    private readonly Dictionary<string, Entity> _entities = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string?> _hostOfIp = new(StringComparer.OrdinalIgnoreCase);   // null: more than one computer
    private readonly object _lock = new();
    private readonly TimeProvider _time;

    public AttackPathTracker(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    public static double PointsOf(SigmaRuleLevel level) => level switch
    {
        SigmaRuleLevel.Critical => 70,
        SigmaRuleLevel.High => 42,
        SigmaRuleLevel.Medium => 24,
        SigmaRuleLevel.Low => 12,
        _ => 0
    };

    /// <summary>Adds what the rules saw in one event; returns the path that this event completes, if any.</summary>
    /// <param name="person"><see cref="PersonOf"/> the event before masking: a masked address of two people looks the same. Kept in memory only.</param>
    public AttackPath? Observe(string tenant, TumLogEntry entry, IReadOnlyList<SigmaMatchResult> matches, string? person = null)
    {
        string? host = Clean(TumLogAttributes.Get(entry, TumLogAttributes.Hostname));
        string? from = Address(entry.ClientIp);
        string? to = Address(TumLogAttributes.Get(entry, TumLogAttributes.DestinationIp));
        bool byAgent = host != null && TumLogAttributes.Get(entry, "agent_id") != null;
        // One event is one sign, however many rules see it: the gravest speaks for it.
        SigmaMatchResult? sign = matches.Where(m => PointsOf(m.Level) > 0).MaxBy(m => m.Level);
        if (sign == null && !(byAgent && from != null))
        {
            return null;
        }

        DateTimeOffset clock = _time.GetUtcNow();
        DateTimeOffset at = entry.TimestampUtc == default ? clock : entry.TimestampUtc;
        if (at > clock + IdentityRiskScorer.MaxFutureSkew)
        {
            at = clock + IdentityRiskScorer.MaxFutureSkew;   // a forged future time must not expire real history
        }

        lock (_lock)
        {
            string? fromHost = null, toHost = null;
            if (byAgent && from != null)
            {
                Learn(tenant + "|" + from, host!);
                if (sign == null)
                {
                    return null;
                }
            }

            if (from != null)
            {
                _hostOfIp.TryGetValue(tenant + "|" + from, out fromHost);
            }

            if (to != null)
            {
                _hostOfIp.TryGetValue(tenant + "|" + to, out toHost);
            }

            string? user = UserOf(entry);
            person ??= PersonOf(entry);
            string kind = sign!.MitreTechniques.Count > 0 ? sign.MitreTechniques[0].Split('.')[0] : sign.RuleId;
            var step = new AttackPathStep(at, entry.LogId, sign.RuleTitle, sign.Level, host, user, from, to, false);

            var touched = new List<(string Kind, string Name, AttackPathStep Step)>(5);
            if (host != null)
            {
                touched.Add(("computer", host, step));
            }

            if (user != null && person != null)
            {
                // CORP\somchai, somchai@corp.com and somchai are most likely one person.
                string known = Get($"{tenant}|user|{person}", at).Name ??= user;
                touched.Add(("user", person, step with { Likely = !string.Equals(known, user, StringComparison.OrdinalIgnoreCase) }));
            }

            // The address of the agent itself says nothing that its computer does not.
            if (from != null && !byAgent)
            {
                touched.Add(("address", from, step));
            }

            foreach (string? other in new[] { fromHost, toHost })
            {
                if (other != null && !string.Equals(other, host, StringComparison.OrdinalIgnoreCase))
                {
                    touched.Add(("computer", other, step with { Likely = true }));
                }
            }

            AttackPath? best = null;
            foreach (var (what, name, s) in touched)
            {
                Entity entity = Get($"{tenant}|{what}|{name}", at);
                if (what == "address")
                {
                    if ((user ?? host) is { } sharer && entity.Sharers.Count <= MaxSharers)
                    {
                        entity.Sharers.Add(sharer);
                    }
                }

                Add(entity, kind, s);
                if (entity.Sharers.Count > MaxSharers || entity.AlertedUntil > entity.LastSeen)
                {
                    continue;
                }

                double points = Score(entity, out int kinds);
                if (points >= Threshold && kinds >= MinKinds && (best == null || points > best.Points))
                {
                    best = new AttackPath(what, entity.Name ?? name, points, entity.Steps.Values.OrderBy(x => x.At).ToList());
                }
            }

            if (best != null)
            {
                // One alert for one path: what the same event also touched tells the same story.
                foreach (var (what, name, _) in touched)
                {
                    Entity entity = _entities[$"{tenant}|{what}|{name}"];
                    entity.AlertedUntil = entity.LastSeen + Window;
                }
            }

            return best;
        }
    }

    private static void Add(Entity entity, string kind, AttackPathStep step)
    {
        entity.LastSeen = step.At > entity.LastSeen ? step.At : entity.LastSeen;
        foreach (var old in entity.Steps.Where(s => entity.LastSeen - s.Value.At > Window).Select(s => s.Key).ToList())
        {
            entity.Steps.Remove(old);
        }

        if (entity.LastSeen - step.At > Window)
        {
            return;
        }

        var key = (kind, step.Host, step.ToIp);
        if (entity.Steps.TryGetValue(key, out var known) ? step.Level > known.Level : entity.Steps.Count < MaxSteps)
        {
            entity.Steps[key] = step;
        }
    }

    private static double Score(Entity entity, out int kinds)
    {
        double low = 0, rest = 0;
        kinds = 0;
        foreach (var group in entity.Steps.GroupBy(s => s.Key.Kind, s => s.Value.Level))
        {
            SigmaRuleLevel level = group.Max();
            kinds++;
            if (level == SigmaRuleLevel.Low)
            {
                low += PointsOf(level);
            }
            else
            {
                rest += PointsOf(level);
            }
        }

        return rest + Math.Min(low, MaxLowPoints);
    }

    private void Learn(string key, string host)
    {
        if (_hostOfIp.TryGetValue(key, out string? known))
        {
            if (known != null && !string.Equals(known, host, StringComparison.OrdinalIgnoreCase))
            {
                _hostOfIp[key] = null;
            }
        }
        else if (_hostOfIp.Count < MaxEntities)
        {
            _hostOfIp[key] = host;
        }
    }

    private Entity Get(string key, DateTimeOffset at)
    {
        if (!_entities.TryGetValue(key, out var entity))
        {
            if (_entities.Count >= MaxEntities)
            {
                foreach (string old in _entities.OrderBy(e => e.Value.LastSeen).Take(MaxEntities / 10).Select(e => e.Key).ToList())
                {
                    _entities.Remove(old);
                }
            }

            _entities[key] = entity = new Entity { LastSeen = at };
        }

        return entity;
    }

    /// <summary>False for accounts that every computer has, and for the accounts of computers.</summary>
    internal static bool IsPersonal(string user) => Bare(user) is { Length: > 1 } bare && !EverywhereAccounts.Contains(bare) && !user.EndsWith('$') && !user.Contains("***", StringComparison.Ordinal);

    /// <summary>The account of an event; Sysmon names it in a field of its own.</summary>
    internal static string? UserOf(TumLogEntry entry) => Clean(entry.UserId) ?? Clean(TumLogAttributes.Get(entry, "User"));

    /// <summary>The name to join a person by, without domain; null for accounts that say nothing about a person.</summary>
    internal static string? PersonOf(TumLogEntry entry) => UserOf(entry) is { } user && IsPersonal(user) ? Bare(user).ToLowerInvariant() : null;

    internal static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) || text.Trim() == "-" ? null : text.Trim();

    internal static string Bare(string user)
    {
        string name = user[(user.LastIndexOf('\\') + 1)..];
        int at = name.IndexOf('@', StringComparison.Ordinal);
        return at > 0 ? name[..at] : name;
    }

    internal static string? Address(string? text) =>
        IPAddress.TryParse(Clean(text), out var ip) && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
            ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString()   // Windows writes ::ffff:10.0.0.7
            : null;
}
