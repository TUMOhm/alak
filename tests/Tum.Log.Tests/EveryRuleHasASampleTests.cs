// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Tum.Trust.Security.Tests;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Every built-in rule matches a log line of the product it is about, read by the product's own decoders.
/// The lines are in Fixtures/RuleSamples, compressed because antivirus programs remove the clear text. A new rule needs
/// at least one line in rule-samples.tsv.gz ("rule file, tab, log line"); a counting rule needs a case that fires and one that
/// stays quiet in counting-samples.tsv.gz ("rule file, fires or quiet, case, how many, seconds between two, log line";
/// {n} in the line becomes 1, 2, 3 and so on).
/// A line that starts with "@" is an agent's event (name, source and message, with tabs between); one that starts with
/// "!" is an event sent to the ingest API, or made by ALAK itself, as JSON. All others are raw log lines.
/// quiet-samples.tsv.gz ("reader, tab, log line") holds ordinary lines; every reader that the product ships needs three.
/// </summary>
public sealed class EveryRuleHasASampleTests
{
    private static readonly string Root = FindRoot();

    /// <summary>Readers of products that write nothing but alarms, so that no ordinary line exists: Tracebit reports only that a decoy was used.</summary>
    private static readonly string[] OnlyAlarms = ["tracebit-alert"];
    private static readonly Dictionary<string, SigmaRule> Rules = Directory
        .GetFiles(Path.Combine(Root, "rules"), "*.yml", SearchOption.AllDirectories)
        .ToDictionary(f => Path.GetRelativePath(Path.Combine(Root, "rules"), f).Replace('\\', '/'), f => SigmaRuleParser.ParseYaml(File.ReadAllText(f)));

    [Fact]
    public async Task Every_Rule_Matches_Its_Sample()
    {
        // Without the counting rules: they keep the matches of their steps to themselves.
        var engine = Engine(Rules.Values.Where(r => r.Correlation == null));
        var missing = Rules.Where(r => r.Value.Correlation == null).Select(r => r.Key).ToHashSet();
        var wrong = new List<string>();
        int number = 0;
        foreach (string[] row in Table("rule-samples.tsv.gz", 2))
        {
            number++;
            missing.Remove(row[0]);
            if (!Rules.TryGetValue(row[0], out var rule) || !engine.Evaluate(await Read(row[1])).Any(m => m.RuleId == rule.Id))
            {
                wrong.Add($"{row[0]} (line {number}) does not match");   // also a line whose rule was renamed or removed
            }
        }

        wrong.AddRange(missing.Order().Select(r => $"{r} has no sample"));
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    [Fact]
    public async Task Every_Counting_Rule_Fires_At_Its_Count_And_Not_Before()
    {
        var wrong = new List<string>();
        var tested = new HashSet<(string, string)>();
        foreach (var test in Table("counting-samples.tsv.gz", 6).GroupBy(r => (Rule: r[0], Expected: r[1], Case: r[2])))
        {
            tested.Add((test.Key.Rule, test.Key.Expected));
            if (!Rules.TryGetValue(test.Key.Rule, out var rule) || rule.Correlation == null)
            {
                wrong.Add($"{test.Key.Rule} is not a counting rule");
                continue;
            }

            var engine = Engine(Rules.Values.Where(r => r == rule || rule.Correlation.Rules.Contains(r.Id) || rule.Correlation.Rules.Contains(r.Name ?? r.Id)));
            var at = new DateTimeOffset(2026, 12, 31, 3, 0, 0, TimeSpan.Zero);
            bool fired = false;
            foreach (string[] row in test)
            {
                for (int n = 1; n <= int.Parse(row[3], CultureInfo.InvariantCulture); n++)
                {
                    var entry = await Read(row[5].Replace("{n}", n.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal));
                    entry.TimestampUtc = at;
                    fired |= engine.Evaluate(entry).Any(m => m.RuleId == rule.Id);
                    at = at.AddSeconds(double.Parse(row[4], CultureInfo.InvariantCulture));
                }
            }

            if (fired != (test.Key.Expected == "fires"))
            {
                wrong.Add($"{test.Key.Rule} (case {test.Key.Case}) {(fired ? "fired too early" : "did not fire")}");
            }
        }

        wrong.AddRange(from r in Rules
                       where r.Value.Correlation != null
                       from expected in new[] { "fires", "quiet" }
                       where !tested.Contains((r.Key, expected))
                       select $"{r.Key} has no case that {(expected == "fires" ? "fires" : "stays quiet")}");
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    [Fact]
    public async Task Ordinary_Lines_Of_Every_Reader_Raise_No_Alert()
    {
        var engine = Engine(Rules.Values);   // with the counting rules, which keep their steps to themselves
        var risk = new DynamicRiskEngine();
        var detector = new TumThreatDetector();
        var read = new Dictionary<string, int>();
        var wrong = new List<string>();
        var at = new DateTimeOffset(2026, 12, 31, 3, 0, 0, TimeSpan.Zero);
        foreach (string[] row in Table("quiet-samples.tsv.gz", 2))
        {
            var entry = await Read(row[1]);
            // The lines come from many products and share made-up addresses. A day between them keeps the counting rules from adding them up.
            entry.TimestampUtc = at = at.AddDays(1);
            if (row[1][0] is not ('@' or '!'))
            {
                foreach (string reader in MoreLogSourcePacksTests.Pipeline.Decode(row[1]).AppliedDecoders)
                {
                    read[reader] = read.GetValueOrDefault(reader) + 1;
                }
            }

            // As TumLogEngine does.
            int query = entry.RequestPath?.IndexOf('?') ?? -1;
            var threats = detector.InspectRequest(query < 0 ? entry.RequestPath : entry.RequestPath![..query], entry.HttpMethod, query < 0 ? null : entry.RequestPath![query..], entry.PayloadSanitized);
            if (TumLogEngine.IsOperatingSystemRecord(entry))
            {
                threats.RemoveAll(t => t.MatchedPattern == TumThreatDetector.SystemFilePattern);
            }

            entry.SecurityThreats = threats;
            var matches = engine.Evaluate(entry).ToList();
            if (risk.EvaluateRisk(entry, matches).Score >= 70)
            {
                wrong.Add($"alert by {string.Join(", ", matches.Select(m => m.RuleTitle))}: {row[1]}");
            }
        }

        wrong.AddRange(from file in Directory.GetFiles(Path.Combine(Root, "decoder-packs"), "*.yml", SearchOption.AllDirectories)
                       let reader = Path.GetFileNameWithoutExtension(file)
                       where read.GetValueOrDefault("Pack:" + reader) < 3 && !OnlyAlarms.Contains(reader)
                       orderby reader
                       select $"{reader} reads {read.GetValueOrDefault("Pack:" + reader)} ordinary lines, not 3");
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    private static SigmaRuleEngine Engine(IEnumerable<SigmaRule> rules)
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(rules);
        return engine;
    }

    private static readonly TumLogEngine Server = new();

    /// <summary>The event as the rules see it in a running server: personal data is masked before they read it.</summary>
    private static async Task<TumLogEntry> Read(string line)
    {
        var entry = await Decode(line);
        Server.Prepare(entry);
        return entry;
    }

    private static async Task<TumLogEntry> Decode(string line)
    {
        if (line[0] == '@')
        {
            string[] e = line[1..].Split('\t', 3);
            return Assert.Single(await AgentLogLineDecodingTests.IngestEvent(e[0], e[2], e[1]));
        }

        if (line[0] != '!')
        {
            return MoreLogSourcePacksTests.Pipeline.DecodeToEntry(line);
        }

        var sent = JsonSerializer.Deserialize<Dictionary<string, string>>(line[1..])!;
        return new TumLogEntry
        {
            EventName = sent["eventName"],
            PayloadSanitized = sent["payload"],
            ApplicationName = sent.GetValueOrDefault("applicationName", "app"),
            ClientIp = sent.GetValueOrDefault("clientIp", "127.0.0.1"),
            UserId = sent.GetValueOrDefault("userId"),
            RequestPath = sent.GetValueOrDefault("requestPath")
        };
    }

    private static IEnumerable<string[]> Table(string file, int columns)
    {
        using var reader = new StreamReader(new GZipStream(
            File.OpenRead(Path.Combine(Root, "tests", "Tum.Log.Tests", "Fixtures", "RuleSamples", file)), CompressionMode.Decompress));
        while (reader.ReadLine() is { } line)
        {
            yield return line.Split('\t', columns);
        }
    }

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (!Directory.Exists(Path.Combine(dir!.FullName, "rules", "identity")))
        {
            dir = dir.Parent;
        }

        return dir.FullName;
    }
}
