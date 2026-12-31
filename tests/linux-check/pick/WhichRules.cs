// Throwaway, copied into the product's test project beside AllRulesTests.cs: which built-in rule each recorded attack and each ordinary log matches, and the text it matched on.
using System.Reflection;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Xunit.Abstractions;

namespace Tum.Log.Tests;

public class WhichRules(ITestOutputHelper o)
{
    private static readonly string[] Words = ["psexec", "paexec", "PSEXESVC", "remcom", "sc create \\\\", "wmic /node:", @"\CurrentVersion\Run"];

    [Fact]
    public void Which()
    {
        dynamic dec = typeof(AllRulesTests).GetField("Decoders", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        var engine = (SigmaRuleEngine)typeof(AllRulesTests).GetMethod("Engine", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, null)!;
        string root = Environment.GetEnvironmentVariable("WHICH")!; var ordinary = new Dictionary<string, int>(); int all = 0;
        foreach (string dir in new[] { "recordings", "quiet" })
        foreach (string file in Directory.GetFiles(Path.Combine(root, dir), "*.xml").Order())
        {
            var hits = new Dictionary<string, int>(); var seen = new HashSet<string>();
            foreach (Match m in Regex.Matches(File.ReadAllText(file), "<Event[ >].*?</Event>", RegexOptions.Singleline).Take(dir == "quiet" ? 20000 : 400))
            {
                TumLogEntry e = dec.DecodeToEntry(m.Value); if (dir == "quiet") all++;
                foreach (var r in engine.Evaluate(e).Where(r => !r.IsCorrelation))
                {
                    string k = $"{r.RuleTitle} ({r.Level})"; hits[k] = hits.GetValueOrDefault(k) + 1;
                    if (!r.RuleTitle.StartsWith("PsExec") && !r.RuleTitle.StartsWith("Windows Registry Run")) continue;
                    string t = Regex.Replace(e.PayloadSanitized, @"\s+", " "); string w = Words.FirstOrDefault(w => t.Contains(w, StringComparison.OrdinalIgnoreCase)) ?? "?"; int i = Math.Max(0, t.IndexOf(w, StringComparison.OrdinalIgnoreCase));
                    string s = $"{e.EventName} | {w} | {t[Math.Max(0, i - 110)..Math.Min(t.Length, i + 90)]}";
                    if (seen.Count < 3 && seen.Add(s)) o.WriteLine($"TEXT | {Path.GetFileName(file)} | {r.RuleTitle[..10]} | {s}");
                }
            }
            if (hits.Count > 0) o.WriteLine($"WHICH | {dir} | {Path.GetFileName(file)} | {string.Join("; ", hits.Select(h => $"{h.Key} x{h.Value}"))}");
        }
        o.WriteLine($"WHICH ordinary events read: {all}");
    }
}
