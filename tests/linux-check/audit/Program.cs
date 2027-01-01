// Rebuilt SigmaHQ compatibility audit. dotnet run -p:Src=<source tree> -- <rules dir> <out.json> [builtin]
// For every rule: load it with the product's validator, build an event from the rule text, and see whether the engine fires.
// The event is checked by the matcher in THIS file, never by the engine, so an engine miss stays visible.
using System.Diagnostics; using System.Text; using System.Text.Json; using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Logging; using Tum.Trust.Security.Core.Models.Sigma; using Tum.Trust.Security.Infrastructure.Sigma;

var dir = args[0]; const string Benign = "benign_safe_value_xyz_991827";
var files = Directory.GetFiles(dir, "*.yml", SearchOption.AllDirectories).OrderBy(f => f, StringComparer.Ordinal).ToArray();
var rows = new List<Dictionary<string, object>>(); var engineRules = new List<SigmaRule>(); var events = new List<(TumLogEntry e, SigmaRule r)>();
var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var sw = Stopwatch.StartNew(); var loaded = new List<(Dictionary<string, object> row, SigmaRule r)>(); int exceptions = 0;
foreach (var f in files) {
    var row = new Dictionary<string, object> { ["p"] = Path.GetRelativePath(dir, f).Replace('\\', '/') }; rows.Add(row);
    try {
        string text = File.ReadAllText(f); var docs = SigmaRuleParser.SplitYamlDocuments(text).Where(d => !string.IsNullOrWhiteSpace(d)).ToArray(); row["docs"] = docs.Length;
        var v = SigmaRuleCompatibilityValidator.ValidateYaml(Path.GetFileName(f), docs.Length == 1 ? docs[0] : text);
        row["i"] = v.RuleId; row["t"] = v.Title; row["pr"] = v.LogSourceProduct; row["cat"] = v.LogSourceCategory; row["sv"] = v.LogSourceService; row["w"] = v.Warnings.Select(w => w.Code).Distinct().ToArray();
        row["sc"] = v.SkipCode; row["sr"] = v.SkipReason; row["s1"] = v.Status.ToString();
        if (v.Status != SigmaRuleCompatibilityStatus.Skipped) { row["l"] = v.Rule.Level.ToString(); row["s"] = v.Rule.Status; row["m"] = v.Rule.Tags.ToArray(); row["corr"] = v.Rule.Correlation != null; row["enabled"] = v.Rule.Enabled; row["f"] = v.Rule.Selections.Values.SelectMany(x => x.Keys).Select(k => k.Split('|')[0]).Distinct().ToArray(); v.Rule.Enabled = true; loaded.Add((row, v.Rule)); }
    } catch (Exception ex) { exceptions++; row["s1"] = "Exception"; row["sr"] = ex.GetType().Name + ": " + ex.Message; }
}
long loadMs = sw.ElapsedMilliseconds;
Parallel.ForEach(loaded, new ParallelOptions { MaxDegreeOfParallelism = 4 }, x => { var (row, r) = x;
    if (r.Correlation != null) { row["s2"] = "correlation_rule"; return; }
    var (ev, why, kv) = Synth.Build(r); if (ev == null) { row["s2"] = "unsynthesized"; row["why"] = why; return; }
    var nkv = kv.Keys.ToDictionary(k => k, _ => Benign); var neg = Synth.Entry(r, nkv, out _); bool wanted = Synth.Expected(r, nkv); row["neg_wanted"] = wanted;
    var one = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, HybridLinearThreshold = 0 }); one.ReplaceRules(new[] { r });
    bool lf = one.EvaluateLinear(ev).Count > 0, hf = one.Evaluate(ev).Count > 0, ln = one.EvaluateLinear(neg).Count > 0, hn = one.Evaluate(neg).Count > 0;
    row["lf"] = lf; row["hf"] = hf; row["lneg"] = !ln; row["hneg"] = !hn; row["s2"] = !lf || !hf ? "false_negative" : (ln || hn) && !wanted ? "false_positive" : "fired";
    if (!lf || !hf || (ln || hn) != wanted) { row["event"] = kv; row["cond"] = r.Condition; }
    // one field at a time: the event no longer fits the rule, so the rule has to stay quiet
    var near = new List<string>(); int tried = 0;
    foreach (var k in kv.Keys) { var m = new Dictionary<string, string>(kv) { [k] = Benign }; if (Synth.Expected(r, m)) continue; tried++; var e = Synth.Entry(r, m, out string lost); if (one.EvaluateLinear(e).Count > 0 || one.Evaluate(e).Count > 0) near.Add(k); }
    row["near"] = tried; if (near.Count > 0) { row["near_fp"] = near; row["event"] = kv; row["cond"] = r.Condition; }
    lock (events) events.Add((ev, r));
});
engineRules.AddRange(loaded.Where(x => x.r.Correlation == null).Select(x => x.r));
events.Sort((x, y) => string.CompareOrdinal(x.r.Id, y.r.Id));
// Every rule in one engine: the same answers linear and hybrid, and the time per event.
sw.Restart(); var all = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid }); all.ReplaceRules(engineRules); long buildMs = sw.ElapsedMilliseconds; Console.WriteLine($"loaded {loadMs} ms, built {buildMs} ms, events {events.Count}");
var plain = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, EnableKeywordPrefilter = false }); plain.ReplaceRules(engineRules);
int disc = 0, own = 0; Parallel.ForEach(events, new ParallelOptions { MaxDegreeOfParallelism = 4 }, x => { var (e, r) = x;   // linear also looks at rules of other log sources, so hybrid must be inside it, and equal the index without the keyword filter
    var a = all.EvaluateLinear(e).Select(m => m.RuleId).ToHashSet(); var b = all.Evaluate(e).Select(m => m.RuleId).ToHashSet(); var c = plain.Evaluate(e).Select(m => m.RuleId).ToHashSet();
    if (a.Contains(r.Id) != b.Contains(r.Id) || !b.IsSubsetOf(a) || !b.SetEquals(c)) { Interlocked.Increment(ref disc); Console.WriteLine("  differs: " + r.Title); } if (b.Contains(r.Id)) Interlocked.Increment(ref own); });
if (args.Contains("save")) Save(0, 0);
var timed = events.Where((_, i) => true).ToArray();
double Time(Action<TumLogEntry> f) { var runs = new List<double>(); for (int i = 0; i < 7; i++) { sw.Restart(); foreach (var (e, _) in timed) f(e); runs.Add(sw.Elapsed.TotalMilliseconds / Math.Max(1, timed.Length)); } return runs.OrderBy(x => x).ElementAt(3); }
double lin = Time(e => all.EvaluateLinear(e)), hyb = Time(e => all.Evaluate(e));
Save(lin, hyb); void Save(double lin, double hyb) => File.WriteAllText(args[1], JsonSerializer.Serialize(new { files = files.Length, exceptions, loadMs, buildMs, disc, own, lin, hyb, rows }));
Console.WriteLine($"files={files.Length} loaded={loaded.Count} skipped={rows.Count - loaded.Count} exceptions={exceptions} loadMs={loadMs} buildMs={buildMs} own_rule_fired_among_all={own} discrepancies={disc} linear={lin:F3} hybrid={hyb:F3} ms/event");
Console.WriteLine($"  one field changed: {rows.Sum(x => x.TryGetValue("near", out var n) ? (int)n : 0)} events, fired anyway in {rows.Count(x => x.ContainsKey("near_fp"))} rules");
foreach (var g in rows.GroupBy(x => x.GetValueOrDefault("s2") ?? "not loaded")) Console.WriteLine($"  {g.Key}: {g.Count()}");
foreach (var g in rows.Where(x => x.ContainsKey("why")).GroupBy(x => ((string)x["why"]).Split(':')[0])) Console.WriteLine($"  why {g.Key}: {g.Count()}");

static class Synth {
    record Test(string Field, SigmaModifiers Mod, string[] Values);     // one line of a selection
    static readonly TimeSpan T = TimeSpan.FromMilliseconds(500);

    // Sets of selections that must match, one per way to satisfy the condition; `not x` asks for x to stay false.
    static List<(HashSet<string> yes, HashSet<string> no)> Ways(string cond, ICollection<string> names) {
        var t = Regex.Matches(cond, @"\(|\)|[^\s()]+").Select(m => m.Value).ToList(); int i = 0;
        List<(HashSet<string>, HashSet<string>)> And(List<(HashSet<string> y, HashSet<string> n)> a, List<(HashSet<string> y, HashSet<string> n)> b) =>
            a.SelectMany(x => b.Select(z => (x.y.Union(z.y).ToHashSet(), x.n.Union(z.n).ToHashSet()))).Where(x => !x.Item1.Overlaps(x.Item2)).Take(400).ToList();
        List<(HashSet<string>, HashSet<string>)> Or(bool neg) { var l = AndE(neg); while (i < t.Count && t[i].ToLowerInvariant() == "or") { i++; var r = AndE(neg); l = neg ? And(l, r) : l.Concat(r).Take(400).ToList(); } return l; }
        List<(HashSet<string>, HashSet<string>)> AndE(bool neg) { var l = Prim(neg); while (i < t.Count && t[i].ToLowerInvariant() == "and") { i++; var r = Prim(neg); l = neg ? l.Concat(r).Take(400).ToList() : And(l, r); } return l; }
        List<(HashSet<string>, HashSet<string>)> Prim(bool neg) {
            if (t[i].ToLowerInvariant() == "not") { i++; return Prim(!neg); }
            if (t[i] == "(") { i++; var r = Or(neg); if (t[i] != ")") throw new FormatException("condition"); i++; return r; }
            string n = t[i++]; if (!names.Contains(n, StringComparer.OrdinalIgnoreCase)) throw new FormatException("unknown selection " + n); n = n.ToLowerInvariant();
            return neg ? new() { (new(), new() { n }) } : new() { (new() { n }, new()) };
        }
        var w = Or(false); if (i != t.Count) throw new FormatException("condition end"); return w;
    }

    public static (TumLogEntry, string, Dictionary<string, string>) Build(SigmaRule r) {
        string cond = string.IsNullOrWhiteSpace(r.Condition) ? "selection" : r.Condition;
        if (!SigmaConditionQuantifierExpander.TryExpand(cond, r.Selections.Keys, out string expanded)) return (null, "Condition:" + cond, null);
        List<(HashSet<string> yes, HashSet<string> no)> ways; try { ways = Ways(expanded, r.Selections.Keys); } catch (FormatException e) { return (null, "Condition:" + e.Message, null); }
        var sel = r.Selections.ToDictionary(k => k.Key.ToLowerInvariant(), k => k.Value.Select(f => { var p = f.Key.Split('|'); string name = p[0].Trim(); var mods = p.Skip(1);
            if (name == "" && !mods.Any(m => m.Trim().ToLowerInvariant() is "contains" or "startswith" or "endswith" or "re" or "cidr")) mods = mods.Prepend("contains");
            SigmaModifiers.TryParse(mods, out var m2, out _); return new Test(name, m2, f.Value.ToArray()); }).ToList());
        string why = "NoWay:"; int tries = 0;
        foreach (var (yes, no) in ways) {
            if (++tries > 60) break;
            var byKey = yes.SelectMany(s => sel[s]).GroupBy(t => Key(t.Field)).ToList(); var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); string bad = null;
            foreach (var g in byKey) { string v = Value(g.ToList(), out string w); if (v == null) { bad = w + ":" + g.Key; break; } kv[g.Key] = v; }
            if (bad != null) { why = bad; continue; }
            if (no.Any(s => sel[s].All(t => Holds(t, kv)))) { why = "FilterAlsoMatches:"; continue; }
            // A real event carries the other fields the rule looks at, with ordinary values.
            foreach (var t in no.SelectMany(s => sel[s])) if (!kv.ContainsKey(Key(t.Field)) && Key(t.Field) is not ("StatusCode" or "PayloadSanitized")) kv[Key(t.Field)] = "benign_safe_value_xyz_991827";
            if (no.Any(s => sel[s].All(t => Holds(t, kv)))) { why = "FilterAlsoMatches:"; continue; }
            var e = Entry(r, kv, out string lost); if (lost != null) { why = "FieldValue:" + lost; continue; }
            return (e, null, kv);
        }
        return (null, why, null);
    }

    // Does the rule's own text ask for this event? Decided here, without the engine.
    public static bool Expected(SigmaRule r, Dictionary<string, string> kv) {
        SigmaConditionQuantifierExpander.TryExpand(string.IsNullOrWhiteSpace(r.Condition) ? "selection" : r.Condition, r.Selections.Keys, out string expanded);
        var all = new Dictionary<string, string>(kv, StringComparer.OrdinalIgnoreCase); all.TryAdd("PayloadSanitized", "audit event");
        var on = r.Selections.Where(k => k.Value.All(f => { var p = f.Key.Split('|'); var mods = p.Skip(1); if (p[0].Trim() == "" && !mods.Any(m => m.Trim().ToLowerInvariant() is "contains" or "startswith" or "endswith" or "re" or "cidr")) mods = mods.Prepend("contains"); SigmaModifiers.TryParse(mods, out var m2, out _); return Holds(new Test(p[0].Trim(), m2, f.Value.ToArray()), all); })).Select(k => k.Key.ToLowerInvariant()).ToHashSet();
        return Ways(expanded, r.Selections.Keys).Any(w => w.yes.IsSubsetOf(on) && !w.no.Overlaps(on));
    }
    static string Key(string field) => SigmaFieldMap.TryResolve(field, out var p) ? p : field;
    static bool Holds(Test t, Dictionary<string, string> kv) => kv.TryGetValue(Key(t.Field), out var v) && Ok(t, v);

    // The Sigma meaning of one line, written here from the specification.
    static bool Ok(Test t, string v) { bool One(string x) => t.Mod.ExpandValue(x).Any(y => Match(t.Mod, y, v)); return t.Mod.All ? t.Values.All(One) : t.Values.Any(One); }
    static bool Match(SigmaModifiers m, string p, string v) {
        if (m.Match == SigmaMatch.Regex) return Regex.IsMatch(v, p, RegexOptions.CultureInvariant | (m.IgnoreCase ? RegexOptions.IgnoreCase : 0), T);
        if (m.Match == SigmaMatch.Cidr) return System.Net.IPNetwork.TryParse(p.Trim(), out var n) && System.Net.IPAddress.TryParse(v, out var ip) && n.Contains(ip);
        var sb = new StringBuilder(m.Match is SigmaMatch.Exact or SigmaMatch.StartsWith ? "^" : "");
        foreach (var (c, wild) in Chars(p)) sb.Append(!wild ? Regex.Escape(c.ToString()) : c == '*' ? ".*" : ".");
        if (m.Match is SigmaMatch.Exact or SigmaMatch.EndsWith) sb.Append(@"\z");
        return Regex.IsMatch(v, sb.ToString(), RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant, T);
    }
    static IEnumerable<(char, bool)> Chars(string p) { for (int i = 0; i < p.Length; i++) { if (p[i] == '\\' && i + 1 < p.Length && p[i + 1] is '*' or '?' or '\\') yield return (p[++i], false); else yield return (p[i], p[i] is '*' or '?'); } }
    static string Sample(SigmaModifiers m, string p) {
        if (m.Match == SigmaMatch.Regex) { try { var x = new Fare.Xeger(Bounded(p), new Random(7)); for (int i = 0; i < 20; i++) { var s = x.Generate(); if (s.Length < 1500 && Match(m, p, s)) return s; } } catch { } return null; }
        if (m.Match == SigmaMatch.Cidr) return System.Net.IPNetwork.TryParse(p.Trim(), out var n) ? Next(n.BaseAddress) : null;
        return string.Concat(Chars(p).Select(c => !c.Item2 ? c.Item1.ToString() : c.Item1 == '*' ? "x" : "q"));
    }
    // Fare walks an automaton: no lookaround, no anchors, and an open-ended repeat would recurse for ever.
    static string Bounded(string p) {
        var o = new StringBuilder(); bool cls = false; p = Regex.Replace(p, @"^\(\?i\)", "");
        for (int i = 0; i < p.Length; i++) {
            char c = p[i];
            if (c == '\\' && i + 1 < p.Length) { if (p[i + 1] is 'b' or 'B' && !cls) { i++; continue; } o.Append(c).Append(p[++i]); continue; }
            if (cls) { if (c == ']') cls = false; o.Append(c); continue; }
            if (c == '[') { cls = true; o.Append(c); if (i + 1 < p.Length && p[i + 1] == '^') o.Append(p[++i]); continue; }
            if (c is '^' or '$') continue;
            if (c == '(' && string.CompareOrdinal(p, i, "(?:", 0, 3) == 0) { o.Append('('); i += 2; continue; }
            if (c is '*' or '+') { o.Append(c == '*' ? "{0,2}" : "{1,3}"); if (i + 1 < p.Length && p[i + 1] == '?') i++; continue; }
            if (c == '{') { var m = Regex.Match(p[i..], @"^\{(\d+),\}\??"); if (m.Success) { int n = int.Parse(m.Groups[1].Value); o.Append($"{{{n},{n + 1}}}"); i += m.Length - 1; continue; } }
            if (c == '.') { o.Append("[a-z0-9]"); continue; }
            o.Append(c);
        }
        return o.ToString();
    }
    static string Next(System.Net.IPAddress a) { var b = a.GetAddressBytes(); b[^1] |= 1; return new System.Net.IPAddress(b).ToString(); }

    static string Value(List<Test> tests, out string why) {
        why = null; var need = new List<(SigmaModifiers m, string[] alt)>();
        foreach (var t in tests) { if (t.Mod.All) foreach (var v in t.Values) need.Add((t.Mod, t.Mod.ExpandValue(v).Take(3).ToArray())); else need.Add((t.Mod, t.Values.SelectMany(v => t.Mod.ExpandValue(v).Take(2)).Take(60).ToArray())); }
        var samples = need.Select(n => (n.m, s: n.alt.Select(a => Sample(n.m, a)).Where(s => s != null).Distinct().ToArray())).ToList();
        if (samples.Any(s => s.s.Length == 0)) { why = "RegexSampleGenerationFailed"; return null; }
        bool Good(string v) => tests.All(t => Ok(t, v));
        foreach (var v in samples.SelectMany(s => s.s)) if (Good(v)) return v;          // one value may be enough
        var rnd = new Random(11); string Pick(string[] s) => s[rnd.Next(s.Length)];
        for (int i = 0; i < 400; i++) {                                                  // else glue start + middle + end
            string a = string.Concat(samples.Where(s => s.m.Match == SigmaMatch.StartsWith).Select(s => Pick(s.s)).Distinct()), z = string.Concat(samples.Where(s => s.m.Match == SigmaMatch.EndsWith).Select(s => Pick(s.s)).Distinct());
            var mid = samples.Where(s => s.m.Match is SigmaMatch.Contains or SigmaMatch.Regex or SigmaMatch.Exact).Select(s => Pick(s.s)).Distinct(); string glue = i % 2 == 0 ? " " : "";
            string v = a + glue + string.Join(glue, mid) + glue + z; if (Good(v)) return v;
        }
        why = "ConflictingFieldValue"; return null;
    }

    public static TumLogEntry Entry(SigmaRule r, Dictionary<string, string> kv, out string lost) {
        lost = null; var at = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); var e = new TumLogEntry { EventName = "AUDIT.EVENT", ClientIp = "", PayloadSanitized = "audit event" };
        if (r.LogSource.Product is { Length: > 0 } p) at["logsource.product"] = p; if (r.LogSource.Service is { Length: > 0 } s) at["logsource.service"] = s; if (r.LogSource.Category is { Length: > 0 } c) at["logsource.category"] = c;
        foreach (var (k, v) in kv) {
            if (k.StartsWith("Attributes.")) { at[k["Attributes.".Length..]] = v; continue; }
            var prop = typeof(TumLogEntry).GetProperty(k); if (prop.PropertyType == typeof(string)) prop.SetValue(e, v); else if (int.TryParse(v, out int n)) prop.SetValue(e, (int?)n); else if (!v.StartsWith("benign")) lost = k;
        }
        e.Attributes = at; return e;
    }
}
