// <rules dir> may be several folders with commas between them
// det <rules dir> attacks [name filter] [-v]   verdict of each recorded Windows attack; -v shows its events
// det <rules dir> quiet                         ordinary Windows and Linux logs: what matches, what alerts
// det <rules dir> lines <file> [-v]             a text file, one raw log per line ("-v" shows the decoded fields)
// det <rules dir> web [tsv]                      the single web attacks
using System.IO.Compression; using Tum.Trust.Security.Infrastructure.Logging; using Tum.Log.Infrastructure.Decoders.Packs; using Tum.Log.Infrastructure;  using System.Text.Json; using System.Text.RegularExpressions; using Tum.Log.Infrastructure.Decoders; using Tum.Trust.Security.Core.Models.Logging; using Tum.Trust.Security.Core.Models.Sigma; using Tum.Trust.Security.Infrastructure; using Tum.Trust.Security.Infrastructure.Sigma; using Tum.Trust.Security.Infrastructure.Risk;
Console.OutputEncoding = System.Text.Encoding.UTF8; string B = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../..").Replace("det2", "det")), D = B + "/data/";
string root = args[0]; var rules = new List<SigmaRule>(); foreach (var f in root.Split(',').SelectMany(r => Directory.GetFiles(r, "*.yml", SearchOption.AllDirectories))) try { rules.Add(SigmaRuleParser.ParseYaml(File.ReadAllText(f))); } catch (Exception x) { Console.WriteLine($"BAD RULE {f}: {x.Message}"); }
var packs = new DecoderPackStore(Environment.GetEnvironmentVariable("PACKS") ?? B + "/../all/decoder-packs"); packs.Reload(); var pipe = LogDecoderPipeline.CreateDefault(packs); var risk = new DynamicRiskEngine(); var det = new TumThreatDetector();
SigmaRuleEngine one = null; const System.Reflection.BindingFlags F = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public;
object G(object o, string n) => o.GetType().GetField(n, F)?.GetValue(o) ?? o.GetType().GetProperty(n, F)?.GetValue(o) ?? throw new Exception("no " + n);
// the rules are built once; afterwards only what the counting rules remember is cleared
SigmaRuleEngine New() { if (one == null) { one = new SigmaRuleEngine(); one.ReplaceRules(rules); return one; }
  var states = (Array)G(G(G(one, "_snapshot"), "Correlations"), "_activeStates"); if (states.Length == 0) throw new Exception("no counting rules");
  foreach (var s in states) foreach (var n in new[] { "_groups", "_groupNewestQueue", "_temporal" }) { var c = G(s, n); c.GetType().GetMethod("Clear").Invoke(c, null); }
  return one; }
var eng = New(); Console.WriteLine($"rules {rules.Count}, decoder packs {packs.BuiltInPacks.Count}");
bool v = args.Contains("-v"); string arg = args.Length > 2 && args[2] != "-v" ? args[2] : "";
var srv = new TumLogEngine(); var prep = typeof(TumLogEngine).GetMethod("Prepare", F); // what the server does to an event before the rules see it: masks personal data
TumLogEntry Mask(TumLogEntry e) { prep.Invoke(srv, new object[] { e }); return e; }
(TumLogEntry, double, List<SigmaMatchResult>) Eval(TumLogEntry e) { Mask(e); int q = e.RequestPath?.IndexOf('?') ?? -1; var th = det.InspectRequest(q < 0 ? e.RequestPath : e.RequestPath[..q], e.HttpMethod, q < 0 ? null : e.RequestPath[q..], e.PayloadSanitized);
  if (TumLogEngine.IsOperatingSystemRecord(e)) th.RemoveAll(x => x.MatchedPattern == TumThreatDetector.SystemFilePattern); // as TumLogEngine does
  e.SecurityThreats = th; var m = eng.Evaluate(e).ToList(); return (e, risk.EvaluateRisk(e, m).Score, m); }
TumLogEntry Agent(string[] p) { var (n, src, msg) = (p[0], p[1], p[2]); var a = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); bool fim = n.StartsWith("FIM.");
  if (src.StartsWith("kernel://")) { string c = n switch { "PROCESS.START" => "process_creation", "NET.CONNECT" => "network_connection", "FILE.OPEN" or "FILE.DECOY.OPEN" => "file_access", _ => null };
    if (c != null) { TumLogAttributes.SetLogSource(a, "linux", "kernel-sensor", c);
      foreach (Match m in Regex.Matches(msg, "(?<k>[A-Za-z_]+)=(?:\"(?<v>[^\"]*)\"|(?<v>[^\\s\"]+))")) { string f = m.Groups["k"].Value switch { "pid" => TumLogAttributes.ProcessId, "ppid" => TumLogAttributes.ParentProcessId, "exe" => TumLogAttributes.Image, "parent_exe" => TumLogAttributes.ParentImage, "cmd" => "CommandLine", "user" => "User", "path" => "TargetFilename", "dst_ip" => TumLogAttributes.DestinationIp, "dst_port" => TumLogAttributes.DestinationPort, _ => null }; if (f != null) a.TryAdd(f, m.Groups["v"].Value); } } }
  else if (fim) TumLogAttributes.SetLogSource(a, "tumlog", "fim", "file_modification");
  else if (n.StartsWith("Journald_")) TumLogAttributes.SetLogSource(a, "linux", "systemd-journald", n.Contains("ssh") || n.Contains("sudo") ? "authentication" : null);
  return new TumLogEntry { TimestampUtc = DateTimeOffset.UtcNow, EventName = n, Category = fim ? LogCategory.SecurityThreat : LogCategory.AuditTrail, Severity = "Information", ApplicationName = "agent:lx1", AuthenticatedAgentId = "ag1", ClientIp = "10.0.0.9", RequestPath = src, StandardAction = fim ? "FILE.INTEGRITY" : "ENDPOINT.TELEMETRY", PayloadSanitized = msg + " | agentId=ag1 | sourcePath=" + src, Attributes = TumLogAttributes.Normalize(a) }; }
TumLogEntry Dec(string l) => l.Length > 0 && l[0] == '@' ? Agent(l[1..].Split('\t', 3)) : pipe.Decode(l).ToTumLogEntry(null);
string Verdict(IEnumerable<(TumLogEntry, double s, List<SigmaMatchResult> m)> r) => r.Any(x => x.s >= 70) ? "ALERT" : r.Any(x => x.m.Count > 0) ? "match" : r.Any(x => x.s > 0) ? "score" : "miss";
string Names(IEnumerable<(TumLogEntry, double s, List<SigmaMatchResult> m)> r) => string.Join("; ", r.SelectMany(x => x.m).GroupBy(x => x.RuleTitle + " [" + x.Level + "]").Select(g => g.Count() + "x " + g.Key));
string Show(TumLogEntry e) => e.EventName + " " + string.Join(" ", (e.Attributes ?? new()).Where(a => !Regex.IsMatch(a.Key, "^(Hashes|ProcessGuid|ParentProcessGuid|LogonGuid|ProcessId|ParentProcessId|UtcTime|FileVersion|Product|Company|Description|TerminalSessionId|raw_|source_|provider|record|SourceProcessG|TargetProcessG|event_record|computer)", RegexOptions.IgnoreCase) && a.Value != "" && a.Value != "-").Select(a => a.Key + "=" + (a.Value.Length > 260 ? a.Value[..260] + "…" : a.Value)));
IEnumerable<string> Gz(string f) { using var r = new StreamReader(new GZipStream(File.OpenRead(f), CompressionMode.Decompress)); while (r.ReadLine() is { } l) yield return l; }
IEnumerable<string> Xml(string f) => Regex.Matches(File.ReadAllText(f), "<Event[ >].*?</Event>", RegexOptions.Singleline).Select(m => m.Value);
IEnumerable<string> Split(string raw) { raw = raw.TrimStart('\uFEFF', ' ', '\r', '\n');
  if (raw.Contains("<Event ") || raw.Contains("<Event>")) return Regex.Matches(raw, "<Event[ >].*?</Event>", RegexOptions.Singleline).Select(m => m.Value);
  if (Regex.IsMatch(raw, @"^\d\d/\d\d/\d{4} \d\d:\d\d:\d\d[^\n]*\r?\nLogName=")) return Regex.Split(raw, @"(?m)^(?=\d\d/\d\d/\d{4} \d\d:\d\d:\d\d)").Where(s => s.Length > 5);
  if (raw[..Math.Min(raw.Length, 300)].Contains("admonEventType=")) return Regex.Split(raw, @"(?m)^(?=\d\d/\d\d/\d{4} \d\d:\d\d:\d\d)").Where(s => s.Length > 5);
  if (raw.StartsWith('[') || raw.StartsWith("{")) try { using var d = JsonDocument.Parse(raw); var e = d.RootElement; foreach (var n in new[] { "Records", "records", "items", "value", "events" }) if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(n, out var q) && q.ValueKind == JsonValueKind.Array) { e = q; break; }
    return (e.ValueKind == JsonValueKind.Array ? e.EnumerateArray().Select(y => y.GetRawText()) : new[] { e.GetRawText() }).ToList(); } catch (JsonException) { }
  return raw.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Trim().Length > 0); }
void Quiet(string name, IEnumerable<TumLogEntry> es) { eng = New(); int n = 0, hi = 0; var by = new Dictionary<string, (int n, double max, string ex)>();
  foreach (var x in es) { n++; var (e, s, m) = Eval(x); if (s >= 70) hi++; foreach (var r in m) { var k = r.RuleTitle + " [" + r.Level + "]"; var o = by.GetValueOrDefault(k); by[k] = (o.n + 1, Math.Max(o.max, s), o.ex ?? Show(e)); } }
  Console.WriteLine($"{(hi > 0 ? "NOISY" : "quiet")} {name}: {n} events, {hi} reach the alert score"); foreach (var b in by.OrderByDescending(b => b.Value.max)) Console.WriteLine($"    {b.Value.n}x {b.Key} score {b.Value.max}: {b.Value.ex[..Math.Min(b.Value.ex.Length, 500)]}"); }
var J = new JsonSerializerOptions { PropertyNameCaseInsensitive = true }; J.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
switch (args[1]) {
  // the two tests of EveryRuleHasASampleTests: samples <rule samples> <counting samples> [all]; files may be .gz
  case "samples": { var byFile = Directory.GetFiles(root, "*.yml", SearchOption.AllDirectories).ToDictionary(f => Path.GetRelativePath(root, f).Replace('\\', '/'), f => SigmaRuleParser.ParseYaml(File.ReadAllText(f)));
      IEnumerable<string> Rd(string f) => f.EndsWith(".gz") ? Gz(f) : File.ReadLines(f); int nr = 0, bad = 0; var seen = new HashSet<string>();
      TumLogEntry En(string l) { if (l[0] != '!') return Dec(l); var d = JsonSerializer.Deserialize<Dictionary<string, string>>(l[1..]); return new TumLogEntry { EventName = d["eventName"], PayloadSanitized = d["payload"], ApplicationName = d.GetValueOrDefault("applicationName", "app"), ClientIp = d.GetValueOrDefault("clientIp", "127.0.0.1"), UserId = d.GetValueOrDefault("userId"), RequestPath = d.GetValueOrDefault("requestPath") }; }
      var all = new SigmaRuleEngine(); all.ReplaceRules(byFile.Values.Where(r => r.Correlation == null).ToList());
      foreach (var l in Rd(args[2]).Where(l => l.Trim() != "")) { var p = l.Split('\t', 2); nr++; seen.Add(p[0]); if (!byFile.TryGetValue(p[0], out var ru) || !all.Evaluate(Mask(En(p[1]))).Any(m => m.RuleId == ru.Id)) { bad++; Console.WriteLine($"NO MATCH {p[0]} (line {nr}) {p[1][..Math.Min(330, p[1].Length)]}"); } }
      foreach (var g in Rd(args[3]).Where(l => l.Trim() != "").Select(l => l.Split('\t', 6)).GroupBy(r => (r[0], r[1], r[2]))) { seen.Add(g.Key.Item1); var ru = byFile[g.Key.Item1]; var en = new SigmaRuleEngine(); en.ReplaceRules(byFile.Values.Where(r => r == ru || ru.Correlation.Rules.Contains(r.Id) || ru.Correlation.Rules.Contains(r.Name ?? r.Id)).ToList());
        var at = new DateTimeOffset(2026, 12, 31, 3, 0, 0, TimeSpan.Zero); bool fired = false; nr++;
        foreach (var r in g) for (int n = 1; n <= int.Parse(r[3]); n++) { var e = En(r[5].Replace("{n}", n.ToString())); Mask(e); e.TimestampUtc = at; fired |= en.Evaluate(e).Any(m => m.RuleId == ru.Id); at = at.AddSeconds(double.Parse(r[4], System.Globalization.CultureInfo.InvariantCulture)); }
        if (fired != (g.Key.Item2 == "fires")) { bad++; Console.WriteLine($"COUNT {g.Key} fired={fired}"); } }
      if (args.Contains("all")) foreach (var k in byFile.Keys.Where(k => !seen.Contains(k))) Console.WriteLine("no sample: " + k); Console.WriteLine($"samples {nr}, {bad} wrong"); break; }
  case "golden": { int bad = 0, n = 0; foreach (var l in File.ReadLines(args[2])) { using var d = JsonDocument.Parse(l); var o = d.RootElement; string S(string k) => o.GetProperty(k).ValueKind == JsonValueKind.String ? o.GetProperty(k).GetString() : null;
      var at = o.GetProperty("a").ValueKind == JsonValueKind.Object ? o.GetProperty("a").EnumerateObject().ToDictionary(y => y.Name, y => y.Value.ToString()) : null; eng = New(); n++;
      var m = eng.Evaluate(new TumLogEntry { EventName = S("e") ?? "", PayloadSanitized = S("p"), RequestPath = S("r"), Attributes = at }).ToList(); string x = S("x");
      bool ok = x == "" ? m.Count == 0 : x[0] == '!' ? m.All(y => y.RuleId != x[1..]) : m.Any(y => y.RuleId == x);
      if (!ok) { bad++; Console.WriteLine($"WRONG {S("id")} expect {x} got {string.Join("; ", m.Select(y => y.RuleTitle + " [" + y.Level + "]"))} | {S("e")} {S("p")}"); } } Console.WriteLine($"golden {n} rows, {bad} wrong"); break; }
  case "attacks": { var t = new SortedDictionary<string, int>();
    foreach (var l in Gz(D + "attacks.jsonl.gz")) { using var d = JsonDocument.Parse(l); string n = d.RootElement.GetProperty("folder") + "/" + d.RootElement.GetProperty("name"); if (arg != "" && !Regex.IsMatch(n, arg, RegexOptions.IgnoreCase)) continue;
      eng = New(); var r = d.RootElement.GetProperty("events").EnumerateArray().Select(x => Eval(Dec(x.GetString()))).ToList(); string w = Verdict(r); t[w] = t.GetValueOrDefault(w) + 1; Console.WriteLine($"{w} | {n} | {Names(r)}");
      if (v) foreach (var g in r.GroupBy(x => Show(x.Item1)).Take(60)) Console.WriteLine($"   {g.Count()}x [{g.Max(x => x.Item2)}] {g.Key}"); }
    Console.WriteLine("TALLY " + string.Join(", ", t.Select(x => x.Key + " " + x.Value))); break; }
  // det <rules> real <index.json> <i/n> : each downloaded recording by itself
  case "real": { using var ix = JsonDocument.Parse(File.ReadAllText(args[2])); string dir = Path.GetDirectoryName(Path.GetFullPath(args[2])); var (si, sn) = (int.Parse(args[3].Split('/')[0]), int.Parse(args[3].Split('/')[1])); int k = 0;
    foreach (var x in ix.RootElement.EnumerateArray()) { if (x[0].ValueKind == JsonValueKind.Null || k++ % sn != si) continue; string raw; try { raw = File.ReadAllText(dir + "/" + x[0].GetString()); } catch (IOException) { continue; }
      var ev = Split(raw).Take(int.Parse(Environment.GetEnvironmentVariable("CAP") ?? "1500")).ToList(); eng = New(); int dec = 0; string un = null; var r = new List<(TumLogEntry, double, List<SigmaMatchResult>)>(); var by = new SortedDictionary<string, int>();
      foreach (var l in ev) { var d = pipe.Decode(""); try { d = pipe.Decode(l); } catch (Exception e) { Console.WriteLine("CRASH " + e.GetType().Name + " " + x[2].GetString()); continue; }
        string n = d.AppliedDecoders.Count > 0 ? string.Join("+", d.AppliedDecoders) : "none"; by[n] = by.GetValueOrDefault(n) + 1; if (d.AppliedDecoders.Count > 0 && n != "GenericJsonDecoder") dec++; else un ??= l; r.Add(Eval(d.ToTumLogEntry(null))); }
      string P(string s) => s.Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' ');
      Console.WriteLine(string.Join("\t", "REAL", r.Count == 0 ? "empty" : Verdict(r), x[2].GetString(), ev.Count, dec, r.Count == 0 ? 0 : r.Max(y => y.Item2), string.Join(",", by.Select(b => b.Key + ":" + b.Value)), P(Names(r)), P(un == null ? "" : un[..Math.Min(un.Length, 400)]))); }
    break; }
  case "quiet": Quiet("Linux journal", Gz(D + "j.log.gz").Select(Dec)); Quiet("Linux syslog and auth.log", Gz(D + "s.log.gz").Select(Dec));
    foreach (var f in Directory.GetFiles(B + "/../quiet30", "*.xml")) Quiet("Windows " + Path.GetFileNameWithoutExtension(f), Xml(f).Select(Dec));
    foreach (var d in new[] { "winlog", "winlog2", "winlog3", "winlog4", "winlog5" }) foreach (var f in Directory.GetFiles(B + "/../" + d, "*.jsonl", SearchOption.AllDirectories)) Quiet("agent on " + Path.GetRelativePath(B + "/..", f), File.ReadLines(f).Where(l => l.Length > 2).Select(l => JsonSerializer.Deserialize<TumLogEntry>(l, J)));
    break;
  case "cost": { var es = Gz(D + "j.log.gz").Concat(Gz(D + "s.log.gz")).Select(Dec).ToList(); int nl = es.Count;
    foreach (var f in Directory.GetFiles(B + "/../quiet30", "*.xml")) es.AddRange(Xml(f).Select(Dec));
    for (int i = 0; i < 40; i++) foreach (var l in new[] { "GET / HTTP/1.1", "GET /products/list?page=2&sort=name HTTP/1.1", "POST /api/v1/orders HTTP/1.1", "GET /assets/app.3f2a.js HTTP/1.1" }) es.Add(Dec($"192.0.2.{i + 1} - - [31/Dec/2026:10:00:{i:00} +0000] \"{l}\" 200 512 \"https://shop.example/\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0\""));
    var sw = new System.Diagnostics.Stopwatch(); double T(Action a) { a(); sw.Restart(); a(); return sw.Elapsed.TotalMilliseconds; }
    eng = New(); double all = T(() => { foreach (var e in es) eng.Evaluate(e); }); Console.WriteLine($"{es.Count} events, all rules {all:F0} ms = {all / es.Count * 1000:F0} us each"); Console.WriteLine("prefilter " + eng.GetKeywordPrefilterStats() /*keywordless*/);
    if (args.Contains("sum")) break;
    var res = new List<(double, string)>(); foreach (var r in rules) { var e1 = new SigmaRuleEngine(); e1.ReplaceRules(new[] { r }); res.Add((T(() => { foreach (var e in es) e1.EvaluateIndexed(e); }), r.Title)); }
    double b0 = res.Min(x => x.Item1); Console.WriteLine($"base {b0:F0} ms, sum above base {res.Sum(x => x.Item1 - b0):F0} ms"); foreach (var x in res.OrderByDescending(x => x.Item1).Take(60)) Console.WriteLine($"{x.Item1 - b0:F0} ms {x.Item2}"); break; }
  case "same": { var es = Gz(D + "j.log.gz").Concat(Gz(D + "s.log.gz")).Select(Dec).ToList(); foreach (var f in Directory.GetFiles(B + "/../quiet30", "*.xml")) es.AddRange(Xml(f).Select(Dec));
    foreach (var l in Gz(D + "attacks.jsonl.gz")) { using var d = JsonDocument.Parse(l); es.AddRange(d.RootElement.GetProperty("events").EnumerateArray().Select(x => Dec(x.GetString())).ToList()); }
    foreach (var f in Directory.GetFiles(B + "/new", "*", SearchOption.AllDirectories).Where(f => f.EndsWith(".txt") || f.EndsWith(".tsv") || f.EndsWith(".log") || f.EndsWith(".jsonl"))) es.AddRange(File.ReadLines(f).Where(l => l.Trim() != "").Select(Dec));
    foreach (var f in Directory.GetFiles(B + "/new", "*.gz", SearchOption.AllDirectories)) es.AddRange(Gz(f).Where(l => l.Trim() != "").Select(Dec));
    var plain = new SigmaRuleEngine(new SigmaEngineOptions { EnableKeywordPrefilter = false }); plain.ReplaceRules(rules); long hits = 0, bad = 0;
    foreach (var e in es) { var a = string.Join("|", eng.EvaluateIndexed(e).Select(m => m.RuleTitle).Order()); var b = string.Join("|", plain.EvaluateIndexed(e).Select(m => m.RuleTitle).Order()); if (b != "") hits += b.Split('|').Length; if (a != b && bad++ < 8) Console.WriteLine($"DIFFERENT\n  with    {a}\n  without {b}\n  {Show(e)}"); }
    Console.WriteLine($"{es.Count} events, {hits} matches, {bad} events with a different answer"); break; }
  case "seen": { var es = new List<string>(); foreach (var f in Directory.GetFiles(B + "/new", "*", SearchOption.AllDirectories).Where(f => f.Contains("_scratch") && (f.EndsWith(".txt") || f.EndsWith(".tsv") || f.EndsWith(".log")))) es.AddRange(File.ReadLines(f).Where(l => l.Trim() != "" && l[0] != '#'));
    foreach (var l in Gz(D + "attacks.jsonl.gz")) { using var d = JsonDocument.Parse(l); es.AddRange(d.RootElement.GetProperty("events").EnumerateArray().Select(x => x.GetString())); } foreach (var f in Directory.GetFiles(B + "/new", "*.gz", SearchOption.AllDirectories)) es.AddRange(Gz(f).Where(l => l.Trim() != "")); if (File.Exists(B + "/../t30/small.txt")) es.AddRange(File.ReadLines(B + "/../t30/small.txt").Where(l => l.Trim() != ""));
    var seen = new HashSet<string>(); foreach (var l in es) { TumLogEntry e; try { e = Dec(l); } catch { continue; } foreach (var m in eng.Evaluate(e)) seen.Add(m.RuleId); }
    Console.WriteLine($"{es.Count} samples, {rules.Count(r => seen.Contains(r.Id))} rules matched"); foreach (var r in rules.Where(r => !seen.Contains(r.Id))) Console.WriteLine($"never {r.Id} {r.Title}"); break; }
  case "lines": var day = new DateTimeOffset(2026, 12, 31, 3, 0, 0, TimeSpan.Zero); foreach (var l in File.ReadLines(arg).Where(l => l.Trim() != "" && l[0] != '#')) { var le = Dec(l); if (args.Contains("apart")) le.TimestampUtc = (day = day.AddDays(1)); var r = Eval(le); Console.WriteLine($"{Verdict(new[] { r })} [{r.Item2}] {Names(new[] { r })} | {(v ? Show(r.Item1) + " path=" + r.Item1.RequestPath + " ip=" + r.Item1.ClientIp : l[..Math.Min(l.Length, 200)])}"); } break;
  case "web": { int i = 10; foreach (var l in File.ReadLines(arg != "" ? arg : B + "/../ren/lx/tests/linux-check/attacks/web_attacks.tsv").Where(l => l.Trim() != "" && l[0] != '#')) { var p = l.Split('\t'); var r = Eval(Dec($"198.51.100.{i++} - - [31/Dec/2026:10:00:00 +0700] \"GET {p[1]} HTTP/1.1\" 200 512 \"-\" \"{(p.Length > 2 ? p[2] : "Mozilla/5.0")}\"")); Console.WriteLine($"{Verdict(new[] { r })} [{r.Item2}] {p[0]} | {Names(new[] { r })}"); } break; } }
