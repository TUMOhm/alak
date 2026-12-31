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
                    if (!r.RuleTitle.StartsWith("PsExec-Style") && !r.RuleTitle.StartsWith("Registry Run Key")) continue;
                    string t = Regex.Replace(e.PayloadSanitized, @"\s+", " "); string w = Words.FirstOrDefault(w => t.Contains(w, StringComparison.OrdinalIgnoreCase)) ?? "?"; int i = Math.Max(0, t.IndexOf(w, StringComparison.OrdinalIgnoreCase));
                    string s = $"{e.EventName} | {w} | {t[Math.Max(0, i - 110)..Math.Min(t.Length, i + 90)]}";
                    if (seen.Count < 3 && seen.Add(s)) o.WriteLine($"TEXT | {Path.GetFileName(file)} | {r.RuleTitle[..10]} | {s}");
                }
            }
            if (hits.Count > 0) o.WriteLine($"WHICH | {dir} | {Path.GetFileName(file)} | {string.Join("; ", hits.Select(h => $"{h.Key} x{h.Value}"))}");
        }
        o.WriteLine($"WHICH ordinary events read: {all}");
    }

    /// <summary>What everyday software writes: none of it may match a critical rule.</summary>
    [Fact]
    public void Everyday()
    {
        var win = typeof(AllRulesTests).GetMethod("Win", BindingFlags.NonPublic | BindingFlags.Static)!; var engine = (SigmaRuleEngine)typeof(AllRulesTests).GetMethod("Engine", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, null)!;
        const string Run = @"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run", Lm = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        (string What, int Id, string[] Kv)[] cases =
        [
            ("Teams", 13, ["Image", @"C:\Users\bob\AppData\Local\Microsoft\Teams\Update.exe", "TargetObject", Run + @"\com.squirrel.Teams.Teams", "Details", @"C:\Users\bob\AppData\Local\Microsoft\Teams\Update.exe --processStart ""Teams.exe"""]),
            ("OneDrive", 13, ["Image", @"C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDriveSetup.exe", "TargetObject", Run + @"Once\Delete Cached Update Binary", "Details", @"C:\Windows\system32\cmd.exe /q /c del /q ""C:\Users\bob\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"""]),
            ("an IExpress installer", 13, ["Image", @"C:\Users\bob\Downloads\setup.exe", "TargetObject", Lm + @"Once\wextract_cleanup0", "Details", @"rundll32.exe C:\Windows\system32\advpack.dll,DelNodeRunDLL32 ""C:\Users\bob\AppData\Local\Temp\IXP000.TMP\"""]),
            ("HIDDEN behind the clean-up text (must match the critical rule)", 13, ["Image", @"C:\x.exe", "TargetObject", Run + @"\u", "Details", @"rundll32.exe C:\Users\Public\a.dll,Start advpack.dll,DelNodeRunDLL32"]),
            ("HIDDEN under the clean-up name (must match the critical rule)", 13, ["Image", @"C:\x.exe", "TargetObject", Lm + @"Once\wextract_cleanup0", "Details", @"rundll32.exe C:\Users\Public\advpack.dll,DelNodeRunDLL32 ""C:\IXP000.TMP\"""]),
            ("SecurityHealth", 13, ["Image", @"C:\Windows\system32\svchost.exe", "TargetObject", Lm + @"\SecurityHealth", "Details", @"%windir%\system32\SecurityHealthSystray.exe"]),
            ("the Run dialog's list", 13, ["Image", @"C:\Windows\explorer.exe", "TargetObject", @"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU\a", "Details", @"powershell\1"]),
            ("a pipe of Chrome", 17, ["PipeName", @"\mojo.8116.2312.1234567", "Image", @"C:\Program Files\Google\Chrome\Application\chrome.exe"]),
            ("a pipe of SQL Server", 17, ["PipeName", @"\sql\query", "Image", @"C:\Program Files\Microsoft SQL Server\sqlservr.exe"]),
        ];
        foreach (var (what, id, kv) in cases)
        {
            var e = (TumLogEntry)win.Invoke(null, ["Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", id, kv])!;
            o.WriteLine($"EVERYDAY | {what} | {string.Join("; ", engine.Evaluate(e).Select(m => $"{m.RuleTitle} ({m.Level})"))}");
        }
    }
}
