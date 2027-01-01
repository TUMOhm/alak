using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Tum.Siem.Agent.Services;
using Xunit;
using Xunit.Abstractions;
namespace Tum.Trust.Security.Tests;
#pragma warning disable CA1416
public sealed class ZzDecoy(ITestOutputHelper o)
{
    [DllImport("libc")] static extern uint umask(uint m);
    static string Sh(string c) { using var p = Process.Start(new ProcessStartInfo("/bin/sh", ["-c", c]) { RedirectStandardOutput = true, RedirectStandardError = true })!; string s = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd(); p.WaitForExit(); return s.Trim().Replace('\n', ' '); }
    [Fact] public void Live()
    {
        if (!OperatingSystem.IsLinux() || Environment.UserName != "root") { o.WriteLine("not root"); return; }
        Directory.CreateDirectory("/srv/zz");
        uint old = umask(0x3F); SecretFileWatcher.WriteDecoy("/srv/zz/umask.env"); umask(old);
        o.WriteLine("UMASK 0077 gives: " + Sh("stat -c %a /srv/zz/umask.env; sudo -u www-data cat /srv/zz/umask.env | wc -c"));
        var seen = new ConcurrentQueue<(string, bool)>(); using var stop = new CancellationTokenSource();
        var w = new SecretFileWatcher((pid, path, d) => seen.Enqueue((path, d)), ["/srv/zz/a.env"]);
        string? r = "running"; var t = new Thread(() => r = w.Run(stop.Token)); t.Start(); Thread.Sleep(1500);
        void Try(string what, string cmd) { while (seen.TryDequeue(out _)) { } string s = Sh(cmd); Thread.Sleep(400); var l = seen.ToArray(); o.WriteLine($"{(l.Any(x => x.Item2) ? "SEEN  " : "MISSED")} | {what} | events {l.Length} | {s[..Math.Min(60, s.Length)]}"); }
        o.WriteLine($"state {r} problem {w.DecoyProblem}");
        Try("cat as www-data", "sudo -u www-data cat /srv/zz/a.env");
        Try("cp", "cp /srv/zz/a.env /tmp/zc"); Try("python mmap", "python3 -c \"import mmap;f=open('/srv/zz/a.env','rb');print(len(mmap.mmap(f.fileno(),0,prot=1)[:]))\"");
        Try("tar", "tar cf /tmp/z.tar /srv/zz/a.env"); Try("grep -r", "grep -r DB_ /srv/zz"); Try("curl file://", "curl -s file:///srv/zz/a.env");
        Try("bind mount", "mkdir -p /mnt/zz; mount --bind /srv/zz /mnt/zz; cat /mnt/zz/a.env; umount /mnt/zz");
        Try("container mount", "docker run --rm -v /srv/zz:/x:ro alpine cat /x/a.env"); Try("symlink", "ln -sf /srv/zz/a.env /tmp/zl; cat /tmp/zl");
        Try("list only (ls, stat)", "ls -l /srv/zz; stat /srv/zz/a.env"); Try("rename then cat", "mv /srv/zz/a.env /srv/zz/b; cat /srv/zz/b");
        Try("io_uring open", "python3 - <<'X'\nprint('n/a')\nX");
        Thread.Sleep(62000); Try("the new one after a minute", "cat /srv/zz/a.env"); Try("the renamed one still", "cat /srv/zz/b");
        Sh("ln /srv/zz/a.env /srv/zz/c"); var w2 = new SecretFileWatcher((_, _, _) => { }, ["/srv/zz/a.env"]); using var s2 = new CancellationTokenSource(1500); w2.Run(s2.Token); o.WriteLine("second name, then agent restart: " + w2.DecoyProblem);
        stop.Cancel(); t.Join(3000);
    }
}
