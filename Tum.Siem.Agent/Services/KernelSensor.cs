// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using Tum.Log.Infrastructure.Ebpf;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;
using Tum.Siem.Agent.Security;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Reports, as they happen, the steps of a break-in on a Linux computer: a program starts (with its parent and command
/// line), a program connects out, a program opens a credential file. The server links them by process id
/// (docs/features/DETECTION_ENGINE.md has the event contract). It only reports; it never stops a process.
/// Starts and connections come from <see cref="KernelProbeHost"/> (bpftrace), file opens from <see cref="SecretFileWatcher"/>.
/// Events are held for <see cref="OrderingDelay"/> and sent in the order they happened, because the two sources deliver at
/// different speeds and the server drops what it knows about a process when that process starts.
/// ponytail: outbound TCP only; a program that talks over UDP (DNS tunnel, QUIC) is not seen here.
/// </summary>
public sealed class KernelSensor : IDisposable
{
    public const string ProcessStart = "PROCESS.START";
    public const string ProcessRunning = "PROCESS.RUNNING";
    public const string NetConnect = "NET.CONNECT";
    public const string FileOpen = "FILE.OPEN";
    public const string DecoyOpen = "FILE.DECOY.OPEN";
    public const string DecoyCollector = "Decoy files";
    public const string EventsLost = "AGENT.KERNEL_EVENTS_LOST";
    public const int MaxQueuedEvents = 10_000;
    public static readonly TimeSpan OrderingDelay = TimeSpan.FromMilliseconds(400);

    /// <summary>How much later than a connection an open may be heard of and still count as before it.</summary>
    private static readonly TimeSpan OpenHeardLate = TimeSpan.FromMilliseconds(200);

    private const int MaxCommandLineChars = 2000;
    private const int MaxTracked = 20_000;
    private const int SendSize = 100;
    private static readonly TimeSpan RepeatWindow = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan AnnounceWindow = TimeSpan.FromMinutes(20);   // inside the server's 30-minute chain window
    private static readonly TimeSpan ProbeRetryInterval = TimeSpan.FromMinutes(5);

    /// <summary>
    /// F: a process was made (not a thread), and by whom; the kernel forgets that as soon as the maker ends. A start is
    /// three lines, as they do not fit the BPF stack together: E (who, and the file as named), X (length of the arguments,
    /// name of the program file that really runs) and A (the arguments). They come from one probe run on one CPU, so they
    /// stay in order. Text an attacker controls is %r-escaped or last in the line. A connection is reported when it is
    /// established; the process is the one that began it (SYN_SENT), as the answer arrives outside any process.
    /// TCP states: 1 = established, 2 = SYN sent. $1 is the agent's own process id.
    /// </summary>
    public const string Script = """
        BEGIN { printf("ready\n"); }
        tracepoint:task:task_newtask /(args->clone_flags & 0x10000) == 0 && pid != $1/ { printf("F\t%llu\t%d\t%d\n", nsecs, pid, args->pid); }
        tracepoint:sched:sched_process_exec {
            $t = (struct task_struct *)curtask;
            $p = $t->real_parent;
            if ($p->tgid != $1) {
                printf("E\t%llu\t%d\t%d\t%d\t%r\t%s\n", nsecs, pid, $p->tgid, uid, buf($p->comm, 16), str(args->filename));
                printf("X\t%d\t%llu\t%s\n", pid, $t->mm->arg_end - $t->mm->arg_start, str($t->mm->exe_file->f_path.dentry->d_name.name, 32));
                printf("A\t%d\t%r\n", pid, buf(uptr($t->mm->arg_start), $t->mm->arg_end - $t->mm->arg_start));
            }
        }
        tracepoint:sock:inet_sock_set_state /args->protocol == 6 && args->newstate == 2 && pid != $1/ { @caller[args->skaddr] = pid; }
        tracepoint:sock:inet_sock_set_state /args->protocol == 6 && args->oldstate == 2 && @caller[args->skaddr]/ {
            if (args->newstate == 1) {
                if (args->family == 2) { printf("C\t%llu\t%d\t%d\t%s\n", nsecs, @caller[args->skaddr], args->dport, ntop(args->daddr)); }
                else { printf("C\t%llu\t%d\t%d\t%s\n", nsecs, @caller[args->skaddr], args->dport, ntop(args->daddr_v6)); }
            }
            delete(@caller[args->skaddr]);
        }
        """;

    /// <summary>
    /// The same script for bpftrace 0.14 (Ubuntu 22.04), with the same lines. That one cannot read the types of a kernel newer
    /// than itself, so it gets the places of the fields as numbers, and "pid_t" where no kernel headers define it. Its package
    /// cannot run BEGIN; the timer does instead, as nothing is read from the kernel before every probe is attached. It needs
    /// more stack for each line, so the three lines of a start have a probe each; the kernel runs them in this order.
    /// </summary>
    public static string OlderScript(KernelTypes kernel)
    {
        ArgumentNullException.ThrowIfNull(kernel);
        string memory = $"*(uint64 *)((uint64)curtask + {kernel.Offset("task_struct", "mm")})";
        int start = kernel.Offset("mm_struct", "arg_start"), end = kernel.Offset("mm_struct", "arg_end");
        string starts = $$"""
            #ifndef _UAPI_LINUX_TYPES_H
            #define pid_t int
            #endif
            interval:s:1 /@ready == 0/ { @ready = 1; printf("ready\n"); }
            tracepoint:task:task_newtask /(args->clone_flags & 0x10000) == 0 && pid != $1/ { printf("F\t%llu\t%d\t%d\n", nsecs, pid, args->pid); }
            tracepoint:sched:sched_process_exec {
                $p = *(uint64 *)((uint64)curtask + {{kernel.Offset("task_struct", "real_parent")}});
                $ppid = *(int32 *)($p + {{kernel.Offset("task_struct", "tgid")}});
                if ($ppid != $1) { printf("E\t%llu\t%d\t%d\t%d\t%r\t%s\n", nsecs, pid, $ppid, uid, buf($p + {{kernel.Offset("task_struct", "comm")}}, 16), str(args->filename)); }
            }
            tracepoint:sched:sched_process_exec {
                $mm = {{memory}};
                $dentry = *(uint64 *)(*(uint64 *)($mm + {{kernel.Offset("mm_struct", "exe_file")}}) + {{kernel.Offset("file", "f_path", "dentry")}});
                printf("X\t%d\t%llu\t%s\n", pid, *(uint64 *)($mm + {{end}}) - *(uint64 *)($mm + {{start}}), str(*(uint64 *)($dentry + {{kernel.Offset("dentry", "d_name", "name")}}), 32));
            }
            tracepoint:sched:sched_process_exec {
                $mm = {{memory}};
                $start = *(uint64 *)($mm + {{start}});
                printf("A\t%d\t%r\n", pid, buf(uptr($start), *(uint64 *)($mm + {{end}}) - $start));
            }

            """;
        return starts + Script[Script.IndexOf("tracepoint:sock:", StringComparison.Ordinal)..];
    }

    private sealed record PendingStart(DateTimeOffset At, int Pid, int Ppid, int Uid, string ParentName, string File, string? Image, string? ParentImage, DateTimeOffset? Made)
    {
        public string? Program { get; set; }   // the name of the program file, from the kernel
        public long ArgumentBytes { get; set; }
    }

    /// <summary>Each has the whole limit for itself, so a flood of one kind does not push out another.</summary>
    private enum Share { Other, ShellStart, Secret, Decoy }

    private static readonly HashSet<string> Shells = new(StringComparer.Ordinal) { "sh", "bash", "dash", "ash", "zsh", "ksh", "busybox" };
    private const string NoProbes = " probes=off";   // why a program that has ended has no name: nothing reported its start
    private static readonly string[] ProgramDirectories = ["/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin"];

    private readonly string _proc;
    private readonly Func<string, string?> _readLink;
    private readonly Func<DateTimeOffset> _clock;
    private readonly int _selfPid;
    private readonly IReadOnlyList<string> _decoys;
    private readonly int _maxPerSecond;
    private readonly object _lock = new();
    private readonly PriorityQueue<AgentEventDto, (long Ticks, long Sequence)> _queue = new();
    private readonly Dictionary<int, PendingStart> _starts = new();
    private readonly Dictionary<int, string> _images = new();

    /// <summary>The script that a perl process runs. Perl opens /etc/shadow whenever a script of root looks up an account, so the program alone says nothing.</summary>
    private readonly Dictionary<int, string> _scripts = new();
    private readonly Dictionary<(int Pid, string What), DateTimeOffset> _recent = new();
    private readonly Queue<DateTimeOffset> _opens = new();   // of secrets, of the last second
    private readonly Dictionary<(int Pid, long Identity), DateTimeOffset> _announced = new();
    private readonly Dictionary<int, (int Ppid, long Nanoseconds, DateTimeOffset At)> _forks = new();
    private readonly Queue<(int Pid, long Nanoseconds)> _forkOrder = new();
    private readonly Dictionary<(Share Share, int Maker), int> _perMaker = new();
    private readonly KernelProbeHost _probe;
    private Dictionary<int, string> _users = new();
    private DateTimeOffset _usersReadAt;
    private long _sequence;
    private long _secondWindow;
    private readonly int[] _admitted = new int[4];   // this second, for each Share
    private SecretFileWatcher? _files;
    private volatile string? _fileProblem;
    private long _dropped;
    private long _reportedLost;
    private long _clockBase;

    /// <param name="proc">The proc file system (tests pass a directory).</param>
    public KernelSensor(
        int maxEventsPerSecond = AgentOptions.DefaultKernelSensorMaxEventsPerSecond,
        string proc = "/proc",
        Func<string, string?>? readLink = null,
        Func<DateTimeOffset>? clock = null,
        int? selfPid = null,
        IReadOnlyList<string>? decoys = null)
    {
        _decoys = decoys ?? [];
        _maxPerSecond = Math.Max(1, maxEventsPerSecond);
        _proc = proc;
        _readLink = readLink ?? DefaultReadLink;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _selfPid = selfPid ?? Environment.ProcessId;
        _probe = new KernelProbeHost(Script, HandleLine, olderScript: () => OlderScript(new KernelTypes(File.ReadAllBytes(KernelTypes.RunningKernel))));
    }

    /// <summary>What the process and connection probes are doing, or why they are not running.</summary>
    public string ProbeStatus => _probe.Status;

    /// <summary>For the heartbeat. Without the probes the sensor sees only credential files, which counts as not working.</summary>
    public AgentCollectorStatus GetStatus()
        => !_probe.IsAttached ? AgentCollectorStatus.Unavailable("Kernel sensor", $"Program starts and connections are not watched: {_probe.Status}", LostEvents)
            : _fileProblem is { } problem ? AgentCollectorStatus.Unavailable("Kernel sensor", problem, LostEvents)
            : AgentCollectorStatus.Running("Kernel sensor", LostEvents);

    /// <summary>A state of its own: a decoy that is no longer watched is worth an alert although the sensor goes on.</summary>
    public AgentCollectorStatus GetDecoyStatus()
        => _decoys.Count == 0 ? AgentCollectorStatus.Off(DecoyCollector)
            : (_fileProblem ?? (OperatingSystem.IsLinux() ? _files?.DecoyProblem : null)) is { } problem ? AgentCollectorStatus.Unavailable(DecoyCollector, problem)
            : AgentCollectorStatus.Running(DecoyCollector);

    /// <summary>Events that were not reported: dropped by the kernel, by the rate limit or by a full queue.</summary>
    public long LostEvents => Interlocked.Read(ref _dropped) + _probe.Lost + (OperatingSystem.IsLinux() ? _files?.Lost ?? 0 : 0);

    /// <summary>The sensor for the options, or null when it is off or this is not Linux (then <paramref name="problem"/> says so).</summary>
    public static KernelSensor? TryCreate(AgentOptions options, out string? problem)
    {
        ArgumentNullException.ThrowIfNull(options);
        problem = options.EnableKernelSensor && !OperatingSystem.IsLinux() ? "The kernel sensor needs Linux; it is not running." : null;
        return options.EnableKernelSensor && OperatingSystem.IsLinux() ? new KernelSensor(options.KernelSensorMaxEventsPerSecond, decoys: options.DecoyFiles) : null;
    }

    /// <summary>Runs the probes and sends what they see until cancelled; then sends what is left, for at most three seconds.</summary>
    /// <param name="send">Sends one round of events; false keeps them for the next round.</param>
    public async Task RunAsync(Func<List<AgentEventDto>, CancellationToken, Task<bool>> send, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(send);
        Task probes = SuperviseProbeAsync(cancellationToken);
        Task files = Task.Factory.StartNew(
            () =>
            {
                if (OperatingSystem.IsLinux())
                {
                    WatchFiles(cancellationToken);
                }
            },
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            while (true)
            {
                // One batch at a time: a later one must not arrive before one that failed, as a start erases what came before it.
                List<AgentEventDto> round = Drain(_clock() - OrderingDelay, SendSize);
                if (round.Count > 0 && !await TrySendAsync(send, round, cancellationToken).ConfigureAwait(false))
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
                }
                else if (round.Count < SendSize)
                {
                    await Task.Delay(200, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Stopping.
        }

        await Task.WhenAny(Task.WhenAll(probes, files), Task.Delay(TimeSpan.FromSeconds(10), CancellationToken.None)).ConfigureAwait(false);   // a file system that hangs must not hold the agent
        using var last = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            while (Drain(DateTimeOffset.MaxValue, SendSize) is { Count: > 0 } rest && await TrySendAsync(send, rest, last.Token).ConfigureAwait(false))
            {
            }
        }
        catch (OperationCanceledException)
        {
            // The server did not answer in time; the agent stops anyway.
        }
    }

    private async Task<bool> TrySendAsync(Func<List<AgentEventDto>, CancellationToken, Task<bool>> send, List<AgentEventDto> events, CancellationToken cancellationToken)
    {
        bool sent = false;
        try
        {
            sent = await send(events, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (!sent)
            {
                lock (_lock)
                {
                    foreach (AgentEventDto e in events)
                    {
                        Enqueue(e);   // same event ids, so the server skips what it did store
                    }
                }
            }
        }

        return sent;
    }

    private async Task SuperviseProbeAsync(CancellationToken cancellationToken)
    {
        string? reported = null;
        int failures = 0;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                if (!_probe.IsAttached)
                {
                    if (failures == 0 && reported is not null)
                    {
                        await Console.Error.WriteLineAsync($"[TUM-AGENT] Kernel sensor: the probe ended ({_probe.Status}); starting it again.").ConfigureAwait(false);
                        reported = string.Empty;
                    }

                    string status;
                    try
                    {
                        await _probe.StopAsync().ConfigureAwait(false);   // clears a bpftrace that ended by itself
                        bool attached = await _probe.StartAsync(TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
                        failures = attached ? 0 : failures + 1;
                        status = attached
                            ? "Kernel sensor: watching program starts and outbound connections."
                            : $"Kernel sensor: program starts and connections are not watched: {_probe.Status}";
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        failures++;
                        status = $"Kernel sensor: program starts and connections are not watched: {ex.Message}";
                    }

                    if (status != reported)
                    {
                        await (failures == 0 ? Console.Out : Console.Error).WriteLineAsync($"[TUM-AGENT] {status}").ConfigureAwait(false);
                        reported = status;
                    }

                    if (failures > 3)
                    {
                        await Task.Delay(ProbeRetryInterval, cancellationToken).ConfigureAwait(false);
                    }
                }

                await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Stopping.
        }
        finally
        {
            await _probe.StopAsync().ConfigureAwait(false);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private void WatchFiles(CancellationToken cancellationToken)
    {
        string? reported = null;
        _files = new SecretFileWatcher(HandleFileOpen, _decoys);
        while (!cancellationToken.IsCancellationRequested)
        {
            string? problem;
            try
            {
                _fileProblem = null;
                problem = _files.Run(cancellationToken);
            }
            catch (Exception ex)
            {
                problem = $"credential files are not watched: {ex.Message}";
            }

            _fileProblem = problem;
            if (problem is not null && problem != reported)
            {
                Console.Error.WriteLine($"[TUM-AGENT] Kernel sensor: {problem}");
                reported = problem;
            }

            cancellationToken.WaitHandle.WaitOne(ProbeRetryInterval);
        }
    }

    /// <summary>One line from the probe script. Public for tests.</summary>
    public void HandleLine(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        lock (_lock)
        {
            switch (line.Length > 1 && line[1] == '\t' ? line[0] : '\0')
            {
                case 'E':
                    BeginStart(line.Split('\t', 7));
                    break;
                case 'F':
                    Forked(line.Split('\t'));
                    break;
                case 'X':
                    string[] x = line.Split('\t', 4);
                    if (x.Length == 4 && TryInt(x[1], out int of) && _starts.TryGetValue(of, out PendingStart? begun) &&
                        long.TryParse(x[2], NumberStyles.None, CultureInfo.InvariantCulture, out long length))
                    {
                        begun.ArgumentBytes = length;
                        begun.Program = x[3];
                    }

                    break;
                case 'A':
                    string[] a = line.Split('\t', 3);
                    if (a.Length == 3 && TryInt(a[1], out int pid) && _starts.Remove(pid, out PendingStart? start))
                    {
                        FinishStart(start, KernelProbeHost.Unescape(a[2]));
                    }

                    break;
                case 'C':
                    Connected(line.Split('\t', 5));
                    break;
            }
        }
    }

    /// <summary>A process opened a watched credential file, or a decoy.</summary>
    public void HandleFileOpen(int pid, string path, bool decoy = false)
    {
        if (pid == _selfPid)
        {
            return;   // our own file integrity check
        }

        DateTimeOffset at = _clock();   // before the wait for the lock: the order against a connection must be right
        lock (_lock)
        {
            if (!IsRepeat(pid, path, at))
            {
                // A decoy first: what is left of the limits is for the processes above it.
                // The command before the name: a short program that ends in between then has no name, instead of a name without its script.
                byte[] running = _scripts.ContainsKey(pid) ? [] : ReadCommandLine(pid) ?? [];
                string exe = Clean(ReadImage(pid) ?? string.Empty);
                if (running.Length > 0)
                {
                    SetScript(pid, exe, Encoding.UTF8.GetString(running));   // started before the agent
                }

                if ((exe == "/usr/bin/mandb" || running.AsSpan().StartsWith("/usr/bin/mandb\0"u8)) && ReadStat(pid) is { } stat && IsManDbScript(stat.Ppid))
                {
                    // That perl has become mandb before this could look. mandb itself never opens such a file.
                    exe = "/usr/bin/perl";
                    _scripts[pid] = ManDbScript;
                }

                // adduser of Debian replaces its own command line by its bare name ($0). With bpftrace the start was seen;
                // without it every program could claim any script this way, so this takes nothing away.
                if (!_probe.IsAttached && exe == "/usr/bin/perl" && Encoding.UTF8.GetString(running).TrimEnd('\0') == "adduser")
                {
                    _scripts[pid] = "/usr/sbin/adduser";
                }

                string blind = exe.Length == 0 && !_probe.IsAttached ? NoProbes : string.Empty;
                bool reported = Report(decoy ? DecoyOpen : FileOpen, "open", at, pid, $"pid={pid} exe=\"{exe}\"{blind} path=\"{Clean(path)}\"", decoy ? Share.Decoy : Share.Secret);
                AnnounceWithParents(pid, at, Share.Secret);
                if (reported)
                {
                    _opens.Enqueue(at);
                    while (at - _opens.Peek() > TimeSpan.FromSeconds(1))
                    {
                        _opens.Dequeue();
                    }

                    Remember(pid, path, at);
                }
            }
        }
    }

    /// <summary>A short program ("cat file") is gone before its open is handled; bpftrace names it a moment later.</summary>
    private AgentEventDto WithProgram(AgentEventDto e)
    {
        if (e.EventName is not (FileOpen or DecoyOpen) || e.Message.IndexOf(' ', StringComparison.Ordinal) is not (> 4 and var at) || !TryInt(e.Message[4..at], out int pid))
        {
            return e;
        }

        const string unnamed = " exe=\"\"";
        string message = e.Message;
        if (message.AsSpan(at).StartsWith(unnamed) && _images.TryGetValue(pid, out string? image))
        {
            message = $"pid={pid} exe=\"{Clean(image)}\"" + message[(at + unnamed.Length)..].Replace(NoProbes, string.Empty, StringComparison.Ordinal);
        }

        if (_scripts.TryGetValue(pid, out string? script) && message.IndexOf("\" path=\"", StringComparison.Ordinal) is > 0 and var end)
        {
            message = $"{message[..(end + 1)]} script=\"{Clean(script)}\"{message[(end + 1)..]}";
        }

        return message == e.Message ? e : Event(e.EventName, "open", e.TimestampUtc, message, e.Severity);
    }

    /// <summary>Takes at most <paramref name="max"/> events that happened before <paramref name="before"/>, oldest first.</summary>
    public List<AgentEventDto> Drain(DateTimeOffset before, int max = int.MaxValue)
    {
        lock (_lock)
        {
            foreach (PendingStart late in _starts.Values.Where(s => s.At <= before).ToList())
            {
                _starts.Remove(late.Pid);   // the kernel dropped its second line
                FinishStart(late, []);
            }

            long lost = LostEvents;
            if (lost > _reportedLost)
            {
                Enqueue(Event(EventsLost, "lost", _clock(), $"count={lost - _reportedLost} total={lost}", "Warning"));
                _reportedLost = lost;
            }

            var ready = new List<AgentEventDto>();
            while (ready.Count < max && _queue.TryPeek(out _, out (long Ticks, long Sequence) key) && (key.Ticks <= before.UtcTicks || before == DateTimeOffset.MaxValue))
            {
                ready.Add(WithProgram(_queue.Dequeue()));
            }

            return ready;
        }
    }

    private void BeginStart(string[] f)
    {
        if (f.Length != 7 || !long.TryParse(f[1], NumberStyles.None, CultureInfo.InvariantCulture, out long nanoseconds) ||
            !TryInt(f[2], out int pid) || !TryInt(f[3], out int ppid) || !TryInt(f[4], out int uid) || ppid == _selfPid)
        {
            return;
        }

        // Who made the process: the kernel's own parent is already the init process when that one has ended.
        var origin = OriginOf(pid);
        ppid = origin?.Ppid ?? ppid;
        string parentName = CString(f[5]);

        // Over the limit, count it and do no more work. Starts by a shell have their own limit: an endless loop in a
        // script must not hide that a service starts a program or connects out.
        if (!Admit(Shells.Contains(parentName) ? Share.ShellStart : Share.Other, ppid))
        {
            return;
        }

        // Read /proc now: a short program may be gone by the time its other lines are here.
        string? image = ReadImage(pid);
        string? parent = ReadImage(ppid) ?? _images.GetValueOrDefault(ppid);
        _starts[pid] = new PendingStart(TimeOf(nanoseconds), pid, ppid, uid, parentName, f[6], image, parent, origin?.Started);
        SetImage(pid, image ?? f[6]);   // until the lines that follow say which program it is
        _scripts.Remove(pid);
    }

    private void Forked(string[] f)
    {
        if (f.Length != 4 || !long.TryParse(f[1], NumberStyles.None, CultureInfo.InvariantCulture, out long nanoseconds) ||
            !TryInt(f[2], out int ppid) || !TryInt(f[3], out int pid))
        {
            return;
        }

        _forks[pid] = (ppid, nanoseconds, TimeOf(nanoseconds));
        _forkOrder.Enqueue((pid, nanoseconds));
        if (_forkOrder.Count > MaxTracked && _forkOrder.Dequeue() is var oldest && _forks.TryGetValue(oldest.Pid, out var known) && known.Nanoseconds == oldest.Nanoseconds)
        {
            _forks.Remove(oldest.Pid);
        }

        // Until it starts a program of its own it runs its maker's.
        if (_images.TryGetValue(ppid, out string? image))
        {
            SetImage(pid, image);
            _scripts.Remove(pid);
            if (_scripts.TryGetValue(ppid, out string? script))
            {
                _scripts[pid] = script;
            }
        }
        else
        {
            _images.Remove(pid);
        }
    }

    /// <summary>
    /// What Debian 11, Ubuntu 20.04 and 22.04 run after every package installation: perl looks up the account "man", which opens
    /// /etc/shadow, and becomes mandb under that account. Only this exact text, so code of somebody else is never taken for it.
    /// </summary>
#pragma warning disable S2068 // "$pwd" is a variable of that script, not a password
    private const string ManDbCode = "@pwd = getpwnam(\"man\"); $) = $( = $pwd[3]; $> = $< = $pwd[2];\n\t     exec \"/usr/bin/mandb\", @ARGV";
#pragma warning restore S2068

    private const string ManDbScript = "/var/lib/dpkg/info/man-db.postinst";

    /// <summary>Only a script named by its whole path, and only after options that bring no code or library of their own (-e, -I, -M).</summary>
    private void SetScript(int pid, string image, string arguments)
    {
        if (!image[(image.LastIndexOf('/') + 1)..].StartsWith("perl", StringComparison.Ordinal))
        {
            return;
        }

        string[] args = arguments.Split('\0');
        if (args is [_, "-e", ManDbCode, "--", ..])
        {
            _scripts[pid] = ManDbScript;
        }
        else if (args.Skip(1).SkipWhile(a => a.Length > 1 && a[0] == '-' && a.AsSpan(1).TrimStart("wWtTuU").IsEmpty).FirstOrDefault() is { } script && script.StartsWith('/'))
        {
            _scripts[pid] = script;
        }
    }

    private bool IsManDbScript(int pid) =>
        ReadImage(pid) is { } image && Shells.Contains(image[(image.LastIndexOf('/') + 1)..]) &&
        Encoding.UTF8.GetString(ReadCommandLine(pid) ?? []).Split('\0') is [_, ManDbScript, ..] or [_, "-e", ManDbScript, ..];

    private void SetImage(int pid, string image)
    {
        if (_images.Count >= MaxTracked)
        {
            _images.Clear();
            _scripts.Clear();
        }

        _images[pid] = image;
    }

    /// <summary>
    /// The program file. /proc gives the whole path, but by now the process may run another program ("sh -c id" becomes id)
    /// or be gone; the kernel gave the file's name at the start itself, whatever link or script it was started through.
    /// </summary>
    private static string ProgramFile(PendingStart s)
    {
        if (s.Program is not { Length: > 0 } name || name == "busybox")
        {
            return name_or(s);   // busybox is one file with many names: the one it was started as says what it does
        }

        static string name_or(PendingStart s) => s.Image is null || s.Image.EndsWith("/busybox", StringComparison.Ordinal) || s.Program == "busybox" ? s.File : s.Image;
        bool Is(string? path) => path is not null && path[(path.LastIndexOf('/') + 1)..].StartsWith(name, StringComparison.Ordinal) &&
            (name.Length >= 31 || path.Length - path.LastIndexOf('/') - 1 == name.Length);
        return Is(s.Image) ? s.Image! : Is(s.File) ? s.File : ProgramDirectories.Select(d => d + "/" + name).FirstOrDefault(File.Exists) ?? name;
    }

    private void FinishStart(PendingStart s, byte[] rawArguments)
    {
        byte[] raw = rawArguments;
        bool cut = raw.Length >= KernelProbeHost.MaxStrLen - 1 || s.ArgumentBytes >= KernelProbeHost.MaxStrLen;
        // A process can rewrite what /proc shows; it is believed only as the continuation of what the kernel gave.
        if ((cut || raw.Length == 0) && ReadCommandLine(s.Pid) is { Length: > 0 } whole && whole.AsSpan().StartsWith(raw))
        {
            raw = whole;
            cut = raw.Length > MaxCommandLineChars;
        }

        string text = Encoding.UTF8.GetString(raw).TrimEnd('\0');
        if (s.File.Length == 0 && text.StartsWith('/'))
        {
            s = s with { File = text.Split('\0')[0] };   // bpftrace 0.23 gives no file; this counts only if the kernel's name for the program agrees
        }

        string image = ProgramFile(s);
        SetImage(s.Pid, image);
        SetScript(s.Pid, image, text);
        string command = text.Length == 0 ? s.File : CommandLineMasker.MaskAndJoin(text.Split('\0'));
        if (command.Length > MaxCommandLineChars)
        {
            command = command[..MaxCommandLineChars];
        }

        // A new line ends a command just as ';' does; as a blank it would make two commands look like one.
        command = command.TrimEnd('\n').Replace('\n', ';') + (cut ? " …" : string.Empty);

        AnnounceWithParents(s.Ppid, s.At);
        string parent = s.ParentImage ?? s.ParentName;
        string made = s.Made is { } at ? $" started={Iso(at)}" : string.Empty;
        // Admitted when it began, so it is not counted again.
        Enqueue(Event(ProcessStart, "exec", s.At,
            $"pid={s.Pid} ppid={s.Ppid} exe=\"{Clean(image)}\" parent_exe=\"{Clean(parent)}\" user=\"{Clean(UserName(s.Uid))}\"{made} " +
            $"cmd=\"{Clean(command)}\"{(cut ? " cmd_cut=true" : string.Empty)}"));
    }

    private void Connected(string[] f)
    {
        if (f.Length != 5 || !long.TryParse(f[1], NumberStyles.None, CultureInfo.InvariantCulture, out long nanoseconds) ||
            !TryInt(f[2], out int pid) || !TryInt(f[3], out int port) || port > IPEndPoint.MaxPort || !IPAddress.TryParse(f[4], out IPAddress? address) || pid == _selfPid)
        {
            return;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        // The kernel stamps the connection, but an open gets the time at which this program heard of it. On a busy computer
        // that can be after the connection that sent the secret away, and the server wants the open first.
        DateTimeOffset made = TimeOf(nanoseconds);
        DateTimeOffset at = _opens.Where(o => o >= made && o - made <= OpenHeardLate).Select(o => o.AddTicks(1)).Append(made).Max();
        string target = new IPEndPoint(address, port).ToString();
        if (IPAddress.IsLoopback(address) || IsRepeat(pid, target, at))
        {
            return;
        }

        AnnounceWithParents(pid, at);
        string user = ReadUid(pid) is { } uid ? $" user=\"{Clean(UserName(uid))}\"" : string.Empty;
        string deleted = IsDeleted(pid) ? " exe_deleted=true" : string.Empty;
        if (Report(NetConnect, "connect", at, pid,
            $"pid={pid} exe=\"{Clean(ImageOf(pid))}\"{user}{deleted} dst={target} dst_ip={address} dst_port={port} direction=out result=connected"))
        {
            Remember(pid, target, at);
        }
    }

    /// <summary>
    /// Tells the server about processes it never saw start: those from before the agent, and forked workers. Only the ones
    /// an event refers to are sent, so an idle computer sends none.
    /// </summary>
    private void AnnounceWithParents(int pid, DateTimeOffset at, Share share = Share.Other)
    {
        var chain = new List<(int Pid, int Ppid, string Name, long Identity, DateTimeOffset Started)>();
        for (int depth = 0; pid > 1 && depth < 12 && OriginOf(pid) is { } origin; depth++)
        {
            if (_announced.TryGetValue((pid, origin.Identity), out DateTimeOffset last) && at - last < AnnounceWindow)
            {
                break;   // known, and so are its parents
            }

            chain.Add((pid, origin.Ppid, origin.Name, origin.Identity, origin.Started));
            pid = origin.Ppid;
        }

        // Parents first, all just before the event that needs them.
        for (int i = chain.Count - 1; i >= 0; i--)
        {
            var p = chain[i];
            if (!Report(ProcessRunning, "running", at.AddTicks(-(i + 1)), p.Pid,
                $"pid={p.Pid} ppid={p.Ppid} exe=\"{Clean(ImageOf(p.Pid) is { Length: > 0 } image ? image : p.Name)}\" comm=\"{Clean(p.Name)}\" started={Iso(p.Started)}", share))
            {
                return;   // not sent, so not remembered: the next event tries again
            }

            if (_announced.Count >= MaxTracked)
            {
                _announced.Clear();
            }

            _announced[(p.Pid, p.Identity)] = at;
        }
    }

    private static string Iso(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    /// <summary>Who made a process and when: from the kernel's report of it, which outlives the process, else from /proc.</summary>
    private (int Ppid, string Name, long Identity, DateTimeOffset Started)? OriginOf(int pid)
    {
        var stat = ReadStat(pid);
        return _forks.TryGetValue(pid, out var fork) && (stat is null || (stat.Value.Started - fork.At).Duration() < TimeSpan.FromSeconds(2))
            ? (fork.Ppid, stat?.Name ?? string.Empty, fork.Nanoseconds, fork.At)
            : stat;
    }

    private bool Report(string name, string source, DateTimeOffset at, int pid, string message, Share share = Share.Other)
    {
        if (!Admit(share, pid))
        {
            return false;
        }

        Enqueue(Event(name, source, at, message));
        return true;
    }

    /// <summary>Counts an event against the limits of this second. One process may use at most half of one.</summary>
    private bool Admit(Share share, int maker)
    {
        long second = _clock().ToUnixTimeSeconds();
        if (second != _secondWindow)
        {
            _secondWindow = second;
            Array.Clear(_admitted);
            _perMaker.Clear();
        }

        // When the server cannot be reached the queue fills up; the last places are for what matters most.
        bool admitted = _queue.Count < MaxQueuedEvents + (share is Share.Secret or Share.Decoy ? _maxPerSecond * 10 : 0);
        if (admitted && share is Share.Other or Share.Secret)
        {
            int mine = _perMaker[(share, maker)] = _perMaker.GetValueOrDefault((share, maker)) + 1;
            admitted = admitted && mine <= Math.Max(1, _maxPerSecond / 2);
        }

        admitted = admitted && ++_admitted[(int)share] <= _maxPerSecond;
        if (!admitted)
        {
            Interlocked.Increment(ref _dropped);
        }

        return admitted;
    }

    private static AgentEventDto Event(string name, string source, DateTimeOffset at, string message, string severity = "Information")
        => new() { EventName = name, SourcePath = "kernel://" + source, TimestampUtc = at, Message = message, Severity = severity };

    private void Enqueue(AgentEventDto e) => _queue.Enqueue(e, (e.TimestampUtc.UtcTicks, _sequence++));

    private bool IsRepeat(int pid, string what, DateTimeOffset at)
        => _recent.TryGetValue((pid, what), out DateTimeOffset last) && (at - last).Duration() < RepeatWindow;

    private void Remember(int pid, string what, DateTimeOffset at)
    {
        if (_recent.Count >= MaxTracked)
        {
            _recent.Clear();
        }

        _recent[(pid, what)] = at;
    }

    /// <summary>
    /// The wall-clock time of a kernel time stamp. bpftrace counts either from boot or without the time asleep; the
    /// smallest difference seen tells which, so a computer that slept is right after its first event.
    /// </summary>
    private DateTimeOffset TimeOf(long nanoseconds)
    {
        long age = (long)Stopwatch.GetElapsedTime(0).TotalNanoseconds - nanoseconds;
        _clockBase = Math.Min(_clockBase, age);
        long late = age - _clockBase;
        DateTimeOffset now = _clock();
        return late is > 0 and < 60_000_000_000 ? now.AddTicks(-late / 100) : now;
    }

    private string ImageOf(int pid) => ReadImage(pid) ?? _images.GetValueOrDefault(pid) ?? string.Empty;

    private string? ReadImage(int pid)
    {
        string? target = ReadExe(pid);
        return string.IsNullOrEmpty(target) ? null : target.EndsWith(Deleted, StringComparison.Ordinal) ? target[..^Deleted.Length] : target;
    }

    private const string Deleted = " (deleted)";   // written by the kernel: the file is gone, or a package update replaced it

    private string? ReadExe(int pid) => _readLink($"{_proc}/{pid.ToString(CultureInfo.InvariantCulture)}/exe");

    /// <summary>The program's file is gone. After a package update another file has its place, so that does not count.</summary>
    private bool IsDeleted(int pid)
        => ReadExe(pid) is { } target && target.EndsWith(Deleted, StringComparison.Ordinal) && !File.Exists(target[..^Deleted.Length]);

    /// <summary>The account a running process has now (the real one, as at a program start), or null when it is gone.</summary>
    private int? ReadUid(int pid)
    {
        try
        {
            string? line = File.ReadLines($"{_proc}/{pid.ToString(CultureInfo.InvariantCulture)}/status").FirstOrDefault(l => l.StartsWith("Uid:", StringComparison.Ordinal));
            return line?.Split('\t') is [_, var real, ..] && TryInt(real, out int uid) ? uid : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? DefaultReadLink(string path)
    {
        try
        {
            return new FileInfo(path).LinkTarget;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private byte[]? ReadCommandLine(int pid)
    {
        try
        {
            using FileStream file = File.OpenRead($"{_proc}/{pid.ToString(CultureInfo.InvariantCulture)}/cmdline");
            byte[] buffer = new byte[MaxCommandLineChars * 2];
            return buffer[..file.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false)];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private (int Ppid, string Name, long StartTicks, DateTimeOffset Started)? ReadStat(int pid)
    {
        try
        {
            // "pid (name) state ppid ...": the name may hold blanks and brackets, so count from the last one.
            string stat = File.ReadAllText($"{_proc}/{pid.ToString(CultureInfo.InvariantCulture)}/stat");
            int open = stat.IndexOf('(', StringComparison.Ordinal);
            int close = stat.LastIndexOf(')');
            string[] f = open > 0 && close > open ? stat[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries) : [];
            if (f.Length < 20 || !TryInt(f[1], out int ppid) || !long.TryParse(f[19], NumberStyles.None, CultureInfo.InvariantCulture, out long ticks))
            {
                return null;
            }

            // Counted back from now: the boot time in /proc/stat is in whole seconds, too coarse to order a shell and its child.
            string uptime = File.ReadAllText($"{_proc}/uptime");
            double up = double.Parse(uptime.AsSpan(0, uptime.IndexOf(' ', StringComparison.Ordinal)), NumberStyles.Float, CultureInfo.InvariantCulture);
            return (ppid, stat[(open + 1)..close], ticks, _clock().AddSeconds(ticks / 100.0 - up));   // 100 ticks a second on every Linux .NET runs on
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>The account name from /etc/passwd, else the number. ponytail: no LDAP or other directory lookups.</summary>
    private string UserName(int uid)
    {
        if (!_users.TryGetValue(uid, out string? name) && _clock() - _usersReadAt > RepeatWindow)
        {
            _usersReadAt = _clock();
            try
            {
                var users = new Dictionary<int, string>();
                foreach (string[] f in File.ReadLines("/etc/passwd").Select(l => l.Split(':')).Where(f => f.Length > 2))
                {
                    if (TryInt(f[2], out int id))
                    {
                        users.TryAdd(id, f[0]);
                    }
                }

                _users = users;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Numbers only.
            }

            name = _users.GetValueOrDefault(uid);
        }

        return name ?? uid.ToString(CultureInfo.InvariantCulture);
    }

    private static bool TryInt(string s, out int value) => int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value);

    private static string CString(string escaped)
    {
        byte[] bytes = KernelProbeHost.Unescape(escaped);
        int end = Array.IndexOf(bytes, (byte)0);
        return Encoding.UTF8.GetString(bytes, 0, end < 0 ? bytes.Length : end);
    }

    /// <summary>Safe inside key="value": a crafted name cannot end the quotes, add a field or start a new line.</summary>
    private static string Clean(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
        {
            sb.Append(c == '"' ? '\'' : char.IsControl(c) ? ' ' : c);
        }

        return sb.ToString();
    }

    public void Dispose() => _probe.StopAsync().GetAwaiter().GetResult();
}
