// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Tells which process opened a credential file, through Linux fanotify (needs root, nothing to install). Only the listed
/// files are marked, so opens of every other file cost nothing. The open itself is never held back or refused.
/// ponytail: credential files of the system and of home directories. An application's own .env or config file is left out,
/// because the application opens it on every request.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed partial class SecretFileWatcher
{
    public const int MaxFiles = 1000;
    private const int MaxFilesPerHome = 50;   // a user cannot use up the whole list
    private static readonly TimeSpan RescanInterval = TimeSpan.FromMinutes(1);

    private static readonly string[] SystemFiles = ["/etc/shadow", "/etc/gshadow"];

    private static readonly string[] HomeFiles =
    [
        ".aws/credentials", ".aws/config", ".kube/config", ".docker/config.json", ".git-credentials", ".netrc", ".pgpass",
        ".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json",
        ".azure/msal_token_cache.json", ".azure/accessTokens.json"
    ];

    private readonly Action<int, string, bool> _onOpen;
    private readonly string _root;
    private readonly IReadOnlyList<string> _decoys;
    private readonly Dictionary<FileId, string> _decoyIds = [];

    /// <param name="onOpen">Called with the process id, the path of the file it opened, and whether that is a decoy.</param>
    /// <param name="decoys">Files with made-up passwords; written when they do not exist.</param>
    public SecretFileWatcher(Action<int, string, bool> onOpen, IReadOnlyList<string>? decoys = null, string root = "/")
    {
        _onOpen = onOpen ?? throw new ArgumentNullException(nameof(onOpen));
        _decoys = decoys ?? [];
        _root = root;
    }

    /// <summary>Why a decoy file is not watched, or null.</summary>
    public string? DecoyProblem { get; private set; }

    /// <summary>
    /// Writes a decoy that is not there yet; anything that exists is never changed. Everyone may read it: a web program that
    /// was broken into must be able to open it, and it holds nothing real.
    /// </summary>
    public static void WriteDecoy(string path)
    {
        if (File.Exists(path))
        {
            return;
        }

        string madeUp = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(15)).Replace('/', 'x').Replace('+', 'k');
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write);   // does not follow a link that someone put there
        // Set afterwards, as a strict umask would take the others' right to read it away.
        File.SetUnixFileMode(stream.SafeFileHandle, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        using var file = new StreamWriter(stream);
        file.Write($"DB_HOST=db-backup.internal\nDB_USER=backup_admin\nDB_PASSWORD={madeUp}\n");
    }

    /// <summary>A file whatever its name: the numbers of its disk and of the file, and when it was made, as a number can be used again.</summary>
    public readonly record struct FileId(ulong Device, ulong Number, long BornSeconds, uint BornNanoseconds);

    /// <summary>
    /// Opens the decoy, writing it first if needed, without a right to read it, so that nothing can block. An intruder may own
    /// the folder: a link, a pipe or a second name of another file there is refused, or the C library would become a decoy.
    /// </summary>
    /// <returns>The open file, which the caller closes, and its identity.</returns>
    public static (int Fd, FileId Id) OpenDecoy(string path, Func<FileId, bool>? known = null)
    {
        string? folder = Path.GetDirectoryName(path);
        if (!Path.IsPathFullyQualified(path) || folder is null || Path.GetFullPath(path) != path)
        {
            throw new IOException("not a full path");
        }

        int noFollow = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x8000 : 0x20000;
        int dir = Check(open(folder, O_PATH | (int)O_CLOEXEC));
        try
        {
            if (new FileInfo($"/proc/self/fd/{dir}").LinkTarget != folder)
            {
                throw new IOException("its folder is reached through a link; name the real path");
            }

            string inside = $"/proc/self/fd/{dir}/{Path.GetFileName(path)}";   // the folder that was checked, even if it is swapped now
            WriteDecoy(inside);
            int file = Check(open(inside, O_PATH | noFollow | (int)O_CLOEXEC));
            try
            {
                FileId id = Identify(file, out ushort mode, out uint names);
                if ((mode & 0xF000) != 0x8000)
                {
                    throw new IOException("it is not an ordinary file");
                }

                if (names != 1 && known?.Invoke(id) != true)
                {
                    throw new IOException("the file has a second name elsewhere");
                }

                return (file, id);
            }
            catch
            {
                _ = close(file);
                throw;
            }
        }
        finally
        {
            _ = close(dir);
        }
    }

    public static void CloseDecoy(int fd) => _ = close(fd);

    private static int Check(int result) => result >= 0 ? result : throw new IOException(Marshal.GetLastPInvokeErrorMessage());

    /// <summary>struct statx, the same on every processor: u32 nlink at 16, u16 mode at 28, u64 ino at 32, btime at 80, u32 dev at 136 and 140.</summary>
    private static FileId Identify(int fd, out ushort mode, out uint names)
    {
        byte[] s = new byte[256];
        _ = Check(statx(fd, string.Empty, AT_EMPTY_PATH, STATX_BASIC_STATS | STATX_BTIME, s));
        mode = BinaryPrimitives.ReadUInt16LittleEndian(s.AsSpan(28));
        names = BinaryPrimitives.ReadUInt32LittleEndian(s.AsSpan(16));
        return new FileId(BinaryPrimitives.ReadUInt64LittleEndian(s.AsSpan(136)), BinaryPrimitives.ReadUInt64LittleEndian(s.AsSpan(32)),
            BinaryPrimitives.ReadInt64LittleEndian(s.AsSpan(80)), BinaryPrimitives.ReadUInt32LittleEndian(s.AsSpan(88)));
    }

    private void MarkDecoys(int fd)
    {
        string? problem = null;
        foreach (string decoy in _decoys)
        {
            try
            {
                (int file, FileId id) = OpenDecoy(decoy, _decoyIds.ContainsKey);
                try
                {
                    // The open file, not the name, which may lead elsewhere by now.
                    _ = Check(fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, $"/proc/self/fd/{file}"));
                }
                finally
                {
                    _ = close(file);
                }

                if (_decoyIds.Count >= MaxFiles)
                {
                    _decoyIds.Clear();   // someone replaces them all the time; the next round finds the current ones again
                }

                _decoyIds[id] = decoy;   // an earlier file stays known: it may only have been renamed
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or EntryPointNotFoundException)
            {
                problem = $"decoy file {decoy} is not watched: {ex.Message}";
            }
        }

        if (problem is not null && problem != DecoyProblem)
        {
            Console.Error.WriteLine($"[TUM-AGENT] Kernel sensor: {problem}");
        }

        DecoyProblem = problem;
    }

    /// <summary>Opens that the kernel dropped because too many were waiting (it does not say how many; each report counts as one).</summary>
    public long Lost { get; private set; }

    /// <summary>The credential files that exist now.</summary>
    public static List<string> FindFiles(string root)
    {
        var found = new List<string>();
        void Add(string path, string home, int limit)
        {
            if (found.Count >= limit || !File.Exists(path))
            {
                return;
            }

            // A link may lead to another place in the same home (dotfile managers do that), but not to, say, the C library:
            // then every program start would be reported as a credential read.
            try
            {
                if (File.ResolveLinkTarget(path, returnFinalTarget: true) is { } target)
                {
                    if (!target.FullName.StartsWith(home + Path.DirectorySeparatorChar, StringComparison.Ordinal) || !target.Exists)
                    {
                        return;
                    }

                    path = target.FullName;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return;
            }

            found.Add(path);
        }

        foreach (string file in SystemFiles)
        {
            Add(Path.Combine(root, file.TrimStart('/')), Path.Combine(root, "etc"), MaxFiles);
        }

        foreach (string home in Homes(root))
        {
            int limit = Math.Min(MaxFiles, found.Count + MaxFilesPerHome);
            foreach (string file in HomeFiles)
            {
                Add(Path.Combine(home, file), home, limit);
            }

            try
            {
                foreach (string key in Directory.EnumerateFiles(Path.Combine(home, ".ssh"), "id_*"))
                {
                    if (!key.EndsWith(".pub", StringComparison.Ordinal))
                    {
                        Add(key, home, limit);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // No .ssh directory.
            }
        }

        return found;
    }

    /// <summary>The homes of all accounts, those of services too (/var/lib/jenkins), and every directory in /home.</summary>
    private static List<string> Homes(string root)
    {
        var homes = new List<string> { Path.Combine(root, "root") };
        try
        {
            homes.AddRange(File.ReadLines(Path.Combine(root, "etc/passwd")).Select(l => l.Split(':')).Where(p => p.Length > 5)
                .Select(p => p[5].Trim('/')).Where(h => h.Length > 0).Select(h => Path.Combine(root, h)).Where(Directory.Exists));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // No account list.
        }

        try
        {
            homes.AddRange(Directory.EnumerateDirectories(Path.Combine(root, "home")));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // No /home on this computer.
        }

        return homes.Distinct(StringComparer.Ordinal).ToList();
    }

    /// <summary>Watches until cancelled. Returns the reason when it cannot (not root, kernel without fanotify), else null.</summary>
    public string? Run(CancellationToken cancellationToken)
    {
        int fd = fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK, O_CLOEXEC | O_LARGEFILE | O_NONBLOCK);   // non-blocking: a named pipe must not hold us
        if (fd < 0)
        {
            return $"credential files are not watched: fanotify_init failed ({Marshal.GetLastPInvokeErrorMessage()}); it needs root";
        }

        try
        {
            byte[] buffer = new byte[16 * 1024];
            long nextScan = 0;
            while (!cancellationToken.IsCancellationRequested)
            {
                if (Environment.TickCount64 >= nextScan)
                {
                    // Editors and password tools replace the file, and a mark belongs to the old one: mark again.
                    foreach (string path in FindFiles(_root))
                    {
                        _ = fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW, FAN_OPEN, AT_FDCWD, path);   // fails only if it is gone again
                    }

                    MarkDecoys(fd);
                    nextScan = Environment.TickCount64 + (long)RescanInterval.TotalMilliseconds;
                }

                var waitFor = new PollFd { Fd = fd, Events = POLLIN };
                if (poll(ref waitFor, 1, 500) <= 0)
                {
                    continue;
                }

                nint read = this_read(fd, buffer, (nuint)buffer.Length);
                if (read > 0)
                {
                    Handle(buffer.AsSpan(0, (int)read));
                }
            }

            return null;
        }
        finally
        {
            _ = close(fd);
        }
    }

    /// <summary>struct fanotify_event_metadata: u32 length, u8 version, u8 reserved, u16 header length, u64 mask, s32 fd, s32 pid.</summary>
    private void Handle(ReadOnlySpan<byte> events)
    {
        while (events.Length >= 24)
        {
            int length = BinaryPrimitives.ReadInt32LittleEndian(events);
            int file = BinaryPrimitives.ReadInt32LittleEndian(events[16..]);
            int pid = BinaryPrimitives.ReadInt32LittleEndian(events[20..]);
            if ((BinaryPrimitives.ReadUInt64LittleEndian(events[8..]) & FAN_Q_OVERFLOW) != 0)
            {
                Lost++;
            }

            if (file >= 0)
            {
                string? path = null;
                bool decoy = false;
                try
                {
                    // By identity: an intruder can rename the file before reading it.
                    decoy = _decoyIds.Count > 0 && _decoyIds.TryGetValue(Identify(file, out _, out _), out path);
                    path ??= new FileInfo($"/proc/self/fd/{file}").LinkTarget;
                }
                catch (IOException)
                {
                    // The name is gone; the open was of a watched file, but not which one.
                }
                finally
                {
                    _ = close(file);   // every event carries an open file; keeping it would run out of them
                }

                if (path is not null && pid > 0)
                {
                    _onOpen(pid, path, decoy);
                }
            }

            if (length < 24 || length > events.Length)
            {
                return;
            }

            events = events[length..];
        }
    }

    private const uint FAN_CLOEXEC = 0x1;
    private const uint FAN_NONBLOCK = 0x2;
    private const uint FAN_MARK_ADD = 0x1;
    private const uint FAN_MARK_DONT_FOLLOW = 0x4;
    private const ulong FAN_OPEN = 0x20;
    private const ulong FAN_Q_OVERFLOW = 0x4000;
    private const uint O_NONBLOCK = 0x800;
    private const uint O_CLOEXEC = 0x80000;
    private const uint O_LARGEFILE = 0;   // 64-bit processes open large files anyway
    private const int AT_FDCWD = -100;
    private const short POLLIN = 1;
    private const int O_PATH = 0x200000;
    private const int AT_EMPTY_PATH = 0x1000;
    private const uint STATX_BASIC_STATS = 0x7ff;
    private const uint STATX_BTIME = 0x800;

    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd
    {
        public int Fd;
        public short Events;
        public short Revents;
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial int fanotify_init(uint flags, uint eventFlags);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int fanotify_mark(int fanotifyFd, uint flags, ulong mask, int dirFd, string path);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int poll(ref PollFd fds, nuint count, int timeoutMs);

    [LibraryImport("libc", EntryPoint = "read", SetLastError = true)]
    private static partial nint this_read(int fd, byte[] buffer, nuint count);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int open(string path, int flags);

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int statx(int dirFd, string path, int flags, uint mask, byte[] result);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int close(int fd);
}
