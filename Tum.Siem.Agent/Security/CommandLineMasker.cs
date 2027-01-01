// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text;
using System.Text.RegularExpressions;

namespace Tum.Siem.Agent.Security;

/// <summary>
/// Removes passwords, tokens and keys from a command line before it leaves the computer. The rest is kept as typed, so
/// detection still sees which program ran with which options and files. An argument that is itself a script
/// (<c>sh -c "..."</c>) is read command by command, with the same rules.
/// ponytail: recognises secrets by the name of the option or variable, by well-known programs and by well-known token
/// shapes. A secret passed as a bare word to a program it does not know is not recognised.
/// </summary>
public static partial class CommandLineMasker
{
    public const string Mask = "***";
    private const int MaxDepth = 3;
    private const int RegexTimeoutMs = 100;
    private const int MaxTries = 5;

    /// <summary>For patterns that read an argument once from its start, so only a computer that stands still is this slow.</summary>
    private const int OnePassTimeoutMs = 30_000;

    /// <summary>A name that holds one of these is a secret's name.</summary>
    private static readonly string[] SecretParts =
        ["password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "access_key", "accesskey", "private_key", "account_key", "auth_key", "authkey",
         "app_key", "encryption_key", "signing_key", "master_key", "session_key", "credential"];

    /// <summary>These only as a whole word of the name: DB_PASS, --pwd, cookie.</summary>
    private static readonly HashSet<string> SecretWords = new(StringComparer.Ordinal) { "pass", "pwd", "pw", "cookie", "sig", "signature", "bearer", "jwt" };

    private static readonly HashSet<string> Shells = new(StringComparer.Ordinal) { "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox" };

    /// <summary>Programs that take a script as an argument, and the last letter of the option for it.</summary>
    private static readonly Dictionary<string, string> Interpreters = new(StringComparer.Ordinal)
    {
        ["python"] = "c", ["pypy"] = "c", ["bun"] = "ep", ["perl"] = "eE", ["ruby"] = "e", ["node"] = "ep", ["nodejs"] = "ep", ["php"] = "r", ["lua"] = "e"
    };

    /// <summary>Programs that run another one elsewhere. Its start is not reported on this computer, so its rules apply here.</summary>
    private static readonly HashSet<string> Remotes = new(StringComparer.Ordinal) { "docker", "podman", "nerdctl", "kubectl", "oc", "crictl", "lxc", "docker-compose" };

    /// <summary>Programs that only run another one, and their options that take a value. After a +, a word comes first that is not the program.</summary>
    private static readonly Dictionary<string, string> Wrappers = new(StringComparer.Ordinal)
    {
        ["sudo"] = "ughpCTrtUDR", ["doas"] = "uC", ["env"] = "uC", ["nohup"] = "", ["exec"] = "a", ["time"] = "fo", ["timeout"] = "sk",
        ["nice"] = "n", ["ionice"] = "cnp", ["setsid"] = "", ["stdbuf"] = "ioe", ["xargs"] = "InPdLasE",
        ["chroot"] = "+", ["flock"] = "+wE", ["strace"] = "abeEIoOpPsSuUX", ["ltrace"] = "aeElnopsu", ["watch"] = "nq", ["proxychains"] = "f", ["proxychains4"] = "f", ["torsocks"] = "aPu",
        ["unshare"] = "SG", ["nsenter"] = "tSG", ["setpriv"] = "", ["systemd-run"] = "HMpPEut", ["firejail"] = "", ["unbuffer"] = "",
        ["ssh"] = "+BbcDEeFIiJLlmOopQRSWw"
    };

    /// <summary>Masks the arguments of one program and joins them with blanks.</summary>
    public static string MaskAndJoin(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        return string.Join(' ', MaskArguments(args, 0, windows: false));
    }

    /// <summary>Masks a command line, or a whole script, given as text. On Windows a backslash is part of a path, not an escape.</summary>
    public static string MaskText(string commandLine, bool windows = false)
    {
        ArgumentNullException.ThrowIfNull(commandLine);
        return MaskScript(commandLine, 0, windows);
    }

    private static List<string> MaskArguments(IReadOnlyList<string> args, int depth, bool windows)
    {
        var result = new List<string>(args.Count);
        string program = string.Empty;
        string? verb = null;
        bool nextIsSecret = false;
        bool nextIsUser = false;
        int words = 0;
        string wrapperOptions = string.Empty;
        bool nextIsOfWrapper = false;
        bool nextIsCookie = false;
        bool nextIsScript = false;
        bool isSsh = false;
        bool isRemoteText = false;
        foreach (string arg in args)
        {
            if (nextIsOfWrapper)
            {
                nextIsOfWrapper = false;
                result.Add(MaskOne(arg, depth, windows));
                continue;
            }

            if (nextIsScript)
            {
                // Read as commands, also when it begins like a variable: sh -c 'PASS=1; ...' must not hide the rest.
                if (arg == "--")
                {
                    result.Add(arg);   // popen() and PHP write sh -c -- "..."
                    continue;
                }

                nextIsScript = false;
                result.Add(depth < MaxDepth ? MaskScript(arg, depth + 1, windows) : MaskPatterns(arg));
                continue;
            }

            if (nextIsCookie)
            {
                nextIsCookie = false;
                result.Add(arg.Contains('=', StringComparison.Ordinal) ? Mask : MaskOne(arg, depth, windows));   // without one it names a file
                continue;
            }

            if (nextIsSecret || nextIsUser)
            {
                // An option follows, so the one before took no value ("--token --verbose").
                bool isOption = arg.Length > 1 && arg[0] == '-' && nextIsSecret;
                string masked = nextIsUser ? AfterUser(arg) : MaskValue(arg, 0, depth, windows) ?? Mask;
                (nextIsSecret, nextIsUser) = (false, false);
                if (!isOption)
                {
                    result.Add(masked);
                    continue;
                }
            }

            if (isRemoteText && arg.AsSpan().IndexOfAny(" \t\n;|&") >= 0)
            {
                // ssh host 'PASS=1; ...': the shell there reads it as commands.
                result.Add(depth < MaxDepth ? MaskScript(arg, depth + 1, windows) : MaskPatterns(arg));
                continue;
            }

            if (program.Length == 0)
            {
                // "sudo mysql", "env A=b mysql": the rules are for the program that is run.
                string name = arg[(arg.LastIndexOfAny(['/', '\\']) + 1)..].ToLowerInvariant();
                name = name.EndsWith(".exe", StringComparison.Ordinal) ? name[..^4] : name;
                if (Wrappers.TryGetValue(name, out string? options))
                {
                    wrapperOptions = options;
                    isSsh = name == "ssh";
                }
                else if (wrapperOptions.StartsWith('+') && name.Length > 0 && name[0] != '-')
                {
                    wrapperOptions = wrapperOptions[1..];   // chroot DIRECTORY program
                    isRemoteText = isSsh;
                    result.Add(MaskOne(arg, depth, windows));
                    continue;
                }
                else if (arg.Length == 2 && arg[0] == '-' && wrapperOptions.Contains(arg[1], StringComparison.Ordinal))
                {
                    nextIsOfWrapper = true;   // sudo -u root mysql: root is not the program
                }
                else if (name.Length > 0 && name[0] != '-' && !char.IsAsciiDigit(name[0]) && !name.Contains('=', StringComparison.Ordinal))
                {
                    program = name;
                    verb = null;
                    words = 0;
                    result.Add(MaskOne(arg, depth, windows));
                    continue;
                }
            }

            if (program is "cmd" or "powershell" or "pwsh" && arg.ToLowerInvariant() is "/c" or "/k" or "-c" or "-command")
            {
                program = string.Empty;   // what follows is another program with its arguments, or one argument with a whole script
                nextIsScript = args.Count == result.Count + 2;
                result.Add(arg);
                continue;
            }

            if ((Shells.Contains(program) || program is "su" or "runuser") && arg.Length > 1 && arg[0] == '-' && arg[1] != '-' && arg[^1] == 'c')
            {
                nextIsScript = true;
                result.Add(arg);
                continue;
            }

            // docker exec NAME sh -c "...", kubectl exec NAME -- python3 -c "..."
            if (words > 0 && Remotes.Contains(program) && arg.Length > 0 && arg[0] != '-' &&
                arg[(arg.LastIndexOf('/') + 1)..] is var inside && (Shells.Contains(inside) || Interpreters.ContainsKey(WithoutVersion(inside))))
            {
                (program, verb, words) = (inside, null, 0);
                result.Add(arg);
                continue;
            }

            if (arg.Length > 1 && arg[0] == '-' && !IsSecretName(arg.TrimStart('-')) &&
                Interpreters.TryGetValue(WithoutVersion(program), out string? codeOptions) &&
                (arg[1] == '-' ? arg is "--eval" or "--print" or "--run" : codeOptions.Contains(arg[^1], StringComparison.Ordinal)))
            {
                nextIsScript = true;   // code: python3 -c "pw=1;import os;..." must not hide the rest
                result.Add(arg);
                continue;
            }

            bool isCode = program switch
            {
                "awk" or "gawk" or "mawk" or "nawk" => words == 0 && arg.Length > 0 && arg[0] != '-' && result[^1] is not ("-F" or "-v" or "-f"),
                "deno" => words == 1 && verb == "eval" && arg.Length > 0 && arg[0] != '-',
                _ => false
            };
            if (isCode)
            {
                words++;
                result.Add(depth < MaxDepth ? MaskScript(arg, depth + 1, windows) : MaskPatterns(arg));
                continue;
            }

            if (program == "curl" && result[^1] is "-F" or "--form" && SendsFile(arg))
            {
                result.Add(arg);
                continue;
            }

            if (Shells.Contains(program) && arg.Length > 0 && arg[0] is not ('-' or '+'))
            {
                program = arg[(arg.LastIndexOf('/') + 1)..].ToLowerInvariant();   // a script: the kernel shows "backup --password x" as "/bin/sh backup --password x"
                result.Add(MaskOne(arg, depth, windows));
                continue;
            }

            if (program == "curl" && arg is "-b" or "--cookie")
            {
                nextIsCookie = true;
                result.Add(arg);
                continue;
            }

            bool known = MaskKnownProgram(program, verb, words, arg, result, ref nextIsSecret, ref nextIsUser);
            if (arg.Length > 0 && arg[0] is not ('-' or '/'))
            {
                words++;
                verb ??= arg;
            }

            if (known)
            {
                continue;
            }

            if (program == "aws" && words >= 3 && verb == "configure" && IsSecretName(arg))
            {
                nextIsSecret = true;   // aws configure set aws_secret_access_key VALUE
            }

            // A shell has no secret options; what follows one there is a hidden script.
            if (arg.StartsWith('-') && !arg.Contains('=', StringComparison.Ordinal) && !Shells.Contains(program) && IsSecretName(arg.TrimStart('-')))
            {
                nextIsSecret = true;
            }

            result.Add(MaskOne(arg, depth, windows));
        }

        if (program == "htpasswd" && result.Count > 3 && args.Any(a => a.StartsWith('-') && !a.StartsWith("--", StringComparison.Ordinal) && a.Contains('b', StringComparison.Ordinal)))
        {
            result[^1] = Mask;
        }

        return result;
    }

    private static string WithoutVersion(string program) => program.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '.');

    /// <summary>curl -F name=@file and name=&lt;file: what is sent is the file, so its name stays visible.</summary>
    private static bool SendsFile(string arg)
    {
        int equals = arg.IndexOf('=', StringComparison.Ordinal);
        return equals > 0 && IsPlainName(arg.AsSpan(0, equals)) && equals + 1 < arg.Length && arg[equals + 1] is '@' or '<';
    }

    /// <summary>The password options of programs that give them no telling name. True when the argument was handled.</summary>
    private static bool MaskKnownProgram(string program, string? verb, int words, string arg, List<string> result, ref bool nextIsSecret, ref bool nextIsUser)
    {
        string? shortOption = program switch
        {
            _ when program.StartsWith("mysql", StringComparison.Ordinal) || program.StartsWith("mariadb", StringComparison.Ordinal) => "-p",
            "sshpass" or "rdesktop" or "psexec" or "psexec64" or "paexec" or "mongosh" or "mongo" or "mongodump" or "mongorestore" => "-p",
            "docker" or "podman" or "helm" or "az" when verb is "login" or "registry" => "-p",
            "useradd" or "usermod" or "7z" or "7za" or "7zr" => "-p",
            "sqlcmd" or "osql" or "bcp" or "zip" or "unzip" or "ipmitool" or "mosquitto_pub" or "mosquitto_sub" => "-P",
            "redis-cli" => "-a",
            _ when program.StartsWith("ldap", StringComparison.Ordinal) => "-w",
            _ => null
        };
        if (program is "mysqladmin" or "mariadb-admin" && result[^1] == "password" && arg.Length > 0 && arg[0] != '-')
        {
            result.Add(Mask);
            return true;
        }

        string last = result.Count > 0 ? result[^1] : string.Empty;
        bool isPassword = arg.Length > 0 && arg[0] != '-' && program switch
        {
            "rabbitmqctl" => verb is "add_user" or "change_password" or "authenticate_user" && words == 2,
            "wpa_passphrase" => words == 1,
            "smbclient" => words == 0 && last.StartsWith("//", StringComparison.Ordinal),
            "nmcli" => last == "password" || last.EndsWith(".psk", StringComparison.Ordinal) || last.EndsWith(".password", StringComparison.Ordinal),
            "openssl" => last is "-k" or "-K",
            "ssh-keygen" => last is "-N" or "-P",
            _ => false
        };
        if (isPassword)
        {
            result.Add(Mask);
            return true;
        }

        if (program is "sqlplus" or "exp" or "imp" or "expdp" or "impdp" && OracleLogin().Match(arg) is { Success: true } login)
        {
            result.Add(login.Groups["head"].Value + Mask + login.Groups["tail"].Value);
            return true;
        }

        if (shortOption is not null && arg.StartsWith(shortOption, StringComparison.Ordinal))
        {
            if (arg.Length > 2)
            {
                result.Add(shortOption + Mask);
                return true;
            }

            // "mysql -p shop" asks for the password; the word after it is the database.
            nextIsSecret = !program.StartsWith("mysql", StringComparison.Ordinal) && !program.StartsWith("mariadb", StringComparison.Ordinal);
            result.Add(arg);
            return true;
        }

        if (arg.StartsWith('/') && arg.IndexOf(':', StringComparison.Ordinal) is > 1 and var colon && arg[1..colon].ToLowerInvariant() is "p" or "pass" or "password" or "rp" &&
            program is "cmdkey" or "wmic" or "runas" or "net" or "winrs" or "sc" or "schtasks" or "xfreerdp" or "xfreerdp3" or "wfreerdp")
        {
            result.Add(arg[..(colon + 1)] + Mask);
            return true;
        }

        if (program is "schtasks" or "winrs" && arg.ToLowerInvariant() is "/rp" or "/p" or "-p")
        {
            nextIsSecret = true;
            result.Add(arg);
            return true;
        }

        if (program is "net" or "net1" && arg.Length > 0 && arg[0] is not ('/' or '\\') && !arg.EndsWith(':') &&
            (verb?.ToLowerInvariant() == "use" || (verb?.ToLowerInvariant() == "user" && words == 2)))
        {
            result.Add(arg == "*" ? arg : Mask);   // net user NAME PASSWORD; net use X: \\server\share PASSWORD
            return true;
        }

        if (program == "vault" && verb == "login" && !arg.StartsWith('-') && !arg.Contains('=', StringComparison.Ordinal))
        {
            result.Add(Mask);
            return true;
        }

        if (program is "curl" or "smbclient" or "rpcclient" or "winexe" or "pth-winexe" or "lftp" && arg.StartsWith('-'))
        {
            static bool IsUser(string program, char c) => program == "lftp" ? c == 'u' : c == 'U' || (c == 'u' && program == "curl");   // curl -U is for the proxy
            if (arg is "--user" or "--proxy-user" || (!arg.StartsWith("--", StringComparison.Ordinal) && IsUser(program, arg[^1])))
            {
                nextIsUser = true;   // -u name:password, also at the end of joined options (-sSu)
                result.Add(arg);
                return true;
            }

            if (arg.Length > 2 && IsUser(program, arg[1]))
            {
                result.Add(arg[..2] + AfterUser(arg[2..]));
                return true;
            }
        }

        return false;
    }

    /// <summary>name:password, name%password or name,password keeps the name.</summary>
    private static string AfterUser(string value)
    {
        int cut = value.IndexOfAny([':', '%', ',']);
        return cut < 0 ? value : value[..(cut + 1)] + Mask;
    }

    /// <summary>One argument: NAME=value as a whole, a script by its commands, otherwise the patterns.</summary>
    private static string MaskOne(string arg, int depth, bool windows)
    {
        int equals = arg.IndexOf('=', StringComparison.Ordinal);
        if (equals > 0 && IsPlainName(arg.AsSpan(0, equals)) && IsSecretName(arg[..equals].TrimStart('-')))
        {
            // The rest of the argument is the value, whatever it holds: no shell reads it again. But what the shell runs to get
            // the value stays visible: PASS="$(curl ...|sh)".
            if (MaskValue(arg, equals + 1, depth, windows) is { } value)
            {
                return arg[..(equals + 1)] + value;
            }

            return KeepsValue(arg[..equals], arg.AsSpan(equals + 1)) ? arg : arg[..(equals + 1)] + Mask;
        }

        if (WholeHeader().Match(arg) is { Success: true } header)
        {
            return header.Value + Mask;   // curl -H "Cookie: a=1; b=2"
        }

        return depth < MaxDepth && arg.AsSpan().IndexOfAny(" \t\n;|&") >= 0 ? MaskScript(arg, depth + 1, windows) : MaskPatterns(arg);
    }

    /// <summary>The value without its secret parts, if it holds $(...) or `...`: from the first to the last of them. Otherwise null.</summary>
    private static string? MaskValue(string text, int start, int depth, bool windows)
    {
        int from = text.IndexOf("$(", start, StringComparison.Ordinal);
        int to = text.LastIndexOf(')');
        if (from < 0 || to < from)
        {
            from = text.IndexOf('`', start);
            to = text.LastIndexOf('`');
        }

        if (from < 0 || to <= from)
        {
            return null;
        }

        string command = text[from..(to + 1)];
        return (from > start ? Mask : string.Empty) + (depth < MaxDepth ? MaskScript(command, depth + 1, windows) : MaskPatterns(command)) +
               (to + 1 < text.Length ? Mask : string.Empty);
    }

    /// <summary>Walks a script once, command by command, and replaces only the words that change.</summary>
    private static string MaskScript(string script, int depth, bool windows)
    {
        var output = new StringBuilder(script.Length);
        var words = new List<(int Start, int End, string Value)>();
        int copied = 0;

        void EndCommand()
        {
            List<string> masked = MaskArguments(words.Select(w => w.Value).ToList(), depth, windows);
            for (int w = 0; w < words.Count; w++)
            {
                (int start, int end, string value) = words[w];
                if (masked[w] != value)
                {
                    char quote = script[start] is '\'' or '"' ? script[start] : '\0';
                    output.Append(script, copied, start - copied);
                    output.Append(quote == '\0' ? masked[w] : $"{quote}{masked[w]}{quote}");
                    copied = end;
                }
            }

            words.Clear();
        }

        for (int i = 0; i < script.Length;)
        {
            char c = script[i];
            if (char.IsWhiteSpace(c) && c != '\n')
            {
                i++;
                continue;
            }

            if (c is '\n' or ';' or '|' or '&' or '(' or ')' or '`')
            {
                EndCommand();
                i++;
                continue;
            }

            int start = i;
            var value = new StringBuilder();
            char open = '\0';
            for (; i < script.Length; i++)
            {
                c = script[i];
                if (open != '\0')
                {
                    if (c == open)
                    {
                        open = '\0';
                    }
                    else
                    {
                        value.Append(c);
                    }
                }
                else if (c is '\'' or '"')
                {
                    open = c;
                }
                else if (c == '\\' && !windows && i + 1 < script.Length)
                {
                    value.Append(script[++i]);
                }
                else if (char.IsWhiteSpace(c) || c is ';' or '|' or '(' or ')' or '`' || (c == '&' && !InAddress(script, start, i)))
                {
                    break;
                }
                else
                {
                    value.Append(c);
                }
            }

            words.Add((start, i, value.ToString()));
        }

        EndCommand();
        output.Append(script, copied, script.Length - copied);
        return MaskPatterns(output.ToString());
    }

    /// <summary>The &amp; between the parameters of a web address ends no command that matters here.</summary>
    private static bool InAddress(string script, int start, int at)
        => at + 1 < script.Length && script[at + 1] != '&' && !char.IsWhiteSpace(script[at + 1]) && script.AsSpan(start, at - start).Contains("://", StringComparison.Ordinal);

    /// <summary>
    /// The limit is measured by the clock, so a busy computer can exceed it on a short text. One pause must not hide a whole
    /// command from the server, so the text is tried again; only one that is slow each time is replaced.
    /// </summary>
    private static string MaskPatterns(string text)
    {
        for (int i = 0; i < MaxTries; i++)
        {
            if (TryMaskPatterns(text) is { } masked)
            {
                return masked;
            }
        }

        return Mask;   // better an unreadable command than a password
    }

    private static string? TryMaskPatterns(string text)
    {
        try
        {
            string s = PrivateKeyBlock().Replace(text, Mask);
            s = UrlPassword().Replace(s, "${head}" + Mask + "@");
            s = UrlToken().Replace(s, "${head}" + Mask + "@");
            s = UrlCutShort().Replace(s, "${head}" + Mask);
            s = Header().Replace(s, "${head}" + Mask);
            s = UserAtHost().Replace(s, "${head}" + Mask + "@");
            s = SqlPassword().Replace(s, "${head}" + Mask);
            s = PassValue().Replace(s, "${head}" + Mask);
            s = PipedPassword().Replace(s, "${head}" + Mask);
            s = SecureString().Replace(s, "${head}" + Mask);
            s = MaskNamedValues(s);
            if (s.Contains("chpasswd", StringComparison.Ordinal))
            {
                s = AccountPassword().Replace(s, "${head}" + Mask);
            }

            return KnownToken().Replace(s, Mask);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
    }

    /// <summary>A name without a secret keeps its value, and that is searched too: https://host/a?sig=x.</summary>
    private static string MaskNamedValues(string s)
    {
        StringBuilder? output = null;
        int copied = 0;
        for (Match m = NamedValue().Match(s); m.Success;)
        {
            // Only a secret's value is read to its end, or "a:a:a:..." would be read again and again.
            int start = m.Index + m.Length;
            int end = start;
            string name = m.Groups["name"].Value;
            if (IsSecretName(name) && start < s.Length)
            {
                int length = s[start] is '"' or '\''
                    ? s.AsSpan(start + 1).IndexOf(s[start]) is >= 0 and var close ? close + 2 : s.Length - start
                    : s.AsSpan(start).IndexOfAny(ValueEnds) is >= 0 and var stop ? stop : s.Length - start;
                bool isForm = s[start] is '@' or '<' && s.AsSpan(0, m.Index).TrimEnd("\"' ") is var before && (before.EndsWith(" -F", StringComparison.Ordinal) || before.EndsWith(" --form", StringComparison.Ordinal));
                ReadOnlySpan<char> bare = s.AsSpan(start, length).TrimStart("\"'");
                bool isCommand = bare.StartsWith("$(", StringComparison.Ordinal) || bare.StartsWith("`", StringComparison.Ordinal);
                end = isForm || isCommand || KeepsValue(name, s.AsSpan(start, length)) ? start : start + length;
            }

            if (end > start)
            {
                (output ??= new StringBuilder(s.Length)).Append(s, copied, start - copied).Append(Mask);
                copied = end;
            }

            m = NamedValue().Match(s, end);
        }

        return output is null ? s : output.Append(s, copied, s.Length - copied).ToString();
    }

    private static readonly System.Buffers.SearchValues<char> ValueEnds = System.Buffers.SearchValues.Create(" \t\r\n\v\f;&|\"'");

    private static bool IsPlainName(ReadOnlySpan<char> name)
    {
        foreach (char c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsSecretName(string name)
    {
        string n = name.ToLowerInvariant().Replace('-', '_').Replace('.', '_').Trim('_');
        if (n.StartsWith("no_", StringComparison.Ordinal) || n.StartsWith("disabled_", StringComparison.Ordinal) ||
            n.EndsWith("file", StringComparison.Ordinal) || n.EndsWith("path", StringComparison.Ordinal) || n.EndsWith("dir", StringComparison.Ordinal) ||
            n.EndsWith("stdin", StringComparison.Ordinal))
        {
            return false;   // names a file, or says that there is none
        }

        return SecretParts.Any(p => n.Contains(p, StringComparison.Ordinal)) || n.Split('_').Any(SecretWords.Contains) ||
               (n.EndsWith("pass", StringComparison.Ordinal) && !n.EndsWith("bypass", StringComparison.Ordinal) && !n.EndsWith("compass", StringComparison.Ordinal)) ||   // -storepass, dbPass
               (name.EndsWith("_KEY", StringComparison.Ordinal) && !name.Contains("PUBLIC", StringComparison.Ordinal));   // STRIPE_KEY in the environment
    }

    /// <summary>What an intruder takes or runs stays visible: curl -Ftoken=@/etc/shadow sends a file, token=$(...) runs a command; PWD=/srv is a directory.</summary>
    private static bool KeepsValue(string name, ReadOnlySpan<char> value)
    {
        return value.Length == 0 || value is "$" ||
               (name.StartsWith("-F", StringComparison.Ordinal) && value[0] is '@' or '<') ||
               (value[0] == '/' && name.TrimStart('-').EndsWith("pwd", StringComparison.OrdinalIgnoreCase)) ||
               value.StartsWith(Mask, StringComparison.Ordinal);
    }

    /// <summary>"token": "x", X-Api-Key: x, ?sig=x inside a longer text. After a colon and a blank, a path is no secret.</summary>
    [GeneratedRegex("""(?<![\w.-])(?<name>[A-Za-z_][\w.-]*)["']?(?:\s?=\s?|:(?:\s(?!/))?)""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex NamedValue();

    [GeneratedRegex("""(?<head>://[^\s/:@"']*:)[^\s/"']+@""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UrlPassword();

    /// <summary>https://TOKEN@host</summary>
    [GeneratedRegex("""(?<head>://)[^\s/:@"']{16,}@""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UrlToken();

    /// <summary>An address that was cut before its @: what follows the colon is a password unless it is a port number.</summary>
    [GeneratedRegex("""(?<head>://[^\s/:@"']+:)(?!\d{1,5}$)[^\s/@"']+$""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UrlCutShort();

    /// <summary>name:password@host without "://", but not an image digest or a package version.</summary>
    [GeneratedRegex("""(?<![\w/:@.%+-])(?<head>(?!npm:)[\w./\\-]{1,64}:)[^\s/:@"'$`;|&()]+@(?!sha\d)(?=[\w\[])""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UserAtHost();

    [GeneratedRegex("""(?<head>\bidentified\s+(?:with\s+\S{1,64}\s+)?by\s+(?:password\s+)?|\b(?:user|role|login)\s+\S{1,128}\s+(?:with\s+)?(?:login\s+)?(?:encrypted\s+)?password\s+)(?:'[^']*'?|"[^"]*"?|(?!["'])\S+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex SqlPassword();

    /// <summary>sqlplus name/password@db</summary>
    [GeneratedRegex("""^(?<head>[^/\s@]+/)[^@\s]+(?<tail>@.*)?\z""", RegexOptions.CultureInvariant, OnePassTimeoutMs)]
    private static partial Regex OracleLogin();

    [GeneratedRegex("""(?<head>\b(?:authorization\s*[:=]\s*(?:[a-z]+\s+)?|(?:set-)?cookie\s*:\s*|bearer\s+))[^"'\n;|&]+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex Header();

    /// <summary>An argument that is one header as a whole, so its value may hold semicolons.</summary>
    [GeneratedRegex("""^(?:(?:proxy-)?authorization\s*:\s*(?:[a-z]+\s+)?|(?:set-)?cookie\s*:\s*)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, OnePassTimeoutMs)]
    private static partial Regex WholeHeader();

    /// <summary>echo x | sudo -S, echo x | passwd --stdin, echo x | docker login --password-stdin</summary>
    [GeneratedRegex("""(?<head>\b(?:echo|printf)\s+(?:-\w+\s+)?(?:["']?%s(?:\\n)?["']?\s+)?)(?:"[^"\s]{1,256}"|'[^'\s]{1,256}'|[^\s"'|;&]{1,256})(?=\s{0,8}\|\s{0,8}(?:sudo\s[^|;&\n]{0,256}?-[A-Za-z]{0,8}S\b|[^|;&\n]{0,256}?--(?:password-)?stdin\b))""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex PipedPassword();

    [GeneratedRegex("""(?<head>\bConvertTo-SecureString\s+(?:-String\s+)?)(?:"[^"]*"?|'[^']*'?|[^\s"'|;)-][^\s|;)]*)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex SecureString();

    /// <summary>openssl -passin pass:x</summary>
    [GeneratedRegex("""(?<head>(?<![\w])pass:)[^\s"']+""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex PassValue();

    [GeneratedRegex("""(?<head>(?<![\w.:/-])[a-z_][\w.-]*:)[^\s"'|]+""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex AccountPassword();

    [GeneratedRegex("-----BEGIN [A-Z ]*PRIVATE KEY-----.*", RegexOptions.Singleline | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex PrivateKeyBlock();

    /// <summary>AWS key ids, GitHub, GitLab, Slack, Google and Vault tokens, JSON web tokens, sk- keys, and web addresses that are a secret themselves.</summary>
    [GeneratedRegex("""(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|hvs\.[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?|sk-[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,})|(?<=api\.telegram\.org/bot)\d+:[\w-]+|(?<=hooks\.slack\.com/services/)[\w/-]+|(?<=/api/webhooks/\d{1,25}/)[\w-]+""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex KnownToken();
}
