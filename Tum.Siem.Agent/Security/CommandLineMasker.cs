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

    /// <summary>A name that holds one of these is a secret's name.</summary>
    private static readonly string[] SecretParts =
        ["password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "access_key", "accesskey", "private_key", "account_key", "credential"];

    /// <summary>These only as a whole word of the name: DB_PASS, --pwd, cookie.</summary>
    private static readonly HashSet<string> SecretWords = new(StringComparer.Ordinal) { "pass", "pwd", "cookie", "sig", "signature" };

    private static readonly HashSet<string> Shells = new(StringComparer.Ordinal) { "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox" };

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
        foreach (string arg in args)
        {
            if (nextIsSecret || nextIsUser)
            {
                // An option follows, so the one before took no value ("--token --verbose").
                bool isOption = arg.Length > 1 && arg[0] == '-' && nextIsSecret;
                string masked = nextIsUser ? AfterUser(arg) : Mask;
                (nextIsSecret, nextIsUser) = (false, false);
                if (!isOption)
                {
                    result.Add(masked);
                    continue;
                }
            }

            if (program.Length == 0)
            {
                // "sudo mysql", "env A=b mysql": the rules are for the program that is run.
                string name = arg[(arg.LastIndexOfAny(['/', '\\']) + 1)..].ToLowerInvariant();
                name = name.EndsWith(".exe", StringComparison.Ordinal) ? name[..^4] : name;
                if (name is not ("sudo" or "env" or "nohup" or "exec" or "time" or "timeout") && name.Length > 0 && name[0] != '-' && !char.IsAsciiDigit(name[0]) && !name.Contains('=', StringComparison.Ordinal))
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
                program = string.Empty;   // what follows is another program with its arguments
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

    /// <summary>The password options of programs that give them no telling name. True when the argument was handled.</summary>
    private static bool MaskKnownProgram(string program, string? verb, int words, string arg, List<string> result, ref bool nextIsSecret, ref bool nextIsUser)
    {
        string? shortOption = program switch
        {
            _ when program.StartsWith("mysql", StringComparison.Ordinal) || program.StartsWith("mariadb", StringComparison.Ordinal) => "-p",
            "sshpass" or "psexec" or "psexec64" or "paexec" or "mongosh" or "mongo" or "mongodump" or "mongorestore" => "-p",
            "docker" or "podman" or "helm" when verb is "login" or "registry" => "-p",
            "redis-cli" => "-a",
            _ when program.StartsWith("ldap", StringComparison.Ordinal) => "-w",
            _ => null
        };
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
            program is "cmdkey" or "wmic" or "runas" or "net" or "winrs" or "sc" or "schtasks")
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

        if (program is "curl" or "smbclient" or "rpcclient" && arg.StartsWith('-'))
        {
            char letter = program == "curl" ? 'u' : 'U';
            if (arg is "--user" or "--proxy-user" || (!arg.StartsWith("--", StringComparison.Ordinal) && arg[^1] == letter))
            {
                nextIsUser = true;   // -u name:password, also at the end of joined options (-sSu)
                result.Add(arg);
                return true;
            }

            if (arg.Length > 2 && arg[1] == letter)
            {
                result.Add(arg[..2] + AfterUser(arg[2..]));
                return true;
            }
        }

        return false;
    }

    /// <summary>name:password or name%password keeps the name.</summary>
    private static string AfterUser(string value)
    {
        int cut = value.IndexOfAny([':', '%']);
        return cut < 0 ? value : value[..(cut + 1)] + Mask;
    }

    /// <summary>One argument: NAME=value as a whole, a script by its commands, otherwise the patterns.</summary>
    private static string MaskOne(string arg, int depth, bool windows)
    {
        int equals = arg.IndexOf('=', StringComparison.Ordinal);
        if (equals > 0 && IsPlainName(arg.AsSpan(0, equals)) && IsSecretName(arg[..equals].TrimStart('-')))
        {
            // The rest of the argument is the value, whatever it holds: no shell reads it again.
            return KeepsValue(arg[..equals], arg.AsSpan(equals + 1)) ? arg : arg[..(equals + 1)] + Mask;
        }

        return depth < MaxDepth && arg.AsSpan().IndexOfAny(" \t\n;|&") >= 0 ? MaskScript(arg, depth + 1, windows) : MaskPatterns(arg);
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

    private static string MaskPatterns(string text)
    {
        try
        {
            string s = PrivateKeyBlock().Replace(text, Mask);
            s = UrlPassword().Replace(s, "${head}" + Mask + "@");
            s = UrlToken().Replace(s, "${head}" + Mask + "@");
            s = UrlCutShort().Replace(s, "${head}" + Mask);
            s = Header().Replace(s, "${head}" + Mask);
            s = PassValue().Replace(s, "${head}" + Mask);
            s = MaskNamedValues(s);
            if (s.Contains("chpasswd", StringComparison.Ordinal))
            {
                s = AccountPassword().Replace(s, "${head}" + Mask);
            }

            return KnownToken().Replace(s, Mask);
        }
        catch (RegexMatchTimeoutException)
        {
            return Mask;   // better an unreadable command than a password
        }
    }

    /// <summary>A name without a secret keeps its value, and that is searched too: https://host/a?sig=x.</summary>
    private static string MaskNamedValues(string s)
    {
        StringBuilder? output = null;
        int copied = 0;
        for (Match m = NamedValue().Match(s); m.Success;)
        {
            Group value = m.Groups["value"];
            bool secret = IsSecretName(m.Groups["name"].Value) && !KeepsValue(m.Groups["name"].Value, value.ValueSpan);
            if (secret)
            {
                (output ??= new StringBuilder(s.Length)).Append(s, copied, value.Index - copied).Append(Mask);
                copied = value.Index + value.Length;
            }

            m = NamedValue().Match(s, secret ? copied : value.Index);
        }

        return output is null ? s : output.Append(s, copied, s.Length - copied).ToString();
    }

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

        return SecretParts.Any(p => n.Contains(p, StringComparison.Ordinal)) || n.Split('_').Any(SecretWords.Contains);
    }

    /// <summary>What an intruder takes stays visible: token=@/etc/shadow sends a file; PWD=/srv is a directory.</summary>
    private static bool KeepsValue(string name, ReadOnlySpan<char> value)
        => value.Length == 0 || value[0] == '@' || (value[0] == '/' && name.TrimStart('-').EndsWith("pwd", StringComparison.OrdinalIgnoreCase)) ||
           value.StartsWith(Mask, StringComparison.Ordinal);

    /// <summary>"token": "x", X-Api-Key: x, ?sig=x inside a longer text. After a colon and a blank, a path is no secret.</summary>
    [GeneratedRegex("""(?<![\w.-])(?<name>[A-Za-z_][\w.-]*)(?<sep>["']?(?:\s?=\s?|:(?:\s(?!/))?))(?<value>"[^"]*"?|'[^']*'?|[^\s;&|"']+)""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex NamedValue();

    [GeneratedRegex("""(?<head>://[^\s/:@"']*:)[^\s/"']+@""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UrlPassword();

    /// <summary>https://TOKEN@host</summary>
    [GeneratedRegex("""(?<head>://)[^\s/:@"']{16,}@""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UrlToken();

    /// <summary>An address that was cut before its @: what follows the colon is a password unless it is a port number.</summary>
    [GeneratedRegex("""(?<head>://[^\s/:@"']+:)(?!\d{1,5}$)[^\s/@"']+$""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UrlCutShort();

    [GeneratedRegex("""(?<head>\b(?:authorization\s*[:=]\s*(?:[a-z]+\s+)?|(?:set-)?cookie\s*:\s*|bearer\s+))[^"'\n]+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex Header();

    /// <summary>openssl -passin pass:x</summary>
    [GeneratedRegex("""(?<head>(?<![\w])pass:)[^\s"']+""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex PassValue();

    [GeneratedRegex("""(?<head>(?<![\w.:/-])[a-z_][\w.-]*:)[^\s"'|]+""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex AccountPassword();

    [GeneratedRegex("-----BEGIN [A-Z ]*PRIVATE KEY-----.*", RegexOptions.Singleline | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex PrivateKeyBlock();

    /// <summary>AWS key ids, GitHub, GitLab, Slack, Google and Vault tokens, JSON web tokens, sk- keys.</summary>
    [GeneratedRegex("""(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|hvs\.[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?|sk-[A-Za-z0-9_-]{16,})""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex KnownToken();
}
