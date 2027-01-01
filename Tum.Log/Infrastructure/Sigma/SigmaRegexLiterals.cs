using System;
using System.Collections.Generic;
using System.Linq;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Finds the words that every match of a regular expression must contain, so text without them needs no regex run.
    /// Each clause is a list of words of which at least one must be there (any case). Whatever the reader does not
    /// know gives no clause: the regex then runs on every event, as before.
    /// </summary>
    internal static class SigmaRegexLiterals
    {
        internal const int MinLength = 3;
        private const int MaxLiterals = 32;
        private const int MaxDepth = 32;

        /// <summary>Under "ignore case" the letter K also matches this sign, which no ordinary comparison folds.</summary>
        internal const char KelvinSign = '\u212A';

        internal static IReadOnlyList<string[]> Required(string pattern)
        {
            try
            {
                int position = 0;
                var clauses = Alternation(pattern, ref position, 0);
                return position == pattern.Length ? clauses : [];
            }
            catch (Exception ex) when (ex is NotSupportedException or IndexOutOfRangeException or ArgumentOutOfRangeException)
            {
                return [];
            }
        }

        private static List<string[]> Alternation(string p, ref int i, int depth)
        {
            if (depth > MaxDepth)
            {
                throw new NotSupportedException();
            }

            var branches = new List<List<string[]>> { Sequence(p, ref i, depth) };
            while (i < p.Length && p[i] == '|')
            {
                i++;
                branches.Add(Sequence(p, ref i, depth));
            }

            if (branches.Count == 1)
            {
                return branches[0];
            }

            // One word of each branch: whichever branch matches, its word is in the text.
            var union = new HashSet<string>(StringComparer.Ordinal);
            foreach (var branch in branches)
            {
                if (branch.Count == 0)
                {
                    return [];
                }

                union.UnionWith(branch.OrderByDescending(c => c.Min(w => w.Length)).ThenBy(c => c.Length).First());
            }

            return union.Count > MaxLiterals ? [] : [[.. union]];
        }

        private static List<string[]> Sequence(string p, ref int i, int depth)
        {
            var clauses = new List<string[]>();
            string run = string.Empty;
            void Flush()
            {
                if (run.Length >= MinLength)
                {
                    clauses.Add([run.ToUpperInvariant()]);
                }

                run = string.Empty;
            }

            while (i < p.Length && p[i] != '|' && p[i] != ')')
            {
                char? literal = null;
                List<string[]>? group = null;
                char c = p[i++];
                switch (c)
                {
                    case '(':
                        group = Group(p, ref i, depth);
                        break;
                    case '[':
                        SkipClass(p, ref i);
                        break;
                    case '\\':
                        literal = Escape(p, ref i);
                        break;
                    case '.' or '^' or '$':
                        break;
                    case '*' or '+' or '?':
                        throw new NotSupportedException();
                    default:
                        literal = c;
                        break;
                }

                if (literal is { } known && char.IsAscii(known))
                {
                    run += known;
                }
                else
                {
                    Flush();
                    literal = null;
                }

                if (!TryQuantifier(p, ref i, out bool optional))
                {
                    if (group != null)
                    {
                        clauses.AddRange(group);
                    }

                    continue;
                }

                if (literal != null && optional)
                {
                    run = run[..^1];
                }
                else if (group != null && !optional)
                {
                    clauses.AddRange(group);
                }

                Flush();
            }

            Flush();
            return clauses;
        }

        private static List<string[]> Group(string p, ref int i, int depth)
        {
            bool counts = true;
            if (p[i] == '?')
            {
                i++;
                if (p[i] is '=' or '!' or '>' or ':')
                {
                    counts = p[i] is '>' or ':';
                    i++;
                }
                else if (p[i] == '<')
                {
                    i++;
                    counts = p[i] is not ('=' or '!');
                    if (counts)
                    {
                        while (p[i] != '>')
                        {
                            if (!char.IsAsciiLetterOrDigit(p[i]) && p[i] != '_')
                            {
                                throw new NotSupportedException();   // a balancing group
                            }

                            i++;
                        }
                    }

                    i++;
                }
                else
                {
                    while (p[i] is 'i' or 's' or 'm' or 'n' or '-')
                    {
                        i++;
                    }

                    if (p[i] is not (')' or ':'))
                    {
                        throw new NotSupportedException();   // "x" gives spaces another meaning; conditions, comments
                    }

                    if (p[i++] == ')')
                    {
                        return [];
                    }
                }
            }

            var inner = Alternation(p, ref i, depth + 1);
            if (p[i++] != ')')
            {
                throw new NotSupportedException();
            }

            return counts ? inner : [];
        }

        private static void SkipClass(string p, ref int i)
        {
            if (p[i] == '^')
            {
                i++;
            }

            for (bool first = true; first || p[i] != ']'; first = false)
            {
                if (p[i] == '-' && p[i + 1] == '[')
                {
                    throw new NotSupportedException();   // one class taken from another
                }

                i += p[i] == '\\' ? 2 : 1;
            }

            i++;
        }

        /// <summary>The character that an escape stands for; null for a class, an anchor or a control character.</summary>
        private static char? Escape(string p, ref int i)
        {
            char c = p[i++];
            if (!char.IsAsciiLetterOrDigit(c) && c != '_')
            {
                return c;
            }

            switch (c)
            {
                case 'd' or 'D' or 'w' or 'W' or 's' or 'S' or 'b' or 'B' or 'A' or 'Z' or 'z' or 'G' or 't' or 'n' or 'r' or 'f' or 'v' or 'e' or 'a':
                    return null;
                case 'x':
                    i += 2;
                    return null;
                case 'u':
                    i += 4;
                    return null;
                case 'p' or 'P':
                    i = p.IndexOf('}', i) + 1;
                    return i > 0 ? null : throw new NotSupportedException();
                default:
                    throw new NotSupportedException();   // a back reference
            }
        }

        private static bool TryQuantifier(string p, ref int i, out bool optional)
        {
            optional = false;
            if (i >= p.Length)
            {
                return false;
            }

            if (p[i] is '*' or '?' or '+')
            {
                optional = p[i] != '+';
                i++;
            }
            else if (p[i] == '{')
            {
                int end = i + 1;
                while (end < p.Length && (char.IsAsciiDigit(p[end]) || p[end] == ','))
                {
                    end++;
                }

                if (end >= p.Length || p[end] != '}' || !char.IsAsciiDigit(p[i + 1]))
                {
                    return false;   // an ordinary brace
                }

                optional = p[(i + 1)..end].Split(',')[0].All(d => d == '0');
                i = end + 1;
            }
            else
            {
                return false;
            }

            if (i < p.Length && p[i] == '?')
            {
                i++;
            }

            return true;
        }
    }
}
