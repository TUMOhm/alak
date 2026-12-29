// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Text.RegularExpressions;

namespace Tum.Trust.Security.Infrastructure
{
    /// <summary>
    /// A regex timeout is wall-clock time: on a busy CPU (or during a GC pause) an ordinary match can exceed it. One retry
    /// settles that; input that really backtracks times out again, and the caller handles the exception.
    /// </summary>
    internal static class RegexRetry
    {
        public static Match MatchRetrying(this Regex regex, string input) => Once((regex, input), static x => x.regex.Match(x.input));

        /// <summary>All matches, found up front: <see cref="Regex.Matches(string)"/> is lazy, so its timeout would surface in the caller's loop.</summary>
        public static MatchCollection MatchesRetrying(this Regex regex, string input) => Once((regex, input), static x =>
        {
            var matches = x.regex.Matches(x.input);
            _ = matches.Count;
            return matches;
        });

        internal static TResult Once<TState, TResult>(TState state, Func<TState, TResult> match)
        {
            try
            {
                return match(state);
            }
            catch (RegexMatchTimeoutException)
            {
                return match(state);
            }
        }
    }
}
