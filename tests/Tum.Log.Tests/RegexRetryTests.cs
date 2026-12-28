// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Tum.Trust.Security.Infrastructure;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>A regex timeout is wall-clock time, so one timeout proves nothing about the input.</summary>
public sealed class RegexRetryTests
{
    [Theory]
    [InlineData(0, true, 1)]
    [InlineData(1, true, 2)]    // one slow moment does not lose the match
    [InlineData(2, false, 2)]   // a second timeout reaches the caller, which fails closed
    public void One_Timeout_Is_Retried_Once(int timeouts, bool matched, int expectedCalls)
    {
        int calls = 0;
        bool Match(int limit) => ++calls > limit ? true : throw new RegexMatchTimeoutException();

        if (matched)
        {
            Assert.True(RegexRetry.Once(timeouts, Match));
        }
        else
        {
            Assert.Throws<RegexMatchTimeoutException>(() => RegexRetry.Once(timeouts, Match));
        }

        Assert.Equal(expectedCalls, calls);
    }
}
