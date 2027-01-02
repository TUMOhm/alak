// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests;

public class QueryAccountAndHostTests
{
    [Theory]
    [InlineData("host:pc7", "hostname")]
    [InlineData("computer:pc7", "hostname")]
    [InlineData("account:somchai", "user")]
    public void The_Columnar_Store_Is_Asked_For_The_Field_Of_The_Event(string query, string key)
        => Assert.Contains($"lower(k) = '{key}'", ClickHouseQueryTranslator.Translate(query).Sql, StringComparison.Ordinal);
}
