// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Configuration;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class AlakSettingsTests
{
    [Theory]
    [InlineData(null, null, null)]
    [InlineData(null, "old", "old")]
    [InlineData("", "old", "old")]   // Compose passes an unset variable as an empty one
    [InlineData("new", "old", "new")]
    [InlineData("new", null, "new")]
    [InlineData("", null, "")]
    public void The_Old_Name_Counts_Only_Without_The_New_One(string? current, string? old, string? expected)
    {
        string? Read(string name) => name switch { "ALAK_X" => current, "TUM_X" => old, _ => "another name was read" };
        Assert.Equal(expected, AlakSettings.Read(Read, "ALAK_X"));
    }
}
