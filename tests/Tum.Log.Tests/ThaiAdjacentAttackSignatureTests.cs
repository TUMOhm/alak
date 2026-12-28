// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Thai has no spaces between words, so log text often touches the keyword an attack signature looks for.</summary>
public sealed class ThaiAdjacentAttackSignatureTests
{
    [Theory]
    [InlineData("พบunion select password", ThreatType.SqlInjection)]
    [InlineData("union selectแล้ว", ThreatType.SqlInjection)]
    [InlineData("คำสั่งdrop tableถูกส่งมา", ThreatType.SqlInjection)]
    [InlineData("คำสั่งexec xp_cmdshellถูกส่งมา", ThreatType.SqlInjection)]
    [InlineData("ช่องชื่อonerror=alert(1)", ThreatType.CrossSiteScripting)]
    [InlineData("ค่า ; whoamiแล้ว", ThreatType.CommandInjection)]
    public void Signature_TouchingThaiText_IsDetected(string payload, ThreatType expected) =>
        Assert.Contains(new TumThreatDetector().InspectPayload(payload), a => a.ThreatType == expected);

    [Theory]
    [InlineData("reunion selection")]
    [InlineData("backdrop tablecloth")]
    [InlineData("option=1 json=2 _onload=3")]
    [InlineData("a; category b; lsof")]
    [InlineData("สวัสดีครับ วันนี้ระบบทำงานปกติ")]
    public void KeywordInsideALongerWord_IsNotDetected(string payload) =>
        Assert.Empty(new TumThreatDetector().InspectPayload(payload));

    [Theory]
    [InlineData("userId:คunion select", false)]
    [InlineData("userId:คor 1=1", false)]
    [InlineData("selectค", false)]
    [InlineData("userId:reunion", true)]
    [InlineData("userId:สมชาย", true)]
    public void HuntQuery_WithSqlTouchingThaiText_IsRefused(string dsl, bool accepted)
    {
        var now = new DateTimeOffset(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);
        string json = System.Text.Json.JsonSerializer.Serialize(new { dslQuery = dsl, fromUtc = now.AddHours(-1), toUtc = now });

        Assert.Equal(accepted, PromptQueryValidator.TryValidate(json, now, out _, out string error));
        Assert.Equal(!accepted, error.Contains("SQL", StringComparison.Ordinal));
    }
}
