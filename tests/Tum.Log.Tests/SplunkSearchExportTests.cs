// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Xunit;

namespace Tum.Log.Tests;

/// <summary>A search result exported from Splunk is read as the record it holds.</summary>
public sealed class SplunkSearchExportTests
{
    [Fact]
    public void Flat_Names_Become_The_Record_Again()
    {
        const string Line = """{"preview":false,"result":{"ActorIpAddress":"192.0.2.41","Actor{}.ID":["dana@example.com","2"],"Actor{}.Type":["5","2"],"signature":"Add service principal credentials."}}""";

        var decoded = MoreLogSourcePacksTests.Pipeline.Decode(Line);

        Assert.Equal("m365", decoded.LogSourceProduct);
        Assert.Equal("dana@example.com", decoded.UserId);
        Assert.Equal("192.0.2.41", decoded.ClientIp);
        Assert.Equal(Line, decoded.RawLog);
    }

    [Fact]
    public void The_Original_Line_Is_Read_If_The_Export_Has_It()
    {
        const string Line = """{"preview":false,"offset":3,"result":{"_raw":"{\"eventVersion\":\"1.08\",\"userIdentity\":{\"type\":\"IAMUser\",\"userName\":\"dana\"},\"eventSource\":\"iam.amazonaws.com\",\"eventName\":\"ListUsers\",\"awsRegion\":\"eu-west-1\",\"sourceIPAddress\":\"192.0.2.10\"}","host":"x"}}""";

        var decoded = MoreLogSourcePacksTests.Pipeline.Decode(Line);

        Assert.Equal("aws", decoded.LogSourceProduct);
        Assert.Equal("LISTUSERS", decoded.EventName);
        Assert.Equal(Line, decoded.RawLog);
    }

    [Theory]
    [InlineData("""{"preview":false,"result":{}}""")]
    [InlineData("""{"preview":false,"result":{"a":1,"a.b":2,"a{}.c":3,"":4,".":5,"{}":6}}""")]
    [InlineData("""{"preview":false,"result":{"_raw":""}}""")]
    [InlineData("""{"preview":false,"result":{"a":}""")]
    [InlineData("""{"preview":false,"x":[{"result":{"a":1}}]}""")]
    public void Odd_Exports_Do_Not_Throw(string line) =>
        Assert.Equal(line, MoreLogSourcePacksTests.Pipeline.Decode(line).RawLog);
}
