// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Xunit;

namespace Tum.Log.Tests;

/// <summary>CloudTrail from Amazon Security Lake arrives in OCSF form and is read like CloudTrail itself.</summary>
public sealed class AwsOcsfCloudTrailTests
{
    private const string V1 = """{"metadata":{"product":{"name":"CloudTrail","vendor_name":"AWS"},"event_code":"AwsApiCall","uid":"e1","profiles":"cloud","profiles":"datetime","version":"1.1.0"},"time":1798617900000,"cloud":{"region":"us-east-1","provider":"AWS"},"api":{"response":{"error":"","message":"","data":"data"},"operation":"CreatePolicy","service":{"name":"iam.amazonaws.com"},"request":{"data":"{\"policyName\":\"p\",\"policyDocument\":\"{\\\"Action\\\":\\\"*\\\"}\"}"}},"actor":{"user":{"type":"IAMUser","name":"somchai","uid":"arn:aws:iam::111122223333:user/somchai","account":{"uid":"111122223333"}},"invoked_by":""},"http_request":{"user_agent":"aws-cli/2"},"src_endpoint":{"ip":"192.0.2.50","domain":""},"unmapped":{"recipientAccountId":"111122223333"}}""";

    private const string V0 = """{"api":{"operation":"DeleteAlarms","response":{"error":"AccessDenied","message":null},"service":{"name":"monitoring.amazonaws.com"}},"cloud":{"provider":"AWS","region":"us-east-1"},"identity":{"invoked_by":null,"user":{"account_uid":"111122223333","name":"somchai","type":"IAMUser","uid":"AIDA","uuid":"arn:aws:iam::111122223333:user/somchai"}},"metadata":{"product":{"name":"CloudTrail","vendor_name":"AWS"},"version":"0.26.1"},"src_endpoint":{"domain":null,"ip":"192.0.2.50"},"time":1798617900000,"unmapped":[{"key":"recipientAccountId","value":"111122223333"},{"key":"requestParameters.alarmNames[]","value":"a1"},{"key":"requestParameters.alarmNames[]","value":"a2"}]}""";

    [Theory]
    [InlineData(V1, "CREATEPOLICY", "\"policyDocument\":\"{\\\"Action\\\":\\\"*\\\"}\"")]
    [InlineData(V0, "DELETEALARMS", "\"alarmNames\":[\"a1\",\"a2\"]")]
    public void Ocsf_Is_Read_As_CloudTrail(string line, string eventName, string request)
    {
        var decoded = MoreLogSourcePacksTests.Pipeline.Decode(line);

        Assert.Equal("aws", decoded.LogSourceProduct);
        Assert.Equal("cloudtrail", decoded.LogSourceService);
        Assert.Equal(eventName, decoded.EventName);
        Assert.Equal("somchai", decoded.UserId);
        Assert.Equal("192.0.2.50", decoded.ClientIp);
        Assert.Contains(request, decoded.Message);
        Assert.Equal(line, decoded.RawLog);
        // An empty error is no error: rules tell a refused call by the field being there.
        Assert.Equal(line == V0, decoded.Message.Contains("\"errorCode\"", System.StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("""{"metadata":{"product":{"name":"CloudTrail"}},"src_endpoint":{},"api":{"operation":5}}""")]
    [InlineData("""{"note":"\"CloudTrail\" \"src_endpoint\" \"operation\""}""")]
    public void Anything_Else_Is_Left_To_The_Other_Readers(string line) =>
        Assert.NotEqual("aws", MoreLogSourcePacksTests.Pipeline.Decode(line).LogSourceProduct);
}
