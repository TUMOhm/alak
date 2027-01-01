// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Log.Core.Models;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Fields of sshd, SELinux and Windows records that were read wrongly before.</summary>
public sealed class HostDecoderFieldTests
{
    private static DecodedLogResult Decode(string line) => MoreLogSourcePacksTests.Pipeline.Decode(line);

    [Theory]
    [InlineData("Failed password for invalid user dana from 10.0.0.1 port 22 from 203.0.113.9 port 41000 ssh2", "dana from 10.0.0.1 port 22", "203.0.113.9")]
    [InlineData("Failed keyboard-interactive/pam for dana from 203.0.113.9 port 41000 ssh2", "dana", "203.0.113.9")]
    [InlineData("[ID 800047 auth.info] Failed password for dana from 203.0.113.9 port 41000 ssh2", "dana", "203.0.113.9")]
    public void The_last_address_of_a_refused_ssh_sign_in_is_the_client(string message, string user, string address)
    {
        DecodedLogResult result = Decode("Jan  2 04:40:01 web01 sshd[2271]: " + message);

        Assert.Equal((user, address), (result.UserId, result.ClientIp));
    }

    [Fact]
    public void A_refusal_of_SELinux_names_the_program_and_what_it_was_refused()
    {
        DecodedLogResult result = Decode("type=AVC msg=audit(1767328801.101:81): avc:  denied  { read } for  pid=13010 comm=\"pickup\" name=\"maildrop\" dev=sda7 ino=1 scontext=system_u:system_r:postfix_pickup_t:s0 tcontext=system_u:object_r:var_t:s0 tclass=dir");

        Assert.Equal(("AUDIT.AVC", "read", "pickup", "dir"), (result.EventName, result.ExtractedFields.GetValueOrDefault("permission"),
            result.ExtractedFields.GetValueOrDefault("comm"), result.ExtractedFields.GetValueOrDefault("target_class")));
    }

    [Fact]
    public void Event_data_does_not_replace_the_number_of_the_event()
    {
        DecodedLogResult result = Decode("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4618</EventID><Level>0</Level><Channel>Security</Channel><Computer>DC01.example.com</Computer></System><EventData><Data Name='EventId'>4624</Data><Data Name='ComputerName'>DC02</Data></EventData></Event>");

        Assert.Equal(("4618", "4624"), (result.ExtractedFields.GetValueOrDefault("EventID"), result.ExtractedFields.GetValueOrDefault("DataEventId")));
    }
}
