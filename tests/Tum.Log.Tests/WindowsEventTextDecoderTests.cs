// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Log.Core.Models;
using Tum.Log.Infrastructure.Decoders;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>Windows events in the text form of a Splunk forwarder get the field names of the same events in XML.</summary>
    public sealed class WindowsEventTextDecoderTests
    {
        private static string Event(string log, string source, int id, string message) => string.Join('\n',
            "03/05/2026 09:24:34 PM", "LogName=" + log, "SourceName=" + source, "EventCode=" + id, "EventType=0", "Type=Information",
            "ComputerName=srv01.example.com", "TaskCategory=None", "OpCode=Info", "RecordNumber=4711", "Keywords=Audit Success", "Message=" + message);

        private static IReadOnlyDictionary<string, string> Fields(string raw)
        {
            Assert.True(new WindowsEventTextDecoder().TryDecode(raw, out DecodedLogResult? result));
            Assert.NotNull(result);
            Assert.Equal("Windows-EventText", result!.Format);
            return new Dictionary<string, string>(result.ExtractedFields!, StringComparer.OrdinalIgnoreCase);
        }

        [Fact]
        public void A_New_Process_Keeps_Who_Started_What()
        {
            var fields = Fields(Event("Security", "Microsoft Windows security auditing.", 4688,
                "A new process has been created.\n\nCreator Subject:\n\tSecurity ID:\t\tEXAMPLE\\anna\n\tAccount Name:\t\tanna\n\tAccount Domain:\t\tEXAMPLE\n\tLogon ID:\t\t0x1234\n\n" +
                "Target Subject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\nProcess Information:\n\tNew Process ID:\t\t0x1a4\n\tNew Process Name:\tC:\\Windows\\System32\\ipconfig.exe\n" +
                "\tToken Elevation Type:\t%%1936\n\tCreator Process ID:\t0x99\n\tCreator Process Name:\tC:\\Windows\\System32\\cmd.exe\n\tProcess Command Line:\tipconfig /all\n \n" +
                "Token Elevation Type indicates the type of token that was assigned to the new process."));
            Assert.Equal("4688", fields["EventID"]);
            Assert.Equal("anna", fields["SubjectUserName"]);
            Assert.Equal(@"C:\Windows\System32\ipconfig.exe", fields["NewProcessName"]);
            Assert.Equal(@"C:\Windows\System32\cmd.exe", fields["ParentProcessName"]);
            Assert.Equal("ipconfig /all", fields["CommandLine"]);
        }

        [Fact]
        public void A_Value_Below_Its_Label_Is_Kept()
        {
            var fields = Fields(Event("Directory Service", "Microsoft-Windows-ActiveDirectory_DomainService", 1072,
                "Internal event: The directory service received a request.\n\nDirectory partition:\nCN=anna,CN=Users,DC=example,DC=com"));
            Assert.Equal("CN=anna,CN=Users,DC=example,DC=com", fields["DirectoryPartition"]);
        }

        [Fact]
        public void A_Task_Scheduler_Sentence_Names_The_Task_And_The_User()
        {
            var fields = Fields(Event("Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-TaskScheduler", 141,
                "User \"EXAMPLE\\anna\"  deleted Task Scheduler task \"\\Check\""));
            Assert.Equal("EXAMPLE\\anna", fields["UserName"]);
            Assert.Equal("\\Check", fields["TaskName"]);
        }

        [Fact]
        public void A_Sign_In_Keeps_The_Two_Accounts_Apart()
        {
            var fields = Fields(Event("Security", "Microsoft Windows security auditing.", 4625,
                "An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\tLogon ID:\t\t0x0\n\nLogon Type:\t\t\t3\n\n" +
                "Account For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\tbert\n\tAccount Domain:\t\tEXAMPLE\n\nFailure Information:\n\tFailure Reason:\t\tUnknown user name or bad password.\n" +
                "\tStatus:\t\t\t0xC000006D\n\tSub Status:\t\t0xC000006A\n\nNetwork Information:\n\tWorkstation Name:\tPC7\n\tSource Network Address:\t192.0.2.17\n\tSource Port:\t\t50123\n\n" +
                "Detailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp \n\tAuthentication Package:\tNTLM\n\nThis event is generated when a logon request fails."));
            Assert.Equal("S-1-0-0", fields["SubjectUserSid"]);
            Assert.Equal("bert", fields["TargetUserName"]);
            Assert.Equal("3", fields["LogonType"]);
            Assert.Equal("192.0.2.17", fields["IpAddress"]);
            Assert.Equal("NtLmSsp", fields["LogonProcessName"]);
        }

        [Fact]
        public void A_Refused_Sign_In_In_German_Has_The_Same_Fields()
        {
            var fields = Fields(Event("Security", "Microsoft Windows security auditing.", 4625,
                "Fehler beim Anmelden eines Kontos.\n\nAntragsteller:\n\tSicherheits-ID:\t\tNT-AUTORITÄT\\SYSTEM\n\tKontoname:\t\tSRV01$\n\tKontodomäne:\t\tEXAMPLE\n\tAnmelde-ID:\t\t0x3e7\n\n" +
                "Anmeldetyp:\t\t\t10\n\nKonto, für das die Anmeldung fehlgeschlagen ist:\n\tSicherheits-ID:\t\tNULL SID\n\tKontoname:\t\tbert\n\tKontodomäne:\t\tEXAMPLE\n\n" +
                "Fehlerinformationen:\n\tFehlerursache:\t\tUnbekannter Benutzername oder ungültiges Kennwort.\n\tStatus:\t\t\t0xC000006D\n\tUnterstatus:\t\t0xC000006A\n\n" +
                "Prozessinformationen:\n\tAufrufprozess-ID:\t0x4d0\n\tAufrufprozessname:\tC:\\Windows\\System32\\svchost.exe\n\nNetzwerkinformationen:\n\tArbeitsstationsname:\tPC7\n" +
                "\tQuellnetzwerkadresse:\t192.0.2.17\n\tQuellport:\t\t50123\n\nDetaillierte Authentifizierungsinformationen:\n\tAnmeldeprozess:\t\tUser32 \n" +
                "\tAuthentifizierungspaket:\tNegotiate\n\tPaketname (nur NTLM):\t-\n\tSchlüssellänge:\t\t0\n\nDieses Ereignis wird beim Fehlschlagen einer Anmeldeanforderung generiert."));
            Assert.Equal("S-1-5-18", fields["SubjectUserSid"]);
            Assert.Equal("bert", fields["TargetUserName"]);
            Assert.Equal("10", fields["LogonType"]);
            Assert.Equal("0xC000006A", fields["SubStatus"]);
            Assert.Equal("PC7", fields["WorkstationName"]);
            Assert.Equal("192.0.2.17", fields["IpAddress"]);
            Assert.Equal("Negotiate", fields["AuthenticationPackageName"]);
        }

        [Fact]
        public void Replication_Rights_Get_Their_Numbers_Back()
        {
            var fields = Fields(Event("Security", "Microsoft Windows security auditing.", 4662,
                "An operation was performed on an object.\n\nSubject :\n\tSecurity ID:\t\tEXAMPLE\\anna\n\tAccount Name:\t\tanna\n\nObject:\n\tObject Server:\t\tDS\n\tObject Type:\t\tdomainDNS\n\n" +
                "Operation:\n\tOperation Type:\t\tObject Access\n\tAccesses:\t\tControl Access\n\t\t\t\t\n\tAccess Mask:\t\t0x100\n\tProperties:\t\tControl Access\n\t\tReplicating Directory Changes All\n\tdomainDNS\n"));
            Assert.Equal("anna", fields["SubjectUserName"]);
            Assert.Equal("0x100", fields["AccessMask"]);
            Assert.Contains("1131f6ad-9c07-11d1", fields["Properties"], StringComparison.Ordinal);
        }

        [Fact]
        public void A_Service_And_A_Script_Are_Read()
        {
            var service = Fields(Event("System", "Microsoft-Windows-Service Control Manager", 7045,
                "A service was installed in the system.\n\nService Name:  Inventory\nService File Name:  \"C:\\Program Files\\Inventory\\agent.exe\"\nService Type:  user mode service\nService Start Type:  auto start\nService Account:  LocalSystem"));
            Assert.Equal("Inventory", service["ServiceName"]);
            Assert.Equal("\"C:\\Program Files\\Inventory\\agent.exe\"", service["ImagePath"]);

            var script = Fields(Event("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 4104,
                "Creating Scriptblock text (1 of 1):\nGet-Service |\n  Where-Object Status -eq 'Running'\n\nScriptBlock ID: 0a1b\nPath: C:\\Scripts\\list.ps1"));
            Assert.Contains("Where-Object Status", script["ScriptBlockText"], StringComparison.Ordinal);
            Assert.Equal(@"C:\Scripts\list.ps1", script["Path"]);
        }

        [Theory]
        [InlineData("")]
        [InlineData("2026-03-05 LogName=Security something else")]
        [InlineData("03/05/2026 09:24:34 PM\nLogName=Security\nEventCode=abc\nMessage=x")]
        public void Other_Text_Is_Left_To_Other_Decoders(string raw)
        {
            Assert.False(new WindowsEventTextDecoder().TryDecode(raw, out _));
        }
    }
}
