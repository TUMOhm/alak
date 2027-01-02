// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Wave B security intelligence service powering Threat Hunting timeline/alerts,
/// 15-tactic MITRE ATT&amp;CK Matrix coverage, and Malware/Process Anomaly correlation
/// from authentic WORM storage, compiled Sigma rules, eBPF tamper alerts, and agent inventories.
/// </summary>
public sealed class ThreatHuntingService : IThreatHuntingService
{
    private static readonly (string Id, string Key, string Name)[] EnterpriseTactics =
    [
        ("TA0043", "reconnaissance", "Reconnaissance"),
        ("TA0042", "resource_development", "Resource Development"),
        ("TA0001", "initial_access", "Initial Access"),
        ("TA0002", "execution", "Execution"),
        ("TA0003", "persistence", "Persistence"),
        ("TA0004", "privilege_escalation", "Privilege Escalation"),
        ("TA0005", "defense_evasion", "Defense Evasion"),
        ("TA0112", "defense_impairment", "Defense Impairment"),   // ATT&CK v20
        ("TA0006", "credential_access", "Credential Access"),
        ("TA0007", "discovery", "Discovery"),
        ("TA0008", "lateral_movement", "Lateral Movement"),
        ("TA0009", "collection", "Collection"),
        ("TA0011", "command_and_control", "Command and Control"),
        ("TA0010", "exfiltration", "Exfiltration"),
        ("TA0040", "impact", "Impact")
    ];

    /// <summary>
    /// ATT&amp;CK techniques the bundled rules use (and their parents), with the official name and every tactic the
    /// technique belongs to, the first being where it shows when a rule's own tactic tags do not pick one of them.
    /// </summary>
    private static readonly Dictionary<string, (string Name, string[] Tactics)> KnownMitreTechniques =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["T1003"] = ("OS Credential Dumping", ["credential_access"]),
            ["T1003.001"] = ("LSASS Memory", ["credential_access"]),
            ["T1021"] = ("Remote Services", ["lateral_movement"]),
            ["T1021.002"] = ("SMB/Windows Admin Shares", ["lateral_movement"]),
            ["T1041"] = ("Exfiltration Over C2 Channel", ["exfiltration"]),
            ["T1048"] = ("Exfiltration Over Alternative Protocol", ["exfiltration"]),
            ["T1048.003"] = ("Exfiltration Over Unencrypted Non-C2 Protocol", ["exfiltration"]),
            ["T1055"] = ("Process Injection", ["defense_evasion", "privilege_escalation"]),
            ["T1059"] = ("Command and Scripting Interpreter", ["execution"]),
            ["T1059.001"] = ("PowerShell", ["execution"]),
            ["T1059.004"] = ("Unix Shell", ["execution"]),
            ["T1070"] = ("Indicator Removal", ["defense_evasion"]),
            ["T1070.001"] = ("Clear Windows Event Logs", ["defense_evasion"]),
            ["T1071"] = ("Application Layer Protocol", ["command_and_control"]),
            ["T1071.004"] = ("DNS", ["command_and_control"]),
            ["T1078"] = ("Valid Accounts", ["initial_access", "persistence", "privilege_escalation", "defense_evasion"]),
            ["T1082"] = ("System Information Discovery", ["discovery"]),
            ["T1083"] = ("File and Directory Discovery", ["discovery"]),
            ["T1087"] = ("Account Discovery", ["discovery"]),
            ["T1087.002"] = ("Domain Account", ["discovery"]),
            ["T1110"] = ("Brute Force", ["credential_access"]),
            ["T1110.001"] = ("Password Guessing", ["credential_access"]),
            ["T1110.002"] = ("Password Cracking", ["credential_access"]),
            ["T1110.003"] = ("Password Spraying", ["credential_access"]),
            ["T1136"] = ("Create Account", ["persistence"]),
            ["T1136.001"] = ("Local Account", ["persistence"]),
            ["T1136.002"] = ("Domain Account", ["persistence"]),
            ["T1595.002"] = ("Vulnerability Scanning", ["reconnaissance"]),
            ["T1190"] = ("Exploit Public-Facing Application", ["initial_access"]),
            ["T1203"] = ("Exploitation for Client Execution", ["execution"]),
            ["T1482"] = ("Domain Trust Discovery", ["discovery"]),
            ["T1486"] = ("Data Encrypted for Impact", ["impact"]),
            ["T1490"] = ("Inhibit System Recovery", ["impact"]),
            ["T1499"] = ("Endpoint Denial of Service", ["impact"]),
            ["T1505"] = ("Server Software Component", ["persistence"]),
            ["T1505.003"] = ("Web Shell", ["persistence"]),
            ["T1528"] = ("Steal Application Access Token", ["credential_access"]),
            ["T1539"] = ("Steal Web Session Cookie", ["credential_access"]),
            ["T1543"] = ("Create or Modify System Process", ["persistence", "privilege_escalation"]),
            ["T1547"] = ("Boot or Logon Autostart Execution", ["persistence", "privilege_escalation"]),
            ["T1547.001"] = ("Registry Run Keys / Startup Folder", ["persistence", "privilege_escalation"]),
            ["T1548"] = ("Abuse Elevation Control Mechanism", ["privilege_escalation", "defense_evasion"]),
            ["T1548.005"] = ("Temporary Elevated Cloud Access", ["privilege_escalation", "defense_evasion"]),
            ["T0846"] = ("Remote System Discovery", ["discovery"]),
            ["T0859"] = ("Valid Accounts (industrial systems)", ["persistence", "lateral_movement"]),
            ["T0869"] = ("Standard Application Layer Protocol (industrial systems)", ["command_and_control"]),
            ["T0888"] = ("Remote System Information Discovery", ["discovery"]),
            ["T1052.001"] = ("Exfiltration Over Physical Medium: Exfiltration over USB", ["exfiltration"]),
            ["T1059.008"] = ("Network Device CLI", ["execution"]),
            ["T1059.012"] = ("Hypervisor CLI", ["execution"]),
            ["T1071.005"] = ("Publish/Subscribe Protocols", ["command_and_control"]),
            ["T1087.003"] = ("Account Discovery: Email Account", ["discovery"]),
            ["T1091"] = ("Replication Through Removable Media", ["initial_access", "lateral_movement"]),
            ["T1134.003"] = ("Access Token Manipulation: Make and Impersonate Token", ["privilege_escalation", "defense_evasion"]),
            ["T1205.002"] = ("Traffic Signaling: Socket Filters", ["defense_evasion", "persistence", "command_and_control"]),
            ["T1222"] = ("File and Directory Permissions Modification", ["defense_evasion"]),
            ["T1495"] = ("Firmware Corruption", ["impact"]),
            ["T1498"] = ("Network Denial of Service", ["impact"]),
            ["T1498.001"] = ("Direct Network Flood", ["impact"]),
            ["T1498.002"] = ("Reflection Amplification", ["impact"]),
            ["T1499.001"] = ("OS Exhaustion Flood", ["impact"]),
            ["T1499.002"] = ("Service Exhaustion Flood", ["impact"]),
            ["T1505.002"] = ("Server Software Component: Transport Agent", ["persistence"]),
            ["T1534"] = ("Internal Spearphishing", ["lateral_movement"]),
            ["T1542.001"] = ("Pre-OS Boot: System Firmware", ["persistence", "defense_evasion"]),
            ["T1553.002"] = ("Subvert Trust Controls: Code Signing", ["defense_evasion"]),
            ["T1556.004"] = ("Modify Authentication Process: Network Device Authentication", ["credential_access", "defense_evasion", "persistence"]),
            ["T1557.002"] = ("ARP Cache Poisoning", ["credential_access", "collection"]),
            ["T1557.004"] = ("Evil Twin", ["credential_access", "collection"]),
            ["T1568"] = ("Dynamic Resolution", ["command_and_control"]),
            ["T1578"] = ("Modify Cloud Compute Infrastructure", ["defense_evasion"]),
            ["T1578.001"] = ("Modify Cloud Compute Infrastructure: Create Snapshot", ["defense_evasion"]),
            ["T1578.003"] = ("Modify Cloud Compute Infrastructure: Delete Cloud Instance", ["defense_evasion"]),
            ["T1584.002"] = ("Compromise Infrastructure: DNS Server", ["resource_development"]),
            ["T1586.002"] = ("Compromise Accounts: Email Accounts", ["resource_development"]),
            ["T1592.002"] = ("Gather Victim Host Information: Software", ["reconnaissance"]),
            ["T1599"] = ("Network Boundary Bridging", ["defense_evasion"]),
            ["T1600"] = ("Weaken Encryption", ["defense_evasion"]),
            ["T1601"] = ("Modify System Image", ["defense_evasion"]),
            ["T1601.001"] = ("Modify System Image: Patch System Image", ["defense_evasion"]),
            ["T1601.002"] = ("Modify System Image: Downgrade System Image", ["defense_evasion"]),
            ["T1602.001"] = ("Data from Configuration Repository: SNMP (MIB Dump)", ["collection"]),
            ["T1602.002"] = ("Data from Configuration Repository: Network Device Configuration Dump", ["collection"]),
            ["T1672"] = ("Email Spoofing", ["defense_evasion"]),
            ["T1548.003"] = ("Sudo and Sudo Caching", ["privilege_escalation", "defense_evasion"]),
            ["T1550"] = ("Use Alternate Authentication Material", ["defense_evasion", "lateral_movement"]),
            ["T1550.001"] = ("Application Access Token", ["defense_evasion", "lateral_movement"]),
            ["T1550.004"] = ("Web Session Cookie", ["defense_evasion", "lateral_movement"]),
            ["T1552"] = ("Unsecured Credentials", ["credential_access"]),
            ["T1552.005"] = ("Unsecured Credentials: Cloud Instance Metadata API", ["credential_access"]),
            ["T1557"] = ("Adversary-in-the-Middle", ["credential_access", "collection"]),
            ["T1558"] = ("Steal or Forge Kerberos Tickets", ["credential_access"]),
            ["T1558.003"] = ("Kerberoasting", ["credential_access"]),
            ["T1562"] = ("Impair Defenses", ["defense_evasion"]),
            ["T1566"] = ("Phishing", ["initial_access"]),
            ["T1566.001"] = ("Spearphishing Attachment", ["initial_access"]),
            ["T1569"] = ("System Services", ["execution"]),
            ["T1569.001"] = ("Launchctl", ["execution"]),
            ["T1569.002"] = ("Service Execution", ["execution"]),
            ["T1609"] = ("Container Administration Command", ["execution"]),
            ["T1003.002"] = ("Security Account Manager", ["credential_access"]),
            ["T1003.003"] = ("NTDS", ["credential_access"]),
            ["T1003.004"] = ("LSA Secrets", ["credential_access"]),
            ["T1003.006"] = ("DCSync", ["credential_access"]),
            ["T1003.007"] = ("Proc Filesystem", ["credential_access"]),
            ["T1005"] = ("Data from Local System", ["collection"]),
            ["T1006"] = ("Direct Volume Access", ["defense_evasion"]),
            ["T1014"] = ("Rootkit", ["defense_evasion"]),
            ["T1016"] = ("System Network Configuration Discovery", ["discovery"]),
            ["T1018"] = ("Remote System Discovery", ["discovery"]),
            ["T1021.001"] = ("Remote Desktop Protocol", ["lateral_movement"]),
            ["T1021.003"] = ("Distributed Component Object Model", ["lateral_movement"]),
            ["T1021.004"] = ("SSH", ["lateral_movement"]),
            ["T1021.005"] = ("VNC", ["lateral_movement"]),
            ["T1021.006"] = ("Windows Remote Management", ["lateral_movement"]),
            ["T1021.007"] = ("Cloud Services", ["lateral_movement"]),
            ["T1027"] = ("Obfuscated Files or Information", ["defense_evasion"]),
            ["T1127"] = ("Trusted Developer Utilities Proxy Execution", ["defense_evasion"]),
            ["T1027.001"] = ("Binary Padding", ["defense_evasion"]),
            ["T1027.004"] = ("Compile After Delivery", ["defense_evasion"]),
            ["T1027.013"] = ("Encrypted/Encoded File", ["defense_evasion"]),
            ["T1033"] = ("System Owner/User Discovery", ["discovery"]),
            ["T1036"] = ("Masquerading", ["defense_evasion"]),
            ["T1036.003"] = ("Rename Legitimate Utilities", ["defense_evasion"]),
            ["T1036.004"] = ("Masquerade Task or Service", ["defense_evasion"]),
            ["T1036.005"] = ("Match Legitimate Resource Name or Location", ["defense_evasion"]),
            ["T1036.009"] = ("Break Process Trees", ["defense_evasion"]),
            ["T1037"] = ("Boot or Logon Initialization Scripts", ["persistence", "privilege_escalation"]),
            ["T1037.001"] = ("Logon Script (Windows)", ["persistence", "privilege_escalation"]),
            ["T1037.004"] = ("RC Scripts", ["persistence", "privilege_escalation"]),
            ["T1046"] = ("Network Service Discovery", ["discovery"]),
            ["T1047"] = ("Windows Management Instrumentation", ["execution"]),
            ["T1049"] = ("System Network Connections Discovery", ["discovery"]),
            ["T1053.002"] = ("At", ["execution", "persistence", "privilege_escalation"]),
            ["T1053.003"] = ("Cron", ["execution", "persistence", "privilege_escalation"]),
            ["T1053.005"] = ("Scheduled Task", ["execution", "persistence", "privilege_escalation"]),
            ["T1053.006"] = ("Systemd Timers", ["execution", "persistence", "privilege_escalation"]),
            ["T1055.001"] = ("Dynamic-link Library Injection", ["defense_evasion", "privilege_escalation"]),
            ["T1055.002"] = ("Portable Executable Injection", ["defense_evasion", "privilege_escalation"]),
            ["T1055.012"] = ("Process Hollowing", ["defense_evasion", "privilege_escalation"]),
            ["T1055.013"] = ("Process Doppelgänging", ["defense_evasion", "privilege_escalation"]),
            ["T1056"] = ("Input Capture", ["collection", "credential_access"]),
            ["T1056.001"] = ("Keylogging", ["collection", "credential_access"]),
            ["T1056.002"] = ("GUI Input Capture", ["collection", "credential_access"]),
            ["T1059.003"] = ("Windows Command Shell", ["execution"]),
            ["T1059.005"] = ("Visual Basic", ["execution"]),
            ["T1059.007"] = ("JavaScript", ["execution"]),
            ["T1068"] = ("Exploitation for Privilege Escalation", ["privilege_escalation"]),
            ["T1069"] = ("Permission Groups Discovery", ["discovery"]),
            ["T1069.001"] = ("Local Groups", ["discovery"]),
            ["T1069.002"] = ("Domain Groups", ["discovery"]),
            ["T1070.002"] = ("Clear Linux or Mac System Logs", ["defense_evasion"]),
            ["T1070.003"] = ("Clear Command History", ["defense_evasion"]),
            ["T1070.004"] = ("File Deletion", ["defense_evasion"]),
            ["T1070.005"] = ("Network Share Connection Removal", ["defense_evasion"]),
            ["T1070.006"] = ("Timestomp", ["defense_evasion"]),
            ["T1070.008"] = ("Clear Mailbox Data", ["defense_evasion"]),
            ["T1110.004"] = ("Credential Stuffing", ["credential_access"]),
            ["T1671"] = ("Cloud Application Integration", ["persistence"]),
            ["T1656"] = ("Impersonation", ["defense_evasion"]),
            ["T1543.005"] = ("Container Service", ["persistence", "privilege_escalation"]),
            ["T1071.001"] = ("Web Protocols", ["command_and_control"]),
            ["T1078.002"] = ("Domain Accounts", ["defense_evasion", "persistence", "privilege_escalation", "initial_access"]),
            ["T1078.003"] = ("Local Accounts", ["defense_evasion", "persistence", "privilege_escalation", "initial_access"]),
            ["T1078.004"] = ("Cloud Accounts", ["defense_evasion", "persistence", "privilege_escalation", "initial_access"]),
            ["T1087.001"] = ("Local Account", ["discovery"]),
            ["T1087.004"] = ("Cloud Account", ["discovery"]),
            ["T1090"] = ("Proxy", ["command_and_control"]),
            ["T1090.001"] = ("Internal Proxy", ["command_and_control"]),
            ["T1090.002"] = ("External Proxy", ["command_and_control"]),
            ["T1095"] = ("Non-Application Layer Protocol", ["command_and_control"]),
            ["T1098"] = ("Account Manipulation", ["persistence", "privilege_escalation"]),
            ["T1098.001"] = ("Additional Cloud Credentials", ["persistence", "privilege_escalation"]),
            ["T1098.002"] = ("Additional Email Delegate Permissions", ["persistence", "privilege_escalation"]),
            ["T1098.003"] = ("Additional Cloud Roles", ["persistence", "privilege_escalation"]),
            ["T1098.004"] = ("SSH Authorized Keys", ["persistence", "privilege_escalation"]),
            ["T1098.005"] = ("Device Registration", ["persistence", "privilege_escalation"]),
            ["T1098.006"] = ("Additional Container Cluster Roles", ["persistence", "privilege_escalation"]),
            ["T1098.007"] = ("Additional Local or Domain Groups", ["persistence", "privilege_escalation"]),
            ["T1105"] = ("Ingress Tool Transfer", ["command_and_control"]),
            ["T1106"] = ("Native API", ["execution"]),
            ["T1112"] = ("Modify Registry", ["defense_evasion", "persistence"]),
            ["T1113"] = ("Screen Capture", ["collection"]),
            ["T1114.002"] = ("Remote Email Collection", ["collection"]),
            ["T1114.003"] = ("Email Forwarding Rule", ["collection"]),
            ["T1133"] = ("External Remote Services", ["persistence", "initial_access"]),
            ["T1134"] = ("Access Token Manipulation", ["defense_evasion", "privilege_escalation"]),
            ["T1134.001"] = ("Token Impersonation/Theft", ["defense_evasion", "privilege_escalation"]),
            ["T1134.002"] = ("Create Process with Token", ["defense_evasion", "privilege_escalation"]),
            ["T1134.004"] = ("Parent PID Spoofing", ["defense_evasion", "privilege_escalation"]),
            ["T1134.005"] = ("SID-History Injection", ["defense_evasion", "privilege_escalation"]),
            ["T1135"] = ("Network Share Discovery", ["discovery"]),
            ["T1136.003"] = ("Cloud Account", ["persistence"]),
            ["T1140"] = ("Deobfuscate/Decode Files or Information", ["defense_evasion"]),
            ["T1187"] = ("Forced Authentication", ["credential_access"]),
            ["T1189"] = ("Drive-by Compromise", ["initial_access"]),
            ["T1195.002"] = ("Compromise Software Supply Chain", ["initial_access"]),
            ["T1197"] = ("BITS Jobs", ["defense_evasion", "persistence"]),
            ["T1200"] = ("Hardware Additions", ["initial_access"]),
            ["T1202"] = ("Indirect Command Execution", ["defense_evasion"]),
            ["T1204"] = ("User Execution", ["execution"]),
            ["T1204.002"] = ("Malicious File", ["execution"]),
            ["T1210"] = ("Exploitation of Remote Services", ["lateral_movement"]),
            ["T1213"] = ("Data from Information Repositories", ["collection"]),
            ["T1213.003"] = ("Code Repositories", ["collection"]),
            ["T1213.006"] = ("Databases", ["collection"]),
            ["T1218"] = ("System Binary Proxy Execution", ["defense_evasion"]),
            ["T1218.002"] = ("Control Panel", ["defense_evasion"]),
            ["T1218.003"] = ("CMSTP", ["defense_evasion"]),
            ["T1218.005"] = ("Mshta", ["defense_evasion"]),
            ["T1218.007"] = ("Msiexec", ["defense_evasion"]),
            ["T1218.010"] = ("Regsvr32", ["defense_evasion"]),
            ["T1218.011"] = ("Rundll32", ["defense_evasion"]),
            ["T1218.014"] = ("MMC", ["defense_evasion"]),
            ["T1220"] = ("XSL Script Processing", ["defense_evasion"]),
            ["T1222.002"] = ("Linux and Mac File and Directory Permissions Modification", ["defense_evasion"]),
            ["T1484.002"] = ("Trust Modification", ["defense_evasion", "privilege_escalation"]),
            ["T1485"] = ("Data Destruction", ["impact"]),
            ["T1489"] = ("Service Stop", ["impact"]),
            ["T1496"] = ("Resource Hijacking", ["impact"]),
            ["T1505.001"] = ("SQL Stored Procedures", ["persistence"]),
            ["T1505.005"] = ("Terminal Services DLL", ["persistence"]),
            ["T1530"] = ("Data from Cloud Storage", ["collection"]),
            ["T1531"] = ("Account Access Removal", ["impact"]),
            ["T1535"] = ("Unused/Unsupported Cloud Regions", ["defense_evasion"]),
            ["T1537"] = ("Transfer Data to Cloud Account", ["exfiltration"]),
            ["T1543.001"] = ("Launch Agent", ["persistence", "privilege_escalation"]),
            ["T1543.004"] = ("Launch Daemon", ["persistence", "privilege_escalation"]),
            ["T1543.002"] = ("Systemd Service", ["persistence", "privilege_escalation"]),
            ["T1543.003"] = ("Windows Service", ["persistence", "privilege_escalation"]),
            ["T1546"] = ("Event Triggered Execution", ["privilege_escalation", "persistence"]),
            ["T1546.001"] = ("Change Default File Association", ["privilege_escalation", "persistence"]),
            ["T1546.002"] = ("Screensaver", ["privilege_escalation", "persistence"]),
            ["T1546.003"] = ("Windows Management Instrumentation Event Subscription", ["privilege_escalation", "persistence"]),
            ["T1546.004"] = ("Unix Shell Configuration Modification", ["privilege_escalation", "persistence"]),
            ["T1546.005"] = ("Trap", ["privilege_escalation", "persistence"]),
            ["T1546.007"] = ("Netsh Helper DLL", ["privilege_escalation", "persistence"]),
            ["T1546.008"] = ("Accessibility Features", ["privilege_escalation", "persistence"]),
            ["T1546.010"] = ("AppInit DLLs", ["privilege_escalation", "persistence"]),
            ["T1546.011"] = ("Application Shimming", ["privilege_escalation", "persistence"]),
            ["T1546.012"] = ("Image File Execution Options Injection", ["privilege_escalation", "persistence"]),
            ["T1546.015"] = ("Component Object Model Hijacking", ["privilege_escalation", "persistence"]),
            ["T1546.016"] = ("Installer Packages", ["privilege_escalation", "persistence"]),
            ["T1547.003"] = ("Time Providers", ["persistence", "privilege_escalation"]),
            ["T1547.004"] = ("Winlogon Helper DLL", ["persistence", "privilege_escalation"]),
            ["T1547.005"] = ("Security Support Provider", ["persistence", "privilege_escalation"]),
            ["T1547.006"] = ("Kernel Modules and Extensions", ["persistence", "privilege_escalation"]),
            ["T1547.008"] = ("LSASS Driver", ["persistence", "privilege_escalation"]),
            ["T1548.001"] = ("Setuid and Setgid", ["privilege_escalation", "defense_evasion"]),
            ["T1548.002"] = ("Bypass User Account Control", ["privilege_escalation", "defense_evasion"]),
            ["T1550.002"] = ("Pass the Hash", ["defense_evasion", "lateral_movement"]),
            ["T1552.001"] = ("Credentials In Files", ["credential_access"]),
            ["T1552.002"] = ("Credentials in Registry", ["credential_access"]),
            ["T1025"] = ("Data from Removable Media", ["collection"]),
            ["T1552.004"] = ("Private Keys", ["credential_access"]),
            ["T1552.006"] = ("Group Policy Preferences", ["credential_access"]),
            ["T1552.007"] = ("Container API", ["credential_access"]),
            ["T1553.006"] = ("Code Signing Policy Modification", ["defense_evasion"]),
            ["T1614.001"] = ("System Language Discovery", ["discovery"]),
            ["T1546.014"] = ("Emond", ["privilege_escalation", "persistence"]),
            ["T1518.001"] = ("Security Software Discovery", ["discovery"]),
            ["T1216"] = ("System Script Proxy Execution", ["defense_evasion"]),
            ["T1546.013"] = ("PowerShell Profile", ["privilege_escalation", "persistence"]),
            ["T1547.010"] = ("Port Monitors", ["persistence", "privilege_escalation"]),
            ["T1547.015"] = ("Login Items", ["persistence", "privilege_escalation"]),
            ["T1547.014"] = ("Active Setup", ["persistence", "privilege_escalation"]),
            ["T1561"] = ("Disk Wipe", ["impact"]),
            ["T1574.007"] = ("Path Interception by PATH Environment Variable", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1555"] = ("Credentials from Password Stores", ["credential_access"]),
            ["T1555.001"] = ("Keychain", ["credential_access"]),
            ["T1555.003"] = ("Credentials from Web Browsers", ["credential_access"]),
            ["T1555.004"] = ("Windows Credential Manager", ["credential_access"]),
            ["T1555.005"] = ("Password Managers", ["credential_access"]),
            ["T1556"] = ("Modify Authentication Process", ["credential_access", "defense_evasion", "persistence"]),
            ["T1556.002"] = ("Password Filter DLL", ["credential_access", "defense_evasion", "persistence"]),
            ["T1556.008"] = ("Network Provider DLL", ["credential_access", "defense_evasion", "persistence"]),
            ["T1556.003"] = ("Pluggable Authentication Modules", ["credential_access", "defense_evasion", "persistence"]),
            ["T1556.006"] = ("Multi-Factor Authentication", ["credential_access", "defense_evasion", "persistence"]),
            ["T1556.009"] = ("Conditional Access Policies", ["credential_access", "defense_evasion", "persistence"]),
            ["T1557.003"] = ("DHCP Spoofing", ["credential_access", "collection"]),
            ["T1558.004"] = ("AS-REP Roasting", ["credential_access"]),
            ["T1561.001"] = ("Disk Content Wipe", ["impact"]),
            ["T1562.001"] = ("Disable or Modify Tools", ["defense_evasion"]),
            ["T1562.002"] = ("Disable Windows Event Logging", ["defense_evasion"]),
            ["T1562.004"] = ("Disable or Modify System Firewall", ["defense_evasion"]),
            ["T1562.006"] = ("Indicator Blocking", ["defense_evasion"]),
            ["T1562.007"] = ("Disable or Modify Cloud Firewall", ["defense_evasion"]),
            ["T1562.008"] = ("Disable or Modify Cloud Logs", ["defense_evasion"]),
            ["T1562.009"] = ("Safe Mode Boot", ["defense_evasion"]),
            ["T1562.010"] = ("Downgrade Attack", ["defense_evasion"]),
            ["T1562.012"] = ("Disable or Modify Linux Audit System", ["defense_evasion"]),
            ["T1563.002"] = ("RDP Hijacking", ["lateral_movement"]),
            ["T1564"] = ("Hide Artifacts", ["defense_evasion"]),
            ["T1564.001"] = ("Hidden Files and Directories", ["defense_evasion"]),
            ["T1564.002"] = ("Hidden Users", ["defense_evasion"]),
            ["T1564.008"] = ("Email Hiding Rules", ["defense_evasion"]),
            ["T1566.002"] = ("Spearphishing Link", ["initial_access"]),
            ["T1567.001"] = ("Exfiltration to Code Repository", ["exfiltration"]),
            ["T1567.002"] = ("Exfiltration to Cloud Storage", ["exfiltration"]),
            ["T1570"] = ("Lateral Tool Transfer", ["lateral_movement"]),
            ["T1571"] = ("Non-Standard Port", ["command_and_control"]),
            ["T1572"] = ("Protocol Tunneling", ["command_and_control"]),
            ["T1574.001"] = ("DLL", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1574.006"] = ("Dynamic Linker Hijacking", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1574.009"] = ("Path Interception by Unquoted Path", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1580"] = ("Cloud Infrastructure Discovery", ["discovery"]),
            ["T1589.002"] = ("Email Addresses", ["reconnaissance"]),
            ["T1590.002"] = ("DNS", ["reconnaissance"]),
            ["T1595.001"] = ("Scanning IP Blocks", ["reconnaissance"]),
            ["T1595.003"] = ("Wordlist Scanning", ["reconnaissance"]),
            ["T1610"] = ("Deploy Container", ["defense_evasion", "execution"]),
            ["T1611"] = ("Escape to Host", ["privilege_escalation"]),
            ["T1613"] = ("Container and Resource Discovery", ["discovery"]),
            ["T1620"] = ("Reflective Code Loading", ["defense_evasion"]),
            ["T1621"] = ("Multi-Factor Authentication Request Generation", ["credential_access"]),
            ["T1651"] = ("Cloud Administration Command", ["execution"]),
            ["T1654"] = ("Log Enumeration", ["discovery"]),

            // ATT&CK v20 (October 2026) AI-enabled systems. The tactic is the matrix column used here.
            ["T1699"] = ("Direct Prompt Injection", ["execution"]),
            ["T1698"] = ("Indirect Prompt Injection", ["execution"]),
            ["T1700"] = ("AI-Enabled Exfiltration", ["exfiltration"]),
            ["T1608"] = ("Stage Capabilities", ["resource_development"]),
            ["T1608.007"] = ("AI Result Poisoning", ["resource_development"]),
            ["T1685"] = ("Disable or Modify Tools", ["defense_impairment"]),
            ["T1685.007"] = ("Impair Autonomous Defenses", ["defense_impairment"]),
            ["T1040"] = ("Network Sniffing", ["credential_access", "discovery"]),
            ["T1055.008"] = ("Ptrace System Calls", ["defense_evasion", "privilege_escalation"]),
            ["T1055.009"] = ("Proc Memory", ["defense_evasion", "privilege_escalation"]),
            ["T1074.001"] = ("Local Data Staging", ["collection"]),
            ["T1080"] = ("Taint Shared Content", ["lateral_movement"]),
            ["T1127.001"] = ("MSBuild", ["defense_evasion", "execution"]),
            ["T1195.001"] = ("Compromise Software Dependencies and Development Tools", ["initial_access"]),
            ["T1204.004"] = ("Malicious Copy and Paste", ["execution"]),
            ["T1213.002"] = ("Sharepoint", ["collection"]),
            ["T1219"] = ("Remote Access Tools", ["command_and_control"]),
            ["T1485.001"] = ("Lifecycle-Triggered Deletion", ["impact"]),
            ["T1496.001"] = ("Compute Hijacking", ["impact"]),
            ["T1529"] = ("System Shutdown/Reboot", ["impact"]),
            ["T1552.003"] = ("Shell History", ["credential_access"]),
            ["T1554"] = ("Compromise Host Software Binary", ["persistence"]),
            ["T1555.006"] = ("Cloud Secrets Management Stores", ["credential_access"]),
            ["T1558.005"] = ("Ccache Files", ["credential_access"]),
            ["T1560.001"] = ("Archive via Utility", ["collection"]),
            ["T1561.002"] = ("Disk Structure Wipe", ["impact"]),
            ["T1563.001"] = ("SSH Hijacking", ["lateral_movement"]),
            ["T1564.013"] = ("Bind Mounts", ["defense_evasion"]),
            ["T1566.003"] = ("Spearphishing via Service", ["initial_access"]),
            ["T1003.008"] = ("/etc/passwd and /etc/shadow", ["credential_access"]),
            ["T1027.010"] = ("Command Obfuscation", ["defense_evasion"]),
            ["T1027.011"] = ("Fileless Storage", ["defense_evasion"]),
            ["T1037.002"] = ("Login Hook", ["persistence", "privilege_escalation"]),
            ["T1053"] = ("Scheduled Task/Job", ["execution", "persistence", "privilege_escalation"]),
            ["T1059.002"] = ("AppleScript", ["execution"]),
            ["T1059.009"] = ("Cloud API", ["execution"]),
            ["T1072"] = ("Software Deployment Tools", ["execution", "lateral_movement"]),
            ["T1078.001"] = ("Default Accounts", ["defense_evasion", "persistence", "privilege_escalation", "initial_access"]),
            ["T1090.003"] = ("Multi-hop Proxy", ["command_and_control"]),
            ["T1102"] = ("Web Service", ["command_and_control"]),
            ["T1137.001"] = ("Office Template Macros", ["persistence"]),
            ["T1137.004"] = ("Outlook Home Page", ["persistence"]),
            ["T1137.006"] = ("Office Add-ins", ["persistence"]),
            ["T1207"] = ("Rogue Domain Controller", ["defense_evasion"]),
            ["T1218.013"] = ("Mavinject", ["defense_evasion"]),
            ["T1497.001"] = ("System Checks", ["defense_evasion", "discovery"]),
            ["T1505.006"] = ("vSphere Installation Bundles", ["persistence"]),
            ["T1553.001"] = ("Gatekeeper Bypass", ["defense_evasion"]),
            ["T1030"] = ("Data Transfer Size Limits", ["exfiltration"]),
            ["T1048.002"] = ("Exfiltration Over Asymmetric Encrypted Non-C2 Protocol", ["exfiltration"]),
            ["T1059.006"] = ("Python", ["execution"]),
            ["T1115"] = ("Clipboard Data", ["collection"]),
            ["T1123"] = ("Audio Capture", ["collection"]),
            ["T1125"] = ("Video Capture", ["collection"]),
            ["T1201"] = ("Password Policy Discovery", ["discovery"]),
            ["T1553.004"] = ("Install Root Certificate", ["defense_evasion"]),
            ["T1564.006"] = ("Run Virtual Instance", ["defense_evasion"]),
            ["T1548.006"] = ("TCC Manipulation", ["defense_evasion", "privilege_escalation"]),
            ["T1553.003"] = ("SIP and Trust Provider Hijacking", ["defense_evasion"]),
            ["T1557.001"] = ("LLMNR/NBT-NS Poisoning and SMB Relay", ["credential_access", "collection"]),
            ["T1562.003"] = ("Impair Command History Logging", ["defense_evasion"]),
            ["T1574.002"] = ("DLL Side-Loading", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1588.002"] = ("Tool", ["resource_development"]),
            ["T1007"] = ("System Service Discovery", ["discovery"]),
            ["T1012"] = ("Query Registry", ["discovery"]),
            ["T1020"] = ("Automated Exfiltration", ["exfiltration"]),
            ["T1036.001"] = ("Invalid Code Signature", ["defense_evasion"]),
            ["T1036.002"] = ("Right-to-Left Override", ["defense_evasion"]),
            ["T1036.008"] = ("Masquerade File Type", ["defense_evasion"]),
            ["T1037.005"] = ("Startup Items", ["persistence", "privilege_escalation"]),
            ["T1053.007"] = ("Container Orchestration Job", ["execution", "persistence", "privilege_escalation"]),
            ["T1069.003"] = ("Cloud Groups", ["discovery"]),
            ["T1114.001"] = ("Local Email Collection", ["collection"]),
            ["T1119"] = ("Automated Collection", ["collection"]),
            ["T1129"] = ("Shared Modules", ["execution"]),
            ["T1132.001"] = ("Standard Encoding", ["command_and_control"]),
            ["T1137"] = ("Office Application Startup", ["persistence"]),
            ["T1137.003"] = ("Outlook Forms", ["persistence"]),
            ["T1176.001"] = ("Browser Extensions", ["persistence"]),
            ["T1185"] = ("Browser Session Hijacking", ["collection"]),
            ["T1204.001"] = ("Malicious Link", ["execution"]),
            ["T1204.003"] = ("Malicious Image", ["execution"]),
            ["T1211"] = ("Exploitation for Defense Evasion", ["defense_evasion"]),
            ["T1212"] = ("Exploitation for Credential Access", ["credential_access"]),
            ["T1222.001"] = ("Windows File and Directory Permissions Modification", ["defense_evasion"]),
            ["T1484"] = ("Domain or Tenant Policy Modification", ["defense_evasion", "privilege_escalation"]),
            ["T1484.001"] = ("Group Policy Modification", ["defense_evasion", "privilege_escalation"]),
            ["T1491.001"] = ("Internal Defacement", ["impact"]),
            ["T1497"] = ("Virtualization/Sandbox Evasion", ["defense_evasion", "discovery"]),
            ["T1497.003"] = ("Time Based Evasion", ["defense_evasion", "discovery"]),
            ["T1499.004"] = ("Application or System Exploitation", ["impact"]),
            ["T1505.004"] = ("IIS Components", ["persistence"]),
            ["T1525"] = ("Implant Internal Image", ["persistence"]),
            ["T1526"] = ("Cloud Service Discovery", ["discovery"]),
            ["T1538"] = ("Cloud Service Dashboard", ["discovery"]),
            ["T1542.003"] = ("Bootkit", ["persistence", "defense_evasion"]),
            ["T1546.018"] = ("Python Startup Hooks", ["persistence", "privilege_escalation"]),
            ["T1547.012"] = ("Print Processors", ["persistence", "privilege_escalation"]),
            ["T1550.003"] = ("Pass the Ticket", ["defense_evasion", "lateral_movement"]),
            ["T1553.005"] = ("Mark-of-the-Web Bypass", ["defense_evasion"]),
            ["T1564.003"] = ("Hidden Window", ["defense_evasion"]),
            ["T1564.004"] = ("NTFS File Attributes", ["defense_evasion"]),
            ["T1565"] = ("Data Manipulation", ["impact"]),
            ["T1573.002"] = ("Asymmetric Cryptography", ["command_and_control"]),
            ["T1565.001"] = ("Stored Data Manipulation", ["impact"]),
            ["T1567"] = ("Exfiltration Over Web Service", ["exfiltration"]),
            ["T1574"] = ("Hijack Execution Flow", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1574.011"] = ("Services Registry Permissions Weakness", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1574.014"] = ("AppDomainManager", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1574.010"] = ("Services File Permissions Weakness", ["persistence", "privilege_escalation", "defense_evasion"]),
            ["T1036.007"] = ("Double File Extension", ["defense_evasion"]),
            ["T1057"] = ("Process Discovery", ["discovery"]),
            ["T1606.002"] = ("SAML Tokens", ["credential_access"]),
            ["T1578.002"] = ("Create Cloud Instance", ["defense_evasion"]),
            ["T1587.003"] = ("Digital Certificates", ["resource_development"]),
            ["T1595"] = ("Active Scanning", ["reconnaissance"]),
            ["T1648"] = ("Serverless Execution", ["execution"]),
            ["T1675"] = ("ESXi Administration Command", ["execution"]),
            ["T1647"] = ("Plist File Modification", ["defense_evasion"]),
            ["T1649"] = ("Steal or Forge Authentication Certificates", ["credential_access"]),
            ["T1673"] = ("Virtual Machine Discovery", ["discovery"]),
        };

    private static readonly HashSet<string> SuspiciousProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "nc", "ncat", "netcat", "socat", "xmrig", "minerd", "mimikatz",
        "lazagne", "meterpreter", "chisel", "ligolo", "cobalt", "sliver"
    };

    private static readonly HashSet<int> HighRiskC2Ports = new([4444, 5555, 6666, 6667, 1337, 31337]);

    private static readonly string[] MalwareRuleKeywords =
    [
        "malware", "ransomware", "mimikatz", "lsass", "webshell", "rootkit",
        "trojan", "backdoor", "meterpreter", "xmrig", "cryptominer", "tamper",
        "credential", "exfiltration", "injection", "prompt injection"
    ];

    private readonly ITamperProofLogStorage _storage;
    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly IAgentFleetService _agentFleet;
    private readonly IEndpointDepthService _depthService;
    private readonly IEbpfFileTracingService? _ebpfTracing;
    private readonly TimeProvider _timeProvider;

    public ThreatHuntingService(
        ITamperProofLogStorage storage,
        ISigmaRuleEngine sigmaEngine,
        IAgentFleetService agentFleet,
        IEndpointDepthService depthService,
        IEbpfFileTracingService? ebpfTracing = null,
        TimeProvider? timeProvider = null)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _depthService = depthService ?? throw new ArgumentNullException(nameof(depthService));
        _ebpfTracing = ebpfTracing;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<ThreatHuntingSummaryResponse> GetThreatHuntingSummaryAsync(
        string? query = null,
        string? severity = null,
        string? technique = null,
        string? agent = null,
        int limit = 100,
        CancellationToken cancellationToken = default)
    {
        int cappedLimit = Math.Clamp(limit, 1, 500);
        IReadOnlyList<TumLogEntry> entries = await _storage
            .GetRecentEntriesAsync(800, cancellationToken)
            .ConfigureAwait(false);

        var correlated = new List<ThreatHuntingAlertItemDto>();
        foreach (TumLogEntry entry in entries)
        {
            IReadOnlyList<SigmaMatchResult> matches = _sigmaEngine.Evaluate(entry);
            bool isThreat = entry.Category == LogCategory.SecurityThreat ||
                            (entry.SecurityThreats != null && entry.SecurityThreats.Count > 0) ||
                            matches.Count > 0;

            if (!isThreat)
            {
                continue;
            }

            string effectiveSeverity = ResolveAlertSeverity(entry, matches);
            var techniques = matches
                .SelectMany(m => m.MitreTechniques)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            correlated.Add(new ThreatHuntingAlertItemDto
            {
                LogId = entry.LogId,
                TimestampUtc = entry.TimestampUtc,
                ApplicationName = entry.ApplicationName,
                ClientIp = entry.ClientIp,
                EventName = entry.EventName,
                Severity = effectiveSeverity,
                Category = entry.Category.ToString(),
                RequestPath = entry.RequestPath ?? string.Empty,
                PayloadSanitized = entry.PayloadSanitized,
                MatchedRuleIds = matches.Select(m => m.RuleId).ToList(),
                MatchedRuleTitles = matches.Select(m => m.RuleTitle).ToList(),
                MitreTechniques = techniques,
                SecurityThreats = (entry.SecurityThreats ?? new List<SecurityThreatAlert>())
                    .Select(t => $"{t.ThreatType}:{t.MatchedPattern}")
                    .ToList()
            });
        }

        IEnumerable<ThreatHuntingAlertItemDto> filtered = correlated;
        if (!string.IsNullOrWhiteSpace(query))
        {
            string q = query.Trim();
            filtered = filtered.Where(a =>
                a.EventName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.PayloadSanitized.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.ApplicationName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.ClientIp.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.MatchedRuleTitles.Any(t => t.Contains(q, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(severity))
        {
            string s = severity.Trim();
            filtered = filtered.Where(a => string.Equals(a.Severity, s, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(technique))
        {
            string tech = technique.Trim();
            filtered = filtered.Where(a => a.MitreTechniques.Any(t => t.Contains(tech, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(agent))
        {
            string ag = agent.Trim();
            filtered = filtered.Where(a => a.ApplicationName.Contains(ag, StringComparison.OrdinalIgnoreCase));
        }

        List<ThreatHuntingAlertItemDto> ordered = filtered
            .OrderByDescending(a => a.TimestampUtc)
            .ToList();

        DateTimeOffset now = _timeProvider.GetUtcNow();
        DateTimeOffset anchor = new(now.Year, now.Month, now.Day, now.Hour, 0, 0, TimeSpan.Zero);
        var timeline = new List<ThreatTimelineBucketDto>(12);
        for (int i = 11; i >= 0; i--)
        {
            DateTimeOffset start = anchor.AddHours(-i);
            DateTimeOffset end = start.AddHours(1);
            var inBucket = ordered.Where(a => a.TimestampUtc >= start && a.TimestampUtc < end).ToList();
            int crit = inBucket.Count(a => a.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
            int high = inBucket.Count(a => a.Severity.Equals("High", StringComparison.OrdinalIgnoreCase));
            int medLow = inBucket.Count - crit - high;

            timeline.Add(new ThreatTimelineBucketDto
            {
                BucketLabel = start.ToString("HH:00", CultureInfo.InvariantCulture),
                BucketStartUtc = start,
                TotalCount = inBucket.Count,
                CriticalCount = crit,
                HighCount = high,
                MediumLowCount = medLow
            });
        }

        var topRules = ordered
            .SelectMany(a => a.MatchedRuleTitles.Count > 0 ? a.MatchedRuleTitles : new[] { a.EventName })
            .GroupBy(n => n, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(8)
            .ToList();

        var topAgents = ordered
            .GroupBy(a => a.ApplicationName, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(6)
            .ToList();

        var topMitre = ordered
            .SelectMany(a => a.MitreTechniques)
            .GroupBy(t => t, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(10)
            .ToList();

        return new ThreatHuntingSummaryResponse
        {
            TotalEventsAnalyzed = entries.Count,
            TotalMatchedAlerts = ordered.Count,
            CriticalCount = ordered.Count(a => a.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase)),
            HighCount = ordered.Count(a => a.Severity.Equals("High", StringComparison.OrdinalIgnoreCase)),
            MediumCount = ordered.Count(a => a.Severity.Equals("Medium", StringComparison.OrdinalIgnoreCase) || a.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase)),
            LowCount = ordered.Count(a => a.Severity.Equals("Low", StringComparison.OrdinalIgnoreCase) || a.Severity.Equals("Information", StringComparison.OrdinalIgnoreCase)),
            Timeline = timeline,
            TopRules = topRules,
            TopAgents = topAgents,
            TopMitreTechniques = topMitre,
            Alerts = ordered.Take(cappedLimit).ToList()
        };
    }

    /// <summary>Entries the matrix and its drill-down evaluate: the newest ledger entries, optionally within a time window.</summary>
    public const int MitreScanWindow = 800;

    private async Task<IReadOnlyList<TumLogEntry>> MitreWindowAsync(int? hours, CancellationToken cancellationToken)
    {
        IReadOnlyList<TumLogEntry> recent = await _storage.GetRecentEntriesAsync(MitreScanWindow, cancellationToken).ConfigureAwait(false);
        if (hours is not int h || h <= 0)
        {
            return recent;
        }

        DateTimeOffset since = _timeProvider.GetUtcNow().AddHours(-Math.Min(h, 24 * 366));
        return recent.Where(e => e.TimestampUtc >= since).ToList();
    }

    public async Task<IReadOnlyList<MitreTechniqueHitDto>> GetMitreTechniqueHitsAsync(
        string techniqueId, int? hours = null, int limit = 50, CancellationToken cancellationToken = default)
    {
        string wanted = (techniqueId ?? string.Empty).Trim();
        var hits = new List<MitreTechniqueHitDto>();
        foreach (TumLogEntry entry in (await MitreWindowAsync(hours, cancellationToken).ConfigureAwait(false)).OrderByDescending(e => e.TimestampUtc))
        {
            var match = _sigmaEngine.Evaluate(entry)
                .FirstOrDefault(m => m.MitreTechniques.Any(t => string.Equals(t, wanted, StringComparison.OrdinalIgnoreCase)));
            if (match == null)
            {
                continue;
            }

            hits.Add(new MitreTechniqueHitDto
            {
                LogId = entry.LogId,
                TimestampUtc = entry.TimestampUtc,
                EventName = entry.EventName,
                ClientIp = entry.ClientIp,
                Severity = entry.Severity,
                RuleId = match.RuleId,
                RuleTitle = match.RuleTitle
            });
            if (hits.Count >= Math.Clamp(limit, 1, 200))
            {
                break;
            }
        }

        return hits;
    }

    public async Task<MitreMatrixResponse> GetMitreMatrixAsync(int? hours = null, CancellationToken cancellationToken = default)
    {
        IReadOnlyList<SigmaRule> rules = _sigmaEngine.GetRules();
        IReadOnlyList<TumLogEntry> recentEntries = await MitreWindowAsync(hours, cancellationToken).ConfigureAwait(false);

        var hitCountsByTech = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (TumLogEntry entry in recentEntries)
        {
            foreach (SigmaMatchResult match in _sigmaEngine.Evaluate(entry))
            {
                foreach (string tech in match.MitreTechniques)
                {
                    hitCountsByTech.TryGetValue(tech, out int cur);
                    hitCountsByTech[tech] = cur + 1;
                }
            }
        }

        // Group rules -> (tacticKey, techniqueId) -> List<MitreRuleMappingDto>
        var cellMap = new Dictionary<(string TacticKey, string TechId), List<MitreRuleMappingDto>>();
        var mappedRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var distinctTechs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (SigmaRule rule in rules)
        {
            List<string> techs = rule.GetMitreTechniques();
            if (techs.Count == 0) continue;

            mappedRuleIds.Add(rule.Id);
            var tacticKeys = rule.Tags
                .Where(t => t.StartsWith("attack.", StringComparison.OrdinalIgnoreCase) &&
                            !t.StartsWith("attack.t", StringComparison.OrdinalIgnoreCase))
                .Select(t => t["attack.".Length..].Trim().ToLowerInvariant().Replace('-', '_'))
                .Where(k => EnterpriseTactics.Any(et => et.Key == k))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var mapping = new MitreRuleMappingDto
            {
                RuleId = rule.Id,
                Title = rule.Title,
                Level = rule.Level.ToString().ToLowerInvariant(),
                Enabled = rule.Enabled
            };

            foreach (string tech in techs)
            {
                distinctTechs.Add(tech);
                // Each technique sits under one of its own ATT&CK tactics: the catalog's first when the rule also
                // tags it, otherwise the rule's tactic if it is one the technique belongs to (an author's choice for
                // multi-tactic techniques such as T1078), otherwise the catalog's first. A rule tag naming a tactic
                // the technique does not belong to never moves it (T1566.001 tagged execution stays Initial Access).
                string[] validTactics = TacticsOf(tech);
                string catalogTactic = validTactics[0];
                string resolvedTactic = tacticKeys.Contains(catalogTactic, StringComparer.OrdinalIgnoreCase)
                    ? catalogTactic
                    : tacticKeys.FirstOrDefault(k => validTactics.Contains(k, StringComparer.OrdinalIgnoreCase) || !IsKnown(tech))
                      ?? catalogTactic;
                var key = (resolvedTactic, tech.ToUpperInvariant());
                if (!cellMap.TryGetValue(key, out var list))
                {
                    list = new List<MitreRuleMappingDto>();
                    cellMap[key] = list;
                }
                if (list.All(x => !string.Equals(x.RuleId, rule.Id, StringComparison.OrdinalIgnoreCase)))
                {
                    list.Add(mapping);
                }
            }
        }

        var tacticColumns = new List<MitreTacticColumnDto>(EnterpriseTactics.Length);
        int totalObservedHits = 0;
        int tacticsCovered = 0;

        foreach (var (tacticId, tacticKey, tacticName) in EnterpriseTactics)
        {
            var cells = cellMap
                .Where(kvp => string.Equals(kvp.Key.TacticKey, tacticKey, StringComparison.OrdinalIgnoreCase))
                .OrderBy(kvp => kvp.Key.TechId, StringComparer.OrdinalIgnoreCase)
                .Select(kvp =>
                {
                    string techId = kvp.Key.TechId;
                    string techName = TechniqueName(techId);
                    int hits = hitCountsByTech.TryGetValue(techId, out int c) ? c : 0;
                    totalObservedHits += hits;

                    return new MitreTechniqueCellDto
                    {
                        TechniqueId = techId,
                        TechniqueName = techName,
                        TacticId = tacticId,
                        TacticName = tacticName,
                        RuleCount = kvp.Value.Count,
                        EnabledRuleCount = kvp.Value.Count(r => r.Enabled),
                        AlertHitCount = hits,
                        Rules = kvp.Value
                    };
                })
                .ToList();

            if (cells.Count > 0) tacticsCovered++;

            tacticColumns.Add(new MitreTacticColumnDto
            {
                TacticId = tacticId,
                TacticKey = tacticKey,
                TacticName = tacticName,
                TotalRules = cells.Sum(c => c.RuleCount),
                TotalAlertHits = cells.Sum(c => c.AlertHitCount),
                Techniques = cells
            });
        }

        return new MitreMatrixResponse
        {
            WindowHours = hours is > 0 ? hours : null,
            EntriesScanned = recentEntries.Count,
            TotalRulesMapped = mappedRuleIds.Count,
            DistinctTechniquesCovered = distinctTechs.Count,
            TacticsCovered = tacticsCovered,
            TotalObservedHits = totalObservedHits,
            Tactics = tacticColumns
        };
    }

    public async Task<MalwareDetectionSummaryResponse> GetMalwareSummaryAsync(
        int limit = 100,
        CancellationToken cancellationToken = default)
    {
        int cappedLimit = Math.Clamp(limit, 1, 300);
        IReadOnlyList<TumLogEntry> entries = await _storage
            .GetRecentEntriesAsync(600, cancellationToken)
            .ConfigureAwait(false);

        var findings = new List<MalwareDetectionFindingDto>();
        int sigmaMalwareHits = 0;

        foreach (TumLogEntry entry in entries)
        {
            IReadOnlyList<SigmaMatchResult> matches = _sigmaEngine.Evaluate(entry);
            var malwareMatches = matches.Where(IsMalwareRelatedMatch).ToList();
            bool hasPayloadThreat = entry.SecurityThreats != null && entry.SecurityThreats.Any(st =>
                MalwareRuleKeywords.Any(k => st.MatchedPattern.Contains(k, StringComparison.OrdinalIgnoreCase)));

            if (malwareMatches.Count == 0 && !hasPayloadThreat)
            {
                continue;
            }

            sigmaMalwareHits++;
            SigmaMatchResult? topMatch = malwareMatches.FirstOrDefault();
            findings.Add(new MalwareDetectionFindingDto
            {
                FindingId = $"sig:{entry.LogId}",
                TimestampUtc = entry.TimestampUtc,
                Hostname = entry.ApplicationName,
                Source = "SigmaMalware",
                Indicator = topMatch?.RuleTitle ?? entry.EventName,
                Severity = topMatch != null ? topMatch.Level.ToString() : entry.Severity,
                Description = entry.PayloadSanitized,
                MitreTechniques = topMatch != null ? (IReadOnlyList<string>)topMatch.MitreTechniques : Array.Empty<string>()
            });
        }

        int ebpfHits = 0;
        if (_ebpfTracing != null)
        {
            foreach (var ebpf in _ebpfTracing.GetRecentAlerts(50))
            {
                ebpfHits++;
                findings.Add(new MalwareDetectionFindingDto
                {
                    FindingId = $"ebpf:{ebpf.EventId:N}",
                    TimestampUtc = new DateTimeOffset(DateTime.SpecifyKind(ebpf.Timestamp, DateTimeKind.Utc)),
                    Hostname = ebpf.ProcessName ?? "local-sensor",
                    Source = "PassiveEbpfSensor",
                    Indicator = ebpf.FilePath,
                    Severity = "Critical",
                    Description = ebpf.ThreatDetails ?? "Binary integrity tampering detected.",
                    MitreTechniques = ["T1036", "T1565"]
                });
            }
        }

        // Authentic agent process & C2 port heuristic inspection (only flags real matches)
        var fleet = _agentFleet.GetFleetSummary();
        int agentsEvaluated = 0;
        int processesEvaluated = 0;
        int processAnomalies = 0;

        foreach (var ag in fleet.Agents)
        {
            var inv = _depthService.GetInventory(ag.AgentId);
            if (inv == null) continue;
            agentsEvaluated++;
            processesEvaluated += inv.Processes.Count;

            foreach (var proc in inv.Processes)
            {
                if (SuspiciousProcessNames.Contains(proc.Name))
                {
                    processAnomalies++;
                    findings.Add(new MalwareDetectionFindingDto
                    {
                        FindingId = $"proc:{ag.AgentId}:{proc.Pid}",
                        TimestampUtc = inv.CollectedAtUtc,
                        Hostname = ag.Hostname,
                        Source = "ProcessAnomaly",
                        Indicator = $"proc:{proc.Name} (PID {proc.Pid})",
                        Severity = "Critical",
                        Description = $"Authentic OS process list reported high-risk binary/tool '{proc.Name}' (PID {proc.Pid}, RAM {proc.WorkingSetMb:F1} MB).",
                        MitreTechniques = ["T1059", "T1496"]
                    });
                }
            }

            foreach (var port in inv.ListeningPorts)
            {
                if (HighRiskC2Ports.Contains(port.LocalPort))
                {
                    processAnomalies++;
                    findings.Add(new MalwareDetectionFindingDto
                    {
                        FindingId = $"port:{ag.AgentId}:{port.Protocol}:{port.LocalPort}",
                        TimestampUtc = inv.CollectedAtUtc,
                        Hostname = ag.Hostname,
                        Source = "ProcessAnomaly",
                        Indicator = $"listen:{port.Protocol}/{port.LocalPort}",
                        Severity = "High",
                        Description = $"Uncommon backdoor/C2 listening port {port.Protocol} {port.LocalAddress}:{port.LocalPort} observed in host socket table.",
                        MitreTechniques = ["T1071"]
                    });
                }
            }
        }

        var ordered = findings
            .OrderByDescending(f => f.TimestampUtc)
            .Take(cappedLimit)
            .ToList();

        var topIndicators = ordered
            .GroupBy(f => f.Indicator, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ThreatBucketStatDto { Key = g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count)
            .Take(6)
            .ToList();

        return new MalwareDetectionSummaryResponse
        {
            TotalDetections = ordered.Count,
            SigmaMalwareHits = sigmaMalwareHits,
            ProcessAnomalyHits = processAnomalies,
            EbpfTamperHits = ebpfHits,
            AgentsEvaluated = agentsEvaluated,
            EvaluatedProcessCount = processesEvaluated,
            TopTriggeredIndicators = topIndicators,
            Findings = ordered
        };
    }

    private static string ResolveAlertSeverity(TumLogEntry entry, IReadOnlyList<SigmaMatchResult> matches)
    {
        if (matches.Count > 0)
        {
            var top = matches.MaxBy(m => m.Level switch
            {
                SigmaRuleLevel.Critical => 4,
                SigmaRuleLevel.High => 3,
                SigmaRuleLevel.Medium => 2,
                _ => 1
            });
            if (top != null) return top.Level.ToString();
        }

        return string.IsNullOrWhiteSpace(entry.Severity) ? "Medium" : entry.Severity;
    }

    private static bool IsKnown(string techniqueId)
        => KnownMitreTechniques.ContainsKey(techniqueId) || KnownMitreTechniques.ContainsKey(ParentOf(techniqueId));

    private static string ParentOf(string techniqueId)
    {
        int dot = techniqueId.IndexOf('.');
        return dot > 0 ? techniqueId[..dot] : techniqueId;
    }

    /// <summary>The technique's ATT&amp;CK tactics (a sub-technique inherits its parent's); unknown ones go to Execution.</summary>
    private static string[] TacticsOf(string techniqueId)
        => KnownMitreTechniques.TryGetValue(techniqueId, out var exact) ? exact.Tactics
            : KnownMitreTechniques.TryGetValue(ParentOf(techniqueId), out var parent) ? parent.Tactics
            : ["execution"];

    /// <summary>Official name; a sub-technique as "Parent: Sub" like ATT&amp;CK. Unknown ids show the id.</summary>
    internal static string TechniqueName(string techniqueId)
    {
        if (!KnownMitreTechniques.TryGetValue(techniqueId, out var meta))
        {
            return techniqueId;
        }

        string parent = ParentOf(techniqueId);
        return parent != techniqueId && KnownMitreTechniques.TryGetValue(parent, out var p) ? $"{p.Name}: {meta.Name}" : meta.Name;
    }

    private static bool IsMalwareRelatedMatch(SigmaMatchResult match)
    {
        if (match.Level == SigmaRuleLevel.Critical) return true;
        return MalwareRuleKeywords.Any(k => match.RuleTitle.Contains(k, StringComparison.OrdinalIgnoreCase));
    }
}
