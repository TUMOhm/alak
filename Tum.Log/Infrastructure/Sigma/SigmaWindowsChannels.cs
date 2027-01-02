// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// The short <c>logsource.service</c> names of Windows rules and the event channels they stand for. Windows events
    /// carry the full channel name in lowercase (<c>microsoft-windows-powershell/operational</c>).
    /// </summary>
    internal static class SigmaWindowsChannels
    {
        private static readonly Dictionary<string, string[]> Channels = new(StringComparer.OrdinalIgnoreCase)
        {
            ["powershell"] = ["microsoft-windows-powershell/operational", "powershellcore/operational"],
            ["powershell-classic"] = ["windows powershell"],
            ["taskscheduler"] = ["microsoft-windows-taskscheduler/operational"],
            ["wmi"] = ["microsoft-windows-wmi-activity/operational"],
            ["windefend"] = ["microsoft-windows-windows defender/operational"],
            ["firewall-as"] = ["microsoft-windows-windows firewall with advanced security/firewall"],
            ["applocker"] = ["microsoft-windows-applocker/exe and dll", "microsoft-windows-applocker/msi and script", "microsoft-windows-applocker/packaged app-deployment", "microsoft-windows-applocker/packaged app-execution"],
            ["bits-client"] = ["microsoft-windows-bits-client/operational"],
            ["codeintegrity-operational"] = ["microsoft-windows-codeintegrity/operational"],
            ["dns-client"] = ["microsoft-windows-dns client events/operational", "microsoft-windows-dns-client/operational"],
            ["dns-server"] = ["dns server"],
            ["dns-server-audit"] = ["microsoft-windows-dns-server/audit", "microsoft-windows-dnsserver/audit"],
            ["dns-server-analytic"] = ["microsoft-windows-dns-server/analytical"],
            ["driver-framework"] = ["microsoft-windows-driverframeworks-usermode/operational"],
            ["ntlm"] = ["microsoft-windows-ntlm/operational"],
            ["dhcp"] = ["microsoft-windows-dhcp-server/operational"],
            ["msexchange-management"] = ["msexchange management"],
            ["printservice-admin"] = ["microsoft-windows-printservice/admin"],
            ["printservice-operational"] = ["microsoft-windows-printservice/operational"],
            ["smbclient-security"] = ["microsoft-windows-smbclient/security"],
            ["smbclient-connectivity"] = ["microsoft-windows-smbclient/connectivity"],
            ["smbserver-connectivity"] = ["microsoft-windows-smbserver/connectivity"],
            ["terminalservices-localsessionmanager"] = ["microsoft-windows-terminalservices-localsessionmanager/operational"],
            ["security-mitigations"] = ["microsoft-windows-security-mitigations/kernel mode", "microsoft-windows-security-mitigations/user mode", "microsoft-windows-security-mitigations/kernelmode", "microsoft-windows-security-mitigations/usermode"],
            ["diagnosis-scripted"] = ["microsoft-windows-diagnosis-scripted/operational"],
            ["shell-core"] = ["microsoft-windows-shell-core/operational"],
            ["openssh"] = ["openssh/operational"],
            ["ldap"] = ["microsoft-windows-ldap-client/debug"],
            ["bitlocker"] = ["microsoft-windows-bitlocker/bitlocker management"],
            ["vhdmp"] = ["microsoft-windows-vhdmp/operational", "microsoft-windows-vhdmp-operational"],
            ["appxdeployment-server"] = ["microsoft-windows-appxdeploymentserver/operational"],
            ["appxpackaging-om"] = ["microsoft-windows-appxpackaging/operational"],
            ["appmodel-runtime"] = ["microsoft-windows-appmodel-runtime/admin"],
            ["lsa-server"] = ["microsoft-windows-lsa/operational"],
            ["capi2"] = ["microsoft-windows-capi2/operational"],
            ["certificateservicesclient-lifecycle-system"] = ["microsoft-windows-certificateservicesclient-lifecycle-system/operational"],
        };

        public static bool IsService(string service) => Channels.ContainsKey(service.Trim());

        public static bool Matches(string ruleService, string entryService)
            => Channels.TryGetValue(ruleService, out var channels) && Array.IndexOf(channels, entryService) >= 0;
    }
}
