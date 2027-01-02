// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Tum.Log.Core.Models;
using Tum.Log.Infrastructure.Decoders;
using Tum.Log.Infrastructure.Decoders.Packs;
using Tum.Siem.Domain.Configuration;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Readers for open-source firewalls, WAF, DNS, DHCP, proxies, VPN, mail, databases, switches and Wi-Fi. The sample files
/// say which lines the real product wrote and which were written by hand.
/// </summary>
public sealed class MoreLogSourcePacksTests
{
    private const string Forged = "203.0.113.9";
    internal static readonly LogDecoderPipeline Pipeline = CreatePipeline();

    private static LogDecoderPipeline CreatePipeline()
    {
        var store = new DecoderPackStore(DecoderPacksOptions.DefaultDirectory, AppContext.BaseDirectory);
        store.Reload();
        return LogDecoderPipeline.CreateDefault(store);
    }

    internal static string[] Samples(string pack) =>
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Fixtures", "DecoderPacks", pack + ".samples.txt"))
            .Where(l => l.Length > 0 && l[0] != '#').ToArray();

    [Theory]
    [InlineData("pfsense-filterlog", "FIREWALL.ACTION.BLOCK", "203.0.113.7", null, "rule_id=1000000103;interface=em0;direction=in")]
    [InlineData("pfsense-auth-failed", "AUTH.FAILED", "192.0.2.50", "admin", "")]
    [InlineData("opnsense-filterlog", "FIREWALL.ACTION.ALLOW", "10.88.0.1", null, "interface=em0;direction=in")]
    [InlineData("opnsense-auth-failed", "AUTH.FAILED", "10.88.0.1", "root", "")]
    [InlineData("modsecurity-blocked", "WAF.BLOCK", "192.0.2.50", null, "rule_id=959100")]
    [InlineData("modsecurity-detected", "WAF.DETECT", "192.0.2.50", null, "rule_id=920350;rule_msg=Host header is a numeric IP address")]
    [InlineData("modsecurity-nginx-detected", "WAF.DETECT", "192.0.2.50", null, "rule_id=913100")]
    [InlineData("coraza-blocked", "WAF.BLOCK", "192.0.2.50", null, "rule_id=949110")]
    [InlineData("coraza-detected", "WAF.DETECT", "192.0.2.50", null, "")]
    [InlineData("bunkerweb-denied", "WAF.BLOCK", "192.0.2.50", null, "reason=limit")]
    [InlineData("bunkerweb-access", "HTTP.REQUEST", "192.0.2.50", null, "site=www.example.com")]
    [InlineData("bind-query", "DNS.QUERY", "192.0.2.50", null, "dns_type=A")]
    [InlineData("bind-denied", "DNS.DENIED", "192.0.2.50", null, "dns_query=lab.example;dns_type=AXFR;dns_request=zone transfer")]
    [InlineData("dnsmasq-query", "DNS.QUERY", "192.0.2.50", null, "dns_type=A")]
    [InlineData("pihole-blocked", "DNS.BLOCKED", null, null, "dns_query=ads.example;reason=exactly denied")]
    [InlineData("isc-dhcpd", "DHCPDISCOVER", null, null, "client_mac=ca:f9:d6:44:65:94;interface=vsrv")]
    [InlineData("dnsmasq-dhcp", "DHCPDISCOVER", null, null, "client_mac=ca:f9:d6:44:65:94;interface=vsrv")]
    [InlineData("kea-dhcp4", "DHCP4_LEASE_OFFER", "192.0.2.100", null, "client_mac=46:d8:c9:cf:03:e5")]
    [InlineData("apache-auth-failed", "AUTH.FAILED", "192.0.2.50", "somchai", "reason=AH01617")]
    [InlineData("apache-error", "WEB.ERROR", "192.0.2.50", null, "error_code=AH01630;module=authz_core")]
    [InlineData("haproxy-http", "HTTP.REQUEST", "192.0.2.50", null, "frontend=web;backend=app;server=app1")]
    [InlineData("haproxy-tcp", "PROXY.CONNECTION", "192.0.2.50", null, "frontend=raw;backend=rawapp;server=raw1")]
    [InlineData("squid-access", "PROXY.REQUEST", "192.0.2.50", "somchai", "cache_result=TCP_MISS")]
    [InlineData("squid-denied", "PROXY.DENIED", "192.0.2.50", "somchai", "cache_result=TCP_DENIED")]
    [InlineData("openvpn-auth-failed", "AUTH.FAILED", "192.0.2.50", null, "")]
    [InlineData("openvpn-connected", "VPN.CONNECTED", "192.0.2.50", "somchai", "")]
    [InlineData("strongswan-auth-failed", "AUTH.FAILED", null, "branch.example", "reason=MAC mismatched")]
    [InlineData("strongswan-connected", "VPN.CONNECTED", "192.0.2.50", "branch.example", "connection=site")]
    [InlineData("postfix-auth-failed", "AUTH.FAILED", "192.0.2.50", "somchai", "auth_method=PLAIN")]
    [InlineData("postfix-rejected", "MAIL.REJECTED", "192.0.2.50", null, "mail_from=alice@example.net;mail_to=x@other.example;smtp_stage=RCPT")]
    [InlineData("dovecot-auth-failed", "AUTH.FAILED", "192.0.2.50", "somchai", "attempts=1")]
    [InlineData("dovecot-login", "AUTH.LOGIN", "192.0.2.50", "somchai", "")]
    [InlineData("mysql-auth-failed", "AUTH.FAILED", "192.0.2.50", "root", "")]
    [InlineData("postgresql-auth-failed", "AUTH.FAILED", null, "postgres", "auth_method=password")]
    [InlineData("mssql-auth-failed", "AUTH.FAILED", "192.0.2.1", "sa", "")]
    [InlineData("cisco-ios-auth-failed", "AUTH.FAILED", "192.0.2.50", "admin", "reason=Login Authentication Failed")]
    [InlineData("cisco-ios-login", "AUTH.LOGIN", "192.0.2.50", "admin", "")]
    [InlineData("cisco-ios-config", "CONFIG.CHANGED", "192.0.2.50", "admin", "config_source=console;terminal=vty0")]
    [InlineData("cisco-ios-port", "NETWORK.PORT", null, null, "interface=GigabitEthernet0/1;port_state=down")]
    [InlineData("dropbear-auth-failed", "AUTH.FAILED", "192.0.2.50", "admin1", "")]
    [InlineData("hostapd-client", "NETWORK.WIFI", null, null, "client_mac=02:00:00:00:01:00;interface=wlan0;wifi_state=authenticated")]
    [InlineData("cisco-asa-user-rejected", "AUTH.FAILED", "192.0.2.50", "admin", "reason=Invalid password;cisco_message_id=113015")]
    [InlineData("cisco-asa-vpn-failed", "AUTH.FAILED", "192.0.2.50", "somchai", "vpn_group=DfltGrpPolicy")]
    [InlineData("cisco-asa-vpn-connected", "VPN.CONNECTED", "192.0.2.50", "somchai", "vpn_address=10.9.0.5;vpn_group=VPN")]
    [InlineData("cisco-ios-acl", "FIREWALL.ACTION.BLOCK", "192.0.2.50", null, "rule_name=101")]
    [InlineData("huawei-usg-native", "EXAMPLE_OVERFLOW", "192.0.2.50", "unknown", "attack_name=EXAMPLE overflow;device_action=Alert;rule_name=P1")]
    [InlineData("paloalto-globalprotect-failed", "AUTH.FAILED", "192.0.2.50", "somchai", "reason=Authentication failed: Invalid username or password;client_hostname=PC1")]
    [InlineData("paloalto-globalprotect-connected", "VPN.CONNECTED", "192.0.2.50", "somchai", "client_hostname=PC1")]
    [InlineData("paloalto-panos-signin", "AUTH.LOGIN", "192.0.2.50", "admin", "method=Web")]
    [InlineData("pfsense-login", "AUTH.LOGIN", "192.0.2.50", "admin", "")]
    [InlineData("mssql-login", "AUTH.LOGIN", "192.0.2.50", "sa", "")]
    [InlineData("mysql-login", "AUTH.LOGIN", "192.0.2.50", "somchai", "")]
    [InlineData("postgresql-login", "AUTH.LOGIN", "192.0.2.50", "postgres", "")]
    [InlineData("postfix-login", "AUTH.LOGIN", "192.0.2.50", "somchai", "")]
    [InlineData("aws-cloudtrail", "STOPLOGGING", "192.0.2.50", "somchai", "event_source=cloudtrail.amazonaws.com;aws_account=111122223333")]
    [InlineData("azure-activity", "MICROSOFT.KEYVAULTVAULTSDELETE", "192.0.2.50", "somchai", "resource_id=/SUBSCRIPTIONS/1/RESOURCEGROUPS/RG")]
    [InlineData("gcp-audit", "DELETESINK", "192.0.2.50", "somchai@example.com", "protoPayload.status.code=7")]
    [InlineData("azure-graph-activity", "MICROSOFT_GRAPH_ACTIVITY", "192.0.2.50", "66666666-7777-8888-9999-000000000000", "properties.userAgent=Mozilla/5.0")]
    [InlineData("aws-bedrock-invocation", "INVOKEMODEL", null, "arn:aws:sts::111122223333:assumed-role/app/somchai", "input_tokens=9;output_tokens=120")]
    [InlineData("github-webhook", "CREATE", null, "somchai", "repo=example/app;alert_severity=high")]
    [InlineData("google-gmail-log", "MAIL.MESSAGE", "192.0.2.50", "somchai@example.com", "mail_to=somying@example.net")]
    [InlineData("falco-text", "FALCO.ALERT", null, null, "falco_priority=Notice")]
    [InlineData("m365-unified-audit", "NEW_INBOXRULE", "192.0.2.50", "somchai@example.com", "object_id=rule1")]
    [InlineData("okta-system-log", "USER.SESSION.START", "192.0.2.50", "somchai@example.com", "outcome.result=FAILURE;outcome.reason=INVALID_CREDENTIALS")]
    [InlineData("github-audit", "REPO.DOWNLOAD_ZIP", "192.0.2.50", "somchai", "repo=example/app")]
    [InlineData("google-workspace-reports", "LOGIN_FAILURE", "192.0.2.50", "somchai@example.com", "event_type=login")]
    [InlineData("mariadb-audit-auth-failed", "AUTH.FAILED", "203.0.113.8", "bob", "reason=1045")]
    [InlineData("cisco-asa-signin-refused", "AUTH.FAILED", "203.0.113.8", "bob", "cisco_message_id=611102")]
    [InlineData("cisco-asa-ssh-refused", "AUTH.FAILED", "203.0.113.8", "bob", "cisco_message_id=315011")]
    [InlineData("cisco-asa-ike-refused", "AUTH.FAILED", "203.0.113.8", null, "cisco_message_id=713167")]
    [InlineData("caddy-access", "HTTP.REQUEST", "203.0.113.8", "bob", "http_host=www.example.com")]
    [InlineData("envoy-access", "HTTP.REQUEST", "203.0.113.8", null, "http_host=www.example.com")]
    [InlineData("iis-access", "HTTP.REQUEST", "203.0.113.8", null, "user_agent=Mozilla/5.0+(Windows+NT+10.0)")]
    [InlineData("iis-json-access", "HTTP.REQUEST", "203.0.113.8", null, "")]
    [InlineData("nginx-auth-failed", "AUTH.FAILED", "203.0.113.8", "bob", "reason=password mismatch")]
    [InlineData("nginx-error", "WEB.ERROR", "203.0.113.8", null, "http_host=localhost")]
    [InlineData("nginx-json-access", "HTTP.REQUEST", "203.0.113.8", null, "user_agent=curl/8")]
    [InlineData("nginx-proxy-manager", "HTTP.REQUEST", "203.0.113.8", null, "http_host=www.example.com")]
    [InlineData("traefik-access", "HTTP.REQUEST", "203.0.113.8", "-", "http_host=www.example.com")]
    [InlineData("carbon-black-alert", "EDR.ALERT", "192.0.2.15", "somchai", "")]
    [InlineData("carbon-black-connection", "NET.CONNECT", "192.0.2.15", "EXAMPLE\\somchai", "")]
    [InlineData("carbon-black-other", "EDR.TELEMETRY", null, "EXAMPLE\\somchai", "")]
    [InlineData("carbon-black-process", "PROCESS.START", null, "EXAMPLE\\somchai", "")]
    [InlineData("cisco-asa-command", "DEVICE.COMMAND", "192.0.2.50", "somchai", "command=show version")]
    [InlineData("cisco-asa-other", "FW.EVENT", null, "somchai", "message_id=502103")]
    [InlineData("cisco-duo-activity", "DUO.ACTIVITY", "192.0.2.50", "Somchai Example", "")]
    [InlineData("cisco-duo-administrator", "DUO.ADMIN", null, "Somchai Example", "")]
    [InlineData("cisco-duo-authentication", "DUO.SIGNIN", "192.0.2.15", "somchai", "")]
    [InlineData("cisco-ios-command", "DEVICE.COMMAND", null, "somchai", "command=interface GigabitEthernet0/1")]
    [InlineData("cisco-ios-other", "DEVICE.MESSAGE", null, "somchai", "")]
    [InlineData("cisco-network-visibility", "NET.CONNECT", "192.0.2.15", "EXAMPLE\\somchai", "DestinationHostname=files.example.com")]
    [InlineData("cisco-secure-application", "APP.ATTACK", "203.0.113.9", null, "")]
    [InlineData("cisco-secure-endpoint", "EDR.EVENT", "192.0.2.15", null, "")]
    [InlineData("cisco-secure-firewall-connection", "FW.CONNECTION", "192.0.2.10", null, "")]
    [InlineData("cisco-secure-firewall-file", "FW.FILE", "192.0.2.10", null, "")]
    [InlineData("cisco-secure-firewall-intrusion-text", "IDS.ALERT", "192.0.2.10", null, "rule_priority=1")]
    [InlineData("cisco-secure-firewall-intrusion", "IDS.ALERT", "192.0.2.10", null, "")]
    [InlineData("cisco-secure-firewall-malware", "FW.FILE", "192.0.2.10", null, "")]
    [InlineData("cloudfront-access", "HTTP.REQUEST", "192.0.2.10", null, "")]
    [InlineData("crowdstrike-fdr-other", "EDR.TELEMETRY", null, null, "")]
    [InlineData("crowdstrike-fdr-process-linux", "PROCESS.START", null, "somchai", "")]
    [InlineData("crowdstrike-fdr-process-macos", "PROCESS.START", null, "somchai", "")]
    [InlineData("crowdstrike-fdr-process-windows", "PROCESS.START", null, "somchai", "EventID=1;ParentImage=C:\\Windows\\explorer.exe;Image=C:\\Windows\\System32\\notepad.exe")]
    [InlineData("crowdstrike-identity", "IDENTITY.ALERT", "192.0.2.15", "EXAMPLE\\somchai", "")]
    [InlineData("crowdstrike-stream-other", "EDR.AUDIT", "192.0.2.50", "somchai@example.com", "")]
    [InlineData("iis-access-full", "HTTP.REQUEST", "198.51.100.9", null, "")]
    [InlineData("m365-defender-endpoint-alerts", "UNUSUAL_SIGN_IN_TIME", null, "somchai", "")]
    [InlineData("m365-defender-hunting-alerts", "DEFENDER.ALERT", null, null, "")]
    [InlineData("nginx-kv-access", "HTTP.REQUEST", "192.0.2.10", "-", "http_host=www.example.com")]
    [InlineData("nxlog-powershell", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-security-process", "WINDOWS.EVENT", null, "somchai", "")]
    [InlineData("nxlog-security", "WINDOWS.EVENT", null, "somchai", "")]
    [InlineData("nxlog-sysmon-create-remote-thread", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-sysmon-dns-query", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-sysmon-file-event", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-sysmon-image-load", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-sysmon-network-connection", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-sysmon-other", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-sysmon-process-access", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-sysmon-process-creation", "WINDOWS.EVENT", null, "EXAMPLE\\somchai", "")]
    [InlineData("nxlog-sysmon-registry-event", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("nxlog-windows-other", "WINDOWS.EVENT", null, "SYSTEM", "")]
    [InlineData("osquery-linux-process", "PROCESS.START", null, "1000", "")]
    [InlineData("osquery-macos-process", "PROCESS.START", null, "somchai", "CommandLine=ls -la;Image=/bin/ls")]
    [InlineData("osquery-result", "OSQUERY.RESULT", null, "somchai", "")]
    [InlineData("pingid", "MFA.EVENT", "192.0.2.15", "somchai", "")]
    [InlineData("suricata-eve-other", "IDS.RECORD", "198.51.100.20", null, "")]
    [InlineData("tetragon-process-exec", "PROCESS.START", null, "1000", "Image=/usr/bin/ls;CommandLine=/usr/bin/ls -la /srv;ParentCommandLine=/usr/bin/bash")]
    [InlineData("zeek-conn", "NET.FLOW", "192.0.2.10", null, "")]
    [InlineData("zeek-dce-rpc", "RPC.CALL", "192.0.2.10", null, "")]
    [InlineData("zeek-dns", "DNS.QUERY", "192.0.2.10", null, "dns_query=www.example.com")]
    [InlineData("zeek-http-body", "HTTP.REQUEST", "192.0.2.10", null, "")]
    [InlineData("zeek-http", "HTTP.REQUEST", "192.0.2.10", null, "http_host=www.example.com")]
    [InlineData("zeek-notice", "IDS.NOTICE", "192.0.2.10", null, "")]
    [InlineData("zeek-other", "NET.PROTOCOL", "192.0.2.10", null, "")]
    [InlineData("zeek-smb-files", "SMB.FILE", "192.0.2.10", null, "")]
    [InlineData("zeek-ssh", "SSH.SESSION", "192.0.2.10", null, "")]
    [InlineData("zeek-ssl", "TLS.SESSION", "192.0.2.10", null, "")]
    [InlineData("zscaler-web", "PROXY.REQUEST", "192.0.2.15", "somchai@example.com", "")]
    [InlineData("esxi-shell-command", "PROCESS.CREATE", null, "root", "CommandLine=esxcli software vib list")]
    [InlineData("esxi-event", "ESXI.EVENT", null, null, "event_type=vob.user.ssh.enabled")]
    [InlineData("esxi-login", "AUTH.LOGIN", "192.0.2.10", "root", "client_address=192.0.2.10")]
    [InlineData("esxi-auth-failed", "AUTH.FAILED", "192.0.2.10", "root", "client_address=192.0.2.10")]
    [InlineData("openssh-pam-failed", "AUTH.FAILED", "192.0.2.10", "test", "client_address=192.0.2.10;reason=Authentication failure")]
    [InlineData("laurel-process-start", "PROCESS.START", null, "root", "Image=/usr/bin/tail;CommandLine=tail -n5 /var/log/app.log;ParentImage=/usr/bin/bash")]
    [InlineData("samba-auth-failed", "AUTH.FAILED", "192.0.2.17", "nok", "reason=NT_STATUS_WRONG_PASSWORD")]
    [InlineData("cisco-ftd-connection", "FIREWALL.ACTION.BLOCK", "192.0.2.10", "somchai", "rule_name=No SMB out;device_action=Block")]
    [InlineData("cisco-ftd-intrusion", "FW.INTRUSION", "203.0.113.9", null, "signature_id=17279;alert_category=Web Application Attack")]
    [InlineData("cisco-ftd-file", "FW.FILE", "192.0.2.10", null, "file_name=setup.bin;device_action=Detect")]
    [InlineData("cisco-acl-more", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "rule_name=internet_in")]
    [InlineData("cisco-nxos-auth-failed", "AUTH.FAILED", "192.0.2.10", "admin", "client_address=192.0.2.10")]
    [InlineData("cisco-device-other", "DEVICE.MESSAGE", null, null, "facility=ETHPORT;message_name=IF_DOWN_LINK_FAILURE")]
    [InlineData("cisco-asa-service-refused", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "in_interface=outside")]
    [InlineData("cisco-asa-enable-refused", "AUTH.FAILED", "192.0.2.10", null, "client_address=192.0.2.10")]
    [InlineData("cisco-ise-admin-failed", "AUTH.FAILED", "192.0.2.10", "somchai", "message_code=51000")]
    [InlineData("cisco-ise-admin-login", "AUTH.LOGIN", "192.0.2.10", "somchai", "message_code=51001")]
    [InlineData("cisco-ise-event", "NAC.EVENT", null, "somchai", "message_code=5400;network_device=ap-1;reason=22040 Wrong password or invalid shared secret")]
    [InlineData("meraki-flow", "FIREWALL.ACTION.BLOCK", "192.0.2.11", null, "mac=00:00:5E:00:53:D8;device_action=deny")]
    [InlineData("meraki-url", "PROXY.REQUEST", "192.0.2.29", null, "url=http://www.example.com/news")]
    [InlineData("meraki-security", "IDS.NOTICE", "203.0.113.12", null, "signature_id=1:29708:4;device_action=blocked;rule_name=BROWSER-IE example memory corruption attempt detected")]
    [InlineData("meraki-event", "DEVICE.MESSAGE", "192.0.2.70", "somchai@example.com", "event_type=8021x_eap_success")]
    [InlineData("sonicwall-signin-failed", "AUTH.FAILED", "192.0.2.10", "admin", "message_id=30")]
    [InlineData("sonicwall-signin", "AUTH.LOGIN", "192.0.2.10", "admin", "message_id=29")]
    [InlineData("sonicwall-event", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "message_id=36;in_interface=X1;device_action=drop")]
    [InlineData("stormshield-sns", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "log_type=filter;rule_name=block_in")]
    [InlineData("juniper-srx-deny", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "rule_name=deny-all;src_zone=untrust")]
    [InlineData("juniper-srx-session", "FW.SESSION", "192.0.2.10", "somchai", "rule_name=web;dst_zone=untrust")]
    [InlineData("juniper-srx-text", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "device_action=denied")]
    [InlineData("juniper-srx-threat", "IDS.NOTICE", "203.0.113.9", null, "attack_name=HTTP:MISC:EXAMPLE;device_action=DROP")]
    [InlineData("juniper-sshd-failed", "AUTH.FAILED", "203.0.113.9", "root", "client_address=203.0.113.9")]
    [InlineData("ivanti-vpn-failed", "AUTH.FAILED", "203.0.113.9", "somchai", "reason=Wrong Password;realm=Users")]
    [InlineData("ivanti-vpn-connected", "VPN.CONNECTED", "203.0.113.9", "somchai", "realm=Users;role=Staff")]
    [InlineData("ivanti-vpn-event", "VPN.EVENT", "203.0.113.9", "somchai", "realm=Users")]
    [InlineData("citrix-adc-failed", "AUTH.FAILED", "203.0.113.9", "somchai", "reason=Invalid password")]
    [InlineData("citrix-adc-connected", "VPN.CONNECTED", "203.0.113.9", "somchai", "virtual_server=192.0.2.5:443")]
    [InlineData("citrix-adc-event", "DEVICE.MESSAGE", "192.0.2.10", null, "module=TCP;event_type=CONN_TERMINATE")]
    [InlineData("f5-bigip-login", "AUTH.LOGIN", "192.0.2.10", "somchai", "role=Administrator")]
    [InlineData("f5-afm-network", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "rule_name=drop_rest;device_action=Drop")]
    [InlineData("aruba-cx-login-failed", "AUTH.FAILED", "192.0.2.10", "somchai", "event_id=4656")]
    [InlineData("aruba-cx-event", "DEVICE.MESSAGE", "192.0.2.10", "somchai", "event_id=5209;message_level=INFO")]
    [InlineData("sophos-utm-auth-failed", "AUTH.FAILED", "203.0.113.9", "admin", "caller=webadmin;reason=DENIED")]
    [InlineData("sophos-utm-event", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "log_type=packetfilter;rule_name=60001")]
    [InlineData("fortimanager-login-failed", "AUTH.FAILED", "192.0.2.10", "somchai", "log_id=0001010019")]
    [InlineData("fortimanager-event", "DEVICE.MESSAGE", "192.0.2.10", "somchai", "log_id=0001010018;log_subtype=system")]
    [InlineData("fortimail-log", "MAIL.EVENT", "203.0.113.9", null, "log_type=spam;sender=news@example.net;recipient=somchai@example.com")]
    [InlineData("qnap-login-failed", "AUTH.FAILED", "192.0.2.33", "somchai", "method=Samba")]
    [InlineData("qnap-nas-log", "STORAGE.EVENT", "192.0.2.33", "somchai", "event_type=Read;file_name=Public/plan.docx")]
    [InlineData("synology-login-failed", "AUTH.FAILED", "192.0.2.112", "somchai", "client_address=192.0.2.112")]
    [InlineData("infoblox-login-failed", "AUTH.FAILED", "192.0.2.10", "somchai", "reason=Login_Denied")]
    [InlineData("infoblox-login", "AUTH.LOGIN", "192.0.2.10", "somchai", "role=admin-group")]
    [InlineData("snort-fast-alert", "IDS.NOTICE", "192.0.2.10", null, "signature_id=2100366;rule_priority=3")]
    [InlineData("exchange-imap-pop-failed", "AUTH.FAILED", "203.0.113.9", "somchai", "reason=AuthFailed:LogonDenied")]
    [InlineData("exchange-smtp-failed", "AUTH.FAILED", "203.0.113.9", null, "client_address=203.0.113.9")]
    [InlineData("envoy-access-text", "HTTP.REQUEST", "192.0.2.28", null, "http_host=www.example.com;user_agent=curl/8.10.1")]
    [InlineData("openvpn-tls-error", "VPN.REFUSED", "203.0.113.9", null, "")]
    [InlineData("paloalto-panos-other", "DEVICE.MESSAGE", "192.0.2.10", "somchai", "log_type=CONFIG;command=set")]
    [InlineData("paloalto-panos-audit", "DEVICE.MESSAGE", null, "somchai", "method=gui-op;result=success")]
    [InlineData("huawei-usg-policy", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "src_zone=untrust;rule_name=default")]
    [InlineData("huawei-usg-session", "FW.SESSION", "192.0.2.10", null, "rule_name=Internet Access;reason=aged-out")]
    [InlineData("sangfor-ngaf-fwlog", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "log_type=WAF;attack_type=HTTP error page filter;device_action=Denied")]
    [InlineData("watchguard-firebox", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "device_action=Deny;in_interface=External")]
    [InlineData("barracuda-waf-network", "FIREWALL.ACTION.BLOCK", "203.0.113.9", null, "rule_name=MGMT_RULE")]
    [InlineData("barracuda-waf-access", "HTTP.REQUEST", "203.0.113.9", null, "http_host=www.example.com")]
    [InlineData("apache-error-process", "WEB.SERVER", null, null, "error_code=AH00051;module=core")]
    [InlineData("crowdstrike-fdr-dns", "DNS.QUERY", null, null, "EventID=22;QueryName=www.example.com;Image=\\chrome.exe")]
    [InlineData("crowdstrike-fdr-network", "NET.CONNECT", "192.0.2.15", null, "EventID=3;Image=\\chrome.exe")]
    [InlineData("crowdstrike-identity-risk", "IDENTITY.RISK", null, "EXAMPLE\\somchai", "risk_level=MEDIUM;risk_factor=WEAK_PASSWORD_POLICY")]
    [InlineData("google-drive-activity", "DRIVE.EVENT", "203.0.113.9", "somchai@example.net", "drive_action=edit;visibility=shared_externally")]
    [InlineData("java-vm-log", "JAVA.VM", null, null, "log_tags=exceptions")]
    [InlineData("moveit-sftp", "SFTP.EVENT", null, null, "logger=SILUser.ExecuteAuthenticators")]
    [InlineData("splunk-audit", "SIEM.AUDIT", null, "mali", "audit_action=search;result=granted")]
    [InlineData("splunk-es-risk", "SIEM.RISK", null, "mali", "risk_score=49.0;risk_object=pc-07.example.com;mitre_technique=T1112")]
    [InlineData("splunk-es-risk-process", "SIEM.RISK", null, "mali", "EventID=1;Image=\\notepad.exe;ParentImage=C:\\Windows\\explorer.exe;risk_score=56.0")]
    [InlineData("splunk-stream-dns", "DNS.QUERY", "192.0.2.10", null, "dns_query=www.example.com;dns_type=A")]
    [InlineData("splunk-stream-flow", "NET.FLOW", "192.0.2.10", null, "bytes_sent=2616;BytesReceived=220")]
    [InlineData("splunk-stream-http", "HTTP.REQUEST", null, null, "http_host=www.example.com")]
    [InlineData("teamcity-server", "TEAMCITY.EVENT", null, null, "logger=s.buildServer.ACTIVITIES.AUDIT")]
    [InlineData("tomcat-catalina", "WEB.SERVER", null, null, "logger=com.example.web.Filter.doFilter")]
    [InlineData("windchill-method-server", "HTTP.REQUEST", "192.0.2.50", null, "query=id=7")]
    [InlineData("aurora-agent", "EDR.ALERT", null, "EXAMPLE\\mali", "rule_name=Example Rule;risk_level=medium")]
    public void First_Sample_Gives_The_Event_The_Address_And_The_Fields(string pack, string eventName, string? ip, string? user, string fields)
    {
        DecodedLogResult result = Pipeline.Decode(Samples(pack)[0]);

        Assert.Equal("Pack:" + pack, result.DecoderName);
        Assert.Equal(eventName, result.EventName);
        Assert.Equal(ip ?? "", result.ClientIp ?? "");
        Assert.Equal(user ?? "", result.UserId ?? "");
        foreach (string[] field in fields.Split(';', StringSplitOptions.RemoveEmptyEntries).Select(f => f.Split('=', 2)))
        {
            Assert.Equal(field[1], result.ExtractedFields[field[0]]);
        }
    }

    /// <summary>Suricata writes "/" as "\/"; the web rules look for the path as it was sent, in the whole record.</summary>
    [Fact]
    public void A_Path_With_Escaped_Slashes_In_Json_Is_Kept_As_It_Was_Sent()
    {
        DecodedLogResult result = Pipeline.Decode("""{"timestamp":"2026-12-31T08:00:00.000000+0700","event_type":"http","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","http":{"hostname":"www.example.com","url":"\/admin\/list","http_method":"GET","status":200}}""");
        Assert.Equal(("Pack:suricata-eve-http", "webserver"), (result.DecoderName, result.LogSourceCategory));
        Assert.Contains("\"/admin/list\"", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_Virus_In_The_Bracket_Layout_Of_Huawei_Has_Its_Own_Field()
    {
        DecodedLogResult result = Pipeline.Decode(Samples("huawei-usg-native")[1]);
        Assert.Equal(("EXAMPLE.VIRUS", "192.0.2.50"), (result.EventName, result.ClientIp));
        Assert.Equal(("EXAMPLE.Virus", "Block"), (result.ExtractedFields["virus-name"], result.ExtractedFields["device_action"]));
    }

    /// <summary>Text that a visitor chose must not name another address, or a block order would go to the wrong one.</summary>
    [Theory]
    [InlineData("2026-12-30 20:13:49.77 Logon       Login failed for user 'a'. Reason: b [CLIENT: 203.0.113.9]'. Reason: Could not find a login. [CLIENT: 192.0.2.1]", "192.0.2.1")]
    [InlineData("<22>Dec 30 20:11:46 mx dovecot: imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 4 secs) (auth_failed): user=<a>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.1>, method=PLAIN, rip=192.0.2.50, lip=192.0.2.1, session=<B>", "192.0.2.50")]
    [InlineData("2026-12-30T20:15:00.123456Z 12 [Note] [MY-010926] [Server] Access denied for user 'a'@'203.0.113.9' (using password: YES)'@'192.0.2.50' (using password: YES)", "192.0.2.50")]
    [InlineData("2026-12-30 20:15:00.000 UTC [77] 203.0.113.9(1)@payroll FATAL:  password authentication failed for user \"203.0.113.9(1)\"", "")]
    [InlineData("2026-12-30 20:15:00.000 UTC [77] 203.0.113.9 x@postgres FATAL:  password authentication failed for user \"203.0.113.9 x\"", "")]
    [InlineData("2026-12-30 20:15:00.000 UTC [77] 203.0.113.9 x@postgres LOG:  connection authorized: user=203.0.113.9 x database=postgres", "")]
    [InlineData("2026-12-30 20:15:00.000 UTC [77] 192.0.2.50(5123) x@postgres LOG:  connection authorized: user=x database=postgres", "192.0.2.50")]
    [InlineData("<188>53: Dec 30 20:14:59.123: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: x] [Source: 203.0.113.9] [Source: 192.0.2.50] [localport: 22] [Reason: Login Authentication Failed] at 20:14:59 ICT Wed Dec 30 2026", "192.0.2.50")]
    [InlineData("<189>54: Dec 30 20:14:59.123: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: x] [Source: 203.0.113.9] [Source: 192.0.2.50] [localport: 22] at 20:14:59 ICT Wed Dec 30 2026", "192.0.2.50")]
    [InlineData("<84>Dec 30 20:02:00 ap dropbear[1]: Bad password attempt for 'a' from 203.0.113.9:1' from 192.0.2.50:42426", "192.0.2.50")]
    [InlineData("<35>Dec 30 20:03:58 fw audit[1]: /index.php: Web GUI authentication error for 'a' from 203.0.113.9' from 192.0.2.50", "192.0.2.50")]
    [InlineData("<37>Dec 30 20:03:58 php-fpm[1]: /index.php: webConfigurator authentication error for user 'a' from: 203.0.113.9' from: 192.0.2.50", "192.0.2.50")]
    [InlineData("search text: Login failed for user 'x'. Reason: y [CLIENT: 203.0.113.9]", "")]
    [InlineData("{\"level\":\"info\",\"ua\":\"[client 203.0.113.9] ModSecurity: Access denied [id \\\"1\\\"] [msg \\\"a\\\"]\"}", "")]
    [InlineData("{\"level\":\"info\",\"ua\":\"[client \\\"203.0.113.9\\\"] Coraza: Access denied [id \\\"1\\\"] [msg \\\"a\\\"]\"}", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment by bob: warning: x[203.0.113.9]: SASL LOGIN authentication failed: x", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: /index.php: Web GUI authentication error for 'root' from 203.0.113.9", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: a] [Source: 203.0.113.9]", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: a] [Source: 203.0.113.9]", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: %SEC-6-IPACCESSLOGP: list 101 denied tcp 203.0.113.9(50000) -> 10.0.5.1(22), 1 packet", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (203.0.113.9)", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: %%10SHELL/5/SHELL_LOGINFAIL: SSH user a failed to log in from 203.0.113.9 on VTY0..", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: Bad password attempt for 'root' from 203.0.113.9:1", "")]
    [InlineData("<166>Jan  1 10:00:00 asa-01 %ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = a : user IP = 203.0.113.9 : user IP = 192.0.2.50", "192.0.2.50")]
    [InlineData("<166>Jan  1 10:00:00 asa-01 %ASA-6-716039: Group <G> User <a> IP <203.0.113.9> Authentication: rejected, Session Type: WebVPN.> IP <192.0.2.50> Authentication: rejected, Session Type: WebVPN.", "192.0.2.50")]
    [InlineData("<166>Jan  1 10:00:00 asa-01 %ASA-6-716038: Group <G> User <a> IP <203.0.113.9> Authentication: successful, Session Type: WebVPN.> IP <192.0.2.50> Authentication: successful, Session Type: WebVPN.", "192.0.2.50")]
    [InlineData("1,2027/01/01 10:00:00,001801000001,GLOBALPROTECT,0,2561,2027/01/01 10:00:00,vsys1,gateway-auth,login,LDAP,,\"a,TH,PC1,203.0.113.9,\",TH,PC1,192.0.2.50,0.0.0.0,0.0.0.0,0.0.0.0,hid,sn,6.1,Windows,\"Windows\",1,,,\"no\",failure,,0,,0,GP,1,0x0", "192.0.2.50")]
    [InlineData("1,2027/01/01 10:03:00,001801000001,SYSTEM,auth,2560,2027/01/01 10:03:00,,auth-fail,,0,0,auth,medium,\"failed authentication for user 'User a logged in via Web from 203.0.113.9 using https'.  Reason: Invalid username/password. From: 192.0.2.50.\",1,0x0,0,0,0,0,,pa", "192.0.2.50")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: comment: Successful login for user 'admin' from: 203.0.113.9 (Local Database)", "")]
    [InlineData("2026-12-30 20:15:00.000 UTC [77] FATAL:  password authentication failed for user \"203.0.113.9(1) [7] LOG:  connection authorized: user=a database=b\"", "")]
    [InlineData("20261230 20:15:00,db01,a,192.0.2.50,12,0,CONNECT,203.0.113.9,,1045", "")]
    [InlineData("<13>Dec 30 20:15:00 web app[1]: 3F2A0000: client=x[203.0.113.9], sasl_method=LOGIN, sasl_username=a", "")]
    [InlineData("{\"CreationTime\":\"2026-12-30T08:05:05\",\"RecordType\":6,\"Operation\":\"FileDownloaded\",\"Workload\":\"OneDrive\",\"ClientIP\":\"[2001:db8::5]:443\",\"UserId\":\"a@example.com\",\"ObjectId\":\"ClientIP 203.0.113.9\"}", "2001:db8::5")]
    [InlineData("<188>Jan  1 2027 10:00:00 USG6600 %%01IPS/4/DETECT(l)[5]:An intrusion was detected. (SyslogId=1, VSys=\"public\", Policy=\"P1\", SrcIp=192.0.2.50, DstIp=10.0.0.5, SrcPort=4000, DstPort=80, SrcZone=untrust, DstZone=trust, User=\"a, SrcIp=203.0.113.9\", Protocol=TCP, Application=\"HTTP\", Profile=\"ips\", SignName=\"x\", SignId=1, Severity=high, Action=Block)", "192.0.2.50")]
    [InlineData("<166>Jan 01 2027 10:00:00 asa-01 : %ASA-6-716039: Group <G> User <a 203.0.113.9> IP <192.0.2.50> Authentication: rejected, Session Type: WebVPN.", "192.0.2.50")]
    public void Text_From_A_Visitor_Cannot_Name_Another_Address(string line, string expected)
    {
        DecodedLogResult result = Pipeline.Decode(line);
        Assert.NotEqual(Forged, result.ClientIp);
        Assert.Equal(expected, result.ClientIp ?? "");
    }

    /// <summary>A record with more fields than an entry keeps loses the ones nobody asked for, not the ones that the pack names.</summary>
    [Fact]
    public void A_Record_With_Too_Many_Fields_Keeps_The_Ones_That_The_Pack_Names()
    {
        string line = Samples("aws-cloudtrail")[0];
        string many = string.Join(",", Enumerable.Range(0, 90).Select(i => $"\"aaa{i}\":\"x\""));
        IReadOnlyDictionary<string, string> few = Pipeline.DecodeToEntry(line).Attributes!, full = Pipeline.DecodeToEntry("{" + many + "," + line.Trim()[1..]).Attributes!;
        Assert.Equal(few["eventSource"], full["eventSource"]);
        Assert.Equal(few["logsource.product"], full["logsource.product"]);
        Assert.Contains("aaa0", full.Keys);
    }

    /// <summary>Every reader of text that the product ships, so that a new one cannot be left out of the tests below.</summary>
    public static TheoryData<string> AllPacks => new(Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "decoder-packs"), "*.yml", SearchOption.AllDirectories)
        .Where(f => File.ReadAllText(f).Contains("primitive: regex", StringComparison.Ordinal)).Select(f => Path.GetFileNameWithoutExtension(f)).Order(StringComparer.Ordinal));

    /// <summary>A visitor can put any product's line in a user agent; the line of the product that logged it stays that product's.</summary>
    [Theory]
    [MemberData(nameof(AllPacks))]
    public void A_Line_Quoted_In_Another_Products_Line_Does_Not_Take_It_Over(string pack)
    {
        foreach (string sample in Samples(pack))
        {
            foreach (string quoted in new[] { sample, sample[(sample.IndexOf(": ", StringComparison.Ordinal) + 1)..].Trim(), sample[(sample.IndexOf('>') + 1)..] })
            {
                string json = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string> { ["client_ip"] = "192.0.2.77", ["message"] = "request", ["user_agent"] = "Mozilla " + quoted });
                foreach (string line in new[]
                {
                    "CEF:0|Example|Firewall|1|100|Test|8|src=192.0.2.77 requestClientApplication=Mozilla " + quoted,
                    "LEEF:1.0|Example|Firewall|1|100|src=192.0.2.77\tuserAgent=Mozilla " + quoted,
                    json,
                    "<13>Dec 30 20:15:00 web shop[1]: 192.0.2.77 agent=Mozilla " + quoted,
                })
                {
                    Assert.False(Pipeline.Decode(line).DecoderName == "Pack:" + pack, line);
                }
            }
        }
    }

    /// <summary>Nginx writes the address after text of the request and before the referrer, so a line that names two is not read.</summary>
    [Theory]
    [InlineData("(Value: `", "(Value: `[id \"1\"] [msg \"a\"] [uri \"/\"] [unique_id \"1\"] [ref \"x\"], client: 203.0.113.9, server: x ")]
    [InlineData(", server: ", ", server: x [id \"1\"] [msg \"a\"] [uri \"/\"] [unique_id \"1\"] [ref \"x\"], client: 203.0.113.9, server: ")]
    public void A_Second_Address_In_A_ModSecurity_Line_Of_Nginx_Is_Not_Used(string at, string forged)
    {
        string line = Samples("modsecurity-nginx-detected")[0];
        Assert.Contains(at, line, StringComparison.Ordinal);
        Assert.NotEqual(Forged, Pipeline.Decode(line.Replace(at, forged, StringComparison.Ordinal)).ClientIp);
    }

    /// <summary>The same line as the network sends it and as rsyslog writes it to a file, with the old and the ISO 8601 time.</summary>
    [Theory]
    [MemberData(nameof(AllPacks))]
    public void A_Line_Of_A_Syslog_File_Is_Read_Like_The_One_From_The_Network(string pack)
    {
        foreach (string sample in Samples(pack))
        {
            var m = System.Text.RegularExpressions.Regex.Match(sample, @"^(<\d+>)[A-Z][a-z]{2} +\d+ [\d:]+ (.*)$");
            if (!m.Success)
            {
                continue;
            }

            DecodedLogResult expected = Pipeline.Decode(sample);
            foreach (string header in new[] { "Dec 30 20:15:00 ", "2026-12-30T20:15:00.123456+07:00 ", m.Groups[1].Value + "2026-12-30T20:15:00.123456+07:00 " })
            {
                DecodedLogResult result = Pipeline.Decode(header + m.Groups[2].Value);
                Assert.Equal((expected.DecoderName, expected.EventName, expected.ClientIp, expected.UserId, expected.Hostname), (result.DecoderName, result.EventName, result.ClientIp, result.UserId, result.Hostname));
            }
        }
    }

    [Fact]
    public void A_Line_Of_A_Syslog_File_Keeps_Its_Time_And_One_That_No_Reader_Knows_Is_A_Syslog_Event()
    {
        DecodedLogResult query = Pipeline.Decode("2026-12-30T20:15:00.123456+07:00 gw dnsmasq[7160]: query[A] www.lab.example from 192.0.2.50");
        Assert.Equal(new DateTimeOffset(2026, 12, 30, 13, 15, 0, TimeSpan.Zero).AddMicroseconds(123456), query.TimestampUtc);

        // The old time has no zone: better the time of receipt than one that is hours off.
        Assert.Null(Pipeline.Decode("Dec 30 20:15:00 gw dnsmasq[7160]: query[A] www.lab.example from 192.0.2.50").TimestampUtc);

        DecodedLogResult application = Pipeline.Decode("2026-12-30T20:15:00Z INFO chat: Bad password attempt for 'a' from 203.0.113.9:1");
        Assert.Equal("RAW.LOG", application.EventName);

        DecodedLogResult unknown = Pipeline.Decode("2026-12-30T20:15:00.123456+07:00 gw backup[1]: copied 4 files");
        Assert.Equal(("SyslogRfcDecoder", "SYSLOG.EVENT", "gw", "backup", "copied 4 files"), (unknown.DecoderName, unknown.EventName, unknown.Hostname, unknown.ApplicationName, unknown.Message));
    }

    [Fact]
    public void Syslog_Without_A_Host_Name_And_Epoch_Seconds_With_A_Fraction_Are_Read()
    {
        DecodedLogResult noHost = Pipeline.Decode("<30>Dec 30 20:15:00 cron[77]: job started");
        Assert.Equal("cron", noHost.ApplicationName);
        Assert.True(string.IsNullOrEmpty(noHost.Hostname));

        // A line with a host name keeps it, also when the program has no process id.
        DecodedLogResult withHost = Pipeline.Decode("<30>Dec 30 20:15:00 gw charon: 12[IKE] hello");
        Assert.Equal(("gw", "charon"), (withHost.Hostname, withHost.ApplicationName));

        string squid = Samples("squid-access")[0];
        long ms = (long)(decimal.Parse(squid.Split(' ')[0], System.Globalization.CultureInfo.InvariantCulture) * 1000m);
        Assert.Equal(DateTimeOffset.FromUnixTimeMilliseconds(ms), Pipeline.Decode(squid).TimestampUtc);
    }

    // -------------------------------------------------------------------------
    // The shipped rules on these events
    // -------------------------------------------------------------------------

    private static (SigmaRuleEngine Engine, Dictionary<string, string> FileById) Rules()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (!Directory.Exists(Path.Combine(dir!.FullName, "rules", "identity")))
        {
            dir = dir.Parent;
        }

        string root = Path.Combine(dir.FullName, "rules");
        var rules = Directory.GetFiles(root, "*.yml", SearchOption.AllDirectories)
            .ToDictionary(f => Path.GetFileNameWithoutExtension(f), f => SigmaRuleParser.ParseYaml(File.ReadAllText(f)));
        var engine = new SigmaRuleEngine();
        engine.RegisterRules(rules.Values);
        return (engine, rules.ToDictionary(r => r.Value.Id, r => r.Key));
    }

    /// <summary>auditd writes down every command; using a key or reading the list of accounts is daily work, printing a secret is not.</summary>
    [Fact]
    public void Everyday_Commands_That_Auditd_Records_Match_Nothing_And_A_Printed_Key_Does()
    {
        const string Head = "type=EXECVE msg=audit(1798790000.100:77): ";
        string[][] hits = Run(new[]
        {
            Head + "argc=4 a0=\"ssh\" a1=\"-i\" a2=\"/home/somchai/.ssh/id_rsa\" a3=\"deploy@192.0.2.5\"",
            Head + "argc=4 a0=\"cmp\" a1=\"-s\" a2=\"shadow.bak\" a3=\"/etc/shadow\"",
            Head + "argc=3 a0=\"grep\" a1=\"somchai\" a2=\"/etc/passwd\"",
            Head + "argc=2 a0=\"cat\" a1=\"/home/somchai/.ssh/id_rsa\"",
        });
        Assert.All(hits[..3], Assert.Empty);
        Assert.Contains("ai_agent_credential_exfiltration", hits[3]);
    }

    private static string[][] Run(IEnumerable<string> lines)
    {
        var (engine, files) = Rules();
        return lines.Select(l => engine.Evaluate(Pipeline.DecodeToEntry(l)).Select(m => files[m.RuleId]).ToArray()).ToArray();
    }

    // -------------------------------------------------------------------------
    // Security products and sign-ins of Cisco ASA, MikroTik, Palo Alto and Entra ID
    // -------------------------------------------------------------------------

    private static string[] Lines(string file) => File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Fixtures", "DecoderPacks", file))
        .Where(l => l.Length > 0 && l[0] != '#').ToArray();

    /// <summary>One digit for each sample line: 1 where the product itself reports an attack as high or critical.</summary>
    [Theory]
    [InlineData("crowdstrike-falcon-json.jsonl", "11")]
    [InlineData("sentinelone-cef.samples.txt", "11")]
    [InlineData("sentinelone-json.jsonl", "1")]
    [InlineData("m365-defender-alerts.jsonl", "1")]
    [InlineData("suricata-eve-json.jsonl", "10000000000")]
    [InlineData("fortigate-syslog.samples.txt", "010")]
    [InlineData("sangfor-ngaf-syslog.samples.txt", "11")]
    [InlineData("checkpoint-cef.samples.txt", "01")]
    [InlineData("checkpoint-syslog-kv.samples.txt", "00")] // A blocked connection, even one of a rule that is rated high, is no attack report.
    [InlineData("checkpoint-syslog-native.samples.txt", "0")]
    [InlineData("huawei-usg-syslog.samples.txt", "01")]
    [InlineData("sophos-firewall-kv.samples.txt", "010")] // the last is a failed sign-in of an administrator
    [InlineData("paloalto-panos-threat.samples.txt", "1")]
    [InlineData("paloalto-panos-traffic.samples.txt", "00")]
    [InlineData("cisco-asa-deny.samples.txt", "0000")]
    public void Only_What_A_Security_Product_Rates_High_Matches_The_Alert_Rule(string file, string expected) =>
        Assert.Equal(expected, string.Concat(Run(Lines(file)).Select(m => m.Contains("security_product_alert") ? '1' : '0')));

    [Theory]
    [InlineData("crowdstrike-falcon-json.jsonl", 0, "\"SeverityName\":\"High\"", "\"SeverityName\":\"Medium\"")]
    [InlineData("sentinelone-cef.samples.txt", 1, "Blocked|7|", "Blocked|3|")]
    [InlineData("m365-defender-alerts.jsonl", 0, "\"severity\":\"high\"", "\"severity\":\"informational\"")]
    [InlineData("fortigate-syslog.samples.txt", 1, "severity=\"critical\"", "severity=\"low\"")]
    [InlineData("sangfor-ngaf-syslog.samples.txt", 0, "level=high", "level=low")]
    [InlineData("checkpoint-cef.samples.txt", 1, "Injection|High|", "Injection|Low|")]
    [InlineData("huawei-usg-syslog.samples.txt", 1, "severity=high", "severity=low")]
    [InlineData("sophos-firewall-kv.samples.txt", 1, "severity=\"High\"", "severity=\"Low\"")]
    [InlineData("paloalto-panos-threat.samples.txt", 0, ",high,", ",informational,")]
    public void The_Same_Report_Rated_Low_Does_Not(string file, int line, string high, string low)
    {
        string sample = Lines(file)[line];
        Assert.Contains(high, sample, StringComparison.Ordinal);
        Assert.DoesNotContain("security_product_alert", Run([sample.Replace(high, low, StringComparison.Ordinal)])[0]);
    }

    /// <summary>
    /// FortiGate writes level=warning for a virus that it found, and Sophos priority=Warning for each IPS record. The forms are those
    /// of the vendors' log guides; the values are made up.
    /// </summary>
    [Theory]
    [InlineData(FortiVirus + "eventtype=\"infected\" level=\"warning\" action=\"blocked\" virus=\"EXAMPLE\" msg=\"File is infected.\"", true)]
    [InlineData(FortiVirus + "eventtype=\"oversize\" level=\"notice\" action=\"passthrough\" msg=\"Size limit is exceeded.\"", false)]
    [InlineData(SophosOld + "log_type=\"IDP\" log_component=\"Signatures\" log_subtype=\"Drop\" priority=Warning rule_priority=1 signature_msg=\"EXAMPLE overflow\" src_ip=203.0.113.66 dst_ip=192.0.2.5", true)]
    [InlineData(SophosOld + "log_type=\"IDP\" log_component=\"Signatures\" log_subtype=\"Detect\" priority=Warning rule_priority=5 signature_msg=\"EXAMPLE query\" src_ip=203.0.113.66 dst_ip=192.0.2.5", false)]
    [InlineData(SophosOld + "log_type=\"ATP\" log_component=\"Firewall\" log_subtype=\"Alert\" priority=Notice protocol=\"TCP\" sourceip=203.0.113.66 destinationip=192.0.2.5 threatname=C2/Example", true)]
    [InlineData(SophosOld + "log_type=\"Anti-Virus\" log_component=\"FTP\" log_subtype=\"Virus\" priority=Critical virus=\"EXAMPLE\" src_ip=203.0.113.66 dst_ip=192.0.2.5", true)]
    [InlineData(SophosOld + "log_type=\"Anti-Virus\" log_component=\"FTP\" log_subtype=\"Allowed\" priority=Information virus=\"\" src_ip=203.0.113.66 dst_ip=192.0.2.5", false)]
    [InlineData(SophosOld + "log_type=\"Heartbeat\" log_component=\"Endpoint\" log_subtype=\"Information\" priority=Notice ep_ip=203.0.113.66 ep_health=Green", false)]
    public void Reports_That_Always_Carry_A_Low_Rating_Are_Judged_By_Their_Other_Fields(string line, bool expected)
    {
        Assert.Equal(expected, Run([line])[0].Contains("security_product_alert"));
        if (expected)
        {
            Assert.Equal("203.0.113.66", Pipeline.Decode(line).ClientIp);
        }
    }

    private const string FortiVirus = "date=2026-12-27 time=11:20:49 devname=\"FGT\" devid=\"FG1\" logid=\"0211008192\" type=\"utm\" subtype=\"virus\" vd=\"root\" srcip=203.0.113.66 dstip=192.0.2.5 srcport=44356 dstport=80 service=\"HTTP\" ";
    private const string SophosOld = "device=\"SFW\" date=2026-12-27 time=16:20:34 timezone=\"+07\" device_name=\"XG\" device_id=X1 log_id=020703406001 ";

    /// <summary>One digit for each sample line: 1 for a refused sign-in.</summary>
    [Theory]
    [InlineData("cisco-asa-auth.samples.txt", "01010")]
    [InlineData("mikrotik-routeros-auth.samples.txt", "01010000")]
    [InlineData("paloalto-panos-system.samples.txt", "1")]
    [InlineData("m365-entra-signinlogs.jsonl", "10")]
    public void A_Refused_Sign_In_Of_A_Network_Device_Is_Counted_By_The_Burst_And_Spraying_Rules(string file, string expected)
    {
        string[] lines = Lines(file);
        Assert.Equal(expected, string.Concat(Run(lines).Select(m => m.Contains("network_device_auth_failure") ? '1' : '0')));

        foreach (string line in lines.Where((_, i) => expected[i] == '1'))
        {
            Assert.Contains("brute_force_burst_correlation", Run(Enumerable.Repeat(line, 10))[9]);
            string user = Pipeline.Decode(line).UserId!;
            Assert.Contains("password_spraying_correlation", Run(Enumerable.Range(1, 5).Select(i => line.Replace(user, "user" + i, StringComparison.Ordinal)))[4]);
        }

        // network_access_refused: a VPN sign-in that MikroTik refused without naming an address (<476>). It is shown, and not counted for a source.
        foreach (string line in lines.Where((_, i) => expected[i] == '0'))
        {
            Assert.All(Run(Enumerable.Repeat(line, 12)), m => Assert.Empty(m.Except(["network_device_admin_signin_from_internet", "network_access_refused"])));
        }
    }

    [Theory]
    [InlineData("50126", true)]
    [InlineData("50053", true)]
    [InlineData("50074", false)] // Asks for the second factor: a step of a normal sign-in.
    [InlineData("50140", false)] // "Stay signed in?"
    public void Only_A_Wrong_Password_Counts_For_Entra(string code, bool counted) =>
        Assert.Equal(counted, Run([Lines("m365-entra-signinlogs.jsonl")[0].Replace("50126", code, StringComparison.Ordinal)])[0].Contains("network_device_auth_failure"));

    [Theory]
    [InlineData("%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 192.0.2.5 : user = user{0}")]
    [InlineData("1,2026/04/15 10:03:00,001801000001,SYSTEM,auth,2560,2026/04/15 10:03:00,vsys1,auth-fail,p,0,0,authd,high,failed authentication for user 'user{0}'. Reason: Invalid credentials.,1,0x0,0,0,0,0,vsys1,pa-bkk-01")]
    public void Refused_Sign_Ins_Of_Devices_Without_An_Address_Are_Not_Counted(string line) => Refused_Sign_Ins_Without_An_Address_Are_Not_Counted_As_One_Source(line);

    [Theory]
    [InlineData("\"failed authentication for user 'soc.admin'. Reason: Invalid username/password. auth profile 'corp', vsys 'vsys1', server profile 'ad', From: 192.0.2.50.\"", "soc.admin", "192.0.2.50")]
    [InlineData("failed authentication for user 'soc.admin'.  Reason: Invalid username/password. From: 192.0.2.50.", "soc.admin", "192.0.2.50")]
    [InlineData("User 'soc.admin' failed authentication.  Reason: Invalid username/password From: 2001:db8::5.", "soc.admin", "2001:db8::5")]
    [InlineData("\"failed authentication for user 'a'. From: 203.0.113.9.'. Reason: Invalid credentials From: 192.0.2.50.\"", null, "192.0.2.50")]
    [InlineData("\"failed authentication for user 'a'. From: 203.0.113.9.'. Reason: Invalid credentials.\"", "", "")]
    [InlineData("\"failed authentication for user 'a\"\",x From: 203.0.113.9.'. Reason: Invalid credentials From: 192.0.2.50.\"", null, "192.0.2.50")]
    [InlineData("\"Commit job succeeded, From: 203.0.113.9.\"", "", "")]
    public void Palo_Alto_Names_The_User_And_The_Address_At_The_End(string text, string? user, string ip)
    {
        DecodedLogResult result = Pipeline.Decode($"<14>Apr 15 10:03:00 pa-fw01 1,2026/04/15 10:03:00,001801000001,SYSTEM,auth,2560,2026/04/15 10:03:00,vsys1,auth-fail,admin-profile,0,0,authd,high,{text},700020,0x0,0,0,0,0,vsys1,pa-bkk-01,0,2026-04-15T10:03:00.000+07:00");
        Assert.Equal(("Pack:paloalto-panos-system", "AUTH_FAIL", "pa-bkk-01", "Error"), (result.DecoderName, result.EventName, result.Hostname, result.Severity));
        Assert.Equal(text.Trim('"').Replace("\"\"", "\"", StringComparison.Ordinal), result.Message.Replace("\"\"", "\"", StringComparison.Ordinal));
        Assert.Equal(ip, result.ClientIp ?? "");
        if (user is not null)
        {
            Assert.Equal(user, result.UserId ?? "");
        }
    }

    public static TheoryData<string> SignInPacks => new(
        "pfsense-auth-failed", "opnsense-auth-failed", "apache-auth-failed", "openvpn-auth-failed", "strongswan-auth-failed", "postfix-auth-failed",
        "dovecot-auth-failed", "mysql-auth-failed", "postgresql-auth-failed", "mssql-auth-failed", "cisco-ios-auth-failed", "dropbear-auth-failed",
        "cisco-asa-user-rejected", "cisco-asa-vpn-failed", "paloalto-globalprotect-failed");

    [Theory]
    [MemberData(nameof(SignInPacks))]
    public void Every_Refused_Sign_In_With_An_Address_Matches_The_Rule_That_The_Burst_Rule_Counts(string pack) =>
        Assert.All(Samples(pack).Zip(Run(Samples(pack))), x =>
        {
            if (string.IsNullOrEmpty(Pipeline.Decode(x.First).ClientIp))
            {
                Assert.DoesNotContain("service_auth_failure", x.Second);
            }
            else
            {
                Assert.Equal(["service_auth_failure"], x.Second);
            }
        });

    /// <summary>Ingestion gives an event without an address the address of the log's sender: ten users who mistype are not an attack by it.</summary>
    [Theory]
    [InlineData("<30>Dec 30 20:07:21 gw charon: 07[IKE] EAP method EAP_MSCHAPV2 failed for peer user{0}")]
    [InlineData("2026-12-30 20:19:29.858 UTC [71] FATAL:  password authentication failed for user \"user{0}\"")]
    public void Refused_Sign_Ins_Without_An_Address_Are_Not_Counted_As_One_Source(string line)
    {
        var (engine, _) = Rules();
        for (int i = 0; i < 12; i++)
        {
            TumLogEntry entry = Pipeline.DecodeToEntry(string.Format(System.Globalization.CultureInfo.InvariantCulture, line, i));
            entry.ClientIp = "192.0.2.77";
            Assert.All(engine.Evaluate(entry), m => Assert.Equal((false, Tum.Trust.Security.Core.Models.Sigma.SigmaRuleLevel.Low), (m.IsCorrelation, m.Level)));
        }
    }

    [Fact]
    public void The_Tenth_Refused_Sign_In_From_One_Address_Is_A_Burst()
    {
        string[][] hits = Run(Enumerable.Repeat(Samples("dovecot-auth-failed")[0], 10));
        Assert.All(hits[..9], m => Assert.DoesNotContain("brute_force_burst_correlation", m));
        Assert.Contains("brute_force_burst_correlation", hits[9]);
    }

    [Fact]
    public void Five_Names_From_One_Address_Is_Spraying()
    {
        string line = Samples("mssql-auth-failed")[0];
        string[][] hits = Run(Enumerable.Range(1, 5).Select(i => line.Replace("'sa'", $"'user{i}'", StringComparison.Ordinal)));
        Assert.DoesNotContain("password_spraying_correlation", hits[3]);
        Assert.Contains("password_spraying_correlation", hits[4]);
    }

    [Theory]
    [InlineData("modsecurity-blocked")]
    [InlineData("coraza-blocked")]
    [InlineData("bunkerweb-denied")]
    public void The_Tenth_Request_That_A_Waf_Refused_Is_A_Burst(string pack)
    {
        string[][] hits = Run(Enumerable.Repeat(Samples(pack)[0], 10));
        Assert.All(hits, m => Assert.Contains("waf_request_blocked", m));
        Assert.All(hits[..9], m => Assert.DoesNotContain("waf_block_burst_correlation", m));
        Assert.Contains("waf_block_burst_correlation", hits[9]);
    }

    [Theory]
    [InlineData("openvpn-connected")]
    [InlineData("strongswan-connected")]
    [InlineData("dovecot-login")]
    [InlineData("cisco-ios-port")]
    [InlineData("hostapd-client")]
    [InlineData("isc-dhcpd")]
    [InlineData("kea-dhcp4")]
    [InlineData("dnsmasq-query")]
    [InlineData("pfsense-filterlog")]
    [InlineData("opnsense-filterlog")]
    [InlineData("postfix-rejected")]
    [InlineData("pihole-blocked")]
    [InlineData("apache-error")]
    [InlineData("haproxy-tcp")]
    public void Everyday_Lines_Match_Nothing(string pack) => Assert.All(Run(Samples(pack)), Assert.Empty);

    /// <summary>One of the questions asks for the whole zone (AXFR), and its address is a public one: noted, while the others stay quiet.</summary>
    [Fact]
    public void Only_The_Question_For_A_Whole_Zone_From_Outside_Is_Noted()
    {
        string[] lines = Samples("bind-query").ToArray();
        Assert.All(lines.Zip(Run(lines)), x => Assert.Equal(x.First.Contains(" IN AXFR ") ? ["dns_server_probed"] : [], x.Second));
    }

    /// <summary>
    /// The address in the samples of cisco-ios-login and squid-access is a public one, two lines of bind-denied refuse the copy of a whole zone,
    /// and one line of squid-denied refuses a user by name.
    /// </summary>
    [Theory]
    [InlineData("cisco-ios-login", "network_device_admin_signin_from_internet", 1)]
    [InlineData("bind-denied", "dns_zone_transfer_refused", 2)]
    [InlineData("squid-access", "proxy_used_from_internet", 4)]
    [InlineData("squid-denied", "proxy_signin_refused", 1)]
    public void Lines_That_Look_Ordinary_But_Show_A_Risk_Match_One_Rule(string pack, string rule, int count) =>
        Assert.Equal(Enumerable.Repeat(rule, count), Run(Samples(pack)).SelectMany(m => m));

    [Fact]
    public void A_Network_Administrator_Who_Signs_In_From_A_Private_Address_Matches_Nothing()
    {
        string line = Samples("cisco-ios-login")[0];
        Assert.All(Run([line.Replace(Pipeline.Decode(line).ClientIp!, "10.0.0.5", StringComparison.Ordinal)]), Assert.Empty);
    }

    /// <summary>The answer 554 is not an HTTP status: read as one, the addresses in the line count as leaked data and a refused mail alerts.</summary>
    [Fact]
    public async System.Threading.Tasks.Task Refused_Mail_Is_Not_Searched_For_Leaked_Data()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tumlog_test_" + Guid.NewGuid().ToString("N"));
        try
        {
            var engine = new Tum.Trust.Security.Infrastructure.Logging.TumLogEngine(options: new TumLogOptions { StorageDirectory = dir });
            foreach (string line in Samples("postfix-rejected"))
            {
                TumLogEntry stored = await engine.LogAsync(Pipeline.DecodeToEntry(line));
                Assert.Empty(stored.OutboundLeaks);
                Assert.Matches("^55[04]$", stored.Attributes!["smtp_status"]);
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>A pattern is compiled at the first line of its product; lines that arrive meanwhile must wait, not fall through.</summary>
    [Fact]
    public void Lines_That_Arrive_At_Once_For_A_Pack_Not_Used_Yet_Are_All_Read()
    {
        string line = Samples("modsecurity-blocked")[0];
        for (int round = 0; round < 10; round++)
        {
            LogDecoderPipeline fresh = CreatePipeline();
            var names = new string?[32];
            System.Threading.Tasks.Parallel.For(0, names.Length, i => names[i] = fresh.Decode(line).EventName);
            Assert.All(names, n => Assert.Equal("WAF.BLOCK", n));
        }
    }

    /// <summary>One long value (the body of a request) must not hide the address and the path of the whole record.</summary>
    [Theory]
    [InlineData(40_000, true)]
    [InlineData(900_000, true)]
    [InlineData(1_100_000, false)]   // over a megabyte it stays unread
    public void A_Json_Record_Over_The_Limit_Is_Read_With_Its_Long_Values_Cut(int length, bool read)
    {
        string line = Samples("zeek-http")[0].TrimEnd('}') + ",\"post_body\":\"" + new string('A', length) + "\"}";
        DecodedLogResult result = Pipeline.Decode(line);
        Assert.Equal(read ? "Pack:zeek-http" : "RawFallback", result.DecoderName);
        Assert.Equal(read ? "192.0.2.10" : "", result.ClientIp ?? "");
        Assert.True(result.RawLog.Length <= LogDecoderPipeline.MaxRawLogLength);
    }

    /// <summary>"client=192.0.2.15, server=..." : the comma belongs to the separator, not to the address.</summary>
    [Fact]
    public void A_Comma_After_A_Bare_Value_Is_Not_Part_Of_It()
    {
        DecodedLogResult result = Pipeline.Decode("time=1796040000.5, client=192.0.2.15, server=www.example.com, status=200, uri_path=/index.html");
        Assert.Equal("Pack:nginx-kv-access", result.DecoderName);
        Assert.Equal(("192.0.2.15", "www.example.com", 200), (result.ClientIp, result.ExtractedFields["http_host"], result.StatusCode));
    }

    /// <summary>A sensor that gives a program by name alone: the folder of a program of Windows, else only the backslash the rules look for.</summary>
    [Theory]
    [InlineData("rundll32.exe", @"C:\Windows\System32\rundll32.exe")]
    [InlineData("chrome.exe", @"\chrome.exe")]
    [InlineData(@"\\Device\\HarddiskVolume3\\Windows\\hh.exe", @"C:\Windows\hh.exe")]
    [InlineData(@"\\Device\\HarddiskVolume3\\Data\\a.exe", @"\Device\HarddiskVolume3\Data\a.exe")]
    public void A_Program_Of_An_Endpoint_Sensor_Is_Written_As_Windows_Does(string sent, string read)
    {
        DecodedLogResult result = Pipeline.Decode(Samples("crowdstrike-fdr-dns")[0].Replace("chrome.exe", sent, StringComparison.Ordinal));
        Assert.Equal(read, result.ExtractedFields["Image"]);
    }

    /// <summary>A registry event of an endpoint sensor: one name for key and value, and a number as Sysmon writes it.</summary>
    [Fact]
    public void A_Registry_Event_Of_An_Endpoint_Sensor_Is_Written_As_Sysmon_Does()
    {
        DecodedLogResult result = Pipeline.Decode(Samples("crowdstrike-fdr-registry-windows")[0].Replace("\"RegStringValue\":\"2\"", "\"RegNumericValue\":\"1\"", StringComparison.Ordinal));
        Assert.Equal(("13", @"HKLM\SOFTWARE\Example\Version", "DWORD (0x00000001)"), (result.ExtractedFields["EventID"], result.ExtractedFields["TargetObject"], result.ExtractedFields["Details"]));
    }
}
