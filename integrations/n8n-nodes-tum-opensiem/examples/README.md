# Which firewalls and WAFs the examples cover

Every example blocks one IPv4 address on `block-ip`, takes it back on `unblock-ip`, asks the product afterwards whether that is so, and reports `failed` when it is not. AWS WAF, Cisco FMC and Infoblox Threat Defense are not asked again: there the answer to the change itself counts. Anything that is not a single IPv4 address is refused and reported as `failed`; only the OPNsense example also takes IPv6.

**How it was tested** says what is proven:

- **Real**: ran against the vendor's own software. *With traffic* means that another machine really could not connect after the order, and could again after the release. Where a version is named, the whole chain ran on 1 January 2027: a person approved the block in ALAK (an alert of a playbook, and a card of the hunt), n8n 2.50.24 ran the example as it is here, the attacker could not connect while another client could, and after the release it could again. On a router or packet filter, a connection that was already open stopped too.
- **Simulator**: not run on a device. It ran in a real n8n against a stand-in written from the vendor's documentation, and the requests were compared with the published documentation again on 1 January 2027. Fortinet's needs a login, so for FortiGate only its community forum was read; that a `shun` works over HTTP is not stated for Cisco ASA. The product itself has not been seen to obey. Try it on a test device first, and please tell us what you find.

## Direct orders

Import the file, select the credential, replace the `example.internal` address and every `YOUR_…` value. Give n8n an account of its own with only the right named here.

| Product | Example | Prepare on the product | Credential in n8n | How it was tested |
| :--- | :--- | :--- | :--- | :--- |
| MikroTik RouterOS 7 | [mikrotik](block-ip-mikrotik.workflow.json) | see the [package README](../README.md#prepare-the-firewall) | Basic Auth | Real, with traffic: RouterOS 7.25.3 (CHR) |
| OPNsense | [opnsense](block-ip-opnsense.workflow.json) | see the [package README](../README.md#prepare-the-firewall) | Basic Auth: key, secret | Real, with traffic, also IPv6: OPNsense 26.7 |
| Linux nftables | [nftables](block-ip-nftables.workflow.json) | [below](#linux-nftables) | SSH private key | Real, with traffic: nftables 1.0.9 on Ubuntu 24.04 |
| CrowdSec | [crowdsec](block-ip-crowdsec.workflow.json) | `cscli machines add n8n`; a bouncer enforces the decision | Custom Auth: `{"body":{"machine_id":"n8n","password":"…"}}` | Real, with traffic: CrowdSec 1.8.3 with the firewall bouncer 0.0.38 (nftables). The bouncer asks every 10 seconds, so a block takes that long after `succeeded` |
| VyOS | [vyos](block-ip-vyos.workflow.json) | address group `TUM-BLOCKED` with the entry `192.0.2.1`, a drop rule with it as source above the rule that accepts established connections, `service https api rest` and a key | Custom Auth: `{"body":{"key":"…"}}` | Real, with traffic: VyOS rolling 2027.01.01 |
| HAProxy | [haproxy](block-ip-haproxy.workflow.json) | Data Plane API; an empty file `tum-blocked.map` in its `maps_dir` and `http-request deny if { src,map_str(<that file>) -m found }` in the frontend. The API account can change all of HAProxy | Basic Auth | Real, with traffic: HAProxy 3.2.31, Data Plane API 3.2.24. A blocked client gets 403 |
| BunkerWeb 1.6 | [bunkerweb](block-ip-bunkerweb.workflow.json) | API service on; a user that is not an admin with `ban_read`, `ban_created` and `ban_delete` on `bans`; raise `API_RATE_LIMIT_AUTH`, 10 sign-ins a minute is too few for an attack from many addresses | Basic Auth | Real, with traffic: BunkerWeb 1.6.20. A blocked client gets 403 |
| Windows Firewall | [windows](block-ip-windows.workflow.json) | OpenSSH Server with PowerShell as `DefaultShell`. The account must be an administrator, so let its key in from n8n's address only (`from="…"`). Group Policy can overrule local rules | SSH private key | Real: the active rules; no traffic was sent |
| FortiGate (FortiOS 7) | [fortigate](block-ip-fortigate.workflow.json) | address group `tum-blocked` with one placeholder address; a deny policy with it as source above the policies that accept, with `match-vip` on; a REST API admin with read and write on firewall addresses only | Header Auth: `Authorization` = `Bearer …` | Simulator |
| Palo Alto PAN-OS | [paloalto](block-ip-paloalto.workflow.json) | dynamic address group that matches the tag `tum-blocked`, a deny rule with it as source; a role with XML API *User-ID Agent* and *Operational Requests* | Header Auth: `X-PAN-KEY` | Simulator |
| Cisco Secure Firewall (FMC 7.0+) | [cisco-fmc](block-ip-cisco-fmc.workflow.json) | dynamic object, used as source in a block rule and deployed once | Basic Auth | Simulator |
| Cisco ASA | [cisco-asa](block-ip-cisco-asa.workflow.json) | HTTP server for the n8n machine only. A `shun` is lost when the ASA restarts | Basic Auth | Simulator |
| pfSense with the REST API package | [pfsense](block-ip-pfsense.workflow.json) | host alias `tum_blocked` with the entry `192.0.2.1`, a block rule on WAN with it as source | Header Auth: `X-API-Key` | Simulator |
| UniFi | [unifi](block-ip-unifi.workflow.json) | IP list with the entry `192.0.2.1`, a block policy with it as source | Header Auth: `X-API-KEY` | Simulator |
| Cisco Meraki MX | [meraki](block-ip-meraki.workflow.json) | policy object group in a deny rule. Check that the rule also covers the ports you forward to the inside. Connections that are already open may live on | Cisco Meraki API | Simulator |
| Cisco IOS-XE | [cisco-ios-xe](block-ip-cisco-ios-xe.workflow.json) | RESTCONF on; `object-group network TUM-BLOCKED` with `host 192.0.2.1`, denied as source in the access list of the interface. Not saved to the startup configuration | Basic Auth | Simulator |
| Stormshield SNS 5 | [stormshield](block-ip-stormshield.workflow.json) | REST API on; a key with *Blacklist management*. It takes 64 addresses at most and refuses the next | Header Auth: `Authorization` = `Bearer …` | Simulator |
| Azure Firewall | [azure-firewall](block-ip-azure-firewall.workflow.json) | IP Group `tum-blocked` in a deny rule; *Network Contributor* on that group only. A change takes minutes | Microsoft Azure Monitor OAuth2, with *Azure Management* as its resource | Simulator |
| AWS WAF | [aws-waf](block-ip-aws-waf.workflow.json) | IP set `tum-blocked` in a blocking rule; `wafv2:GetIPSet` and `wafv2:UpdateIPSet` on it. Set your region in the address | AWS | Independent imitation of AWS (moto), not AWS itself |
| Google Cloud Armor | [cloud-armor](block-ip-cloud-armor.workflow.json) | security policy on the backend service; it needs room for one rule per address. These rules get numbers from 1,000,000,000 up, so an allow rule with a lower number wins | Google Service Account, set up for use in the HTTP Request node, with the scope `https://www.googleapis.com/auth/compute` | Simulator, without Google's sign-in |
| Cloudflare | [cloudflare](block-ip-cloudflare.workflow.json) | API token with *Account Firewall Access Rules: Edit* | Cloudflare API | Simulator |
| Fastly | [fastly](block-ip-fastly.workflow.json) | ACL that the active service's VCL refuses; 1,000 entries at most. The documentation does not promise more than 100 in one answer, so check a release yourself once the list is longer | Header Auth: `Fastly-Key` | Simulator |
| F5 BIG-IP | [f5](block-ip-f5.workflow.json) | address data group `tum_blocked`, an iRule that drops its members. Save the configuration yourself (`tmsh save sys config`): changes are lost when the device restarts | F5 Big-IP API | Simulator |
| Imperva Cloud WAF | [imperva](block-ip-imperva.workflow.json) | IP policy that blocks, applied to the sites, with one placeholder address | Imperva WAF API | Simulator |
| Imperva SecureSphere | [imperva-securesphere](block-ip-imperva-securesphere.workflow.json) | IP group `tum-blocked` in a blocking policy | Basic Auth | Simulator |
| Barracuda WAF | [barracuda](block-ip-barracuda.workflow.json) | one service per workflow, its IP reputation filter on. Behind a load balancer this would block the load balancer | Custom Auth: `{"body":{"username":"…","password":"…"}}` | Simulator |
| Infoblox NIOS | [infoblox](block-ip-infoblox.workflow.json) | response policy zone `tum-blocked.rpz`; NIOS 8.6 or newer | Basic Auth | Simulator |
| Infoblox Threat Defense | [infoblox-threat-defense](block-ip-infoblox-threat-defense.workflow.json) | custom list in a security policy that blocks | Header Auth: `Authorization` = `Token …` | Simulator |

**Infoblox is not a firewall.** These two stop your own machines from finding an address *by name*. They do not drop packets, so they do not stop an attacker who comes in from the internet. Use a firewall for that.

**One order at a time.** pfSense, UniFi, Azure, Meraki and Imperva Cloud only take the whole list back, so two orders at once can undo each other. The examples read the list again a few seconds later and repeat a lost change, but a slow answer from the product can still come after that check, and a block that quickly follows a release of the same address can be undone. Start n8n with `N8N_CONCURRENCY_PRODUCTION_LIMIT=1` for these five; it holds for every workflow of that n8n. Keep a list that only n8n writes: a person who edits it at the same moment can lose an entry too.

**Bans that BunkerWeb made itself.** An unblock names only the address, so it can also end a ban that BunkerWeb had put on it. CrowdSec keeps them apart: only our own ban is removed, and the address stays blocked while CrowdSec has one too.

**A block without an end.** A block that a person approved has none. CrowdSec, BunkerWeb and Stormshield want one, so they get ten years.

## A list that the firewall fetches

[`block-ip-list`](block-ip-list.workflow.json) keeps the blocked addresses in an n8n data table and serves them as plain text, one per line, at `https://<n8n>/webhook/tum-blocked.txt` with Basic Auth. The firewall needs no account for n8n, and one list serves many firewalls. The price is time: an order takes effect at the firewall's next fetch, and `succeeded` means *on the list*, not *on the firewall*. The list always holds `192.0.2.1`, an address for documentation, because some products mishandle an empty one.

The workflow was tested in a real n8n. No firewall has been seen fetching it yet; this is what the vendors document:

| Product | Where to enter it |
| :--- | :--- |
| Sophos Firewall 21+ | third-party threat feeds |
| Check Point R81.20+ | Network Feed object |
| SonicWall | dynamic external address group |
| WatchGuard, Zyxel | external block list; both need a recent firmware |
| Juniper SRX | dynamic address feed; may want an archive in place of plain text |
| Cisco Secure Firewall | Security Intelligence list |
| BunkerWeb | `BLACKLIST_IP_URLS` |
| OpenWrt | a `config ipset` with `loadfile`, filled by cron, then `fw4 reload-sets` |
| NGINX | cron writes `deny <address>;` lines, then `nginx -t` and a reload |
| ModSecurity, Coraza | cron writes the list to a file for `@ipMatchFromFile`, then a reload |
| FortiGate, Palo Alto, OPNsense, pfSense, VyOS | external feed, external dynamic list, URL table alias, remote group |

## Not covered

- **Akamai**: every request needs its own signature and every change an activation of up to ten minutes.
- **Zscaler Internet Access**: it filters what your users open, not who attacks you, and an activation publishes every administrator's pending changes.
- **Azure WAF** and **Azure Front Door**: a change rewrites the whole policy.
- **SafeLine, Sangfor, Huawei USG, Hillstone**: no public vendor documentation of the calls was found that is good enough to build on.

### Linux nftables

Copy [`tum-block.sh`](tum-block.sh) to the server. It is the only command that the account may run as root, and it accepts nothing but `add` or `delete` and one IPv4 address:

```sh
sudo install -o root -g root -m 755 tum-block.sh /usr/local/sbin/tum-block
echo 'n8n ALL=(root) NOPASSWD: /usr/local/sbin/tum-block' | sudo tee /etc/sudoers.d/n8n
```

It makes a table of its own, `inet tum`, and leaves other rules alone. The set is empty again after a restart of the server.
