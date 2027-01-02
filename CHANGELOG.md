# Changelog

All notable changes to ALAK (`TUMOhm/alak`, called TUM-OpenSIEM up to 2.1.1) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Cloud connectors fetch by themselves:** every connector that is enabled under Integrations is now synced about every five minutes. **Connectors you enabled before the update, GitHub and Docker for example, begin to fetch too**; disable those you only want to run by hand, or set `Siem:CloudConnectorSyncIntervalMinutes` to `0`. The Microsoft connectors can sign in as an application with a client secret, so that no token has to be pasted every hour. Tested against stubs, not against a real tenant. See [Connector packs](docs/features/CONNECTOR_PACKS.md#automatic-sync).
- **Okta and Microsoft Entra connectors:** under Integrations, ALAK can now fetch the Okta System Log and the Entra audit and sign-in logs, page by page and without gaps or doubles after a restart, so that the rules for them see attacks. Tested against stubs, not against a real tenant. See [Connector packs](docs/features/CONNECTOR_PACKS.md#okta-and-microsoft-entra).
- **"Not an attack":** a button next to each alert on the overview stops that alert for 30, 90 or 365 days. It covers the same rules on the same computer by the same program, or from the same address when the program is not known. If the event also matches another serious rule, the alert still comes. Undo it under "Response & Blocking". See [Silence an alert](docs/features/INCIDENT_MANAGEMENT.md#silence-an-alert-implemented).
- **Approve an AI recommendation and it is carried out:** approving an AI card now sends the order (block an address, end the sessions of a user, isolate a computer) through the automation of your playbook that has the same step. Before, it was only recorded. The card says beforehand which playbook will do it, or that you must do it yourself, and **Response & Blocking** lists all cards that wait. Addresses such as `0.0.0.0`, addresses on a `neverBlock` list and computers without an agent are refused.
- **Tried with recordings of real attacks:** about 2,300 public recordings were judged, and what they showed was mended. Of the 698 that were set aside for the last check, 160 raise an alert and 303 match a rule (136 and 225 before). See [What the built-in rules detect](docs/features/DETECTION_COVERAGE.md).
- **Windows events as text:** the form in which a Splunk forwarder sends them is read.
- **824 new detection rules, 878 in all:** Windows, Linux, firewalls, switches, wireless, VPN, web servers, databases, mail, AWS, Azure, Google Cloud, Microsoft 365, Google Workspace, Okta, GitHub, Kubernetes and industrial controllers. Of 278 recorded Windows attacks, 208 now raise an alert (53 before), and ordinary logs of Windows and Linux computers still raise none. See [What the built-in rules detect](docs/features/DETECTION_COVERAGE.md).
- **More Windows logs by default:** the agent also reads Microsoft Defender, PowerShell, Remote Desktop, remote management (WinRM), WMI, BITS, printer drivers and program compatibility. Of the print log it reads only added drivers, never the names of printed documents. A computer with its own list of logs keeps that list.
- **Two signs on one computer:** 38 rules that only mark an event, such as a cleared log or a shell that accepts a connection, now raise a critical alert when two different ones match on the same Windows computer within half an hour. Your own counting rules can do the same with `field: RuleId`; see [Sigma rules](docs/features/SIGMA_INTEGRATION.md#counting-different-rules).
- **Device faults:** a firewall that reports a memory, power or failover fault is marked, for FortiGate, Palo Alto, Cisco ASA and Cisco IOS.
- **Faster rules:** the engine skips a rule when an event lacks a word, an event number or a field that the rule needs. This works for your own rules too.
- **Linux agent:** it can report program starts, outbound connections and opens of credential files as they happen, so that a web server starting a shell raises the critical alert on Linux too. Off by default; program starts and connections need `bpftrace`. Passwords on command lines are masked on the computer, on Windows too. See [Kernel sensor](docs/features/AGENT_KERNEL_SENSOR.md).
- **Linux agent on Ubuntu 22.04:** program starts and connections are also reported with the `bpftrace` 0.14 that Ubuntu 22.04 ships; before, 0.17 was needed.
- **Decoy files (Linux):** name a file in `decoyFiles` and the agent fills it with made-up passwords; whoever opens it raises a critical alert. None by default.
- **Program starts on Windows:** the agent installer asks whether to turn on Windows' own process log (event 4688 with command lines), use a Sysmon that is already installed, or change nothing. Nothing is turned on without an answer; an unattended install answers with `ALAK_AGENT_PROCESS_LOG`. `--process-log` changes the choice later, `--status` shows whether program starts are visible, and `--uninstall` puts the earlier settings back.
- **Faster install on Windows:** the install commands download the agent without PowerShell's progress bar, which slowed Windows PowerShell 5.1 many times.
- **Alert when part of an agent stops:** the agent now reports the state of each of its collectors (Windows Event Log, systemd journal, log files, file integrity, YARA, Falco, network connections, kernel sensor, decoy files). If one that worked stops while the agent goes on, you get one alert. Needs the new agent; see [Log Ingestion](docs/features/LOG_INGESTION.md#7-silent-agents-and-stopped-collectors-implemented).
- **Console, what each computer can see:** the details of an agent list its collectors, with the reason when one does not work and the number of lost events. The list of agents marks those where something that is switched on does not work.
- **Update the agents from the console:** the Endpoints page shows which agents are old and updates them with one button. A few computers go first, the others follow when those run well, and the update stops by itself when it goes wrong. An agent accepts only a signed, newer release. It can also run without the button; that is off by default. Agents of 2.x need one update by hand first. See [Upgrading](docs/UPGRADE.md#agents-on-your-computers).
- **Update an installed agent in place:** `alak-agent --upgrade`, run as administrator or root on the computer, replaces the agent there and keeps its settings and identity, so no new enrollment is needed. If the new agent does not reach the server within two minutes, the earlier one is put back.
- **103 more log readers, 177 in all:** AWS CloudTrail, the Azure activity log, Google Cloud audit logs, the Microsoft 365 unified audit log, Okta, GitHub, Google Workspace, the access logs of Caddy, Traefik, Envoy, IIS, Nginx Proxy Manager and Nginx in JSON, the error log of Nginx, refused sign-ins of MariaDB and Cisco ASA, VPN sign-ins of Cisco ASA and GlobalProtect, access lists of Cisco IOS, a second layout of Huawei firewalls, and accepted sign-ins of Palo Alto, pfSense, SQL Server, MariaDB (audit plugin), PostgreSQL and Postfix. Also Zeek, Cisco Duo, Secure Endpoint and Secure Firewall, CrowdStrike, Carbon Black, osquery, Tetragon, NXLog, PingID, Zscaler, CloudFront, Falco and VMware ESXi. Some follow public recordings, the others the documented layouts; none was tried on a real product by us; see [the known limits](docs/features/DECLARATIVE_DECODER_PACKS.md#known-limits).
- **What the firewall did:** events of Check Point, FortiGate, Huawei, Palo Alto, Sangfor and Sophos firewalls carry the product's own word, such as `blocked` or `detected`, in the field `device_action`, so that a rule can tell a stopped attack from one that got through.
- **Linux audit log:** commands run with `sudo`, process titles, files, new users and groups, loaded kernel modules and changes to auditing itself are now read. Text that auditd writes as hex is readable.
- **Linux agent, connections:** a connection names the account that opened it, and says when the file of the program was deleted.
- **Kubernetes:** the event of a new pod says whether it is privileged, uses the process list, the network or a folder of the node, or asks for more rights. The role of a new binding and the user that somebody acts as are fields too.

### Changed
- **Lines of a Linux syslog file:** a line such as `Jan  1 10:00:00 host program[1]: text` that no reader knows is now an event of the source `linux` / `syslog` with the program and its process id. Before, it was a raw line without a source. Searches and own rules that look for `RAW.LOG` no longer find these lines.
- **Microsoft Entra audit log:** the message of an event is now the whole record, so that rules can search the changed values. The name of the activity is still the event name.
- **The agent has the ALAK name on the computer too:** the program is `alak-agent`, its service on Linux `alak-agent`, its task on Windows `AlakAgent`, and the settings are in `/etc/alak-agent` or `C:\ProgramData\AlakAgent`. An agent of 2.x keeps working with the new server. `--upgrade`, and the install commands of the console, move it to the new names with its settings; nothing of the old one is left. The files of a release are named `alak-agent-...`.
- **Settings are named `ALAK_...`:** environment variables and `.env` entries that began with `TUM_` now begin with `ALAK_`, for example `ALAK_ADMIN_PASSWORD`. The old names keep working; if both are set, the new one counts. `scripts/upgrade.sh` renames them in `.env` after the new version runs, and puts the old file back if you go back. Containers, volumes, images, folders and stored logs keep their names.
- **Image and containers are called ALAK:** `docker ps` shows `alak`, `alak-clickhouse` and the image `ghcr.io/tumohm/alak`. An upgrade with `scripts/upgrade.sh` or the update button changes them by itself, and `--restore` changes them back. Each release is still published as `ghcr.io/tumohm/tum-opensiem` too.
- **Alert titles:** an event that matches several rules is now named after the gravest one. Before, a critical alert could carry the title of a lead.
- **Rules for secret files and deletions:** what the Linux agent sees programs do in ordinary work no longer matches "AI Agent Unauthorized Credential and Secret Exfiltration Probe", "Autonomous AI Agent Unauthorized Tool and Command Abuse" or "Web Directory and Path Traversal Probe": a sign-in or `sudo` that opens `/etc/shadow`, `ssh` that uses its key, a package tool that deletes its temporary folder. Printing or sending such a file, and deleting a system folder, still match.
- **Web servers that start a shell:** ordinary mail that a PHP program sends through `/usr/sbin/sendmail` no longer raises this alert or the lead "Shell Run As A Web Service Account". Any other option or command in it still does.
- **.NET 10 LTS:** The server, agent and libraries now build on .NET 10 (`global.json` `10.0.405`). `Tum.Log` also still targets .NET 8 for applications that use it as a package. The container image is now based on Ubuntu 24.04 instead of Debian 12, because Microsoft publishes no Debian image for .NET 10.

### Fixed
- **n8n:** an order to block that somebody recorded and sends again within five minutes no longer blocks an address that you released. The MikroTik workflow reports an address that is blocked already as blocked, and its guide names the rights that RouterOS wants. Barracuda, F5 and Palo Alto follow the vendors' documents more closely. Install the package again and import these workflows again. Blocking was tried with real traffic on seven products; see [the list](integrations/n8n-nodes-tum-opensiem/examples/README.md).
- **Detection:** text that is encoded two or three times and MySQL's `/*!50000UNION*/` no longer hide an attack from the rules; access logs with an escaped quote in them, and Apache's `vhost_combined`, are read; the level `informational` no longer counts as medium; fields with a space in their name (`Threat Name` of Microsoft Defender) can be used in rules as `ThreatName`.
- **Fewer false alerts:** an ordinary `../` in an address, a program in `Program Files` that reads the list of processes, and `cat /etc/passwd` no longer raise a critical alert.
- **Changes to ALAK itself:** when somebody weakened ALAK (a suppression, a deleted rule or playbook, a shorter retention, the emergency switch for data residency), it was recorded but no rule ever saw the record. The rules now see it, and shorter retention and the emergency switch raise an alert.
- **Linux log files read by the agent:** a line that no decoder knows was not seen by 51 Linux rules when the agent sent it. They now see it.
- **Logs forwarded without an agent:** Windows events and syslog lines raised "high-entropy-payload" alerts because of the long paths and ids in them. They are now judged like those of an agent.
- **FortiGate in CEF format:** FortiOS writes `CEF: 0|` with a space, and such lines were not read as CEF.
- **JSON web logs:** the status 404 in a JSON line was taken for a severity and made the event critical.
- **Web pages about a system file:** a request such as `/docs/etc/passwd.html` no longer raises an alert.
- **Azure activity log:** six rules looked for details that Azure writes only into the record of the start, which they skipped.
- **Syslog with a byte order mark:** a message that begins with one, as RFC 5424 allows, was not recognized by the readers.
- **Remote Desktop:** its events now carry the address of the other computer as the source address, so it can be searched and blocked.
- **Cloud connectors:** records pulled from CloudTrail, GitHub, Microsoft Graph, Google Cloud or Docker were only stored as a short summary, so no rule ever saw them. The whole record now goes through the detection rules and can raise an alert, with its own time. Each record is taken once; before, every sync stored the same records again. A sync takes up to 1,000 new records instead of 50 and says how many it left out. The first sync after the upgrade takes the records that the source still returns once more. See [Connector packs](docs/features/CONNECTOR_PACKS.md#what-a-sync-does-with-an-item).
- **Blocking an outside address:** the proposal that waits for your decision counted only events that came from the address, so for a server that connects out to it, it said that 0 events were affected. It now counts the connections to the address too. Its button is now called "Approve", because ALAK records the decision but does not carry it out by itself.
- **Demo data:** loading a dataset that does not exist answered "success" with 0 events. It now answers 404.
- **Generated deployment files:** the API also returned an install command (`oneLineInstallScript`) for an address that does not exist. It is gone; `quickStartCommand` is the one to use.
- **Digital receipts:** how to sign a receipt was not documented. See [Digital receipts](docs/features/DIGITAL_RECEIPTS.md).
- **Alert channels:** the test of a webhook, Slack, Discord or Teams channel with an `http://` address succeeded, although alerts are only sent over HTTPS. The test now says so, and the form asks for an `https://` address.
- **The public SigmaHQ rules on ordinary logs:** rules written as "alert unless ..." matched nearly every line whose source was not known, so with these rules on, most of an ordinary log got the highest score. Such a rule now counts only for logs of the source it names. A rule value of `null` now means "the event has no such field", as the Sigma specification says; before, it was compared with the word "null", so the exceptions in 83 public rules did not work.
- **Cron jobs that use an SSH key:** a job such as `ssh -i <key> ...` or `rsync -e "ssh -i <key>"` raised the critical alert about secret files every time it ran. It no longer does; a job that reads or sends the key itself still does.
- **Package installations on Debian 11, Ubuntu 20.04 and 22.04:** each one raised the critical alert about secret files, because `man-db` looks up an account with Perl. This exact command no longer does, and neither does `adduser` on a computer without bpftrace.
- **Your own Sigma rules:** a `startswith` value with an escaped character, such as `'\\\\server'` or `'\*'`, matched every event that has the field. It now matches only text that starts with it. No rule that ships with ALAK has such a value.
- **Ordinary Windows events:** the raw bytes that drivers add to their events, and the long names and ids of folders, apps and parts of Windows, raised "high-entropy-payload" alerts again and again. They no longer do; an encoded command in an event still does.
- **AI on a busy server:** an analysis could fail with "Pseudonymization timed out" when the server was short of CPU. The step is now tried a second time, as the other checks before sending already were.

---

## [2.2.0] - 2026-12-31

### Before you upgrade
- Upgrade with `./scripts/upgrade.sh`, in the folder that you started the appliance from; see [`UPGRADE.md`](docs/UPGRADE.md). A new clone in a folder with another name starts empty.
- **Alert mails:** the subject starts with `[ALAK]` instead of `[TUM-OpenSIEM]`. Change mail filters that look for the old text.
- **More alerts:** rules now see real Windows, Sysmon and SSH events, and CEF and LEEF lines behind a plain syslog header, and the log sources added below. Rules can alert on these sources for the first time.
- **PsExec:** its use now raises a critical alert, also when an administrator uses it. If that is normal in your network, turn off the rule "PsExec-Style Remote Service Running On This Computer".
- **Alerts of your security products:** each attack that one of the products listed under Rules rates high or critical now raises an alert here too. If that is too much, for example while a scanner runs, turn off the rule "High Severity Alert From A Security Product".
- **Web servers that start a shell:** this now raises a critical alert when the event names the parent program, as Sysmon and Windows event 4688 do. On Linux, auditd does not name it, so there the event is only marked for checking and raises no alert on its own. Some PHP and Java applications on Windows do it in ordinary work, for example to convert images. If yours does, turn off the rule "Web Server Or App Runtime Spawns A Shell".
- **Your own Sigma rules:** the server now reads them as the Sigma specification says, so more of them can alert. In a value, two backslashes mean one; to match two, write four (`'\\\\server'` finds `\\server`).
- **Playbooks:** a playbook's message can arrive before the alert that started it.
- **n8n:** import the firewall workflows again to get the corrected ones.

### Added
- **Upgrade:** an upgrade script that makes a backup first and can go back, with a guide (`#450`), and a page under Settings that checks for a new version and starts the upgrade, with a helper on the Linux server (`#461`).
- **Response:** a console page for SOAR approvals, IP blocks and playbooks (`#414`), a trial mode and an opt-in temporary automatic IP block (`#413`), and commands to list and cancel IP blocks (`#415`).
- **n8n:** workflows that block and release an IPv4 address on 26 more firewalls, WAFs and DNS filters, and one that serves a block list for firewalls to fetch. The guide says which were tried on the real product and which only against a simulator (`#454`).
- **Integrations & Compliance:** connector packs with a settings form built from their schema (`#400`), and jurisdiction packs with Thailand built in (`#398`).
- **Console:** attacks on the console itself now reach the rules: ten refused sign-ins, or five different suspicious requests, from one address within five minutes raise a critical alert.
- **AI:** analyst questions that read as prompt injection are refused before they reach a model (`#397`).
- **Ledger & Ingestion:** a large ledger is verified in the background with progress (`#424`), and HTTP ingest latency is reported (`#420`).
- **Windows Agent:** MSI installer, `--status`, `--uninstall`, and a start screen when someone opens it before it is set up (`#416`).
- **Log Sources:** 41 more decoder packs, 74 in all: pfSense, OPNsense, Cisco IOS, ModSecurity, Coraza, BunkerWeb, Apache, HAProxy, Squid, BIND, dnsmasq, Pi-hole, ISC DHCP, Kea, OpenVPN, strongSwan, Postfix, Dovecot, MySQL and MariaDB, PostgreSQL, SQL Server, Dropbear and hostapd. 35 of the new packs were tried on lines that the real product wrote; pfSense and Cisco IOS only on hand-written samples (`#462`).
- **Rules:** fifteen more, 53 in all: a failed sign-in over SSH, to Windows, or to a VPN, mail server, database or web server, a new Windows account, a request refused by a WAF, and ten refusals from one address within five minutes. Failed sign-ins of these services also count for the brute-force and password-spraying rules (`#462`). Refused sign-ins of Cisco ASA, MikroTik, Palo Alto and Microsoft Entra ID count for them too. Six raise a critical alert: an attack that a security product itself rates high or critical (CrowdStrike, SentinelOne, Microsoft Defender, Suricata, FortiGate, Sangfor, Check Point, Huawei, Sophos and Palo Alto), PsExec or RemCom running on a computer, a Run key that starts a script host or a program from a public folder, a web request that points the server at the cloud metadata address, and twenty watched files that get an extra ending within a minute, as ransomware does. The renames need the folder in the agent's file monitoring. The sixth is a scan of the ALAK console itself.
- **Release Proof:** `proof-manifest.json` lists the test results behind each claim and links the CI run (`#428`).
- **Documentation:** technical guide as PDF in English and Thai (`#407`, `#422`).

### Changed
- **Name:** the product is now called ALAK, with a new logo. Settings, image, volume and service names stay the same (`#457`).
- **Web Console:** a calmer layout that is easier to read (`#417`), and new ALAK colours, the most urgent alerts at the top of the radar, one tools menu, and larger touch targets on phones (`#460`). Amber stays available under Settings.
- **Tenants:** each tenant has its own containment proposals (`#432`), autonomous hunts and hunt history (`#433`, `#448`).
- **Connectors:** tighter handling of endpoints, tokens and responses (`#423`). Check your connector settings after upgrading.
- **Decoder Packs:** a pack takes memory for its pattern only after the first line of its product, and Unix time stamps with a fraction of a second are read (`#462`).
- **Audit Records:** threats seen in `ActiveBlock` mode are recorded as `BlockRequested`, not as blocked (`#412`).
- **Container Image & CI:** Debian updates are installed when the image is built (`#425`), the web build uses Node 26 (`#393`), workflow token permissions are narrower (`#402`), and dependencies are updated (`#394`, `#403`, `#404`, `#444`).

### Fixed
- **Upgrade:** an upgrade from 2.1.0 or older with `scripts/upgrade.sh` keeps using your data; without it, the new version would start empty. If data went missing when you went to 2.1.1, it is still there: see [`UPGRADE.md`](docs/UPGRADE.md#data-missing-after-211).
- **Large Ledgers:** with some million logs in one day, the server needs longer to start. Docker no longer calls it unhealthy, and Kubernetes no longer restarts it, in the first 15 minutes.
- **Linux Agent:** failed SSH sign-ins and `sudo` commands that the agent reads from the systemd journal, its default source, now reach the detection rules, so brute force over SSH raises an alert. So do the lines of other services that the server can read, such as Dovecot, Postfix and OpenVPN. Update the agents to get this.
- **SSH:** newer versions of OpenSSH refuse an address after a few wrong passwords. These refusals now count as failed sign-ins, so the attack still raises an alert.
- **SSH Keys:** a sign-in with a key no longer raises an alert because of the key's fingerprint.
- **Masking:** secrets and personal data next to Thai text, and emails with hidden characters, are masked (`#406`, `#408`).
- **Detection:** attack signatures match next to Thai text (`#409`), and one hit of a critical rule raises an alert (`#418`).
- **Rules:** the brute-force rules match rejected SSH passwords and Windows logons (`#436`), the Windows rules match events as Windows and Sysmon write them (`#438`), everyday web and sudo lines no longer raise critical alerts (`#437`), and rule explain agrees with the engine on `1 of selection*` (`#439`).
- **Rules:** a program that AppArmor stops from reading `/etc/passwd`, an everyday line on Ubuntu, no longer raises a critical alert.
- **Sigma Rules:** a list of field groups means "any of these groups", also in JSON rules, where the fields of all groups were mixed up before; lists of keywords are searched for, also after a restart; `CommandLine` is compared with the command line instead of the whole event; the usual names of web fields, of Windows log channels and of registry changes are known. A rule that cannot be read this way is refused instead of matching something else.
- **Windows Agent:** the install command and the wizard's last step create the background task again; Windows PowerShell broke the old command at the space in `Program Files`. The task now also runs on battery power. Installing over a running agent tries again while Windows still holds the old file, and starts the old agent again when it cannot be replaced.
- **Windows Agent:** when the agent stops, for example after a crash, Windows starts it again within a minute; before, it stayed off until the next restart of the computer. Agents that are already installed get this when you run the install command again. To keep an agent stopped, disable the task `TumSiemAgent`.
- **Log Reading:** SSH and sudo lines with ISO 8601 time stamps, the Debian 12 default (`#452`), and CEF and LEEF behind a syslog header without a tag (`#455`) are decoded. Decoder packs also read lines of syslog files, such as `/var/log/mail.log`, with the old or the ISO 8601 time (`#464`).
- **Response:** playbooks run while the alert goes out, so a slow alert channel no longer delays a block (`#453`), and a report that arrives before its step is stored is kept (`#456`). `block-ip` is sent only for exactly one IP address (`#454`).
- **Windows Events:** ordinary events that name a program under `C:\Windows\System32` are no longer marked critical and counted as an attack, which raised identity risk alerts for accounts such as `SYSTEM`.
- **Threats Tab:** events that matched a rule are shown with the rule and its level (`#446`).
- **n8n:** the install guide loads the example workflow, and the MikroTik and OPNsense examples block and unblock (`#449`).
- **Busy Servers:** a parser, query, Sigma, threat or masking check that runs out of time on a busy CPU is tried once more, so an ordinary message is less likely to be lost, left unparsed or misjudged (`#405`, `#410`, `#426`, `#430`).
- **Dates:** Gregorian years are kept on hosts set to Thai (`#399`).
- **AI & Search:** retired OpenAI and Gemini preset models are replaced (`#421`), and the search examples and the Claude preset work (`#419`).

---

## [2.1.1] - 2026-12-27

### Fixed
- **SigmaHQ Compatibility & Engine Accuracy:** Improved SigmaHQ field mapping (`SigmaFieldMap`), logsource alignment, parser handling, and wildcard matching (`#389`).
- **Security & RBAC Hardening:** Blocked loopback SSRF on cloud connectors and enforced `403 Forbidden` on protected Sigma group toggles (`#390`).
- **Docker Compose & Syslog Operations:** Persisted ASP.NET Core DataProtection keys across container restarts, wired `TUM_AUTH_SECRET`, parameterized Compose project/service naming, and documented syslog query/framing behavior (`#388`).

### Changed
- **Dependencies & Release Hygiene:** Updated GitHub Actions and `Tum.Siem.Web` npm dependencies (`#384`, `#385`), ignored `.NET 9+` major updates in Dependabot (`#387`), and bumped unified release version manifests to `2.1.1`.

---

## [2.1.0] - 2026-12-26

### Added
- **Detection, Decoders & Threat Intelligence:**
  - Added 33 built-in declarative YAML/JSON decoder packs (`decoder-packs/`), **Decoder Studio** (`DecoderStudioController` / `DecoderStudioView`), and Suricata EVE JSON decoder support (verified on synthetic fixtures unless live-validated in production environments).
  - Expanded Sigma engine to 38 built-in rules (`rules/`), adaptive logsource routing (`Hybrid` / logsource index / Aho-Corasick prefilter), Sigma rule group toggles, `1 of` / `all of` / `N of` quantifiers, dynamic `Attributes` fallback, external Sigma rule loader, and Sigma Test & Explain dry-run tracing.
  - Added MISP / abuse.ch IOC feed matcher (`IocFeedService`), Falco eBPF alert adapter, YARA FIM agent scanner, and opt-in allowlist-only OS posture & socket collectors in `Tum.Siem.Agent` (with synthetic/test-double verification).
- **Telemetry, Receivers & Storage:**
  - Added OTLP HTTP/gRPC log receiver, SNMP trap receiver, and NetFlow v5/v9/IPFIX collector.
  - Added scoped read-only telemetry query API, JSON export, Global Threat Map with offline GeoIP, and Grafana Infinity dashboard presets.
  - Added ClickHouse TTL modification (`MODIFY TTL`), query pushdown optimizations, S3-compatible WORM archive export & DR drill tooling, and opt-in OT Hygiene visibility toggle.
- **Operations, Reporting & Identity:**
  - Redesigned Reports Center with Tiptap JSON AST rendering, Thai preset fonts, and scheduled Email/S3 delivery.
  - Added external notification channels, alert deduplication/suppression, one-liner agent installer with signed release manifest, and unified `2.1.0` release versioning across `.NET`, `Tum.Siem.Web`, Helm, Docker, and offline bundle manifests.
  - Added `CODE_OF_CONDUCT.md` enforcement contact referencing `SECURITY.md`, plus OSSF Scorecard and Dependabot CI workflows.

### Changed
- **Security Hardening & Isolation:**
  - Hardened RBAC, Sigma group DoA enforcement, tenant isolation across Compliance/SOAR/OIDC/Auth, OIDC signing key ACLs, and PII/secret redaction at ingestion and AI egress boundaries.
  - Hardened outbound HTTP SSRF/token protections (`CloudConnectors` and AI/OIDC clients), ZIP/syslog/query DoS bounds, and parameterized ClickHouse queries.
  - Resolved first-run admin bootstrap lockout, Helm upgrade secret/PVC handling, and Web Console CSP (`style-src 'self'`) compatibility.
- **SDK & Build Baseline:**
  - Standardized `.NET 8.0 LTS` SDK baseline on `8.0.428` (`global.json`) and updated `Dockerfile` metadata to accurately reflect OSS AGPLv3 licensing.

---

## [2.0.0] - 2026-11-29

### Added
- **Centralized Release Versioning (`Directory.Build.props`):** Added `<SiemReleaseVersion>` (`2.0.0` default) across `Tum.Siem.*` assemblies while preserving independent NuGet packaging (`1.0.0`) for `Tum.Log`, with dynamic version reporting in `StatusController` and `FileTracingController`.
- **Automated Release Pipeline (`.github/workflows/release.yml`):** Added tag-triggered (`v*`) and `workflow_dispatch` GitHub Actions release pipeline validating SemVer/prerelease semantics, building cross-platform binaries, packing `Tum.Log`, packaging Helm/Docker/offline release assets, pushing GHCR multi-platform container images, and publishing draft/prerelease GitHub Releases.
- **Persistent OIDC Token & Issuer State (`OidcProviderService`):** Persisted issued token identifiers and trusted issuers (`oidc_revoked_jtis.json`, `oidc_issued_issuers.json`) and enforced live local account activation checks in `BearerTokenAuthenticationHandler`.
- **Shared Outbound HTTP Security Guard (`OutboundHttpSecurity`):** Added DNS-pinning `ConnectCallback`, `AllowAutoRedirect = false`, `UseProxy = false`, and SSRF CIDR blocks (`169.254.0.0/16`, `0.0.0.0/8`, `100.100.100.200`, IPv6 ULA/link-local) shared by `AiThreatAnalyzerService` and `OidcFederationService`.
- **Attribution & Legal Documentation:** Added root [`NOTICE`](NOTICE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), SPDX headers across eBPF source files, and AGPLv3 Section 13 network source availability notices in `Tum.Siem.Web`.

### Changed
- **Security Hardening & Auth/RBAC Controls:**
  - Enforced single-lock actor lookup and blocked delegated non-admin operators (`users:manage`) from modifying or resetting Administrator accounts, Admin group memberships, or high-privilege role assignments in `AuthService` and `UsersController`.
  - Disabled automatic cross-authority redirects in `SiemServerClient` and required TLS (`https://`) for non-loopback agent endpoints and remote AI API key requests (`AgentOptions`, `AiThreatAnalyzerService`).
  - Rate-limited anonymous `/api/status` calls with monotonic `Stopwatch`-cached integrity snapshots in `StatusController`.
  - Mapped `ControlPlanePersistenceException` to HTTP `503 Service Unavailable` in `GlobalExceptionMiddleware`.
  - Restricted `DatasetIngestionService.PurgeAllDataAsync` deletion scope exclusively to ledger files (`tumlog_*.jsonl`, `*.tumlog*`) to prevent deleting control-plane JSON state.
  - Replaced constructor file I/O in `ComplianceController` with startup `CompliancePolicyPersistence` loading and injected `ILedgerEntryCountProvider`.
  - Flagged startup ledger parse corruption in `TamperProofLogChain` and preserved ClickHouse URI path casing in `ClickHouseStorageOptions`.
- **Packaging, Sandbox, Helm & Desktop Builds:**
  - Updated `setup-sandbox.ps1` / `setup-sandbox.sh` to enable `CLICKHOUSE_ALLOW_INSECURE_TRANSPORT=true` when launching the local HTTP ClickHouse sandbox container.
  - Updated `Dockerfile` (deterministic UID/GID `1000` user `tumsiem` and `--build-arg SIEM_RELEASE_VERSION`), `generate-certs.sh` (`chmod 600` private keys), and `scripts/build-offline-archive.ps1` (`tum_siem.tum_security_logs` schema & config alignment).
  - Fixed Helm `clickhouse-deployment.yaml` read-only root mount (`/var/run/clickhouse-server` without shadowing `/etc/clickhouse-server/config.d`) and `deployment.yaml` RWO `Recreate` rollout strategy plus optional `existingSecret` references.
  - Fixed Electron desktop asset bundling (`Tum.Siem.Web/public/icon.png`, `icon.ico`, relative `--base=./` `dist-desktop` build output).
- **Web Console Internationalization & Documentation Accuracy:**
  - Set `<html lang="en">` default with dynamic language attribute sync (`App.tsx`) and translated remaining unguarded Thai UI text across `ComplianceView`, `SigmaRulesView`, `LogExplorerView`, `DatasetManagerModal`, `DeploymentView`, and `AttackSimulatorModal`.
  - Calibrated technical documentation, OpenAPI descriptions, and UI strings to distinguish technical WORM/Merkle ledger controls and configured NTP reference hosts from third-party statutory certification (`EI-VS v2.0.0`, `RFC-DOCS-001`).

### Test Suite Baseline
- **454 / 454 automated tests passing** in `tests/Tum.Log.Tests` (`dotnet test Tum.Socs.sln --configuration Release`).
