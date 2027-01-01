# Declarative YAML / JSON Decoder Packs (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`DecoderPackModels.cs`](../../Tum.Log/Core/Models/Decoders/DecoderPackModels.cs), [`DecoderPackParser.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackParser.cs), [`DecoderPackPrimitives.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackPrimitives.cs), [`CompiledDecoderPack.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/CompiledDecoderPack.cs), [`AhoCorasickRouter.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/AhoCorasickRouter.cs), [`DecoderPackStore.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackStore.cs), [`LogDecoderPipeline.cs`](../../Tum.Log/Infrastructure/Decoders/LogDecoderPipeline.cs), [`DecodersController.cs`](../../Tum.Siem.Server/Controllers/DecodersController.cs), [`DecoderStudioController.cs`](../../Tum.Siem.Server/Controllers/DecoderStudioController.cs), [`DecoderStudioService.cs`](../../Tum.Siem.Infrastructure/Ingestion/DecoderStudioService.cs), [`DecoderSampleAnalyzer.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderSampleAnalyzer.cs), [`DecoderPackYamlWriter.cs`](../../Tum.Log/Infrastructure/Decoders/Packs/DecoderPackYamlWriter.cs), [`DecoderStudioView.tsx`](../../Tum.Siem.Web/src/components/decoders/DecoderStudioView.tsx)
- **Verification Evidence:** [`DeclarativeDecoderPacksTests.cs`](../../tests/Tum.Log.Tests/DeclarativeDecoderPacksTests.cs), [`SeaDecoderPacksTests.cs`](../../tests/Tum.Log.Tests/SeaDecoderPacksTests.cs), [`DecoderStudioTests.cs`](../../tests/Tum.Log.Tests/DecoderStudioTests.cs), [`DecoderStudioApiTests.cs`](../../tests/Tum.Log.Tests/DecoderStudioApiTests.cs), [`decoderStudioState.test.ts`](../../tests/Tum.Siem.Web.Unit/decoderStudioState.test.ts)

---

## 1. Overview

SOC engineers can author and hot-load custom log decoders as declarative **YAML** (`.yml` / `.yaml`) or **JSON** (`.json`) pack files without writing or recompiling a C# `ILogDecoder` class.

Declarative packs plug directly into `LogDecoderPipeline` alongside the 14 built-in C# decoders:

1. An immutable **Aho-Corasick multi-literal router** (`AhoCorasickRouter`) scans each incoming raw log line in a single `O(n)` pass over all loaded packs' `match.literals`.
2. Only matching candidate packs are tested, in deterministic **`(priority, id)`** order (lower `priority` first; exact ties broken by `id` using `StringComparer.Ordinal`).
3. Built-in C# decoders continue operating in their existing priority order (and win exact priority ties against a pack). Syslog envelope cascading (`SyslogRfcDecoder`) also cascades inner payloads to candidate packs.
4. Directory reloads perform a lock-free **atomic snapshot swap** (`DecoderPackSnapshot`), so ingestion threads never observe partial reload state. Invalid packs are skipped and reported while valid packs still load.

---

## 2. Pack Format Specification

### Top-Level Fields

| Field | Required | Type | Constraints / Notes |
| :--- | :---: | :--- | :--- |
| `id` | Yes | `string` | Unique pack identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`). Emitted as `DecoderName = "Pack:<id>"`. |
| `version` | Yes | `string` | Pack version string (max 32 chars, e.g. `"1.0.0"`). |
| `vendor` | Yes | `string` | Vendor or authoring team name (max 64 chars). |
| `name` | No | `string` | Human-readable display name (defaults to `id`). |
| `description` | No | `string` | Summary of handled log format (max 256 chars). |
| `priority` | No | `int` | Evaluation order `0..1000` (default `34`, running before generic CEF `35`, LEEF `36`, Firewall `40`, and GenericJson `85`). |
| `format` | No | `string` | Format identifier emitted in `DecodedLogResult.Format` (defaults to `"Pack-<id>"`). |
| `event_name` | No | `string` | Default normalized event name (optional; otherwise derived from `logsource` + `action` / `severity`). |
| `category` | No | `string` | Default `LogCategory` (`AuditTrail`, `SecurityThreat`, `SystemDiagnostic`, etc.). |
| `severity` | No | `string` | Default severity (`Trace`, `Debug`, `Information`, `Warning`, `Error`, `Critical`). |
| `timezone` | No | `string` | Fixed UTC offset of the sender's clock, applied to zone-less BSD syslog header times such as `Apr 15 10:15:20`: `UTC`, `GMT`, `Z` or an offset from `-14:00` to `+14:00` (`+07:00`, `+0700`, `+07`). Default UTC, so packs without it behave as before. The offset applies only where the pack sees the raw line: lines the syslog decoder does not decode, or a pack that sets its own timestamp from the message. A `<PRI>`-prefixed RFC 3164 header that the syslog decoder has already parsed stays UTC, because the pack then receives only the message. Anything else, including IANA names such as `Asia/Bangkok`, fails the pack with `INVALID_TIMEZONE`. It is a fixed offset, so it is exact only for a zone without daylight saving; for a zone that observes it, the offset is wrong for part of the year. Timestamps that carry their own offset or are epoch values are not changed. |
| `logsource` | Yes | `object` | Canonical lowercase Sigma logsource: `product` (required), `service` (required), `category` (optional). Wildcards (`*`) are rejected. |
| `match` | Yes | `object` | Cheap literal pre-match filter: `literals` (`1..16` non-empty strings, max 128 chars each), optional `condition` (`any` default, `all`, or `starts_with`), optional `ignore_case` (`false` default), optional `exclude_literals` (`0..16` strings). |
| `parse` | Yes | `object` | Exactly one built-in parse primitive (`kv`, `cef_leef`, `delimited`, `json`, `regex`) and its bounded options. |
| `mappings` | No | `object` | Maps extracted keys (or fallback key lists) to normalized `DecodedLogResult` fields and custom `attributes` (`TumLogEntry.Attributes`). Total mappings capped at `64`. Set `keep_unmapped: false` to drop unmapped extracted keys (default `true`). |

### Supported Normalized Mapping Targets

`client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `timestamp`, `http_method`, `request_path`, `status_code`, `event_name`, `category`, `message`.

Any target under `mappings.attributes` is validated against `TumLogAttributes` key rules (`[A-Za-z0-9_.-]`, max 64 chars) and written to `TumLogEntry.Attributes` (cannot overwrite reserved `logsource.*` keys).

---

## 3. Built-In Parse Primitives

All five primitives are zero-reflection, Native-AOT-compatible, and enforce a `64`-field extraction cap and `2,048`-character value cap.

Pack files are read strictly. A pack is a single YAML document (an optional leading `---` and closing `...`); block-list items share one indentation; flow lists have no empty entries (a trailing comma is allowed) and no unquoted nested `[...]`/`{...}` collections; double-quoted values accept only the `\"`, `\\`, `\/`, `\t`, `\r` and `\n` escapes, so write regex patterns in single quotes. Attribute destinations must stay unique after trimming, a `delimited` quote must differ from its delimiter, and a `kv` delimiter must differ from every value quote character. Values are never truncated inside a UTF-16 surrogate pair.

| Primitive | Options | Behavior |
| :--- | :--- | :--- |
| `kv` | `delimiter` (default whitespace), `kv_separator` (default `=`), `quote` (default `"`), `prefix` (optional: reading begins after this text; `^name=` instead demands that the line begins with this pair, after a time in digits at most) | Span-based `key=value` scanner supporting single/double quoting and `\"`/`\\` escapes. Fails closed on unterminated quotes. |
| `cef_leef` | `variant`: `auto` (default), `cef`, `leef` | Reuses existing `CefLogDecoder` and `LeefLogDecoder` parsers, then overlays pack mappings and canonical `logsource`. |
| `delimited` | `headers` (required, `1..64` unique column names), `delimiter` (default `,`; use `"\t"` for TSV), `quote` (default `"`), `trim_fields` (default `true`), `min_columns` (default `min(2, headers.Count)`), `strict_columns` (default `false`), `expect_column` + `expect_value` (optional; the parsed column must equal the value, case-insensitive) | Span-based RFC 4180 CSV/TSV parser supporting quoted fields and `""` escapes. Fails closed on unclosed quotes or malformed quoting. |
| `json` | *(none)* | Reuses `GenericJsonDecoder`'s bounded `JsonDocument` flattening (`MaxDepth=6`) with explicit priority extraction of mapped dotted paths (e.g. `network.source.ip`, `actor.role.name`). |
| `regex` | `pattern` (required, max 1024 chars, >= 1 named group), `ignore_case` (default `false`), `timeout_ms` (`10..250`, default `100`) | Compiled strictly with `RegexOptions.NonBacktracking` + match timeout. Rejects backreferences, lookarounds, atomic groups, and other constructs unsupported by the linear-time engine. |

---

## 4. Complete YAML Example

```yaml
id: acme-edge-fw-kv
version: "1.0.0"
vendor: Acme Security
name: Acme Edge Firewall KV
description: Parses Acme Edge Firewall key=value traffic and threat logs.
priority: 34
format: Acme-FW-KV

logsource:
  product: acme
  service: edge_firewall
  category: firewall

match:
  literals:
    - "ACMEFW"
    - "src="
  condition: all

parse:
  primitive: kv
  prefix: "ACMEFW "

mappings:
  client_ip: src
  destination_ip: dst
  source_port: spt
  destination_port: dpt
  protocol: proto
  user_id: user
  hostname: host
  action: act
  severity: sev
  timestamp: ts
  message: msg
  attributes:
    rule_id: policy
    BytesReceived: rcvd
```

JSON format uses the exact same schema (`.json` files or inline JSON sent to `POST /api/decoders/packs/validate`).

---

## 5. Configuration, Hot Reload & API

Configure pack directory loading under `Siem:DecoderPacks` in `appsettings.json` or environment variables:

```json
{
  "Siem": {
    "DecoderPacks": {
      "Directory": "decoder-packs",
      "EnableHotReload": true,
      "ReloadDebounceMs": 300
    }
  }
}
```

`Directory` defaults to `decoder-packs`, resolved against the application directory (see [Built-In Vendor Packs](#6-built-in-vendor-packs)).

### REST Endpoints (`DecodersController`)

| Method & Route | RBAC Policy | Description |
| :--- | :--- | :--- |
| `GET /api/decoders/packs` | `decoders:read` | Returns loaded pack summaries, snapshot generation, directory status, and any validation errors (relative filenames only). |
| `POST /api/decoders/packs/validate` | `settings:manage` | Validates inline YAML/JSON `packText` (max 64 KB) in isolation and optionally tests a `sampleLine` (max 32 KB) with PII-sanitized preview output. Never mutates live pipeline state or writes to WORM. |
| `POST /api/decoders/packs/reload` | `settings:manage` | Triggers an immediate atomic snapshot reload from the configured directory. Answers `409` while a Decoder Studio change awaits its audit entry (the reload attempt is deferred behind that change and may not take effect if the change rolls back, so a `409` is not a promise of activation; check the inventory) and `503` after a failed Studio rollback has blocked reloads; the previous inventory is never returned as a completed reload. |

The Web Console (`DecodersView` -> **Decoder Packs** tab) displays the read-only inventory of loaded packs, snapshot status, and validation errors. Packs are authored in the [Decoder Studio](#8-decoder-studio-single-node).

---

## 6. Built-In Vendor Packs

177 packs ship in [`decoder-packs/`](../../decoder-packs/) and load by default. They are copied next to the server binaries at build and publish time and into the container image.

- **Syslog headers:** a line can come from the network or from a syslog file. RFC 5424, `Dec 30 20:15:00 host program[pid]: ` and `2026-12-30T20:15:00.123456+07:00 host program[pid]: ` are taken off before a pack sees the message, with or without the `<priority>`. `Dec 30 20:15:00` has no time zone: it is taken as UTC in a line from the network, unless the pack sets `timezone`, and in a line of a file the time of receipt is used. Prefer the ISO 8601 time.
- **Override:** set `Siem:DecoderPacks:Directory` to your own directory. It replaces the built-in set, so copy over any built-in packs you still want.
- **Disable:** set it to an empty string.
- **Evidence:** every pack is tested on sample lines in [`tests/Tum.Log.Tests/Fixtures/DecoderPacks/`](../../tests/Tum.Log.Tests/Fixtures/DecoderPacks/) by [`SeaDecoderPacksTests.cs`](../../tests/Tum.Log.Tests/SeaDecoderPacksTests.cs), [`SeaDecoderPacksReviewTests.cs`](../../tests/Tum.Log.Tests/SeaDecoderPacksReviewTests.cs), [`DecoderPacksFollowUpTests.cs`](../../tests/Tum.Log.Tests/DecoderPacksFollowUpTests.cs) and [`MoreLogSourcePacksTests.cs`](../../tests/Tum.Log.Tests/MoreLogSourcePacksTests.cs). Each file says where its lines come from:
  - **Written by the real product (35 packs):** OPNsense, ModSecurity 2 and 3, Coraza, BunkerWeb, Apache, HAProxy, Squid, BIND, dnsmasq, Pi-hole, ISC DHCP, Kea, OpenVPN, strongSwan, Postfix, Dovecot, MySQL and MariaDB, PostgreSQL, SQL Server, Dropbear, hostapd. The products ran on a test machine, one version of each.
  - **Written by hand (56 packs):** all others, among them pfSense, Cisco IOS, the cloud audit logs and the accepted sign-ins of databases and Postfix. No such device was available, so names, layouts and severity scales may differ. Check these packs with your own logs before you rely on them.
- **`logsource` values** follow SigmaHQ naming where a convention exists. They have not been validated against the SigmaHQ rule corpus.

| Pack id | Primitive | `product` / `service` / `category` | Normalized targets | `TumLogEntry.Attributes` |
| :--- | :--- | :--- | :--- | :--- |
| `fortigate-syslog` | `kv` | `fortigate` / `fortios` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `timestamp`, `event_name`, `message` | `device_action`, `rule_name`, `policy_id`, `log_id`, `fortigate_type`, `fortigate_subtype`, `vdom`, `dev_id`, `in_interface`, `out_interface`, `BytesReceived`, `bytes_sent`, `reason` |
| `paloalto-panos-traffic` | `delimited` | `paloalto` / `traffic` / `firewall` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action` | `device_action`, `rule_name`, `serial_number`, `subtype`, `from_zone`, `to_zone`, `in_interface`, `out_interface`, `session_end_reason`, `BytesReceived`, `bytes_sent` |
| `paloalto-panos-threat` | `delimited` | `paloalto` / `threat` / `firewall` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `device_action`, `rule_name`, `threat_id`, `subtype`, `from_zone`, `to_zone`, `direction`, `serial_number`, `url_category` |
| `paloalto-panos-system` | `regex` | `paloalto` / `system` / `firewall` | `timestamp`, `hostname`, `user_id`, `client_ip`, `application_name`, `severity`, `event_name`, `message` | `event_id`, `subtype`, `module`, `object_name`, `serial_number`, `client_address` |
| `sophos-firewall-kv` | `kv` | `sophos` / `xg` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `device_action`, `rule_name`, `rule_id`, `log_id`, `log_type`, `log_component`, `log_subtype`, `device_model`, `in_interface`, `out_interface`, `BytesReceived`, `bytes_sent` |
| `mikrotik-routeros-firewall` | `regex` | `mikrotik` / `firewall` / `firewall` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `severity` | `rule_name`, `chain`, `in_interface`, `out_interface`, `packet_len` |
| `mikrotik-routeros-dhcp` | `regex` | `mikrotik` / `dhcp` / `dhcp` | `hostname`, `client_ip`, `severity`, `action`, `application_name`, `event_name` | `dhcp_server`, `client_mac`, `client_hostname` |
| `mikrotik-routeros-auth` | `regex` | `mikrotik` / `system` / `authentication` | `hostname`, `user_id`, `client_ip`, `destination_ip`, `protocol`, `action`, `severity`, `event_name` | `topic`, `client_address` |
| `m365-entra-signinlogs` | `json` | `azure` / `signinlogs` / `authentication` | `timestamp`, `client_ip`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `tenant_id`, `error_code`, `client_app`, `risk_level`, `conditional_access`, `rule_name`, `correlation_id`, `client_address` |
| `m365-entra-auditlogs` | `json` | `azure` / `auditlogs` / `audit` | `timestamp`, `client_ip`, `user_id`, `application_name`, `action`, `severity`, `event_name` | `tenant_id`, `target_user`, `target_resource`, `target_type`, `audit_category`, `correlation_id` |
| `m365-defender-alerts` | `json` | `m365` / `threat_detection` / `antimalware` | `timestamp`, `hostname`, `client_ip`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `alert_id`, `incident_id`, `mitre_technique`, `rule_name`, `threat_category`, `tenant_id`, `detection_status`, `remediation_status` |
| `cisco-asa-connection` | `regex` | `cisco` / `asa` / `firewall` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action`, `event_name` | `cisco_message_id`, `cisco_severity`, `connection_id`, `direction`, `in_interface`, `out_interface`, `duration`, `BytesReceived` |
| `cisco-asa-deny` | `regex` | `cisco` / `asa` / `firewall` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action` | `cisco_message_id`, `cisco_severity`, `rule_name`, `in_interface`, `out_interface` |
| `cisco-asa-auth` | `regex` | `cisco` / `asa` / `authentication` | `hostname`, `client_ip`, `destination_ip`, `source_port`, `protocol`, `user_id`, `action` | `cisco_message_id`, `cisco_severity`, `vpn_group`, `in_interface`, `duration`, `bytes_sent`, `BytesReceived`, `reason`, `client_address` |
| `checkpoint-syslog-kv` | `kv` | `checkpoint` / `firewall` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `device_action`, `rule_name`, `rule_uid`, `product`, `in_interface`, `in_zone`, `out_zone`, `log_uid` |
| `checkpoint-syslog-native` | `kv` | `checkpoint` / `firewall` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `device_action`, `rule_name`, `rule_uid`, `product`, `in_interface`, `in_zone`, `out_zone`, `log_uid` |
| `checkpoint-cef` | `cef_leef` | `checkpoint` / `firewall` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `device_action`, `rule_name`, `rule_uid`, `in_zone`, `out_zone`, `cef_product`, `cef_signature_id` |
| `huawei-usg-syslog` | `kv` | `huawei` / `usg` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `device_action`, `rule_name`, `vsys`, `src_zone`, `dst_zone`, `attack_name`, `syslog_id` |
| `crowdstrike-falcon-json` | `json` | `crowdstrike` / `falcon` / `edr` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `detect_id`, `sensor_id`, `rule_name`, `mitre_tactic`, `mitre_technique`, `command_line`, `file_path`, `sha256`, `process_id`, `parent_process_id`, `event_type`, `severity_value` |
| `sentinelone-cef` | `cef_leef` | `sentinelone` / `mgmt` / `edr` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `application_name`, `action`, `severity`, `event_name`, `message` | `rule_name`, `file_name`, `sha256`, `classification`, `confidence`, `cef_product` |
| `sentinelone-json` | `json` | `sentinelone` / `threats` / `edr` | `timestamp`, `hostname`, `client_ip`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `threat_id`, `rule_name`, `classification`, `confidence`, `mitigation_status`, `file_path`, `sha256`, `agent_uuid`, `site_name` |
| `sangfor-ngaf-syslog` | `kv` | `sangfor` / `ngaf` / `firewall` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `application_name`, `action`, `severity`, `event_name`, `message` | `device_action`, `rule_name`, `rule_id`, `log_type`, `src_zone`, `dst_zone`, `attack_type` |
| `suricata-eve-alert-info-not-suspicious`, `suricata-eve-alert-info-protocol-decode`, `suricata-eve-alert-info-unknown`, `suricata-eve-alert-info-misc`, `suricata-eve-alert-high`, `suricata-eve-alert-low`, `suricata-eve-alert`, `suricata-eve-dns`, `suricata-eve-http`, `suricata-eve-tls`, `suricata-eve-flow` | `json` | `suricata` / `eve` / `ids`, `dns`, `http`, `tls`, `network_connection` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `application_name`, `action`, `severity`, `event_name`, `message`, `http_method`, `request_path`, `status_code` | `rule_name`, `signature_id`, `alert_category`, `alert_severity`, `community_id`, `flow_id`, `dns_query`, `http_host`, `tls_sni`, `tls_version`, `ja3`, `ja3s`, `ja4`, `bytes_sent`, `BytesReceived`, `packets_sent`, `packets_received` (see [SURICATA_EVE_PACKS.md](SURICATA_EVE_PACKS.md)) |
| `mssql-auth-failed` | `regex` | `mssql` / `auth` / `authentication` | `user_id`, `client_ip` | `reason`, `client_address` |
| `mysql-auth-failed` | `regex` | `mysql` / `auth` / `authentication` | `user_id`, `client_ip` | `client_hostname`, `reason`, `client_address` |
| `postgresql-auth-failed` | `regex` | `postgresql` / `auth` / `authentication` | `user_id`, `client_ip` | `auth_method`, `client_address` |
| `dnsmasq-dhcp` | `regex` | `dnsmasq` / `dhcp` / `dhcp` | `client_ip`, `action`, `event_name` | `client_mac`, `client_hostname`, `interface` |
| `isc-dhcpd` | `regex` | `dhcpd` / `dhcp` / `dhcp` | `client_ip`, `action`, `event_name` | `client_mac`, `client_hostname`, `interface` |
| `kea-dhcp4` | `regex` | `kea` / `dhcp` / `dhcp` | `client_ip`, `action`, `event_name` | `client_mac`, `lease_seconds` |
| `bind-denied` | `regex` | `bind` / `dns` / `dns` | `client_ip`, `source_port`, `action` | `dns_query`, `dns_type`, `dns_request` |
| `bind-query` | `regex` | `bind` / `dns` / `dns` | `client_ip`, `source_port`, `destination_ip` | `dns_query`, `dns_type`, `dns_flags` |
| `dnsmasq-query` | `regex` | `dnsmasq` / `dns` / `dns` | `client_ip` | `dns_query`, `dns_type` |
| `pihole-blocked` | `regex` | `pihole` / `dns` / `dns` | (none) | `dns_query`, `dns_answer`, `reason` |
| `opnsense-auth-failed` | `regex` | `opnsense` / `auth` / `authentication` | `user_id`, `client_ip` | `reason`, `client_address` |
| `opnsense-filterlog` | `regex` | `opnsense` / `firewall` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action` | `rule_id`, `rule_number`, `anchor`, `interface`, `direction`, `reason`, `tcp_flags`, `packet_len` |
| `pfsense-auth-failed` | `regex` | `pfsense` / `auth` / `authentication` | `user_id`, `client_ip` | `reason`, `client_address` |
| `pfsense-filterlog` | `regex` | `pfsense` / `firewall` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action` | `rule_id`, `rule_number`, `anchor`, `interface`, `direction`, `reason`, `tcp_flags`, `packet_len` |
| `dovecot-auth-failed` | `regex` | `dovecot` / `auth` / `authentication` | `user_id`, `client_ip`, `destination_ip` | `attempts`, `auth_method`, `client_address` |
| `dovecot-login` | `regex` | `dovecot` / `mail` / `authentication` | `user_id`, `client_ip`, `destination_ip`, `application_name` | `auth_method` |
| `postfix-auth-failed` | `regex` | `postfix` / `auth` / `authentication` | `user_id`, `client_ip` | `reason`, `auth_method`, `client_hostname`, `client_address` |
| `postfix-rejected` | `regex` | `postfix` / `mail` / `mail` | `client_ip`, `action` | `reason`, `mail_from`, `mail_to`, `smtp_status`, `smtp_stage` |
| `cisco-ios-auth-failed` | `regex` | `cisco` / `auth` / `authentication` | `user_id`, `client_ip`, `destination_port` | `reason`, `client_address` |
| `cisco-ios-config` | `regex` | `cisco` / `ios` / `audit` | `user_id`, `client_ip` | `config_source`, `terminal` |
| `cisco-ios-login` | `regex` | `cisco` / `ios` / `authentication` | `user_id`, `client_ip`, `destination_port` | (none) |
| `cisco-ios-port` | `regex` | `cisco` / `ios` / `network` | (none) | `interface`, `port_state`, `cisco_message_id` |
| `dropbear-auth-failed` | `regex` | `dropbear` / `auth` / `authentication` | `user_id`, `client_ip`, `source_port` | `reason`, `client_address` |
| `hostapd-client` | `regex` | `hostapd` / `wifi` / `network` | (none) | `client_mac`, `interface`, `wifi_state` |
| `openvpn-auth-failed` | `regex` | `openvpn` / `auth` / `authentication` | `client_ip`, `source_port` | `reason`, `client_address` |
| `openvpn-connected` | `regex` | `openvpn` / `vpn` / `authentication` | `user_id`, `client_ip`, `source_port` | (none) |
| `strongswan-auth-failed` | `regex` | `strongswan` / `auth` / `authentication` | `user_id` | `reason` |
| `strongswan-connected` | `regex` | `strongswan` / `vpn` / `authentication` | `user_id`, `client_ip`, `destination_ip` | `connection` |
| `bunkerweb-access` | `regex` | `bunkerweb` / `webserver` / `webserver` | `client_ip`, `user_id`, `http_method`, `request_path`, `status_code` | `site`, `transaction_id`, `BytesReceived` |
| `bunkerweb-denied` | `regex` | `bunkerweb` / `waf` / `waf` | `client_ip`, `action` | `reason`, `ban_seconds` |
| `coraza-blocked` | `regex` | `coraza` / `waf` / `waf` | `client_ip`, `source_port`, `request_path`, `message`, `action` | `rule_id`, `rule_msg`, `waf_severity`, `transaction_id` |
| `coraza-detected` | `regex` | `coraza` / `waf` / `waf` | `client_ip`, `source_port`, `request_path`, `message` | `rule_id`, `rule_msg`, `waf_severity`, `transaction_id` |
| `modsecurity-blocked` | `regex` | `modsecurity` / `waf` / `waf` | `client_ip`, `source_port`, `request_path`, `message`, `action` | `rule_id`, `rule_msg`, `waf_severity`, `transaction_id` |
| `modsecurity-detected` | `regex` | `modsecurity` / `waf` / `waf` | `client_ip`, `source_port`, `request_path`, `message` | `rule_id`, `rule_msg`, `waf_severity`, `transaction_id` |
| `modsecurity-nginx-detected` | `regex` | `modsecurity` / `waf` / `waf` | `client_ip`, `request_path`, `message` | `rule_id`, `rule_msg`, `waf_severity`, `transaction_id` |
| `apache-auth-failed` | `regex` | `apache` / `auth` / `authentication` | `client_ip`, `source_port`, `user_id` | `reason`, `module`, `client_address` |
| `apache-error` | `regex` | `apache` / `webserver` / `webserver` | `client_ip`, `source_port`, `severity`, `message` | `error_code`, `module` |
| `haproxy-http` | `regex` | `haproxy` / `webserver` / `webserver` | `client_ip`, `source_port`, `status_code`, `http_method`, `request_path` | `frontend`, `backend`, `server`, `termination_state`, `BytesReceived` |
| `haproxy-tcp` | `regex` | `haproxy` / `proxy` / `network_connection` | `client_ip`, `source_port` | `frontend`, `backend`, `server`, `termination_state`, `BytesReceived` |
| `squid-access` | `regex` | `squid` / `proxy` / `proxy` | `timestamp`, `client_ip`, `status_code`, `http_method`, `request_path`, `user_id` | `cache_result`, `server`, `content_type`, `duration_ms`, `BytesReceived` |
| `squid-denied` | `regex` | `squid` / `proxy` / `proxy` | `timestamp`, `client_ip`, `status_code`, `http_method`, `request_path`, `user_id`, `action` | `cache_result`, `server`, `content_type`, `duration_ms`, `BytesReceived` |
| `aws-cloudtrail` | `json` | `aws` / `cloudtrail` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name`, `application_name` | `errorCode`, `userAgent`, `event_source`, `aws_account`, `client_address` |
| `azure-activity` | `json` | `azure` / `activitylogs` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name` | `resultType`, `resource_id` |
| `gcp-audit` | `json` | `gcp` / `gcp.audit` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name`, `application_name` | `protoPayload.methodName`, `protoPayload.status.code` |
| `m365-unified-audit` | `json` | `m365` / `audit` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name`, `application_name` | `Operation`, `object_id` |
| `okta-system-log` | `json` | `okta` / `okta` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name` | `outcome.result`, `outcome.reason`, `target_user` |
| `github-audit` | `json` | `github` / `audit` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name` | `permission`, `visibility`, `repo`, `target_user` |
| `google-workspace-reports` | `json` | `google_workspace` / `audit` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name`, `application_name` | `event_type` |
| `mariadb-audit-auth-failed` | `regex` | `mysql` / `auth` / `authentication` | `user_id`, `client_ip` | `client_hostname`, `reason`, `client_address` |
| `cisco-asa-signin-refused` | `regex` | `cisco` / `auth` / `authentication` | `hostname`, `user_id`, `client_ip` | `cisco_message_id`, `client_address` |
| `cisco-asa-ssh-refused` | `regex` | `cisco` / `auth` / `authentication` | `hostname`, `user_id`, `client_ip` | `cisco_message_id`, `client_address`, `reason` |
| `cisco-asa-ike-refused` | `regex` | `cisco` / `auth` / `authentication` | `hostname`, `client_ip` | `cisco_message_id`, `client_address`, `reason` |
| `caddy-access` | `json` | `caddy` / `access` / `webserver` | `client_ip`, `user_id`, `http_method`, `request_path`, `status_code` | `http_host`, `user_agent` |
| `envoy-access` | `json` | `envoy` / `access` / `webserver` | `client_ip`, `http_method`, `request_path`, `status_code` | `http_host`, `user_agent` |
| `iis-access` | `regex` | `iis` / `access` / `webserver` | `client_ip`, `destination_ip`, `destination_port`, `user_id`, `http_method`, `request_path`, `status_code` | `user_agent`, `query`, `substatus`, `referer` |
| `iis-json-access` | `json` | `iis` / `access` / `webserver` | `client_ip`, `destination_ip`, `destination_port`, `user_id`, `http_method`, `request_path`, `status_code` | `query`, `http_host`, `user_agent` |
| `nginx-auth-failed` | `regex` | `nginx` / `auth` / `authentication` | `user_id`, `client_ip` | `reason`, `client_address` |
| `nginx-error` | `regex` | `nginx` / `webserver` / `webserver` | `client_ip`, `severity`, `http_method`, `request_path` | `http_host` |
| `nginx-json-access` | `json` | `nginx` / `access` / `webserver` | `client_ip`, `user_id`, `http_method`, `request_path`, `status_code` | `http_host`, `user_agent` |
| `nginx-proxy-manager` | `regex` | `nginx` / `access` / `webserver` | `client_ip`, `http_method`, `request_path`, `status_code` | `http_host`, `user_agent`, `referer` |
| `traefik-access` | `json` | `traefik` / `access` / `webserver` | `client_ip`, `user_id`, `http_method`, `request_path`, `status_code` | `http_host`, `user_agent` |
| `cisco-asa-vpn-connected` | `regex` | `cisco` / `vpn` / `authentication` | `hostname`, `user_id`, `client_ip` | `cisco_message_id`, `vpn_group`, `vpn_address` |
| `cisco-asa-vpn-failed` | `regex` | `cisco` / `auth` / `authentication` | `hostname`, `user_id`, `client_ip` | `cisco_message_id`, `client_address`, `vpn_group` |
| `cisco-asa-user-rejected` | `regex` | `cisco` / `auth` / `authentication` | `hostname`, `user_id`, `client_ip` | `cisco_message_id`, `client_address`, `reason` |
| `cisco-ios-acl` | `regex` | `cisco` / `ios` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action` | `rule_name` |
| `huawei-usg-native` | `regex` | `huawei` / `usg` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `user_id`, `action`, `severity`, `event_name` | `device_action`, `rule_name`, `vsys`, `src_zone`, `dst_zone`, `attack_name`, `virus-name` |
| `paloalto-globalprotect-connected` | `regex` | `paloalto` / `vpn` / `authentication` | `user_id`, `client_ip` | `event_id`, `client_hostname` |
| `paloalto-globalprotect-failed` | `regex` | `paloalto` / `auth` / `authentication` | `user_id`, `client_ip` | `event_id`, `reason`, `client_hostname`, `client_address` |
| `paloalto-panos-signin` | `regex` | `paloalto` / `system` / `authentication` | `user_id`, `client_ip` | `subtype`, `method`, `client_address` |
| `pfsense-login` | `regex` | `pfsense` / `auth` / `authentication` | `user_id`, `client_ip` | `client_address` |
| `mssql-login` | `regex` | `mssql` / `audit` / `authentication` | `user_id`, `client_ip` | `client_address` |
| `mysql-login` | `regex` | `mysql` / `audit` / `authentication` | `user_id`, `client_ip` | `client_address` |
| `postgresql-login` | `regex` | `postgresql` / `audit` / `authentication` | `user_id`, `client_ip` | `client_address` |
| `postfix-login` | `regex` | `postfix` / `mail` / `authentication` | `user_id`, `client_ip` | `client_address` |
| `aws-bedrock-invocation` | `json` | `aws` / `bedrock` / `ai_workload` | `timestamp`, `user_id`, `event_name`, `application_name` | `model_id`, `aws_account`, `input_tokens`, `output_tokens`, `errorCode` |
| `azure-graph-activity` | `json` | `azure` / `graphactivitylogs` / `audit` | `timestamp`, `client_ip`, `user_id`, `event_name`, `request_path`, `status_code` | `properties.userAgent`, `app_id`, `http_method`, `client_address` |
| `carbon-black-alert` | `json` | `carbonblack` / `alert` / `edr` | `timestamp`, `hostname`, `client_ip`, `user_id`, `severity`, `action`, `message` | `rule_name`, `alert_type`, `device_action`, `process_name`, `command_line`, `run_state` |
| `carbon-black-connection` | `json` | `windows` / `carbon-black` / `network_connection` | `timestamp`, `hostname`, `user_id`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol` | `Image`, `process_command`, `User`, `ProcessId`, `DestinationHostname`, `sensor_action` |
| `carbon-black-other` | `json` | `carbonblack` / `carbon-black` / `edr` | `timestamp`, `hostname`, `user_id` | `event_type`, `action`, `Image`, `process_command`, `TargetFilename`, `TargetObject`, `ImageLoaded`, `sensor_action` |
| `carbon-black-process` | `json` | `windows` / `carbon-black` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `ProcessId`, `ParentProcessId`, `sensor_action` |
| `cisco-asa-command` | `regex` | `cisco` / `asa` / `audit` | `hostname`, `user_id`, `client_ip` | `message_id`, `command`, `running` |
| `cisco-asa-other` | `regex` | `cisco` / `asa` / `firewall` | `hostname`, `user_id`, `client_ip` | `message_id`, `message_level` |
| `cisco-duo-activity` | `json` | `duo` / `activity` / `audit` | `timestamp`, `client_ip`, `user_id`, `action`, `message` | `duo_action`, `result`, `actor_type`, `target`, `target_type`, `country`, `changes` |
| `cisco-duo-administrator` | `json` | `duo` / `administrator` / `audit` | `timestamp`, `user_id`, `action`, `message` | `duo_action`, `target`, `changes` |
| `cisco-duo-authentication` | `json` | `duo` / `authentication` / `authentication` | `timestamp`, `client_ip`, `user_id`, `action`, `application_name` | `result`, `reason`, `factor`, `event_type`, `country`, `auth_device` |
| `cisco-ios-command` | `regex` | `cisco` / `ios` / `audit` | `hostname`, `user_id` | `command` |
| `cisco-ios-other` | `regex` | `cisco` / `ios` / `network` | `hostname`, `user_id`, `client_ip` | `facility`, `message_level`, `message_name` |
| `cisco-network-visibility` | `json` | `cisco` / `nvm` / `network_connection` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `user_id`, `hostname`, `message` | `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `ProcessId`, `ParentProcessId`, `DestinationHostname` … |
| `cisco-secure-application` | `json` | `cisco` / `secure_application` / `security_product` | `timestamp`, `application_name`, `client_ip`, `message`, `action`, `request_path` | `outcome`, `attack_type`, `attack_status`, `blocked`, `cve`, `tier`, `vulnerable_method` |
| `cisco-secure-endpoint` | `json` | `cisco` / `secure_endpoint` / `edr` | `timestamp`, `hostname`, `client_ip`, `user_id`, `severity`, `message` | `event_type`, `event_type_id`, `rule_name`, `rule_description`, `rated_severity`, `disposition`, `file_name`, `file_path` … |
| `cisco-secure-firewall-connection` | `json` | `cisco` / `secure_firewall` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `timestamp` | `device_action`, `rule_name`, `action_reason`, `from_zone`, `to_zone`, `url`, `url_category`, `url_reputation` … |
| `cisco-secure-firewall-file` | `json` | `cisco` / `secure_firewall` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `timestamp` | `device_action`, `disposition`, `threat_name`, `file_name`, `file_type`, `file_direction`, `sha256`, `url` … |
| `cisco-secure-firewall-intrusion-text` | `regex` | `cisco` / `secure_firewall` / `ids` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `action` | `rule_priority`, `signature_id`, `rule_name`, `alert_category`, `device_action` |
| `cisco-secure-firewall-intrusion` | `json` | `cisco` / `secure_firewall` / `ids` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `timestamp` | `rule_name`, `signature_id`, `generator_id`, `alert_category`, `device_action`, `rule_priority`, `impact`, `http_host` … |
| `cisco-secure-firewall-malware` | `json` | `cisco` / `secure_firewall` / `firewall` | `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id`, `hostname`, `timestamp` | `device_action`, `disposition`, `threat_name`, `file_name`, `file_type`, `file_direction`, `sha256`, `url` … |
| `cloudfront-access` | `regex` | `aws` / `cloudfront` / `webserver` | `timestamp`, `client_ip`, `http_method`, `request_path`, `status_code` | `http_host`, `query`, `user_agent`, `referer`, `edge`, `edge_result` |
| `crowdstrike-fdr-other` | `json` | `crowdstrike` / `falcon-sensor` / `edr` | `timestamp`, `hostname`, `user_id`, `destination_ip`, `destination_port` | `event_type`, `dns_query`, `TargetFilename`, `Image`, `CommandLine`, `agent_id`, `external_ip` |
| `crowdstrike-fdr-process-linux` | `json` | `linux` / `falcon-sensor` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `Image`, `CommandLine`, `ProcessId`, `User`, `ParentImage`, `ParentCommandLine`, `OriginalFileName`, `IntegrityLevel` … |
| `crowdstrike-fdr-process-macos` | `json` | `macos` / `falcon-sensor` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `Image`, `CommandLine`, `ProcessId`, `User`, `ParentImage`, `ParentCommandLine`, `OriginalFileName`, `IntegrityLevel` … |
| `crowdstrike-fdr-process-windows` | `json` | `windows` / `falcon-sensor` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `Image`, `CommandLine`, `ProcessId`, `User`, `ParentImage`, `ParentCommandLine`, `OriginalFileName`, `IntegrityLevel` … |
| `crowdstrike-identity` | `json` | `crowdstrike` / `falcon` / `edr` | `timestamp`, `hostname`, `client_ip`, `user_id`, `severity`, `action`, `message` | `rule_name`, `mitre_tactic`, `mitre_technique`, `event_type`, `severity_value` |
| `crowdstrike-stream-other` | `json` | `crowdstrike` / `falcon` / `audit` | `timestamp`, `hostname`, `client_ip`, `user_id`, `action` | `event_type`, `operation`, `success` |
| `esxi-auth-failed` | `regex` | `vmware` / `auth` / `authentication` | `user_id`, `client_ip` | `client_address` |
| `esxi-event` | `regex` | `vmware` / `esxi-events` / `-` | (none) | `event_type`, `event_text` |
| `esxi-login` | `regex` | `vmware` / `hostd` / `authentication` | `user_id`, `client_ip` | `client_address`, `user_agent` |
| `esxi-shell-command` | `regex` | `linux` / `esxi-shell` / `process_creation` | `user_id` | `CommandLine` |
| `falco-text` | `regex` | `linux` / `falco` / `security_product` | `severity` | `falco_priority` |
| `github-webhook` | `json` | `github` / `webhook` / `audit` | `user_id`, `event_name` | `repo`, `visibility`, `alert_severity`, `alert_id` |
| `google-gmail-log` | `json` | `google_workspace` / `mail` / `audit` | `timestamp`, `client_ip`, `user_id` | `mail_from`, `mail_to`, `subject` |
| `iis-access-full` | `regex` | `iis` / `access` / `webserver` | `timestamp`, `client_ip`, `hostname`, `destination_ip`, `destination_port`, `user_id`, `http_method`, `request_path` | `http_host`, `query`, `user_agent`, `referer`, `substatus` |
| `m365-defender-endpoint-alerts` | `json` | `m365` / `threat_detection` / `antimalware` | `timestamp`, `hostname`, `user_id`, `severity`, `action`, `message`, `event_name` | `title`, `alert_id`, `incident_id`, `rule_name`, `threat_category`, `mitre_technique`, `status`, `classification` … |
| `m365-defender-hunting-alerts` | `json` | `m365` / `threat_detection` / `antimalware` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `user_id`, `severity`, `message` | `title`, `rule_name`, `alert_id`, `threat_category`, `service_source`, `entity_type`, `evidence_role`, `command_line` … |
| `nginx-kv-access` | `kv` | `nginx` / `access` / `webserver` | `timestamp`, `client_ip`, `destination_ip`, `destination_port`, `user_id`, `http_method`, `request_path`, `status_code` | `http_host`, `query`, `user_agent`, `referer`, `post_body`, `http_length`, `request_length`, `cookie` |
| `nxlog-powershell` | `json` | `windows` / `powershell` / `-` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-security-process` | `json` | `windows` / `security` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-security` | `json` | `windows` / `security` / `-` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-create-remote-thread` | `json` | `windows` / `sysmon` / `create_remote_thread` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-dns-query` | `json` | `windows` / `sysmon` / `dns_query` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-file-event` | `json` | `windows` / `sysmon` / `file_event` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-image-load` | `json` | `windows` / `sysmon` / `image_load` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-network-connection` | `json` | `windows` / `sysmon` / `network_connection` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-other` | `json` | `windows` / `sysmon` / `-` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-process-access` | `json` | `windows` / `sysmon` / `process_access` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-process-creation` | `json` | `windows` / `sysmon` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-sysmon-registry-event` | `json` | `windows` / `sysmon` / `registry_event` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `nxlog-windows-other` | `json` | `windows` / `system` / `-` | `timestamp`, `hostname`, `user_id`, `message` | `EventID`, `Channel`, `Provider_Name` |
| `openssh-pam-failed` | `regex` | `linux` / `auth` / `authentication` | `user_id`, `client_ip` | `reason`, `client_address` |
| `osquery-linux-process` | `json` | `linux` / `osquery` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `Image`, `CommandLine`, `ProcessId`, `ParentProcessId`, `User`, `CurrentDirectory`, `signing_id`, `team_id` … |
| `osquery-macos-process` | `json` | `macos` / `osquery` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `Image`, `CommandLine`, `ProcessId`, `ParentProcessId`, `User`, `CurrentDirectory`, `signing_id`, `team_id` … |
| `osquery-result` | `json` | `osquery` / `osquery` / `audit` | `timestamp`, `hostname`, `user_id`, `action` | `query_name`, `result_action` |
| `pingid` | `json` | `pingid` / `pingid` / `authentication` | `timestamp`, `client_ip`, `user_id`, `action`, `message` | `result`, `device_model` |
| `suricata-eve-other` | `json` | `suricata` / `eve` / `network` | `timestamp`, `hostname`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `application_name` | `eve_type`, `http_host`, `user_agent`, `file_name`, `file_size`, `file_magic`, `file_sha256`, `file_state` … |
| `tetragon-process-exec` | `json` | `linux` / `tetragon` / `process_creation` | `timestamp`, `hostname`, `user_id`, `message` | `Image`, `CommandLine`, `ProcessId`, `User`, `CurrentDirectory`, `ParentImage`, `ParentCommandLine`, `ParentProcessId` … |
| `zeek-conn` | `json` | `zeek` / `conn` / `network_connection` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `application_name` | `uid`, `conn_state`, `service`, `bytes_sent`, `BytesReceived`, `duration`, `history`, `local_orig` … |
| `zeek-dce-rpc` | `json` | `zeek` / `dce_rpc` / `network` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port` | `uid`, `endpoint`, `operation`, `named_pipe` |
| `zeek-dns` | `json` | `zeek` / `dns` / `dns` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `message` | `uid`, `dns_query`, `dns_type`, `dns_rcode`, `dns_answer` |
| `zeek-http-body` | `json` | `zeek` / `http_body` / `webserver` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `http_method`, `request_path` | `uid`, `http_host`, `post_body`, `request_length` |
| `zeek-http` | `json` | `zeek` / `http` / `webserver` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `http_method`, `request_path`, `status_code` | `uid`, `http_host`, `user_agent`, `referer`, `http_length`, `request_length`, `upload_mime`, `upload_name` … |
| `zeek-notice` | `json` | `zeek` / `notice` / `ids` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `message` | `rule_name`, `sub_message`, `uid` |
| `zeek-other` | `json` | `zeek` / `zeek` / `network` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `user_id` | `uid` |
| `zeek-smb-files` | `json` | `zeek` / `smb_files` / `network` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `action` | `uid`, `action`, `file_name`, `share_path`, `previous_name`, `file_size` |
| `zeek-ssh` | `json` | `zeek` / `ssh` / `network` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port` | `uid`, `auth_success`, `auth_attempts`, `client_version`, `server_version`, `direction` |
| `zeek-ssl` | `json` | `zeek` / `ssl` / `tls` | `timestamp`, `client_ip`, `destination_ip`, `source_port`, `destination_port`, `message` | `uid`, `tls_sni`, `tls_version`, `tls_cipher`, `tls_subject`, `tls_issuer`, `ja3`, `ja3s` … |
| `zscaler-web` | `json` | `zscaler` / `zia` / `proxy` | `timestamp`, `client_ip`, `destination_ip`, `user_id`, `hostname`, `action`, `http_method`, `request_path` | `device_action`, `url_category`, `url_class`, `threat_name`, `threat_category`, `threat_class`, `user_agent`, `risk_score` … |

A target or attribute is filled only when the source line carries it, with one exception: `severity` is always set. When the line carries none, it is the pack's declared default `severity` if there is one, otherwise `Information`, so an `Information` result does not prove the source line said so. Unmapped keys are kept in the decoded fields.

### Known Limits

- **FortiGate:** `protocol` is the `service` name (for example `HTTPS`) when present, otherwise the `proto` number.
- **Palo Alto PAN-OS:** column positions follow the default syslog CSV layout; custom log formats are not handled. `system` records carry no IP or user columns.
- **Sophos:** keyed on `device_name` and `log_component`. The event time is `timestamp` when present, otherwise `date`, `time` and `timezone` joined; a `timezone` that is not UTC/GMT/Z or a numeric offset (for example a zone abbreviation) leaves the time unset, so ingestion time is used.
- **MikroTik:** firewall lines state no verdict, so `action` is not set; the log prefix is in `rule_name`. The firewall, DHCP and login packs read the syslog header time; the header has no year or zone, so it is taken as UTC in the current year unless the pack sets `timezone` (the built-in packs do not; copy a pack into your own directory to set it). VPN login lines put the tunnel type (`l2tp`, `pptp`, `ovpn`, `sstp`) in `protocol`. DHCP `deassigned ... from <mac>` and `offering lease ... without success` lines are decoded; the latter has no client hostname.
- **Entra ID:** diagnostic export records with a `category` of `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs` or `AuditLogs`; Microsoft Graph API objects without it are not matched. Routing looks for the `"category":"..."` text (with or without a space after the colon) in the raw record, not at the parsed JSON, so a record that writes the property in another form, for example with a space before the colon, is not matched; a Defender alert that only mentions one of these words in a title or description stays on the Defender pack. The sign-in `action` is the result code (`0` is success); Conditional Access status is in `conditional_access`.
- **Cisco ASA/FTD:** only message ids 302013-302016, 106001, 106006, 106007, 106015, 106023, 106100, 113004, 113005, 113015, 113019, 605004, 605005, 716038, 716039 and 722051. Teardown messages state no direction, so source and destination keep the order logged. That order can be the reverse of the matching `Built` message: for an outbound connection the `Built` line lists the inside initiator first, the teardown line lists the outside endpoint first (see the sample fixtures), so `client_ip` and `destination_ip` of a teardown event are not the client and server of the connection. Join on `connection_id` and take the endpoints from the `Built` event. Message 106007 is decoded with its `due to DNS Response` / `due to DNS Query` suffix; 605004 and 605005 are decoded for `from serial to console` logins, which carry only the user and action.
- **What a firewall did:** the packs of Check Point, FortiGate, Huawei, Palo Alto (`traffic`, `threat`), Sangfor and Sophos keep the word of the product in the attribute `device_action`, for example `blocked` or `reset-both`.
- **CrowdStrike Falcon:** `severity` comes from `SeverityName` only. The numeric `Severity` is not mapped because its scale is not the shared 1-10 one (the sample detection event uses a 1-5 style value, and CrowdStrike is reported to use 0-100 for `EppDetectionSummaryEvent`, which this repository has not verified), so that mapping would misclassify it; the number is kept in `severity_value` and a record without `SeverityName` reports `Information`.
- **Check Point Log Exporter:** the native `[key:"value"; ...]` layout has not been verified against Check Point's own documentation, and its samples are synthetic; treat it as unverified. The RFC 5424 envelope ends the structured-data element at the first `]` that is not backslash-escaped (`\]`, `\"`, `\\`) and not inside a quoted value, so `]` inside a value no longer cuts the record short; a stray unbalanced `"` inside the element drops `structured_data` but keeps the envelope fields, with everything from the opening `[` onwards as the message. The message may span several lines in both cases.
- **Check Point, SentinelOne:** CEF, key-value (`key=value`, the Generic export) and for Check Point the native Log Exporter syslog layout (`[key:"value"; ...]`, pack `checkpoint-syslog-native`) or JSON forms only; LEEF is not covered.
- **Suricata EVE:** the level of an alert comes from which pack matches its raw text, not from a field mapping, because the numeric `alert.severity` has no value translation in the pack format. See [SURICATA_EVE_PACKS.md](SURICATA_EVE_PACKS.md) for the routing rules and limits.
- **Packs whose name ends in `-other`:** they read every remaining message of a product and come after the packs for one kind of message, so that a rule about the product still sees it. Only a few fields are mapped.
- **Zeek, Duo, Secure Endpoint, Secure Firewall, osquery, Tetragon, Carbon Black, CrowdStrike data replicator, NXLog, PingID, Zscaler, CloudFront, Bedrock, Graph activity, ESXi:** the layouts were taken from public recordings, a few for each product. Zeek must write JSON. VMware ESXi is read from its syslog.
- **Cloud audit logs:** one JSON record for each line, as the log export or forwarder sends it; AWS CloudTrail also inside an EventBridge event. A file with a `Records` list must be split first. The message is the whole record, which the rules search. An AWS service that calls for you has a name such as `cloudformation.amazonaws.com` in place of the address.
- **Entra ID audit log:** the message is the whole record since the version after 2.2.0; before, it was the reason or the name of the activity, which is still in `event_name`.
- **Accepted sign-ins (`AUTH.LOGIN`):** SQL Server writes them only when login auditing includes successful logins, PostgreSQL only with `log_connections = on`. For MySQL and MariaDB only the file of the MariaDB audit plugin (`server_audit`) is read: the general log writes `Connect` before it checks the password, so it cannot tell. OPNsense writes the same line as pfSense and gets the product `pfsense`.
- **GlobalProtect:** the column layout of PAN-OS 9.1 and later.
- **Huawei USG, Sangfor NGAF:** formats vary between firmware releases; the packs cover the key-value layouts shown in the samples.
- **Sign-in failures** of pfSense, OPNsense, Apache, OpenVPN, strongSwan, Postfix, Dovecot, MySQL, PostgreSQL, SQL Server, Dropbear, Cisco IOS, Cisco ASA (113015, 716039) and GlobalProtect all become `AUTH.FAILED`. The sign-in, brute-force and password-spraying rules read only lines that name the client address, in the attribute `client_address`:
  - strongSwan does not write it on that line;
  - PostgreSQL writes it only when `log_line_prefix` has `%h` or `%r` between `%m` and `[%p]`, for example `'%m %r [%p] %q%u@%d '`; after the process id it is not read, since it could be a user name. Never put `%u` or `%a` before `[%p]`;
  - MySQL writes a host name instead when it can look one up (`skip_name_resolve` turns that off).
- **WAF:** a refused request is `WAF.BLOCK`, a rule that only matched is `WAF.DETECT`. BunkerWeb's refusals are read only for limits and bans, where it writes the address before any text of the visitor; the access log shows the rest as status 403.
- **Text of a visitor:** in the sign-in and WAF packs, a user name, path or header that quotes an address cannot replace the one that the product wrote, and a log line of another program that quotes such a message is not matched.
- **Apache and Nginx error logs, Kea, Pi-hole:** the time in the line has no zone and is not read; the time of arrival is used.
- **Squid:** the native `access.log` format. With proxy sign-in, the first request of a browser is always refused with 407.
- **Postfix:** the user name of a failed sign-in is written from version 3.8 on.
- **pfSense and OPNsense:** filter log lines for TCP, UDP and others over IPv4 and IPv6; `rule_id` is the rule's tracker or label, not its description.
- **Cisco IOS:** `LOGIN_FAILED` and `LOGIN_SUCCESS` appear only after `login on-failure log` and `login on-success log`.

### Engine Behaviour the Packs Rely On

- `kv` skips a leading syslog `<PRI>` of one to three digits.
- Epoch timestamps may be in seconds, milliseconds or nanoseconds; seconds may have a fraction (`1767052800.123`).
- A `timestamp` mapping source written `date+time` or `date+time+timezone` joins those fields; the timezone must be UTC/GMT/Z or a numeric offset from `-14:00` to `+14:00` (`+07`, `+0700`, `+07:00`), otherwise that source is skipped, as is a result outside the supported date range. A field literally named like the source (for example `event+time`) is used as the timestamp itself and wins over joining. In `json` packs the component fields are extracted ahead of the field budget; components nested under arrays are not available.
- `delimited` accepts `expect_column` with `expect_value`: the parsed column must equal the value (case-insensitive) or the pack does not match, so a literal in a free-text column cannot pull a record of another type into the pack. The PAN-OS packs check `log_type`.
- A numeric segment in a `json` source path selects an array element, for the first 64 elements (`evidence.0.hostName`).
- The shared severity and action normalizers also recognise `emergency`, `malicious`, `suspicious`, `accept`, `permitted`, `reject`, `reset-*`, `prevent` and `kill` forms, so built-in C# decoders classify these words the same way.

---

## 7. Security Review Notes

1. **ReDoS Posture (`regex` primitive):**
   - Every `regex` pack is compiled exclusively with `RegexOptions.NonBacktracking | RegexOptions.CultureInvariant` and an explicit match timeout (`100ms` default, capped at `250ms` max).
   - Patterns containing backreferences (`\1`, `\k<name>`), lookahead/lookbehind assertions (`(?=...)`, `(?<=...)`), atomic groups, or other constructs unsupported by the finite-automaton engine are rejected at load/validation time with `UNSAFE_REGEX`.
   - Patterns are capped at `1,024` characters and raw log inputs remain bounded by `LogDecoderPipeline.MaxRawLogLength` (`32 KB`).
   - Any `RegexMatchTimeoutException` fails closed (returns `false`) without throwing or blocking ingestion.

2. **Resource & Payload Size Caps:**
   - Single pack file / `packText`: `64 KB` (`65,536` UTF-8 bytes) and `1,000` lines max, enforced before reading from disk (with bounded stream reads to prevent TOCTOU growing-file OOM) and on `POST /api/decoders/packs/validate` (`[RequestSizeLimit(128 * 1024)]` + explicit byte checks).
   - Maximum `1024` packs per directory; maximum `16` pre-match literals and `16` exclude literals per pack (each max `128` chars); maximum `64` mapped fields / delimited headers / extracted fields per line; values truncated at `2,048` chars.
   - `JSON` parsing enforces `MaxDepth = 16` for packs and `MaxDepth = 32` / `MaxFlattenDepth = 6` for log payloads.

3. **Path Traversal & Symlink Protection:**
   - Relative `Siem:DecoderPacks:Directory` values containing `..` traversal segments or escaping the application base directory are rejected with `PATH_TRAVERSAL` (fail closed).
   - NUL characters in paths are rejected.
   - Every enumerated subdirectory and file is canonicalized via `Path.GetFullPath` and verified to reside inside the resolved pack root.
   - Symbolic links and reparse points (both the root directory and any child directory or file) are rejected with `SYMLINK_REJECTED`.
   - API error responses report only relative filenames (`source`) and never expose host absolute paths.

4. **No Code Execution:**
   - Packs are strictly declarative data parsed by a zero-reflection YAML/JSON parser (`DecoderPackParser`) with an explicit allowlist of 5 built-in C# primitives.
   - No dynamic C# compilation, scripting engine, expression evaluator, reflection type instantiation, or external process invocation exists anywhere in the pack loader or runtime.

---

## 8. Decoder Studio (Single Node)

The Decoder Studio is an administrator-only authoring surface for decoder packs on **one node**. An administrator pastes one sample log line, the studio detects its structure, the administrator clicks tokens to map them to normalized fields, and the studio previews the normalized event together with the Sigma rules the pack would feed. Saved packs are local to the node.

**Out of scope by design:** fleet push, drift control, approval workflows, and per-tenant or multi-node distribution. Packs live in a local directory on the node that saved them and are never copied elsewhere.

### 8.1 Storage and Override Semantics

- Studio packs are stored as YAML files in `Siem:DecoderPacks:UserDirectory`. When unset, the directory is `decoder-packs-user` inside `Siem:StorageDirectory`.
- `DecoderPackStore` loads the built-in directory first and then the user directory with the same reader, parser, size caps, and symlink and traversal guards as built-in packs. A user pack whose `id` equals a built-in pack **replaces** that pack in the active snapshot (an override). The built-in files are never written or deleted, and `BuiltInPacks` keeps the original for cloning and for restoring after the override is deleted.
- Studio saves go through the same `DecoderPackParser` and `CompiledDecoderPack.TryCompile` path as file-loaded packs. Regexes are compiled with `RegexOptions.NonBacktracking` and a bounded timeout, or the pack is rejected (`UNSAFE_REGEX` and related codes). There is no second parser or validator.
- A structured draft (`DecoderStudioDraft`) is converted to canonical YAML by `DecoderPackYamlWriter`, which single-quotes every scalar so operator text cannot inject YAML structure. The writer output is re-parsed and must re-serialize identically, or the save is rejected. JSON imports are stored as the same canonical YAML.
- Pack ids are the stored file names: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, no `..`, no trailing dot, no Windows reserved device names. Routes never use the id as a path; the store looks it up in the loaded snapshot.
- At most 128 local packs (overrides included). Each save is one file, written through a temporary file and an atomic move; symbolic links are refused.
- A user directory that equals, contains, or lies inside the built-in directory (compared after resolving to absolute paths and following symbolic links and junctions; if a link cannot be resolved the overlap cannot be ruled out, so the user directory is disabled; bind mounts are not detected) disables studio writes and is reported as `DIRECTORY_OVERLAP`. A new pack never overwrites an existing file that holds a different pack id, and a replacement is refused (`409`) when the stored file no longer holds the requested id.

### 8.2 REST Endpoints (`DecoderStudioController`)

Every endpoint requires `settings:manage` and the platform tenant (packs are shared by all tenants on the node), and request bodies are capped at 512 KB. Pack text is capped at 64 KB and a sample at 32,768 characters on a single line.

| Method & Route | Description | Audit event |
| :--- | :--- | :--- |
| `POST /api/decoders/studio/analyze` | Tries each primitive on the sample (`kv` with several delimiters, `cef_leef`, `json`, `delimited` with generated `col_N` headers; `regex` is offered as manual authoring) and returns the extracted tokens (PII-sanitized, 200 characters per value) and a recommendation. | none (read-only) |
| `POST /api/decoders/studio/preview` | Validates a draft (YAML/JSON text or structured draft) with the sample and returns the shared PII-sanitized decode result, the canonical logsource, a count-only Sigma bucket summary, and missing-field hints. | none (read-only) |
| `GET /api/decoders/studio/packs` | Built-in packs and local packs with `origin` (`builtin`, `user`, `override`), plus local pack load errors. | none |
| `GET /api/decoders/studio/packs/{id}` | Structured draft and YAML of a pack. `?origin=builtin` returns the original text of an overridden built-in pack. | none |
| `GET /api/decoders/studio/packs/{id}/export` | The pack as a YAML file. | none |
| `POST /api/decoders/studio/packs` | Creates a local pack. An id that belongs to a built-in pack needs `overrideBuiltIn: true`. | `DECODER.STUDIO.PACK_CREATED` or `DECODER.STUDIO.PACK_OVERRIDDEN` |
| `PUT /api/decoders/studio/packs/{id}` | Replaces an existing local pack (the body id must match). | `DECODER.STUDIO.PACK_UPDATED` |
| `POST /api/decoders/studio/packs/{id}/override` | Copies a built-in pack verbatim into the local store as an override. | `DECODER.STUDIO.PACK_OVERRIDDEN` |
| `POST /api/decoders/studio/import` | Imports YAML/JSON pack text; an existing local id needs `replaceExisting: true`. | `DECODER.STUDIO.PACK_IMPORTED` |
| `DELETE /api/decoders/studio/packs/{id}` | Deletes a local pack. Deleting an override restores the built-in pack; built-in packs cannot be deleted (`409`). | `DECODER.STUDIO.PACK_DELETED` |

Conflicts return `409`, unknown ids `404`, validation failures `400` with the machine-readable validation errors, and a storage or audit failure `503`.

### 8.3 Audit and Fail-Closed Behavior

Every mutation appends a WORM entry (event name above, the acting user, pack id, version, primitive, logsource, and a SHA-256 prefix of the stored file). The file change is written first and the audit entry second; if the audit append fails, or no ledger is configured, the previous file state is restored, the snapshot is not reloaded, and the request returns `503`. A request cancelled before the ledger accepts the entry is rolled back the same way. While a mutation is waiting for the ledger, any other reload (the reload endpoint or the file watcher) is deferred until the mutation finishes, so an unaudited file is never published. If the rollback itself fails, the store blocks all further reloads (the active snapshot stays as it was), further studio mutations are refused with `503` and a recovery-required message, and an operator must restore the user pack directory and restart the service. After a successful audit the store reloads atomically, so the pack is live on ingestion immediately.

### 8.4 Sample Handling

The sample exists only in the request and in browser memory. It is never written to disk, the WORM ledger, the web audit record (which stores only the route), or an application log, and previews do not persist anything. `DecoderStudioTests.Sample_NeverReachesDiskLedgerOrLogs` and `DecoderStudioApiTests` assert this with a unique marker.

### 8.5 Preview, Bucket Summary and Missing-Field Hints

The preview decodes the sample with the draft pack, builds the same `TumLogEntry` the pipeline would build, and asks `SigmaExplainTracer.SummarizeBucketFieldRequirements` which Sigma logsource bucket the event lands in. That method uses the same logsource index, alias resolution, present-field mask and required-field mask as the Test & Explain trace, but never evaluates rule conditions and returns **counts only** (no rule ids or content). Global-bucket rules are counted but excluded from field requirements, because they apply to every event. A hint is raised for each bitmask-tracked event field that enabled scoped rules require and the draft does not produce, with the pack mapping target that can supply it (for example `user_id` or `attributes.Image`). Only the 18 bitmask-tracked fields are checked; a rule that needs another field is not reported.

### 8.6 Web Console

`DecoderStudioView` (route `/decoder-studio`, navigation entry shown only with `settings:manage`) walks through paste, detect, click-to-map (12 core normalized targets, 5 more, custom attributes, and the logsource product/service/category taken from a token value), pack details, live preview, then save, export, import, clone and override. Mapping helpers are covered by `decoderStudioState.test.ts`. The view itself is covered by type checks and lint but **has not been exercised by an automated browser test**.

### 8.7 Known Limits

- Match literals are never pre-filled from sample values: only structural markers (`CEF:`/`LEEF:`, the first key name of a `kv` or `json` sample) are suggested, so delimited and regex packs start without a literal and the administrator supplies a stable one.
- For `regex` packs the mapping step offers the named groups found in the pattern text (`(?<name>...)`); no sample value is involved.
- Analyzing a sample while editing a loaded pack keeps that pack's parser and mappings; choosing a detected format explicitly replaces the parser and drops mappings the new parser cannot produce.

- Sample analysis tries a fixed set of option combinations; it does not infer `regex` patterns, `expect_column` values, or composite timestamps.
- `delimited` candidates get generated `col_N` headers; rename columns in the pack text if you need named columns.
- Hints cover the 18 bitmask-tracked fields only, and the bucket summary reflects the rules loaded on the node at preview time.
- Local packs are not shared with other nodes. After restoring a node from backup, restore `decoder-packs-user` with it.
