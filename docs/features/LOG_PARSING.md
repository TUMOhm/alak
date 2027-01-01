# Log Parsing, Normalization & PII Sanitization (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`LogDecoderPipeline.cs`](../../Tum.Log/Infrastructure/Decoders/LogDecoderPipeline.cs), [`TumPiiSanitizer.cs`](../../Tum.Log/Infrastructure/TumPiiSanitizer.cs), `OutboundLeakDetector.cs`

---

## 1. Raw Log Decoder Pipeline (`LogDecoderPipeline`)

Raw logs arriving via HTTP batch endpoints (`DecodersController`) or Syslog (`SyslogListenerService`) pass through `LogDecoderPipeline.CreateDefault()` with a strict **`32 KB` (`32 * 1024`) maximum line cap** (`MaxRawLogLength`) and `100ms` regex execution timeouts to prevent ReDoS:

| Decoder | Format Coverage | Cascading Behavior | Status |
| :--- | :--- | :--- | :--- |
| `WindowsEventXmlDecoder` | Windows Event Log XML | Normalizes EventID, channel, provider, host; 4688 adds `Image`, `ParentImage`, `ProcessId`, `ParentProcessId` (4688's `ProcessId` is the creator, so it becomes `ParentProcessId`); every other `EventData` value is kept as a field and in the message | `IMPLEMENTED` |
| `WindowsEventTextDecoder` | Windows events as text, the way a Splunk forwarder sends them (`LogName=`, `EventCode=`) | The same fields as the XML form, for Security, System, PowerShell and Sysmon | `IMPLEMENTED` |
| `KubernetesAuditDecoder` | Kubernetes API Server audit events (`audit.k8s.io/v1`) | Normalizes `verb`, `resource`, `subresource`, `namespace`, `user`, `sourceIPs`, HTTP status; classifies `pods/exec`, `secrets`, and `clusterrolebindings`. What a request asks for is in `k8s_privileged`, `k8s_host_pid`, `k8s_host_network` (`true` or absent), `k8s_host_path`, `k8s_added_capabilities` (comma-separated), `k8s_role_ref` and `k8s_impersonated_user`; it needs the audit level `Request` or higher, and JSON patch lists are not read | `IMPLEMENTED` |
| `OcsfAiTelemetryDecoder` | OCSF JSON from LLM gateways / AI agents (direct or in syslog) | Normalizes to `AI.TOOL_CALL` / `AI.EGRESS` / `AI.PROMPT` with a `key=value` summary (tool, `authorized`, `bytes_out`, `egress_volume`) that the ATT&CK v20 AI rules (T1698, T1700) match | `IMPLEMENTED` |
| `NginxAccessLogDecoder` | Nginx / Apache combined access logs | Extracts IP, method, path, HTTP status, user-agent; `BytesReceived` when a custom `log_format` appends `request_length=$request_length` (the combined format has no request size) | `IMPLEMENTED` |
| `JavaSpringLogDecoder` | Spring Boot default log lines (Boot 2 and 3.2+ layouts; Boot 2 has no offset, so its time is left to ingestion time) | Level, pid, thread, logger; an ERROR naming a `...Exception`/`...Error` class becomes `APP.EXCEPTION` with `exception_class` | `IMPLEMENTED` |
| `PhpFpmErrorLogDecoder` | PHP-FPM master log and PHP `error_log` (only a UTC/GMT time is used; local or named zones fall back to ingestion time) | `PHP.ERROR` / `PHP.WARNING` with `php_level`, `script_path`, `script_line`, FPM pool and child pid | `IMPLEMENTED` |
| `AuditdExecDecoder` | Linux auditd records `SYSCALL`, `EXECVE`, `USER_CMD`, `PROCTITLE`, `PATH`, `CONFIG_CHANGE`, `ADD_USER`, `ADD_GROUP`, `KERN_MODULE` and every other record with fields, such as `SERVICE_STOP` (raw or via syslog; times as seconds or as a readable date; ENRICHED names accepted) | execve/execveat per arch becomes `PROCESS.CREATE` with `Image`, `ProcessId`, `ParentProcessId`, uid (or the resolved name), `login_user` when a session exists, `audit_serial`; `EXECVE` hex arguments are decoded into `CommandLine`. A `sudo` command (`USER_CMD`) is also `PROCESS.CREATE`, or `PROCESS.DENIED` when refused; the others are `PROCESS.TITLE`, `FILE.PATH` (`TargetFilename`, `nametype`), `AUDIT.CONFIG_CHANGE` (`operation`, `audit_enabled`, `audit_key`), `ACCOUNT.USER_ADD` and `ACCOUNT.GROUP_ADD` (`target_user`, `target_group`) and `KERNEL.MODULE_LOAD` (`module_name`). Each record is its own event; join them on `audit_serial` | `IMPLEMENTED` |
| `OpenSshAuthLogDecoder` | `sshd` & `sudo` auth syslog messages | Normalizes failed/accepted auth & source IP | `IMPLEMENTED` |
| `CefLogDecoder` | ArcSight Common Event Format (`CEF:0`) | Unescapes header/extension values, maps severity `0–10`, extracts `src`/`dst`/`spt`/`dpt`/`act`/`suser` | `IMPLEMENTED` |
| `LeefLogDecoder` | IBM QRadar LEEF (`1.0` & `2.0` custom delimiters) | Extracts `src`/`dst`/`srcPort`/`dstPort`/`action`/`usrName`/`sev` | `IMPLEMENTED` |
| `FirewallLogDecoder` | UFW, iptables, pf kernel drop/allow logs | Extracts src/dst IP, ports, protocol, action | `IMPLEMENTED` |
| `GenericJsonDecoder` | Structured JSON object logs | Fallback after specialized JSON decoders; flattens up to 48 keys (`MaxDepth=3`) into `ExtractedFields` | `IMPLEMENTED` |
| `SyslogRfcDecoder` | RFC 5424 & RFC 3164 headers | Parses facility/severity/host and cascades inner message to specialized decoders above. CEF and LEEF are also read straight after a header without a program name, and when the header lacks the priority, the time or the host, or writes the time as ISO 8601. A line of a syslog file (`Jan  1 10:00:00 host program[1]: text`) that no decoder knows is `linux` / `syslog` with the program and its process id; with an ISO 8601 time it needs the process id, the program `kernel`, or the microseconds and offset that rsyslog writes, since applications use that form too | `IMPLEMENTED` |

### Declarative YAML / JSON Decoder Packs

In addition to the 15 built-in C# decoders above, operators can hot-load custom YAML/JSON decoder packs (`kv`, `cef_leef`, `delimited`, `json`, `regex`) routed via a single-pass Aho-Corasick pre-matcher without recompiling C#. See [Declarative Decoder Packs](DECLARATIVE_DECODER_PACKS.md) for the pack schema, primitives, API endpoints, and security review notes.

### Structured attributes (`TumLogEntry.Attributes`)

`DecodedLogResult.ToTumLogEntry` keeps what a decoder extracted that has no `TumLogEntry` column: every `ExtractedFields` entry plus `DestinationIp`, `DestinationPort`, `SourcePort`, `Protocol` and `Hostname`, as text. Before sealing, `TumLogAttributes.Normalize` keeps at most 64 keys (`[A-Za-z0-9_.-]`, up to 64 characters), truncates values to 2,048 characters and drops empty ones. Attributes are sealed into the v2 ledger hash only when present, so entries without them (including every entry written earlier) keep their hash. ClickHouse stores them in an `attributes Map(String, String)` column, added to existing tables on start-up. Sigma rules and event queries read `ParentImage`, `Image`, `DestinationIp`, `DestinationPort` and `BytesReceived` from them (see [Sigma Integration](SIGMA_INTEGRATION.md)). The agent reports each process's parent pid and name on Linux (`/proc/<pid>/stat`); on Windows, lineage comes from Security 4688.

---

## 2. PII Redaction & Outbound Leak Shield (`TumPiiSanitizer`)

When `TumLogOptions.EnableAutoPiiMasking` is `true` (default), `TumLogEngine.LogAsync` invokes `TumPiiSanitizer` across `PayloadSanitized`, `RequestPath` (path + query parameters), `UserId`, and every `Attributes` value before sealing into `TamperProofLogChain` or forwarding to external AI providers *(if `EnableAutoPiiMasking` is disabled, `TumLogEngine.LogAsync` skips inbound sanitization and writes payloads unmasked)*:

| Data Category | Option Toggle | Validation / Pattern |
| :--- | :--- | :--- |
| **Thai National ID** | `MaskThaiNationalId` | 13-digit pattern validated against **Modulo-11 check digit** |
| **Credit Card PAN** | `MaskCreditCard` | 15–16 digit patterns validated against **Luhn checksum** |
| **Passport Number** | `MaskPassportNumber` | `\b[A-Z]{1,2}\d{7,8}\b` |
| **Thai Phone Number** | `MaskPhoneNumber` | Domestic `06/08/09...` and `+66...` formats |
| **Email Address** | `MaskEmailAddress` | RFC-like local/domain pattern |
| **JWT Bearer Tokens** | `MaskBearerToken` | `Bearer eyJ...` header patterns |
| **Secrets & Passwords in JSON** | `MaskSecretsAndPasswords` | JSON keys (`password`, `secret`, `apiKey`, `token`, `private_key`, `pin`) |

**Raw PII Protection Guarantee:** Newly written entries never persist `RawSnippet` values in `RedactedDetails` or `OutboundLeaks` (enforced by tests). Legacy ledgers written prior to that fix may still contain `RawSnippet` entries; operators can migrate them with the offline [Data Retention Scrubber](DATA_RETENTION.md#3-offline-raw-pii-scrubbing-ledger-scrub-raw-pii) (`ledger scrub-raw-pii`), and must restrict/purge the `--backup` directory afterwards because backup copies preserve pre-scrub files.
