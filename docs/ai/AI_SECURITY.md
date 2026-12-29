# AI Security Controls (`IMPLEMENTED` Runtime Guards)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [`AI_ARCHITECTURE.md`](AI_ARCHITECTURE.md)
- **Code References:** [`AiThreatAnalyzerService.cs`](../../Tum.Siem.Infrastructure/Detection/AiThreatAnalyzerService.cs), `tests/Tum.Log.Tests/AiThreatAnalyzerTests.cs`

---

## 1. Runtime LLM Security Boundaries (`IMPLEMENTED`)

| Risk | Control Implemented | Source Verification |
| :--- | :--- | :--- |
| **Sensitive PII & Secret Egress** | Telemetry events sent to `AiThreatAnalyzerService` pass through `ITumPiiSanitizer.SanitizeText` before prompt assembly. Redaction applies only when `EnableAutoPiiMasking` is `true` and each category's `Mask*` flag is enabled; otherwise `SanitizeText` returns input unchanged. **Operational Policy:** Production deployments using external/cloud AI providers MUST keep `EnableAutoPiiMasking=true` and all core `Mask*` flags enabled. | `AiThreatAnalyzerService.cs` (`SanitizedTelemetryEvent`), `TumPiiSanitizer.cs` |
| **Prompt Injection via Log Payloads** | Untrusted event payloads are wrapped inside `<untrusted_telemetry_evidence>` delimiters and sanitized with `UntrustedDelimiterRegex` (`100ms` regex timeout) to strip forged closing/opening delimiter tags; custom analyst questions are capped at `500` characters (`MaxCustomQuestionLength`). | `AiThreatAnalyzerService.cs:52, 89-92` |
| **Server-Side Request Forgery (SSRF) & Transport** | Explicitly blocks AWS/GCP/Azure metadata hosts and IPs (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `metadata.goog`, `fd00:ec2::254`) and limits URL schemes to `http`/`https` (`ValidateBaseUrl` does not block remote `http://`, so `https://` must be configured for external providers). | `AiThreatAnalyzerService.cs:73-87, 1246-1274` |
| **Model Output & AI Rules** | The analyst's free-text question goes in its own `<untrusted_analyst_question>` block, and forged delimiters are redacted. `severityAssessment` and `confidence` are normalized to the prompted enums; unknown labels become `Unknown` / `Low`. AI-suggested Sigma rules are registered through `POST /api/sigma/rules?origin=ai-suggested`, which is the path the AI view uses. The request carries the rule and the events it must detect (`positiveSamples`). The AI view sends the analysed event; a batch analysis has none, so its rule is refused. The path strips a Markdown code fence and rejects correlations and wildcard-only selections. It then runs the rule in an isolated sandbox engine and rejects it on any of these: no match on the samples (a dead rule); evasion when a Windows flag uses `/` instead of `-` (use `windash`), or when a base64-encoded command in the sample starts at another offset (use `base64offset`); one evaluation slower than 50 ms (ReDoS); a match on any event of the benign corpus (`rules/baseline/benign_events.json`, at least 200 Web, Java, PHP, OT and M365 events). A rule that passes is tagged `tum.provenance.ai-suggested` and staged `experimental` and disabled. Only someone holding `purple:operate` (Administrator template) can enable it, and that action is recorded by the web audit and its WORM ledger. Purple-team synthesis (`POST /api/sigma/purple/synthesize`, `rules:write`) drafts one rule per event type in purple-lab traces that no enabled rule matched; it accepts lab traces only (`synthetic=true` plus `purple_exercise_id`), sends every draft through this same gate, never overwrites an existing synthesized rule, and stages the result disabled under the same `purple:operate` approval. | `AiThreatAnalyzerService.cs`, `SigmaRuleLoaderService.cs`, `SigmaController.cs` |
| **Private-Network SSRF** | AI endpoints on private networks (RFC 1918, CGNAT 100.64/10, IPv6 ULA) are refused unless listed in `Ai:AllowedPrivateHosts` / `TUM_AI_ALLOWED_PRIVATE_HOSTS` (names or IPs), or unless `Ai:AllowPrivateNetworkEndpoints=true`. The policy is checked when the config is saved or tested, and again on every connection against the resolved address, so an innocent-looking name that resolves to an internal IP is refused. Loopback and public endpoints are unaffected. The sandbox allowlists its bundled `tum-local-ai`. Upstream error bodies go to the server log only; callers receive the status code. | `AiNetworkPolicy.cs`, `OutboundHttpSecurity.cs`, `AiThreatAnalyzerService.cs` |
| **AI Egress Redaction** | Everything sent to a provider passes a mandatory redaction profile (`AiEgressRedactor`) after the site's PDPA masking policy. Runtime masking toggles cannot switch it off. It redacts every PII category plus PEM private keys, Bearer/Basic credentials, `key=value` secrets, and `sk-`/`AKIA`/`ASIA`/`ghp_`/`github_pat_`/`AIza`/`xox?-` API keys. The assembled prompt is checked again before sending, and the analysis is refused if a credential pattern remains. `PiiSanitizedBeforeSend` reports that check. | `AiEgressRedactor.cs`, `AiThreatAnalyzerService.cs` |
| **Token / Billing Exhaustion** | `POST /api/ai/analyze` and `POST /api/ai/test` use the `ai-endpoint-limit` policy: a fixed window per authenticated user (client IP when anonymous), `Ai:RateLimitPerMinute` (default 10), answered with 429. Upstream calls are capped at `Ai:MaxConcurrentRequests` in flight (default 4); calls beyond the cap get 503 at once instead of queueing. Provider responses are read with a cap of `Ai:MaxResponseBytes` (default 2 MiB), and an announced or actual body over the cap is rejected with 502. | `ServiceCollectionExtensions.cs`, `AiController.cs`, `AiThreatAnalyzerService.cs` |
| **Operator Attribution & Audit** | **Attribution (control-plane store only):** with `ConnectionStrings:AppDatabase` configured, config changes record the authenticated operator as `UpdatedBy` and analyses record them as `RequestedBy` in the AI history. A missing actor falls back to `unknown` / `system`. Without a control-plane store, `ai_provider_config.json` has no author field and no analysis history is kept; the web audit trail below and the ledger (see "AI decisions in the ledger") are then the record. **Web audit:** `POST /api/ai/analyze` and `POST /api/ai/test` are critical audit events. A successful analysis is described with provider, model, locality, event count, the sanitization result and the SHA-256 of the exact prompt sent (`PromptSha256`), never the prompt itself. A connectivity test is described with provider, model, locality and success. An analysis refused by validation is described with the reason (`AI analysis refused: ...`); other failed calls keep the generic route/status description. **WORM mirroring:** these events are eligible for mirroring into the WORM ledger when WORM storage is configured. A failed mirror append is logged, not propagated, and the mirrored WORM entry carries the route, operator and status but not the detailed description; the detailed description stays in the web audit store. | `AiController.cs`, `WebAuditService.cs`, `WebAuditMiddleware.cs` |
| **Credential Exposure** | Provider API keys are stored in PostgreSQL (`IControlPlaneStore` when `ConnectionStrings:AppDatabase` is configured) or in `{StorageDirectory}/ai_provider_config.json` when unconfigured — never returned unmasked in API responses (`ApiKeyMasked` returned instead) and restricted to `ai:configure` (`Administrator` default). Protect/purge credentials in whichever store is active. **Encrypted at rest:** the stored key is AES-256-GCM ciphertext (`v1:` prefix, purpose-bound) in both stores. The encryption key comes from `TUM_AI_KEY_ENCRYPTION_KEY` (base64, 32 bytes; set it from a secret manager), or is generated once into `{StorageDirectory}/ai_key_encryption.key` (owner-only), so a Postgres dump alone never yields the API key. Legacy plaintext keys are re-encrypted on first load. A key that does not decrypt (rotated or lost encryption key, altered value) fails closed: every provider call (analysis and tests of the saved config, keyless local endpoints and Ollama included) is refused, and the stored value is kept bound to its original provider and endpoint until an administrator saves a new key or clears it. An empty `TUM_AI_KEY_ENCRYPTION_KEY` counts as unset, so `Siem:Ai:KeyEncryptionKey` applies. The generated key file is created owner-only and published atomically. Back up the encryption key with the data; losing it means re-entering the API key. | `AiThreatAnalyzerService.cs`, `AiThreatAnalysisModels.cs`, `SiemPermissions.cs` |
| **Indirect Prompt Injection Quarantine** | Before prompt assembly, each telemetry field is screened by `PromptInjectionInspector` for instruction overrides, role reassignment, chat-template/system markers, delimiter breakouts and verdict hijacking. A flagged field is replaced in the prompt copy only with a `[QUARANTINED: ...]` placeholder. The sealed WORM/ClickHouse record is never modified. Each quarantine is logged (`AI_PROMPT_INJECTION_QUARANTINED`), raises one best-effort Medium SIEM alert per analysis (not per field) through `IAlertDispatcher` (MITRE ATLAS AML.T0051.001; none if no dispatcher is registered, and a failed dispatch is only logged, never blocking the analysis), is returned as `quarantinedFields`, and is shown in the console. Narrow patterns keep ordinary log text unflagged; there is no RAG index yet. | `PromptInjectionInspector.cs`, `PromptInjectionQuarantineTests.cs` |
| **Analyst Question Gate** | The free-text question for `POST /api/ai/analyze` and `POST /api/threat-hunting/prompt-query` is redacted and then screened by the same `PromptInjectionInspector` rules. A question that trips one is refused with 400 before anything reaches the provider. The response, the server log (`AI_PROMPT_INJECTION_BLOCKED`) and the web audit record name the rule, never the question. A forged `<untrusted_...>` delimiter is neutralized instead of refused. The telemetry in the request is still checked when the question is refused: its quarantine alert is raised, and the refusal names up to 10 of the flagged fields. The gate has no off switch. A question that quotes an attack phrase word for word is refused too and must be rephrased. | `AiThreatAnalyzerService.cs`, `PromptInjectionQuarantineTests.cs` |
| **Evidence Grounding (Hallucination Control)** | The model must cite the `logId` (and `timestampUtc`) of the evidence events behind each claim in `evidenceRefs`. The server checks every citation against the batch it actually sent and every indicator of compromise against that evidence text. Fabricated or out-of-window citations are marked `grounded: false`, and indicators not in the evidence move to `ungroundedIndicators`. The response carries `hasUngroundedClaims`, `evidenceRefsMissing` and `groundingRatio`, and the console shows an Ungrounded Claim warning with citation badges that open the event in Log Explorer (`logid:` query). | `AiEvidenceGrounding.cs`, `AiEvidenceGroundingTests.cs` |
| **Prompt-to-Query (no raw SQL)** | `POST /api/threat-hunting/prompt-query` (`ai:analyze`) sends the analyst's question fenced as `<untrusted_analyst_question>` and accepts only a JSON object with `dslQuery`, `fromUtc`, `toUtc`, `category` and `limit`. `PromptQueryValidator` refuses with 400 anything SQL-shaped (statement keywords, `;`, `--`, `/* */`, `UNION SELECT`, `OR 1=1`), bare `*` terms, more than 20 AST nodes, windows over 24 hours or ending in the future, limits over 500, unknown categories and extra keys. Nothing is repaired, and nothing runs here. | `PromptQueryValidator.cs`, `ThreatHuntingController.cs`, `PromptHuntQueryTests.cs` |
| **Store-Backed Citation Check** | `POST /api/threat-hunting/verify-citations` (`logs:read`) checks each `{logId, tamperProofHash, timestampUtc}` against the log store itself: the event must exist with that hash and, if a time is cited, within a second of it. Hallucinated ids, wrong hashes and wrong times are returned as rejected with the reason; if the store is unreachable nothing is verified. | `EvidenceCitationVerifier.cs`, `PromptHuntQueryTests.cs` |
| **Pre-LLM Pseudonymization** | With `pseudonymizeIdentifiers` on (the default), IP addresses, user principal names / e-mail addresses, `DOMAIN\user` accounts and the event's known host names leave the server as stable tokens (`ip_…`, `user_…`, `host_…`, an HMAC under a per-process key), in analysis prompts and hunt questions. The server restores the real values in the answer, including containment targets, before grounding is checked. Free-text host names are only caught when they are the event's host or agent. | `AiPseudonymizer.cs`, `AiEgressPolicyTests.cs` |
| **Cross-Border Gate (PDPA s.28/29)** | A provider outside loopback and private networks must be reached over `https://` (400 otherwise) and receives data only after a transfer basis is recorded with `crossBorderBasis` in `PUT /api/ai/config` (503 until then). The response shows who recorded it and when; an empty string clears it. Plain `http://` stays allowed for local and private-network models (for example Ollama on the LAN). | `AiThreatAnalyzerService.cs`, `AiEgressPolicyTests.cs` |
| **Hunter Isolation (ClickHouse)** | `deploy/helm/tum-opensiem/files/clickhouse-initdb/10-tum-roles.sh` (mounted by docker-compose and the Helm chart) creates `tum_hunter_ro` (`readonly=1`, 15 s, 5M rows, 2 GiB, 2 concurrent queries, per-minute quota, SELECT only) and `tum_ingestor` (INSERT/SELECT on the SIEM database) when `CLICKHOUSE_HUNTER_PASSWORD` / `CLICKHOUSE_INGESTOR_PASSWORD` are set. The log table carries an `ngrambf_v1` skip index on `lowerUTF8(payload_sanitized)`, which payload predicates use as `like(lowerUTF8(...), ...)` and which hunter queries may use under `FINAL` (`use_skip_indexes_if_final = 1` in the hunter profile, since `readonly=1` rejects per-query settings; safe because duplicates are identical ledger replays). It is added to existing tables on start-up; `MATERIALIZE INDEX` back-fills old parts. Only a host name that resolved to private addresses counts as local: an allowlisted name that resolves publicly must pass the https and transfer-basis checks. A provider request whose configuration has no https and transfer basis is marked local-only, and the connection callback refuses it any public address it resolves to at connect time, so a stale DNS answer cannot carry telemetry out. | `ClickHouseSinkAdapter.cs`, `ClickHouseHunterIsolationTests.cs` |
| **Disabled / Unconfigured AI Calls** | Fails closed explicitly rather than inventing synthetic threat analyses (`EI-VS v2.0.0 Rule 2`). | `AiThreatAnalyzerService.cs` |

### Guardrail rules a tenant writes itself

`PUT /api/ai/guardrails` replaces the caller's tenant's rules and `GET` returns them with a version in the `ETag` header; a `PUT` that sends it back in `If-Match` is refused with 412 when someone else saved in between. Both, and the dry run, need `ai:configure` **and** `alerts:manage`, because a rule can hold back AI calls and containment steps. The rules come on top of the controls above and cannot switch any of them off: there is no "allow" effect.

```json
{
  "rules": [
    {
      "id": "project-falcon",
      "stage": "pre-llm",
      "effect": "deny",
      "description": "This project never leaves our network",
      "match": { "text": "project\\s+falcon", "destination": "^external$" }
    },
    {
      "id": "branch-offices",
      "stage": "pre-action",
      "effect": "require_approval",
      "match": { "action": "^block-ip$", "target": "^203\\.0\\.113\\." }
    }
  ]
}
```

| Stage | Checked before | Fields | Effects |
| :--- | :--- | :--- | :--- |
| `pre-llm` | An analysis or a hunt question goes to the AI provider | `text` (each event field and the question, after redaction and before pseudonyms), `destination` (`local` or `external`), `provider`, `model`, `purpose` (`analysis`, `hunt-query` or `triage`) | `warn`, `deny` |
| `pre-tool` | The triage agent looks something up | `tool`, `argument` (what the model asked for, as JSON) | `warn`, `deny` |
| `pre-action` | A playbook step isolates, revokes or blocks, or an analyst approves an action the AI proposed | `action`, `target`, `source` (`playbook` or `ai`); for playbooks also `playbook`, `severity`, `client-ip`, `user`, `host`, `alert` | `warn`, `require_approval`, `deny` |
| `post-action` | A playbook step was ordered, or an approved action was executed | As `pre-action`, and `outcome` (`succeeded`, `failed` or `interrupted`) | `warn` |

- **Matching:** every field in `match` must match. Patterns ignore case and match anywhere in a value unless they use `^` and `$`. A field that has no value never matches. The strictest rule that applies wins.
- **Effects:** `warn` only records. `require_approval` holds an automatic block for an analyst, whose approval then answers it. For an action the AI proposed, the rules of the tenant whose analysis proposed it decide, whoever approves. `deny` also refuses a step that an analyst approved. An unblock and a rejection are never held back.
- **Destination:** when a rule would apply to a call with destination `external`, a call that was checked as `local` is only sent to a loopback or private address, also if the name resolves elsewhere by then.
- **Safe patterns:** they run on .NET's linear-time engine, so lookarounds and backreferences are refused when the rules are saved. A misspelt property, an unknown field or an invalid effect is refused too, and the saved rules stay.
- **Fail closed:** a rule that times out, a rule file that cannot be read and a verdict that the ledger refuses all count as `deny`.
- **Ledger:** each verdict is recorded as `GUARDRAIL.WARN`, `GUARDRAIL.REQUIRE_APPROVAL` or `GUARDRAIL.DENY` with the rule ids, never with the text that matched. A change of the rules is recorded as `GUARDRAIL.RULES_CHANGED` with their count and SHA-256.
- **Dry run:** `POST /api/ai/guardrails/dry-run` with `stage`, `fields` and optionally `pack` returns the verdict for that sample. It saves, sends and records nothing in the ledger.
- **Governance conflict:** a change that takes something away from the saved rules is refused with 409 and a `conflicts` list until it is sent again with `justification` (10 to 1,000 characters). That covers a rule that is removed, applies to something else or has a weaker effect, a higher autonomy level, and saving over a file that cannot be read. The ledger then holds `GUARDRAIL.GOVERNANCE_OVERRIDE` with who, what and why. A changed pattern always counts, because whether it still covers everything it did cannot be decided in general. One person is enough: there is no second approval.
- **Limits:** 100 rules per tenant, 500 characters per pattern. The rules are in `ai_guardrails.json` in the tenant's storage directory and are not shared between nodes. The platform tenant's rules do not apply to other tenants. The connection test sends a fixed text and is not checked.

**Console:** the **AI Guardrails** page (`/guardrails`, both permissions) edits the rules as a draft: add, change, delete, import and export them as JSON, and try them on a sample with the dry run. Nothing applies until **Save rules**, which replaces the whole set and stops if someone else changed it in the meantime. When the saved file cannot be read, the page says so and saving ends the denial. For a governance conflict the page lists what the change loosens and asks for the reason.

### Asking your own policy service

`webhook` next to `rules` names an HTTPS service of yours, such as an adapter in front of OPA, that is asked after the rules at the stages you list:

```json
{ "webhook": { "url": "https://policy.example.org/tum", "stages": ["pre-llm", "pre-action"], "onError": "deny", "timeoutMs": 3000 } }
```

- **Question:** a `POST` with `requestId`, `tenant`, `stage`, `correlationId`, `fields`, `rulesEffect` and `ruleIds`. The text of an AI call is never sent: `fields` has `textSha256` and `textLength` instead. User names, host names, addresses and, at `pre-tool`, what the AI wants to look up are sent, so choose where the service runs accordingly.
- **Signature:** `X-Tum-Signature` is `sha256=` and the hex HMAC-SHA256 of `{X-Tum-Timestamp}.{body}` under `Siem:GuardrailWebhookSigningKey` (at least 32 characters). Without that key no service can be saved, and a saved one gives no valid answer. The key is the server's, so all tenants' services share it: a service should also check `tenant` and the time.
- **Answer:** `200` with `{"effect": "allow", "reason": "..."}`, where `effect` is `allow`, `warn`, `deny` or, at `pre-action`, `require_approval`. The stricter of the rules and the answer counts, so `allow` never lifts a rule. When a rule already denies, the service is not asked.
- **No valid answer:** a timeout (0.5 to 10 seconds), a status other than 2xx, a redirect, more than 16 KB or an unknown effect counts as `deny`. With `onError` set to `allow` the call goes ahead and the ledger holds `GUARDRAIL.WARN`.
- **After an action:** at `post-action` the service is told the outcome. Its answer is recorded at most and stops nothing. The next step of the playbook waits for it.
- **Network:** redirects and proxies are off, and metadata, link-local, loopback and private addresses are refused when the connection opens. The operator lists hosts that may have a private address in `Siem:GuardrailWebhookAllowedHosts`.
- **Changing it:** removing the service, a stage or `deny` on error, and another address, are governance conflicts. No script runs inside the SIEM.
- **Not asked:** the dry run, an unblock and a rejection.

### What the AI may do on its own

`autonomy` next to `rules` sets the level for the tenant. Isolating, revoking and blocking always need a person, at every level; no setting changes that.

| Level | `autonomy` | The AI |
| :--- | :--- | :--- |
| L0 | `observe` | Analyses and cites. Containment it recommends is withheld: the answer says how many steps in `containmentWithheld`, and the ledger holds `CONTAINMENT.WITHHELD` |
| L1, default | `suggest` | Also turns recommended containment into proposals that wait for an analyst |
| L2 | `assist` | Also opens an incident when an analysis is high or critical, cites events and has no claim without evidence. If an open incident already covers one of those events, the answer names that one in `incidentId` |

- **Hunts:** the level also applies to the proposals of autonomous hunts. They never open an incident.
- **Fail closed:** when the saved file cannot be read, the level is `observe`. When the ledger refuses `AI.CASE_OPENING`, no incident is opened and the call returns 503. When the incident itself cannot be saved, the ledger holds `AI.CASE_FAILED` and the answer is still returned.
- **Not affected:** the [automatic temporary IP blocks](../FEATURES.md) of a playbook, which no AI starts and which have their own switch and limits. Proposals that already wait stay when the level is lowered.
- **Limits:** the severity is the model's own assessment, so telemetry that misleads the model can also lead to an incident. An analyst closes it like any other.

Source: `GuardrailService.cs`, `ContainmentApprovalService.cs`, `GuardrailsController.cs`, `GuardrailsView.tsx`, `GuardrailTests.cs`, `AiAutonomyTests.cs`, `GuardrailWebhook.cs`, `GuardrailWebhookTests.cs`, `guardrailState.test.ts`.

### The triage agent

`POST /api/ai/triage` with `logId` and `language`, or **Investigate this event** on the **AI Threat Analysis** page, lets the AI investigate one stored event. It needs `ai:analyze` and `logs:read`. The model picks one tool at a time; the server checks, runs and records it.

| Tool | Reads |
| :--- | :--- |
| `search_logs` | The caller's tenant's logs, at most 24 hours per search, in the query language of the log explorer. SQL is refused. |
| `related_events` | Events within an hour of an event with the same address, user or agent, with the most frequent values |
| `rule_matches` | The detection rules that match an event by itself. Correlation rules are left out, and nothing is counted towards them. |
| `lookup_ioc` | Whether a loaded threat feed lists an address, domain or hash of an event |

- **Read-only:** there is no tool that changes anything, whatever the autonomy level. The answer has no containment proposals. It may name an enabled playbook, if the caller may list playbooks (`alerts:read`); a person starts it.
- **Limits:** 6 steps, 15 events per step, 60 in all, 5 minutes, one triage at a time per tenant. A model that wants a seventh step gets an error instead of an answer.
- **Same controls:** what a tool finds goes through redaction, the injection quarantine, pseudonyms and `pre-llm` before the model sees it. That is why there is no stage after a tool. Citations are checked against everything that was read.
- **Rules:** `pre-tool` decides per lookup. A refused one is shown to the model as refused, and the triage goes on.
- **Ledger:** each step is sealed as `AI.TOOL` before the next one. A step that cannot be recorded ends the triage.

### AI decisions in the ledger

Every completed `POST /api/ai/analyze` is sealed in the caller's tenant's ledger before the answer is returned, and so is everything that follows from it, with one exception: when the ledger refuses the entry with the outcome of a containment step, the step has already run, so its result is returned and the entry is kept in memory and written before the next decision. A restart before that loses it, and the ledger still verifies: a decision without an outcome entry means the outcome was not recorded. All entries of one analysis share the `analysisId` in the answer.

| Entry | Records |
|---|---|
| `GUARDRAIL.*` | The verdict of the tenant's own rules, if one applied |
| `AI.TOOL` | One lookup of the triage agent: step, tool, outcome, how many events it added and the SHA-256 of what was asked |
| `AI.ANALYSIS` | Who asked, provider, model, `local` or `external`, number of events, SHA-256 of the prompt and of the answer, the cited log ids found in the evidence, how many citations were not found, and how many containment steps were recommended |
| `AI.CASE_OPENING`, `AI.CASE_OPENED`, `AI.CASE_FAILED` | At level L2: the severity and cited log ids an incident is opened for, then its id or the kind of error |
| `CONTAINMENT.WITHHELD` | At level L0: how many recommended steps were not proposed |
| `CONTAINMENT.PROPOSED` | The id, action, status and recommendation digest of each proposal |
| `CONTAINMENT.APPROVED`, `CONTAINMENT.REJECTED`, `CONTAINMENT.OUTCOME` | The decision, who made it, and what the executor reported |

- **Reading it:** `GET /api/ai/decisions/{analysisId}` returns these entries as JSON, oldest first, with their hashes. `chainIntact` says whether the whole ledger verified in the same pass. It needs `audit:export` and reads only the caller's own tenant; an id from another tenant is a 404.
- **Console:** below an analysis on the **AI Threat Analysis** page, users with `audit:export` can read its record and download it as JSON. The page only offers the analysis on screen; use the API for an earlier one.
- **All verdicts:** `GET /api/ai/decisions/guardrails` returns the latest 200 `GUARDRAIL.*` entries, newest first: verdicts on analyses, triage lookups and playbook steps, and changes of the rules. Users with `audit:export` read and download them at the bottom of the **AI Guardrails** page.
- **Hashes, not text:** the `AI.ANALYSIS` entry never holds the prompt, the question or the answer, because a ledger entry cannot be erased. `answerSha256` is the hash of `rawModelOutput` in the answer, so whoever kept the answer can prove it.
- **Fail closed:** when the ledger refuses the analysis or its proposals, the call returns 503, the answer is withheld and nothing is proposed.
- **Senders cannot add to it:** ingestion replaces a correlation id that claims to belong to an AI decision.
- **Limits:** each read verifies the full ledger, so it takes as long as a verification, and a server runs one at a time. Hunt queries that the AI drafts and connection tests are not recorded. Proposals of an autonomous hunt are recorded, without an `AI.ANALYSIS` entry because no model was asked. Analyses made before this version are not in the ledger.

Source: `AiThreatAnalyzerService.cs`, `ContainmentApprovalService.cs`, `AiDecisionsController.cs`, `AiDecisionRecord.tsx`, `AiDecisionLedgerTests.cs`.

---

## 2. Engineering Agent Security Rules

Autonomous AI coding agents must obey [`AGENTS.md`](../../AGENTS.md):
- Never commit API keys, `.env` secrets, signing keys, or raw customer telemetry.
- Never approve or merge their own PRs or weaken auth/RBAC/cryptography/CI gates to make builds pass.
