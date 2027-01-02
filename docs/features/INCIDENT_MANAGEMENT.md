# Incident Management (`IMPLEMENTED` Base / `PLANNED` SOAR)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`IncidentsController.cs`](../../Tum.Siem.Server/Controllers/IncidentsController.cs), [`IncidentManagementService.cs`](../../Tum.Siem.Infrastructure/Operations/IncidentManagementService.cs)

---

## 1. Incident Case Lifecycle (`IMPLEMENTED`)

Operators create and triage security incident cases persisted atomically in `{StorageDirectory}/incidents.json` or PostgreSQL (`IControlPlaneStore`):

```mermaid
stateDiagram-v2
    [*] --> open
    open --> investigating: Status updated to investigating
    investigating --> contained: Status updated to contained
    investigating --> false_positive: Dismissed as benign
    contained --> resolved: Remediation verified
    open --> resolved: Direct resolution
    open --> false_positive: False positive confirmed
```

> **Note:** Updating `AssignedTo`, `Severity`, or triage `Notes` without supplying a new `Status` preserves the current incident status (an `open` incident stays `open` when assigned); any valid transition among `open`, `investigating`, `contained`, `resolved`, and `false_positive` is accepted.

Supported status filters validated fail-closed via `IncidentTaxonomy.TryNormalizeStatus`:
- `open`, `investigating`, `contained`, `resolved`, `false_positive`

---

## 2. Capabilities & Permissions

| Operation | Route (`api/incidents`) | Required Policy | Details |
| :--- | :--- | :--- | :--- |
| **List / Filter Incidents** | `GET /api/incidents?status=...` | `incidents:read` | Filters by status; invalid statuses return `400 Bad Request`. |
| **Create Incident** | `POST /api/incidents` | `incidents:write` | Links severity, description, source IP, `RelatedLogIds`, and `MitreTechniques`. |
| **Update / Assign / Append Note** | `PATCH /api/incidents/{incidentId}` | `incidents:write` | Updates status, assignee, severity, or appends triage notes (`IncidentNoteDto`) with `TimeProvider` timestamps. |
| **Thai Notification Draft** | `GET /api/incidents/{incidentId}/notification-draft?form=pdpa\|csa` | `incidents:read` | Pre-filled draft for the PDPC Office (PDPA s.37(4); `NotifyByUtc` is an estimate, 72 h from case opening: if the organization knew of the breach earlier, the deadline runs from that earlier time) or the regulator/NCSA (Cybersecurity Act, proposed s.60 level from severity), plus the fields the organization must complete. Never submitted by the SIEM; not legal advice. |
| **Delete Incident** | `DELETE /api/incidents/{incidentId}` | `incidents:delete` | Administrator-only deletion. |

---

### SLA breach alerts and notification delivery (`IMPLEMENTED`)

A breached SLA target is recorded once in the WORM ledger and then sent through the tenant's alert channels (`IncidentSlaChannelNotifier` over `ExternalNotificationService`). Both steps are retried until they succeed; the contract below is enforced in code (`NotificationRetryPolicy`) and covered by `NotificationRetryContractTests`.

**Retry contract (one alert to one channel):**

| Aspect | Behavior |
| :--- | :--- |
| Attempts | `Notification:MaxRetries` is the **total** number of attempts, first try included, clamped to 1-5 (a value outside the range is clamped, not rejected) |
| Retried | HTTP 429 and 5xx; an attempt that times out (`Notification:TimeoutSeconds`, clamped to 1-60 s); a transport failure; temporary SMTP statuses (service unavailable, mailbox busy, insufficient storage, local error, general failure), resending only the recipients that failed temporarily |
| Not retried | a destination refused by the SSRF or HTTPS checks; an incomplete SMTP configuration; any other HTTP status (4xx including 408, and 3xx); a permanent SMTP status; cancellation by the caller |
| Backoff | the wait before attempt n+1 is `Notification:InitialBackoffMs` (clamped to 0-10000) doubled n-1 times, no jitter, no wait after the last attempt: at most 10 s, 20 s, 40 s, 80 s. `Retry-After` is not honored |
| Idempotency | every HTTP attempt carries `Idempotency-Key: {alertId}.{channelId}` (signed or not), the same on every attempt and on every later redelivery of the same alert to the same channel, so a receiver can drop a repeat; `X-Tum-Delivery` is the per-delivery audit id. Email has no such key: it is at-least-once |
| Exhausted | the channel is reported failed and audited (`NOTIFICATION_DELIVERY`); the caller decides whether to try later |

**Per-channel delivery state.** The breach alert is delivered only when every eligible channel has accepted it. A retry (after a five-minute pause) goes only to the channels that have not accepted it yet, so one channel succeeding neither hides another one failing nor makes the retry resend to it. A channel deleted or disabled in the meantime is no longer owed the alert. A channel that keeps failing is retried every five minutes until it is fixed or removed.

**Replicas and restarts (operator implications).**

- Shared in the PostgreSQL store (`security_incidents`): the claim that keeps replicas from double-emitting, and the escalated / notified marks. A replica that loses the claim, or is about to retry a notification, first reads the stored marks, so it takes over what another replica finished and does not send for a case another replica deleted.
- Held in each process only: which channels have already accepted an alert, the five-minute retry timer, the breach details of a breach whose notification is still pending, and the incident list snapshot (loaded once; cases created by another replica appear after a restart). After a restart, or when another replica takes over a breach whose notification is only partly delivered, the record of accepting channels is empty: a channel that already accepted the alert may receive it once more. HTTP receivers can drop it by its `Idempotency-Key`; email recipients may see a duplicate. A breach whose notification is still pending across a restart is described from the current SLA policy again (its recorded details are not persisted), so a policy change between the failed send and the retry can change its wording.
- Not stored in PostgreSQL on purpose: no schema change was made for the accepting-channel record. Running more than one replica therefore gives exactly-once recording and at-least-once delivery, not exactly-once delivery.

**Ledger record after a notification.** A notification can succeed while the ledger append fails, so the stored "notified" mark does not prove the escalation was recorded. A case that is notified but not escalated stays owed its ledger record: it is a retry candidate on every scan (also after a restart, and whatever the case looks like now), and a replica that learns of notification-only progress from the shared store keeps that record pending instead of dropping it. The retry only writes the ledger entry (found again by its deterministic id if it was sealed meanwhile); it never sends the alert again. Covered by `IncidentCaseWorkflowTests`; the PostgreSQL read and the `resolved_by` widening run against a real server in the `PostgresIntegration` tests (CI job), not in the default suite.

**Decided limits (not implemented; each needs a REST, RBAC, schema or ledger-interface change).**

- *No-owner filter.* `GET /api/incidents?assignee=unassigned` means "no owner", so a local user literally named `unassigned` cannot be listed by exact name. A separate no-owner parameter would not remove the ambiguity of the existing value, and changing the meaning of `assignee=unassigned` would break existing callers, so the contract is kept and the reserved word is the documented limit.
- *Ledger lookup for breaches.* Recording a new breach reads the sealed ledger entries again to learn whether another writer sealed it, so a large batch of new breaches on a very large ledger costs one verified read per new breach. A tenant-scoped lookup or incremental index needs a new method on the ledger storage interface of the `Tum.Log` SDK, which is a public contract; it is deferred.
- *Breach details.* The breach kinds and due times of a breach whose notification is still pending live in memory. After a restart the retry describes the breach from the current SLA policy, so a policy change in between can change the reason text. Persisting them needs new `security_incidents` columns in every schema script; deferred (the sealed ledger record carries the original text for audit).
- *Reading the SLA policy.* `GET /api/incidents/sla-config` requires `settings:read`, the update requires `settings:manage`. A custom user with `settings:manage` but without `settings:read` can save the policy but cannot open the editor. An either-permission policy plus the console visibility checks is an RBAC change that is deferred; built-in administrators hold both permissions.
- *Unreadable incident store in self-monitoring.* While the incident list cannot be read at start-up, a silence condition that has an open case from before the restart is treated as having none until the next successful read, and a new-episode alert may be dispatched again. A distinct "unknown" condition status (and deduplication across restarts) changes the snapshot contract and is deferred.

### Silence an alert (`IMPLEMENTED`)

**Not an attack**, next to an alert on the overview, stops alerts that are ordinary work in your network. It needs `alerts:manage`. Before you confirm, it lists what must be the same:

- **The rules:** all rules of level high and critical that the event matched, or the gravest ones if none is that high. When a later event also matches another rule of that weight, the alert comes as usual.
- **The computer**, when the event names one.
- **The program**, as its full path. When it is not known, the source address counts instead.

The button is missing when no rule matched, or when neither computer, program nor address is known: that would silence a rule everywhere.

A silenced alert is not sent to any channel, starts no playbook and leaves the overview. The event itself is stored, can be searched, and still counts in the numbers of the overview. Silencing ends by itself after 30, 90 or 365 days; **Alert again** under **Response & Blocking** ends it at once.

Each silencing is written to the WORM ledger with the name and the reason, and raises the alert `Detection Of This SIEM Changed` (high), because an intruder with an account could use it too.

API: `GET|POST /api/alerts/suppressions`, `PUT|DELETE /api/alerts/suppressions/{id}`. The fields `ruleIds`, `program`, `targetHost` and `sourceIpCidr` are those of the button; all that are set must match. The older `ruleId` silences an alert as soon as one of its rules matches.

## 3. SOAR Containment Playbooks (`IMPLEMENTED`; multi-tenant case isolation `PLANNED`)

`SoarPlaybookService` runs containment playbooks against live alerts (every alert passes through `SoarTriggerDispatcher` after the alert-storm shield):

| Part | Behavior |
| :--- | :--- |
| Trigger | Sigma rule ids (correlation rules included), alert standard actions (e.g. `IDENTITY_RBA`, `BEHAVIORAL_LOTL_INTENT_CHAIN`) and/or a minimum severity; all set criteria must match. SOAR's own notifications never trigger. |
| Steps | ordered `block-ip`, `revoke-sessions`, `isolate-host` (performed by the automation behind the playbook's https webhook: firewall, IdP, EDR) and `notify` (alert channels); targets are the alert's client IP, user, or host (the host only from an agent-sourced alert, `agent:{hostname}`; otherwise the step fails rather than acting on a process name); a failed step stops the rest |
| Definition | a run snapshots the playbook definition (with its SHA-256) when the alert triggers it; approval executes that snapshot, never a later edit, and the digest is in the run, decision and step audit entries |
| Approval | containment steps always wait for an `incidents:write` operator with a justification (a playbook with isolate/revoke/block steps cannot opt out, except for the [temporary automatic IP block](#temporary-automatic-ip-block-implemented-off-by-default)); notify-only playbooks may run immediately |
| SLA | a run still awaiting approval past `SlaMinutes` is escalated once as a Critical `SOAR_SLA_ESCALATION` alert (checked every 30 s) and stays approvable |
| Audit | playbook changes, runs, decisions (written before any step runs), steps and escalations are WORM entries (`SOAR.*`) |

**Console:** the **Response & Blocking** page (`/response`) lists runs waiting for approval, IP blocks with an **Unblock now** button, the playbooks with an editor, and what a trial would have blocked. It opens with `alerts:read` or `incidents:write`; approving and unblocking need `incidents:write`, and changing playbooks needs `alerts:manage` on the platform tenant. It refreshes every 30 s.

API: `GET /api/soar/playbooks` (`alerts:read`), `PUT|DELETE /api/soar/playbooks/{id}` (`alerts:manage`), `GET /api/soar/runs` (`alerts:read`, or `incidents:write` without the webhook address), `POST /api/soar/runs/{id}/approve|reject` (`incidents:write`, `{ "justification": "..." }`). Playbooks act on the alerts of every tenant, so only the platform tenant may change them or see their webhook address. They persist to `soar_playbooks.json` (a change goes live only after the file is written); runs are kept in memory, at most 2,000 live runs (only finished runs are evicted; when the backlog is full new runs are dropped and audited as `SOAR.RUN_DROPPED`), with the ledger as the durable record. A refused decision record puts the run back to awaiting approval; an escalation counts only once a channel accepted it. Webhooks go through the SSRF-hardened client (https only, http on loopback).

### Temporary automatic IP block (`IMPLEMENTED`, off by default)

Waiting for a person is too slow against an automated attack. A playbook can opt in with `autoBlock`; without it nothing changes. Revoking sessions and isolating hosts always need an analyst.

```json
"autoBlock": { "mode": "trial", "minutes": 15, "minDetections": 3, "windowMinutes": 10, "maxPerHour": 10, "neverBlock": ["198.51.100.0/24"] }
```

| Mode | Behavior |
| :--- | :--- |
| `trial` | Blocks nothing. The run records `autoDecision: would-block` and still waits for an analyst. Rejected `would-block` runs are the wrong blocks you would have had: `SOAR.REJECTED` entries with `auto=would-block`. The console counts them since the server started; the ledger has all of them. |
| `on` | Blocks at once, notifies the alert channels, and sends `unblock-ip` after `minutes` (up to 30 s later). Needs `Siem:SoarWebhookSigningKey`, a non-empty `neverBlock` list, and `incidents:write` as well as `alerts:manage` to save. |

Start with `trial`, look at the result for a few weeks, then switch on one rule at a time.

A run is decided automatically only if all of these hold. Otherwise it waits for an analyst, with the reason in `autoReason`:

- the trigger names rule ids, and the playbook has one `block-ip` step on `client-ip` and otherwise only `notify` steps;
- the source was detected `minDetections` times within `windowMinutes` (repeats that deduplication folds count, suppressed alerts do not);
- the address is public, not on `neverBlock`, not a protected OT asset, and written in a form that means one address only (`010.1.2.3` or IPv6 forms that carry an IPv4 address wait);
- the playbook was not changed, disabled or deleted after the alert (checked again right before the block is sent);
- the address is not blocked already, and the playbook made fewer than `maxPerHour` automatic blocks for this tenant in the last hour;
- the decision was written to the ledger.

Blocks are stored in `soar_blocks.json` before the webhook is sent, so one with an unknown outcome, or one from before a restart, still ends. A block that the automation refused or did not answer is marked `unconfirmed`. Blocks and unblocks of one address are sent one after the other. An unblock that the automation does not accept, or reports as failed later, is tried again every 30 s, after 10 failures every 5 min, and is reported as a Critical alert to the block's tenant until one channel took it; retries use the playbook's current webhook.

An approved block has no end. It replaces a temporary one of the same address that the tenant made behind the same webhook; any other temporary one, also of another tenant, does not end while the approved one is in force, because one firewall may serve them all. It ends once the approved one is cancelled. An approved block is stored before it is sent. It is not sent, and the step says why, if it cannot be stored (after a restart nothing would protect it from the end of a temporary block), or if the tenant already has 5,000 blocks without an end. When the answer is lost, or the server stops in between, it stays listed as `unconfirmed`: cancel it if it is not in force. An answer of 4xx, except 408, is treated as a refusal: nothing was blocked. If an earlier block of the address was cancelled but its unblock has not worked yet, approving a new one takes that cancellation back; cancel it again if you still want it.

**Answer only when the firewall is done, or send the callback.** An automation that answers on receipt can finish an unblock after a later block of the same address. An approved block therefore waits up to 10 s for the callback of an unblock that was just accepted; after that it relies on the order in which the automation works.

`GET /api/soar/blocks` (`alerts:read` or `incidents:write`) lists blocks. `POST /api/soar/blocks/{runId}/release` (`incidents:write`) cancels one at once: `200` when the automation accepted, `502` while it has not. If the run blocked several addresses, it cancels all of them. When the address is also blocked for another tenant, only an operator of the platform tenant can cancel it (`409`), because a shared firewall has one rule per address.

When the console cannot be used, the server binary does the same on the command line, through the same API, permissions and tenant rules:

```bash
export ALAK_SIEM_URL="https://<siem-host>:5200"
export ALAK_SIEM_TOKEN="<bearer-token>"
dotnet Tum.Siem.Server.dll blocks list
dotnet Tum.Siem.Server.dll blocks release 203.0.113.9
```

`release` takes an address (every block of it that you may see, with any other address that the same run blocked) or a run id. `list --json` is for scripts, and `--ca-cert` and `--cert-sha256` work as in `--diagnose`. Exit codes: `0` done, `1` refused, still blocked or nothing to release, `2` wrong arguments. The server must be running. If it is not, unblock at the firewall: nothing sends the unblock until it is back.

Limits to know:

- The first requests of an attack still get through; this stops the ones that follow.
- The source address comes from the log. If an application logs a client-supplied header such as `X-Forwarded-For`, an attacker can choose who gets blocked. Fix that before using `on`.
- An attack from more than 2,000 different addresses fills the list of waiting runs. New ones are then dropped (`SOAR.RUN_DROPPED`) and not blocked automatically until analysts clear the list. Use a rate limit or a DDoS service against such an attack.
- After a restart, a callback about an unblock sent before it gets 404, so check a failed one in your automation too.
- Many people can share one address (mobile networks, offices). Keep `minutes` short.
- Blocks that an analyst approved before this version are not in the list, so an automatic block of the same address would end them.

### Signed webhooks, idempotency and callbacks (`IMPLEMENTED`; n8n community node `IMPLEMENTED`)

Approval, the OT actuation lock and the WORM audit stay inside ALAK; the action itself runs in your automation (n8n, a SOAR, a script). With `Siem:SoarWebhookSigningKey` set (32+ characters, from a secret store), every webhook carries:

| Header | Value |
| :--- | :--- |
| `X-Tum-Timestamp` | Unix seconds when it was sent |
| `X-Tum-Signature` | `sha256=` + lowercase hex HMAC-SHA256 of `{timestamp}.{raw body}` |
| `Idempotency-Key`, `X-Tum-Delivery` | `{runId}.{stepIndex}`, the same on every attempt of that step: drop a repeat |

The body adds `deliveryId` and `callbackPath` (`/api/soar/runs/{runId}/callback`). Without a key, webhooks are sent unsigned (still with the idempotency key) and callbacks are refused.

`action` is `block-ip`, `revoke-sessions`, `isolate-host` or `unblock-ip` (delivery id `{runId}.release`, with a suffix for a further address of the run or a new try after a reported failure). **Check it:** an automation that blocks whatever it receives would block again on `unblock-ip`. A `block-ip` target is always one IPv4 or IPv6 address; anything else is not sent, and the step fails. A temporary block also carries `expiresAtUtc`; set it as the lifetime of the firewall rule where you can, so the block ends even if ALAK is down.

The automation reports the outcome with `POST {callbackPath}`, body `{"deliveryId":"…","status":"succeeded|failed","detail":"…"}`, signed the same way. No user token is needed: the server checks the signature (constant-time) and that the timestamp is within 300 s, writes a `SOAR.CALLBACK` WORM entry, then records it on the step; a reported failure turns a finished run to `failed`. A report may arrive before the automation has answered the webhook, or while later steps run. A redelivered identical report changes nothing; a contradicting one is refused (409). Answers: 401 bad/missing signature or stale timestamp, 404 unknown run or delivery, 400 malformed body.

**n8n nodes:** [`integrations/n8n-nodes-tum-opensiem`](../../integrations/n8n-nodes-tum-opensiem/README.md) ships a **TUM-OpenSIEM Trigger** (verifies the signature and timestamp, `401` otherwise) and a **Report Outcome** node (signed callback, only to `/api/soar/runs/{id}/callback`), plus importable workflows that block and unblock on [firewalls and WAFs](../../integrations/n8n-nodes-tum-opensiem/examples/README.md). Without installing them, the same checks fit in a Code node:

Signing and verifying in an n8n **Code** node (allow the built-in: `NODE_FUNCTION_ALLOW_BUILTIN=crypto`; keep the key in an n8n credential or environment variable, here `ALAK_SOAR_KEY`):

```js
const crypto = require('crypto');
const sign = (ts, body) => 'sha256=' + crypto.createHmac('sha256', $env.ALAK_SOAR_KEY).update(`${ts}.${body}`).digest('hex');

// Incoming webhook: enable "Raw Body" on the Webhook node so the exact bytes are verified.
const raw = $input.first().binary.data ? Buffer.from($input.first().binary.data.data, 'base64').toString('utf8') : JSON.stringify($json.body);
const h = $json.headers;
const fresh = Math.abs(Date.now() / 1000 - Number(h['x-tum-timestamp'])) <= 300;
const valid = fresh && crypto.timingSafeEqual(Buffer.from(sign(h['x-tum-timestamp'], raw)), Buffer.from(h['x-tum-signature'] ?? ''));
if (!valid) throw new Error('ALAK webhook signature invalid');

// After the action: the signed callback for an HTTP Request node (POST {SIEM}{callbackPath}, body = callbackBody).
const payload = JSON.parse(raw);
const ts = Math.floor(Date.now() / 1000).toString();
const callbackBody = JSON.stringify({ deliveryId: payload.deliveryId, status: 'succeeded', detail: 'blocked on edge firewall' });
return [{ json: { callbackUrl: payload.callbackPath, callbackBody, headers: { 'X-Tum-Timestamp': ts, 'X-Tum-Signature': sign(ts, callbackBody) } } }];
```

Test vector (asserted by `SoarPlaybookTests`): key `soar-webhook-signing-key-0123456789abcdef`, timestamp `1796220000`, body `{"deliveryId":"r1.0","status":"succeeded"}` → `sha256=87ec9fabc48ba6199a9dba81b4c29e0524825710ba232817eeab02cd5cbff85c`.

---

## AI Containment Copilot & Approval Gate (`IMPLEMENTED`)

`POST /api/ai/analyze` may return `containmentProposals`: structured actions the model recommends (`block-indicator`, `revoke-session`, `isolate-host`). Anything else the model says is dropped, at most 10 survive, and **none is executed from model output**.

| Step | Who | What is recorded |
| :--- | :--- | :--- |
| Proposal | the AI analysis | `pending` proposal with id, recommendation digest (SHA-256 over action, target, reason and the analysis prompt hash) and a blast-radius preview measured on recent telemetry |
| Approve | `incidents:write` operator + justification (10-1000 chars) | The action runs as a [SOAR run](#3-soar-containment-playbooks-implemented-multi-tenant-case-isolation-planned) of one step: `executed` or `execution-failed`. When no playbook can do it: `approved-awaiting-executor`, recorded and **not executed**; carry it out yourself |
| Reject | `incidents:write` operator + justification | `rejected`, no action |

**Which playbook.** An approval goes through the webhook of an enabled playbook that has the same action: `block-ip` for `block-indicator`, `revoke-sessions` for `revoke-session`, `isolate-host` for `isolate-host`. With several, the first by id is used. Only that one action is sent, not the playbook's other steps. The card names the playbook before you approve (`executesVia` in the API), or says that an approval is only recorded.

The target comes from a model that reads what attackers write into logs, so these are refused and nothing is sent:

- an address that is not one computer (`0.0.0.0`, loopback, multicast, broadcast), or that is on the `neverBlock` list of any playbook;
- a host name that no enrolled agent of the tenant has;
- an OT asset, as for every run.

A domain, a network range or a file hash cannot be sent, because `block-ip` takes one address. A block has no end until you unblock it under **Response & Blocking**, and a failure that the automation reports later shows there, not on the card.

Every decision appends a `CONTAINMENT.APPROVED` / `CONTAINMENT.REJECTED` entry to the WORM ledger (operator, proposal, digest, analysis prompt hash, justification) **before** anything is dispatched; if the ledger refuses it, the proposal is released back to pending and nothing runs. The outcome follows as `CONTAINMENT.OUTCOME`; an outcome the ledger refuses is kept and written on the next decision, without re-executing. An interrupted execution is recorded as `execution-interrupted` for reconciliation with the backend, never retried automatically. A proposal can be decided once (a second decision gets 409). Endpoints: `GET /api/containment/proposals?status=`, `POST /api/containment/proposals/{id}/approve|reject` with `{ "justification": "..." }`. The AI Analyzer view renders the proposals of an analysis as Approve / Reject cards for operators with `incidents:write`; **Response & Blocking** lists all that wait, also those of the autonomous hunts.

With tenancy on, a proposal belongs to the tenant whose analysis proposed it. Only that tenant lists and decides it, the platform tenant included; for everyone else its id is unknown (404). Proposals are kept in memory (2,000 per tenant, decided ones evicted first); the WORM entries are the durable record.
