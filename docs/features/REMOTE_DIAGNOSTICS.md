# Remote Agent Diagnostics (`PARTIAL`, experimental, off by default)

- **Code References:** `Tum.Siem.Infrastructure/Endpoint/RemoteDiagnosticsService.cs`, `Tum.Siem.Server/Controllers/AgentDiagnosticsController.cs`, `Tum.Siem.Agent/Services/RemoteDiagnostics.cs`, `Tum.Siem.Web/src/components/agents/RemoteDiagnosticsPanel.tsx`
- **Tests:** `tests/Tum.Log.Tests/RemoteDiagnosticsTests.cs`

An operator can ask an agent to look at itself. Four checks exist, they only read, and none takes a parameter:

| Check | What it reports |
| :--- | :--- |
| `agent-status` | Agent version, start time, operating system. |
| `disk` | Free space on each fixed disk; a problem at 90% full. |
| `server-connection` | The server address, whether the connection is unencrypted, whether events are being delivered, the last failed request. |
| `log-sources` | For each configured log file, Windows event channel and the systemd journal: readable, not found, or no permission. Contents are never sent: files are opened but not read, and one journal entry is read to see that journalctl answers. |

There is no way to send a command line, a path or a script. An agent refuses a request that names anything outside this list.

## 1. Switch it on

Both sides are off by default, and both must be on.

1. **Server**: set `Siem:RemoteDiagnostics:Enabled` to `true` and restart. The server creates its own signing key for this feature, `keys/diagnostics-signing.p8` in the storage directory (`Siem:RemoteDiagnostics:KeyPath` changes the place). Back it up like the other keys: with a new key, every agent needs the new public key.
2. **Agent**: open *Endpoint Agents* in the console, copy the two lines under *How to switch it on for an agent* into the agent's configuration, and restart the agent. Copy them over a connection you trust: this key is what the agent will believe.

| Agent option | Environment variable | Default |
| :--- | :--- | :--- |
| `remoteDiagnostics` | `TUM_REMOTE_DIAGNOSTICS` | `false` |
| `remoteDiagnosticsPublicKey` | `TUM_REMOTE_DIAGNOSTICS_PUBLIC_KEY` | none; the agent does not start with the feature on and no valid key |

Keep the agent's `heartbeatIntervalSeconds` at 240 or less. The agent asks after a heartbeat and a request lives 5 minutes, so with a longer interval the agent does not start.

## 2. How a request travels

The server never connects to an agent. After each successful heartbeat the agent asks whether a request is waiting (`POST /api/agents/{id}/diagnostics/next`, with its own token), checks it, runs the checks and posts the answer. Asking needs `agents:manage`; reading results needs `agents:read`.

The request is signed with ECDSA P-256 over a fixed prefix and the exact text sent. An agent refuses it, and says why, when:

| Code | Reason |
| :--- | :--- |
| `malformed` | Not a complete request, or it holds a field this agent does not know. |
| `bad-signature` | Not signed by the key in the agent's configuration, or changed on the way. |
| `wrong-agent` | Made for another agent. |
| `lifetime-too-long`, `expired`, `not-yet-valid` | Valid for more than 5 minutes, too old, or from the future. Check the machine's clock. |
| `issued-before-start` | Older than the agent's start. Used ids are kept in memory only, so nothing from before may run. |
| `replayed` | Accepted once already. |
| `unknown-check` | Names something outside the four checks. |
| `timed-out` | The checks did not finish in time. |
| `still-running` | An earlier run hangs, for example on a disk that does not answer. Nothing new starts until it is back. |

## 3. Stops

- **Pause** (console, or `POST /api/agents/diagnostics/pause` and `/resume`) stops new requests and withdraws those not yet fetched. A tenant's operator pauses that tenant; a platform operator pauses every tenant.
- **Limit**: when more than 5 different agents, or 5% of the tenant's agents if that is more, are asked within an hour, diagnostics pause for that tenant by themselves and an alert is sent. An operator has to resume them.
- **Ledger**: a request is written to the tenant's ledger before it can be fetched; if that fails, there is no request. Answers, pauses, resumes and the limit are written too (`DIAGNOSTICS_*`). A pause holds even if it cannot be written.
- **Damaged state**: if `remote-diagnostics.json` cannot be read at start, diagnostics start paused for everyone.

## 4. Threats and limits

| Threat | What stops it | What remains |
| :--- | :--- | :--- |
| Someone on the network changes, repeats or forges a request | Signature, agent id, 5-minute life, one use | They can block it. Use HTTPS: the answer and the agent's token travel on the same connection. |
| One tenant asks another tenant's agent | The agent is looked up in the caller's tenant; otherwise 404 | Platform operators reach every tenant, as elsewhere. |
| An operator account is taken over | Four reading checks, the hourly limit, the ledger, the alert | The attacker sees what the checks report. |
| The server is taken over | The agent still runs only its four checks, and only if its own configuration allows it | The attacker holds the signing key and can ask for them. |
| An agent machine is taken over | Its answers are length-limited, stripped of control characters and shown as text | It can answer falsely. Do not treat a clean result as proof that a machine is clean. |

Not included: scheduled checks of the whole fleet, checks written by users, an AI summary of the answers, a copy of the log outside this server, and any action that changes a machine. The agent asks after a heartbeat, so an answer takes up to one heartbeat interval, and `--once` does not ask. The latest requests are kept, not a full history; the ledger has every one. Proven with a real agent process on Windows against a local server; the journal check is not proven on a live Linux host.
