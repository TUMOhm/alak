# n8n-nodes-tum-opensiem

n8n nodes for TUM-OpenSIEM SOAR playbooks. Approval, the OT actuation lock and the WORM audit stay in TUM-OpenSIEM; n8n runs the action.

| Node | What it does |
| :--- | :--- |
| **TUM-OpenSIEM Trigger** | Webhook that starts the workflow only when `X-Tum-Signature` matches the exact body and `X-Tum-Timestamp` is within 300 s. Anything else gets `401` and starts nothing. |
| **TUM-OpenSIEM** (Report outcome) | Sends `POST {SIEM}/api/soar/runs/{runId}/callback` with `{deliveryId, status, detail}`, signed the same way. It refuses any path other than `/api/soar/runs/{id}/callback`. |

The **TUM-OpenSIEM SOAR** credential holds the SIEM base URL and the signing key. The key is the same value as `Siem:SoarWebhookSigningKey` on the server. The protocol is described in [INCIDENT_MANAGEMENT.md](../../docs/features/INCIDENT_MANAGEMENT.md#signed-webhooks-idempotency-and-callbacks-implemented-n8n-community-node-implemented).

## Install (self-hosted n8n)

The package has no dependencies and no build step. Install it from this folder into n8n's `nodes` directory, then restart n8n:

```sh
mkdir -p ~/.n8n/nodes && cd ~/.n8n/nodes
npm install --install-links /path/to/tum-socs/integrations/n8n-nodes-tum-opensiem
```

Do not use `~/.n8n/custom` or `N8N_CUSTOM_EXTENSIONS`: n8n renames nodes from there, and the example workflows then stop with `Unrecognized node type`.

## Use

1. Import the example for your product. [examples/README.md](examples/README.md) lists all of them, how to prepare the product, and which ones ran against the real product and which were only checked against documents. All branch on `action`, so the same workflow blocks and later unblocks, and all report `failed` when the firewall refuses or does not answer.
2. Create the **TUM-OpenSIEM SOAR** credential and the credential that the list names for the firewall, and select them in the nodes.
3. Replace `https://….example.internal` with your firewall's address. n8n must trust its certificate.
4. Prepare the firewall and publish the workflow.
5. Put the trigger's production URL in the playbook's webhook step.

For another firewall, replace the **Block** and **Unblock** steps. Keep the two branches: a workflow that ignores `action` would block the address again when `unblock-ip` arrives. `deliveryId` (`{runId}.{stepIndex}`) is the same on every retry of a step, and a retry has a new signature. The examples may act twice: the second time changes nothing. The trigger ignores an order whose signature it took already, so a recorded order cannot block a released address again. It forgets them when n8n restarts, and several webhook processes do not share them.

### Prepare the firewall

Give n8n an account of its own on the firewall, with only the rights it needs. The examples handle IPv4 addresses.

- **MikroTik:** add a drop rule for the address list `tum-blocked` above every rule that accepts traffic, also above the ones for established connections and FastTrack. `add` puts a rule last, so give the position:

  ```
  /ip firewall filter add chain=forward action=drop src-address-list=tum-blocked place-before=[:pick [find chain=forward dynamic=no] 0]
  /ip firewall filter add chain=input action=drop src-address-list=tum-blocked place-before=[:pick [find chain=input dynamic=no] 0]
  ```

  The second rule protects the router itself. In a chain that has no rules yet, leave out `place-before`. With FastTrack on, an address that already has a connection open keeps it after the block, because FastTracked packets skip the filter. To cut those too, disable the FastTrack rule and run `/ip firewall connection remove [find]` once, which closes all open connections. The user needs a group with these rights, no fewer: `/user group add name=n8n policy=read,write,api,rest-api`.
- **OPNsense:** create the alias `tum_blocked` (type Host(s)) and a block rule on WAN with that alias as source, above the pass rules. This blocks traffic that enters on WAN. To block clients of an internal network too, add the same rule on that interface. The Basic Auth user is the API key and the password is its secret. The key's user needs the rights "Diagnostics: PF Table IP addresses" and "Diagnostics: Show States", nothing else. A new rule leaves open connections alone, so the example also closes the address's connections after the block.

These two were tested on 1 January 2027 with n8n 2.50.24, RouterOS 7.25.3 (CHR) and OPNsense 26.7 in virtual machines; see [the list](examples/README.md).

## Test

```sh
npm test   # node --test; uses the server's signature test vector, no n8n download needed
```
