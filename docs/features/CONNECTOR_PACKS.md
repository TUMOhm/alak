# Connector packs (`IMPLEMENTED`)

A connector pack describes one inbound source for **Integrations**: the settings it needs, the URL to read and how to
summarize an item. Docker, GitHub, Microsoft Graph alerts, Microsoft Entra
audit and sign-in logs, Okta, AWS CloudTrail relay and Google Cloud Logging are built in.

## Okta and Microsoft Entra

Tested against a stub written after the vendors' documentation, never against a real Okta or Microsoft tenant.

| Connector | Endpoint URL | Sign-in | Least permission |
|---|---|---|---|
| Okta System Log | `https://your-org.okta.com` | An Okta API token (sent as `SSWS`) | Create it while signed in as a read-only administrator: an Okta token has the rights of the person who made it, and Okta ends it after 30 days without use. |
| Microsoft Entra Audit Log | `https://graph.microsoft.com/v1.0/auditLogs/directoryAudits` | An application (below), or a pasted Microsoft Graph token | `AuditLog.Read.All`. With the token of a signed-in user, that user also needs a role such as Reports Reader; an application does not. |
| Microsoft Entra Sign-in Log | `https://graph.microsoft.com/beta/auditLogs/signIns` | The same | The same, and the tenant needs Entra ID P1 or P2. |
| Microsoft Graph Security | `https://graph.microsoft.com/v1.0/security/alerts_v2` | The same | `SecurityAlert.Read.All` |

- **An enabled connector is synced by itself**; see [Automatic sync](#automatic-sync). Each rule can only see what was synced.
- **A pasted Microsoft token lasts about an hour**, and ALAK cannot renew it. With an expired token the sync fails with
  HTTP 401. Save a new token: the next sync goes on where the last one stopped. To run unattended, sign in as an application.
- **Why the beta address for sign-ins:** only there does Microsoft return the program name, the sign-in protocol and the
  kind of sign-in, which the rules for device codes, attack tools, script clients and admin portals without a second factor
  need. Microsoft may change beta addresses without notice. With `v1.0` in place of `beta` the other sign-in rules still work.
- Only interactive sign-ins are read, not those of applications or of programs that renew a token.
- Do not add `Policy.Read.All`: the sign-in records then also carry every Conditional Access policy and can grow past the
  32K characters that the decoders read.
- The Microsoft 365 unified audit log (Exchange, SharePoint, Teams) has no connector. Microsoft's interfaces for it need a
  `POST` and a second round of requests for each batch, which connectors do not make. The decoder and rules for it work on
  records that you send in another way; see [Log Ingestion](LOG_INGESTION.md).

### Sign in to Microsoft as an application

1. In the Microsoft Entra admin center, register an application (single tenant, no redirect address).
2. Under **API permissions**, add only the permission from the table as an **application** permission of Microsoft Graph, and
   grant admin consent.
3. Under **Certificates & secrets**, create a client secret and copy its **value**, not its ID.
4. In ALAK, enter the **Directory (tenant) ID** (or a domain of the directory), the **Application (client) ID** and the
   client secret, and enable the connector. For a pasted token, leave both IDs empty.

- The server asks `https://login.microsoftonline.com` for a token, keeps it in memory only and replaces it five minutes before
  it ends, or once when Microsoft Graph refuses it. Only the global Microsoft cloud is supported, and the endpoint must be on
  `https://graph.microsoft.com`.
- The client secret is stored encrypted, like a token, and the API shows no part of it. Changing an ID needs it again.
- Microsoft ends a client secret on the date you chose when you created it. The sync then fails and says so.

How Okta and the two Entra logs are read:

- The first sync goes back 24 hours. It follows the source's pages of 200 records and writes down after each page how far
  it came, together with the records taken, so a restart goes on there.
- A sync ends after 1,000 new records or 25 pages and says when the source has more.
- Entra shows some records late, so each sync reads the last two hours before the previous one again and skips what it
  has. Okta sends late events by itself. A Microsoft record that appears more than two hours late is missed.
- When the source answers HTTP 429, the connector notes the time it asked for (one hour at most) and sends nothing before.
- The next page must be on the same scheme, host and port as the endpoint, or the sync fails before it stores the page.
- Entra lists the newest sign-ins first. A rule that counts events in order can miss a series that is spread over two pages.
- If the server stops between storing a page and writing down the position, that one page can be stored twice.

## Automatic sync

- The server syncs every **enabled** connector of every tenant, as **Sync Events** does: first about a minute after the start,
  then five minutes after each round has ended. Up to four connectors run at once. One that fails does not stop the others
  and is tried again in the next round; the card in the console and the server log say why.
- `Siem:CloudConnectorSyncIntervalMinutes` (environment variable `Siem__CloudConnectorSyncIntervalMinutes`) changes the
  interval, from 1 to 1440 minutes. `0` switches the automatic sync off; the button and
  `POST /api/integrations/connectors/{id}/sync` still work.
- A connector is never synced twice at the same time: a second sync waits for the first. A source that answered HTTP 429 is
  left alone until the time it named.
- **Several servers on one database:** settings and positions are in each server's own data folder, and the servers do not
  coordinate. Enable a connector on one of them only, or its records are stored once for each.
- Connectors that read one response per sync (GitHub, Graph alerts, CloudTrail and Google Cloud relays) miss what the source
  no longer lists by the next sync. GitHub gives the last 25 events of an organization; for a busy organization enter the full address with
  `?per_page=100`, or shorten the interval.

## CloudTrail: switch on data events for the S3 rules

CloudTrail records by default who changes a bucket, not who reads or writes the objects in it. The rules for reading many
objects, reading objects by script and encrypting objects with a customer's own key therefore need **data events** for S3,
switched on in the trail for the buckets that matter. AWS charges for them.

## Add a pack

Implement `IConnectorPack` from `Tum.Siem.Application` and register it:

```csharp
services.AddSingleton<IConnectorPack, MyConnectorPack>();
```

The connector then appears in the console and in `GET /api/integrations/connectors`. Its `ConfigSchema` is a small JSON
Schema: the console builds the form from it, and the server enforces the same rules (required, maximum length, pattern).

## What the host keeps

- The pack makes no request and never receives the access token. The host sends the `GET` requests with it, as a
  bearer token or with the pack's `AuthorizationScheme`.
- The request URL must stay on the scheme, host and port the operator configured, and passes the SSRF check.
- Tokens are stored encrypted. The API returns the last four characters at most. Error messages name a setting, never
  its value.
- Changing the endpoint, even its letter case, needs the token again. That includes setting the first endpoint after a
  token was saved without one.
- An endpoint may not carry a credential in its query, such as a signed S3 address: the address is stored and shown as
  plain text. One saved by an earlier version shows its query values as `REDACTED`, is marked
  unavailable and does not run until it is replaced.
- `Siem:CloudConnectorAllowedHosts` applies to the platform's connectors only. A tenant's never reach a private host.
- A response may be 8 MB and take 30 seconds. An item over 256K characters is left out.
- A duplicate id, an invalid id, an unknown setting or a secret other than `accessToken` stops startup.
- If a pack cannot read an item, the whole sync fails and nothing is stored. A response object without the pack's
  `ItemsProperty` (or a `value` array) is treated as one item, and the pack can refuse it the same way.
- When the source fails, the API answers `502` with the source's status in the body. A network failure is reported in
  general terms; the server log has the cause.
- Test and sync also need every required setting. Both can be run while the connector is disabled.
- When a new version of a pack drops the token, the saved one is no longer sent, and the next save deletes it.

## What a sync does with an item

- The whole item goes through the same decoders, masking, ledger and detection rules as any other log, in the tenant that
  runs the sync, so a rule can raise an alert on it. A test run stores nothing.
- What a decoder finds in the item is kept: time, event name, address, user and severity. For plain JSON the host also
  reads the names used by CloudTrail, GitHub, Microsoft Graph and Google Cloud, such as `eventTime` and
  `sourceIPAddress`. Without a time of its own, an item gets the time of the sync.
- `ApplicationName` is always `connector:<id>`. An item without an event name is called `CLOUD.<ID>.EVENT`.
- The item gets the Sigma product and service of the pack's `LogSource`, unless a decoder pack knows the format:
  `aws`/`cloudtrail`, `github`/`audit`, `gcp`/`gcp.audit` and `m365`/`threat_detection` for the built-in ones.
- An item is ingested once. The host remembers the last 10,000 items of each connector (100,000 when it is read page by page) by a hash of `ItemKey`, or of the
  whole JSON when the pack gives none. CloudTrail uses `eventID`; a container is ingested once for each state and image, so stopping and starting it again adds no second "running" event.
- A sync takes 1,000 new items and reads the first 5,000 of a response. The message of the sync says how many were
  ingested, skipped as already ingested, over the limit, left out or failed. Sync again to take those over the limit.
- An item that cannot be stored does not stop the others; the next sync tries it again.

## Limits

- ALAK ships rules for CloudTrail, GitHub and Google Cloud audit logs, under `rules/cloud/`. Rules of SigmaHQ can be added.
- An event name is cut at 32 characters. For a longer one, match the field it came from or the message.
- The Google Cloud connector needs a relay of your own: Google's `entries:list` takes only `POST`.
- If the server stops in the middle of a sync, the items already stored can be ingested a second time.

- Settings are `endpointUrl`, `targetScope`, `accessToken`, and `directoryId` and `clientId` for the Microsoft sign-in, only.
- One `GET` per sync, unless the pack gives a `BuildWindowUrl`: then the host follows `@odata.nextLink` or the `Link` header.
- No request signing. OAuth only as the sign-in to Microsoft described above, with a client secret, not a certificate.
- Field titles come from the pack and are not translated, except those of the Microsoft sign-in.
