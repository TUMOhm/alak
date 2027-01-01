# Connector packs (`IMPLEMENTED`)

A connector pack describes one inbound source for **Integrations**: the settings it needs, the URL to read and how to
summarize an item. Docker, GitHub, Microsoft Graph, AWS CloudTrail relay and Google Cloud Logging are built in.

## Add a pack

Implement `IConnectorPack` from `Tum.Siem.Application` and register it:

```csharp
services.AddSingleton<IConnectorPack, MyConnectorPack>();
```

The connector then appears in the console and in `GET /api/integrations/connectors`. Its `ConfigSchema` is a small JSON
Schema: the console builds the form from it, and the server enforces the same rules (required, maximum length, pattern).

## What the host keeps

- The pack makes no request and never receives the access token. The host sends one `GET` with it as a bearer token.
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
- An item is ingested once. The host remembers the last 10,000 items of each connector by a hash of `ItemKey`, or of the
  whole JSON when the pack gives none. CloudTrail uses `eventID`; a container is ingested once for each state and image, so stopping and starting it again adds no second "running" event.
- A sync takes 1,000 new items and reads the first 5,000 of a response. The message of the sync says how many were
  ingested, skipped as already ingested, over the limit, left out or failed. Sync again to take those over the limit.
- An item that cannot be stored does not stop the others; the next sync tries it again.

## Limits

- ALAK ships rules for CloudTrail, GitHub and Google Cloud audit logs, under `rules/cloud/`. Rules of SigmaHQ can be added.
- An event name is cut at 32 characters. For a longer one, match the field it came from or the message.
- The Google Cloud connector needs a relay of your own: Google's `entries:list` takes only `POST`.
- If the server stops in the middle of a sync, the items already stored can be ingested a second time.

- Settings are `endpointUrl`, `targetScope` and `accessToken` only.
- One `GET` per sync: no paging, no request signing, no OAuth token exchange, and no schedule.
- Field titles come from the pack and are not translated.
