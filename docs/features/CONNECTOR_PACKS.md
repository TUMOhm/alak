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
- A response may be 8 MB and take 30 seconds. An item over 256K characters is left out. At most 50 items per sync, each masked for personal data and cut to 300 characters.
- A duplicate id, an invalid id, an unknown setting or a secret other than `accessToken` stops startup.
- If a pack cannot read an item, the whole sync fails and nothing is stored. A response object without the pack's
  `ItemsProperty` is treated as one item, and the pack can refuse it the same way.
- When the source fails, the API answers `502` with the source's status in the body. A network failure is reported in
  general terms; the server log has the cause.
- Test and sync also need every required setting. Both can be run while the connector is disabled.
- When a new version of a pack drops the token, the saved one is no longer sent, and the next save deletes it.

## Limits

- Settings are `endpointUrl`, `targetScope` and `accessToken` only.
- One `GET` per sync: no paging, no request signing, no OAuth token exchange, and no schedule.
- Field titles come from the pack and are not translated.
