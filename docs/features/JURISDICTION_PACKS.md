# Jurisdiction packs (`IMPLEMENTED`)

A jurisdiction pack holds the rules one country adds: how long logs must be kept, how fast a breach must be reported,
and which national identifiers to mask. Thailand is built in (`ThailandJurisdictionPack`): 90 days under the Computer
Crime Act s.26, 72 hours under PDPA s.37(4), and the 13-digit national ID with its check digit.

## Add a pack

Implement `IJurisdictionPack` (and `IPiiDetector` for each identifier) from `Tum.Log`, then register it:

```csharp
services.AddSingleton<IJurisdictionPack, MyJurisdictionPack>();
```

| Pack member | Effect |
| :--- | :--- |
| `PiiDetectors` | Run by the registered `TumPiiSanitizer` after every built-in rule, so a pack cannot weaken those (an identifier that looks like a passport or phone number is masked as one), and by the mandatory redaction before AI calls and external notifications. Reported as `PiiType.NationalId`. |
| `MinRetentionDays` | A shorter WORM retention shows a warning in the retention policy and system settings. |
| `BreachNotificationHours` | Informational. |

## Limits

- Every registered pack applies to all tenants. There is no per-tenant selection.
- The minimum retention is a warning: it does not change the WORM retention or the ClickHouse TTL, whose floor stays 90 days.
- The Thai national ID detector is always built in and no pack can remove it, but `EnableAutoPiiMasking` and
  `MaskThaiNationalId` still switch it off for stored logs.
- Pack detectors follow the automatic masking switch for stored logs. The mandatory redaction before AI calls and
  external notifications (`AiEgressRedactor`) ignores that switch, for packs as for built-in detectors.
- An app using `TumAiGuard` needs a sanitizer built with the same packs. A SIEM older than this feature refuses the
  `NationalId` category, so the guard then reports the event again without it; the rest of the event is kept.
- Breach notification drafts and compliance framework reports cover the built-in rules only.
