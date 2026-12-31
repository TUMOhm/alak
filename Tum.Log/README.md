# TUMLog — Application Compliance & Threat Defense SDK
### Joint Authors: Pasit Boonpanase & Patchanon Wongtangton

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![.NET 5.0 | 8.0 | 10.0](https://img.shields.io/badge/.NET-5.0%20%7C%208.0%20%7C%2010.0-blueviolet.svg)](https://dotnet.microsoft.com/)
[![Controls](https://img.shields.io/badge/Controls-WORM%20Ledger%20%7C%20PII%20Redaction%20%7C%20RBAC-emerald.svg)](#)

TUMLog is a sovereign application-layer logging, PII redaction, and threat defense SDK engineered for modern web applications, microservices, and financial systems.

## Key Capabilities

- **Tamper-Evident WORM Ledger (Thai CCA Sec 26 Alignment):** Supports 90-day append-only WORM storage, configurable NTP reference host metadata (default `time.navy.mi.th`; host-level OS time synchronization required separately), and SHA-256 Merkle chain linking. Technical controls only; formal statutory compliance requires operational and legal verification.
- **Event Action Taxonomy (ISO/IEC 27001 A.12.4 Alignment):** Standardized event action names (`AUTH.LOGIN`, `DATA.READ`, `DATA.EXPORT`, `SEC.PRIVILEGE_CHANGE`) supporting audit workflows.
- **AI-Powered PII Sanitizer:** Modulo-11 Thai National ID verification & masking (`1-XXXX-XXXXX-XX-1`), Luhn PAN card masking (`4111-XXXX-XXXX-1111`), JWT token and secret token sanitization.
- **Bidirectional Scanning:** Inbound OWASP Top 10 threat detection (SQLi, XSS, Path Traversal) + Outbound leak shield (database syntax errors, stack trace dumps, private key blocks).
- **Automated Endpoint Discovery & PII Data Flow Matrix:** Visual catalog of all active routes, mapping sensitive data movement.
- **Ways to Log:** one event with `ITumLogEngine.LogEventAsync()`, a batch with `LogMany()`, or a memory queue with `ITumRingBufferIngestor`.
- **Pluggable Multi-Destination Sinks:** Local WORM, Syslog RFC 5424 over TLS, Elasticsearch/OpenSearch, and AWS S3 Object Lock.

## Installation & Quickstart

```bash
dotnet add package Tum.Log
```

In `Program.cs` of an ASP.NET Core app:
```csharp
using System.Security.Claims;
using Tum.Log;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddTumLog(options =>
{
    options.ApplicationName = "EnterpriseApp";
    options.WormRetentionDays = 90;
    options.DefenseMode = ThreatDefenseMode.AuditOnly;
});

var app = builder.Build();

// The package has no middleware of its own. This one records every request; log business events with the same call.
app.Use(async (context, next) =>
{
    await next(context);
    var log = context.RequestServices.GetRequiredService<ITumLogEngine>();
    await log.LogEventAsync(
        "DATA.READ",
        LogCategory.AuditTrail,
        $"{context.Request.Method} {context.Request.Path} {context.Response.StatusCode}",
        userId: context.User.FindFirstValue(ClaimTypes.NameIdentifier),
        clientIp: context.Connection.RemoteIpAddress?.ToString());
});

app.MapGet("/", () => "Hello");
app.Run();
```

The log files are in `./tum_logs`; set `options.StorageDirectory` for another folder.
