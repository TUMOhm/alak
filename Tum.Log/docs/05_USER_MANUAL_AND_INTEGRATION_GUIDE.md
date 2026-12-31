# TUMLog: User Manual & Integration Guide
**Document Reference:** TUM-LOG-UM-2026-V1.0  
**Classification:** **PUBLIC / CUSTOMER DEVELOPER GUIDE (คู่มือใช้งานสำหรับลูกค้า เผยแพร่สาธารณะได้)**  
**Target Audience:** Software Developers, DevOps Engineers, System Integrators  
**Product:** TUMLog — Sovereign Application Compliance & Threat Defense Mesh (*Powered by TUM*)  
**Version:** 1.0.0  

---

## 🚀 1. การติดตั้งใน 60 วินาที (60-Second Quickstart)

### ขั้นตอนที่ 1: ติดตั้งผ่าน NuGet Package Manager
```bash
dotnet add package Tum.Log
```

### ขั้นตอนที่ 2: ลงทะเบียนใน `Program.cs`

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

// แพ็กเกจไม่มี middleware สำเร็จรูป ส่วนนี้บันทึกทุก request และใช้คำสั่งเดียวกันบันทึกเหตุการณ์ทางธุรกิจได้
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

> [!NOTE]
> TUMLog เป็นเครื่องมือทางเทคนิคสำหรับเก็บและป้องกันการแก้ไข log การใช้แพ็กเกจนี้อย่างเดียวไม่ได้ทำให้ระบบเป็นไปตาม พ.ร.บ. คอมพิวเตอร์ หรือ PDPA โดยอัตโนมัติ

---

## 🛠️ 2. วิธีบันทึก log

เมื่อบันทึกผ่าน `ITumLogEngine` ระบบจะปิดบังข้อมูลส่วนบุคคล (เลขบัตรประชาชน, บัตรเครดิต) และตรวจรูปแบบการโจมตีทางเว็บ (SQLi, XSS, Path Traversal) ในข้อความให้ก่อนเก็บ

> [!NOTE]
> แอตทริบิวต์ `[TumAudit]` เก็บได้แค่ชื่อและหมวดของเหตุการณ์ แพ็กเกจยังไม่มีส่วนที่อ่านแอตทริบิวต์นี้แล้วบันทึก log ให้ ต้องเรียก `ITumLogEngine` เอง

### บันทึกเหตุการณ์จากโค้ด
สำหรับกรณีที่ต้องการบันทึก Log เองในโค้ด:

```csharp
public class SecurityService
{
    private readonly ITumLogEngine _tumLog;

    public SecurityService(ITumLogEngine tumLog)
    {
        _tumLog = tumLog;
    }

    public async Task RevokeAdminKey(string keyId, string adminUserId)
    {
        // บันทึก Log การเพิกถอนกุญแจสำคัญ
        await _tumLog.LogEventAsync(
            eventName: "SEC.KEY_REVOKE",
            category: LogCategory.SecurityThreat,
            payload: $"API Key {keyId} revoked by administrator",
            userId: adminUserId,
            severity: "Critical");
    }
}
```

### กำหนดปลายทางใน `appsettings.json`
แพ็กเกจไม่อ่านไฟล์คอนฟิกเอง ต้องผูกค่าใน `Program.cs`:

```csharp
builder.Services.AddTumLog(options => builder.Configuration.GetSection("TumLog").Bind(options));
```

แล้วใส่ปลายทางเพิ่มใน `appsettings.json` (ไฟล์ WORM ในเครื่องเปิดอยู่แล้ว ไม่ต้องใส่ซ้ำ):

```json
{
  "TumLog": {
    "ApplicationName": "EnterpriseApp",
    "StorageDirectory": "./tum_logs",
    "WormRetentionDays": 90,
    "DefenseMode": "AuditOnly",
    "Destinations": [
      {
        "SinkType": "SyslogRfc5424",
        "EndpointUri": "syslog://siem.corp.internal:514",
        "IsEnabled": true
      },
      {
        "SinkType": "ElasticsearchOpenSearch",
        "EndpointUri": "https://opensearch.corp.internal:9200",
        "TargetName": "tumlog-audit-events",
        "IsEnabled": true
      }
    ]
  }
}
```

---

## 🖥️ 3. การใช้งาน Dashboard ระดับผู้บริหารและ SOC

เปิดไฟล์ [`tumlog_dashboard.html`](file:///d:/Work/NKS-Kiosk-Config/NKS-Kiosk-Identity-SDK/docs/developer-portal/tumlog_dashboard.html) บนเบราว์เซอร์เพื่อเข้าสู่หน้าจอควบคุม:
1. **Live Stream & Trace:** ดูการบันทึก Log แบบ Real-time พร้อม Correlation ID แกะรอยธุรกรรม
2. **Endpoint PII Mesh:** ดูแผนผังว่า Route ไหนในระบบมีข้อมูลส่วนบุคคลไหลผ่าน และมีประวัติถูกโจมตีเท่าใด
3. **Bidirectional Defense:** ตรวจสอบการโจมตีขาเข้าที่สกัดได้ และข้อมูลรั่วไหลขาออกที่ถูก Mask ทิ้ง
4. **Audit Certificate Button:** กดปุ่ม **"Audit Certificate"** เพื่อพิมพ์เอกสารรับรองสำหรับส่งมอบกระทรวงดิจิทัลฯ (MDES) หรือผู้ตรวจประเมิน ISO 27001
