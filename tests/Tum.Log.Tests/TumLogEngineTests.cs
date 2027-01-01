// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class TumLogEngineTests
    {
        private readonly TumPiiSanitizer _sanitizer = new();
        private readonly TumThreatDetector _threatDetector = new();

        [Fact]
        public void ThaiNationalId_ValidChecksum_PassesVerificationAndRedacted()
        {
            // Valid Thai ID constructed with Modulo-11 formula: 1-1007-01234-56-1
            string validThaiId = "1100701234561";
            Assert.True(_sanitizer.IsValidThaiNationalId(validThaiId));

            string payload = $"User verified with citizen ID {validThaiId} at kiosk";
            var (sanitized, detections) = _sanitizer.SanitizeText(payload);

            Assert.Single(detections);
            Assert.Equal(PiiType.ThaiNationalId, detections[0].Type);
            Assert.Equal("1-XXXX-XXXXX-XX-1", detections[0].MaskedSnippet);
            Assert.Contains("1-XXXX-XXXXX-XX-1", sanitized);
            Assert.DoesNotContain(validThaiId, sanitized);
        }

        [Fact]
        public void ThaiNationalId_InvalidChecksum_IgnoredFromRedaction()
        {
            string invalidId = "1234567890123";
            Assert.False(_sanitizer.IsValidThaiNationalId(invalidId));

            string payload = $"Serial number is {invalidId}";
            var (sanitized, detections) = _sanitizer.SanitizeText(payload);

            Assert.Empty(detections);
            Assert.Equal(payload, sanitized);
        }

        [Fact]
        public void CreditCard_LuhnValid_RedactedProperly()
        {
            // Standard Luhn-valid test PAN: 4111 1111 1111 1111
            string card = "4111-1111-1111-1111";
            Assert.True(_sanitizer.IsValidCreditCard(card));

            string payload = $"Payment processed for card {card}";
            var (sanitized, detections) = _sanitizer.SanitizeText(payload);

            Assert.Single(detections);
            Assert.Equal(PiiType.CreditCardNumber, detections[0].Type);
            Assert.Equal("4111-XXXX-XXXX-1111", detections[0].MaskedSnippet);
            Assert.Contains("4111-XXXX-XXXX-1111", sanitized);
            Assert.DoesNotContain("4111-1111-1111-1111", sanitized);
        }

        /// <summary>The name of a comparison in LDAP filters passes the check of card numbers, and rules look for it.</summary>
        [Theory]
        [InlineData("(userAccountControl:1.2.840.113556.1.4.803:=524288)")]
        [InlineData("(member:1.2.840.113556.1.4.1941:=CN=Domain Admins)")]
        public void An_Object_Number_Of_Ldap_Is_Not_A_Card(string filter)
        {
            var (sanitized, detections) = _sanitizer.SanitizeText(filter);
            Assert.Empty(detections);
            Assert.Equal(filter, sanitized);
        }

        [Fact]
        public void BearerJwtAndSecrets_RedactedFromLog()
        {
            string jwt = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature";
            string payload = $"{{\"user\": \"admin\", \"token\": \"{jwt}\", \"password\": \"SuperSecret99$\"}}";

            var (sanitized, detections) = _sanitizer.SanitizeText(payload);

            Assert.True(detections.Count >= 2);
            Assert.DoesNotContain("SuperSecret99$", sanitized);
            Assert.DoesNotContain("eyJhbGciOiJIUzI1Ni", sanitized);
            Assert.Contains("[REDACTED_SECRET]", sanitized);
        }

        [Theory]
        [InlineData("SELECT * FROM users WHERE id = 1 UNION SELECT username, password FROM accounts", ThreatType.SqlInjection)]
        [InlineData("/api/search?q=' OR 1=1 --", ThreatType.SqlInjection)]
        [InlineData("<script>alert('pwned')</script>", ThreatType.CrossSiteScripting)]
        [InlineData("javascript:evilCode()", ThreatType.CrossSiteScripting)]
        [InlineData("../../etc/passwd", ThreatType.PathTraversal)]
        [InlineData("..\\windows\\win.ini", ThreatType.PathTraversal)]
        [InlineData("; cat /etc/shadow", ThreatType.CommandInjection)]
        public void ThreatDetector_IdentifiesMaliciousVectors(string maliciousInput, ThreatType expectedThreat)
        {
            var alerts = _threatDetector.InspectPayload(maliciousInput);

            Assert.NotEmpty(alerts);
            Assert.Contains(alerts, a => a.ThreatType == expectedThreat);
        }

        [Theory]
        [InlineData("windows", null, @"NewProcessName=C:\Windows\System32\svchost.exe", false)]
        [InlineData("windows", null, @"CommandLine=type ..\..\Windows\win.ini", true)]                    // only the System32 pattern is left out
        [InlineData("windows", @"/get?f=C:\Windows\System32\config\SAM", "IIS request", true)]          // a request, whatever the system
        [InlineData(null, null, @"open C:\Windows\System32\config\SAM", true)]
        public async Task Windows_Own_Events_Are_No_Threat_For_Naming_System32(string? product, string? requestPath, string payload, bool threat)
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_test_" + Guid.NewGuid().ToString("N"));
            try
            {
                var engine = new TumLogEngine(options: new TumLogOptions { StorageDirectory = tempDir });
                var entry = new TumLogEntry { EventName = "WINDOWS.EVENT", Severity = "Information", RequestPath = requestPath, PayloadSanitized = payload };
                if (product != null)
                {
                    entry.Attributes = new Dictionary<string, string> { [TumLogAttributes.LogSourceProduct] = product };
                }

                var processed = await engine.LogAsync(entry);

                Assert.Equal(threat, processed.SecurityThreats.Count > 0);
                Assert.Equal(threat ? "Critical" : "Information", processed.Severity);
            }
            finally
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }

        [Fact]
        public async Task TamperProofLogChain_AppendsEntries_VerifiesIntegrity()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_test_" + Guid.NewGuid().ToString("N"));
            var options = new TumLogOptions { StorageDirectory = tempDir, WormRetentionDays = 90 };
            var chain = new TamperProofLogChain(options);

            try
            {
                var entry1 = new TumLogEntry
                {
                    EventName = "User.Login",
                    Category = LogCategory.AuditTrail,
                    PayloadSanitized = "User login successful",
                    ClientIp = "192.168.1.10"
                };

                var entry2 = new TumLogEntry
                {
                    EventName = "Payment.Checkout",
                    Category = LogCategory.BusinessTransaction,
                    PayloadSanitized = "Amount 5000 THB",
                    ClientIp = "192.168.1.10"
                };

                var receipt1 = await chain.AppendEntryAsync(entry1);
                var receipt2 = await chain.AppendEntryAsync(entry2);

                Assert.Equal("0000000000000000000000000000000000000000000000000000000000000000", receipt1.PreviousEntryHashSha256);
                Assert.Equal(receipt1.EntryHashSha256, receipt2.PreviousEntryHashSha256);
                Assert.True(receipt1.IsChainIntact);
                Assert.True(receipt2.IsChainIntact);

                bool intact = await chain.VerifyChainIntegrityAsync();
                Assert.True(intact);

                var recent = await chain.GetRecentEntriesAsync(10);
                Assert.Equal(2, recent.Count);
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        /// <summary>A file of the system in a web request is an attack. In a command that the computer itself recorded it is daily work.</summary>
        [Theory]
        [InlineData("linux", "kernel-sensor", "PROCESS.START", "kernel://exec", true)]
        [InlineData("linux", "auditd", "PROCESS.EXEC_ARGS", null, true)]
        [InlineData("linux", "sudo", "SEC.PRIVILEGE_CHANGE", null, true)]
        [InlineData("linux", "systemd-journald", "Journald_cron.service", "journald://cron.service", true)]
        [InlineData("linux", "systemd-journald", "Journald_nginx.service", "journald://nginx.service", false)]
        [InlineData("linux", "syslog", "SYSLOG.EVENT", null, false)]
        [InlineData("windows", "security", "PROCESS.CREATE", null, true)]
        [InlineData("windows", "iis", "HTTP.REQUEST", "/etc/passwd", false)]
        [InlineData("tumlog", "webserver", "HTTP.REQUEST", "/etc/passwd", false)]
        public void Only_The_Computers_Own_Records_Are_Not_Web_Requests(string product, string service, string eventName, string? path, bool expected)
        {
            var entry = new TumLogEntry
            {
                EventName = eventName,
                RequestPath = path,
                Attributes = new Dictionary<string, string>
                {
                    [TumLogAttributes.LogSourceProduct] = product,
                    [TumLogAttributes.LogSourceService] = service
                }
            };

            Assert.Equal(expected, TumLogEngine.IsOperatingSystemRecord(entry));
        }

        [Fact]
        public async Task TumLogEngine_EndToEndPipeline_RedactsPiiAndDetectsThreat()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_e2e_" + Guid.NewGuid().ToString("N"));
            var options = new TumLogOptions { StorageDirectory = tempDir };
            var engine = new TumLogEngine(options: options);

            try
            {
                string rawPayload = "Attacker submitted citizen ID 1100701234561 with query: ' OR 1=1 --";
                var logged = await engine.LogEventAsync(
                    "User.Search",
                    LogCategory.AuditTrail,
                    rawPayload,
                    userId: "usr_999",
                    clientIp: "203.0.113.42");

                Assert.NotNull(logged);
                Assert.Equal(LogCategory.SecurityThreat, logged.Category); // Escalated due to threat
                Assert.Equal("Critical", logged.Severity);
                Assert.Contains("1-XXXX-XXXXX-XX-1", logged.PayloadSanitized);
                Assert.NotEmpty(logged.SecurityThreats);
                Assert.False(string.IsNullOrEmpty(logged.TamperProofHash));
                Assert.False(string.IsNullOrEmpty(logged.MerkleRoot));

                bool chainValid = await engine.VerifyIntegrityAsync();
                Assert.True(chainValid);
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task LogMany_Masks_In_Parallel_But_Chains_In_List_Order_And_Fails_Only_The_Bad_Entry()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_many_" + Guid.NewGuid().ToString("N"));
            var engine = new TumLogEngine(options: new TumLogOptions { StorageDirectory = tempDir });

            try
            {
                // Above the parallel threshold, with a null entry in the middle.
                var entries = new TumLogEntry[200];
                for (int i = 0; i < entries.Length; i++)
                {
                    entries[i] = new TumLogEntry { LogId = $"m{i:D3}", EventName = "Batch.Item", PayloadSanitized = $"item {i} citizen 1100701234561" };
                }

                entries[100] = null!;

                var sealing = engine.LogMany(entries);
                var outcomes = await Task.WhenAll(sealing.Select(async t => { try { return await t; } catch (ArgumentNullException) { return null; } }));

                Assert.Null(outcomes[100]);
                Assert.Equal(199, outcomes.Count(o => o != null));
                Assert.All(outcomes.Where(o => o != null), o => Assert.Contains("1-XXXX-XXXXX-XX-1", o!.PayloadSanitized));

                var expected = entries.Where(e => e != null).Select(e => e.LogId).ToList();
                Assert.Equal(expected, (await engine.GetLogsAsync(500)).Select(e => e.LogId).OrderBy(id => id, StringComparer.Ordinal).ToList());
                for (int i = 1; i < outcomes.Length; i++)
                {
                    // Each sealed entry links to the one before it in the list (skipping the failed one).
                    var current = outcomes[i];
                    var previous = outcomes[i - 1] ?? outcomes[i - 2];
                    if (current != null && previous != null)
                    {
                        Assert.Equal(previous.TamperProofHash, current.PreviousEntryHash);
                    }
                }

                Assert.True(await engine.VerifyIntegrityAsync());
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        [Fact]
        public void TumAuditAttribute_ExposesConfiguredMetadata()
        {
            var attr = new TumAuditAttribute("Order.PaymentReceived", LogCategory.BusinessTransaction)
            {
                Severity = "High",
                CaptureParameters = true
            };

            Assert.Equal("Order.PaymentReceived", attr.EventName);
            Assert.Equal(LogCategory.BusinessTransaction, attr.Category);
            Assert.Equal("High", attr.Severity);
            Assert.True(attr.CaptureParameters);
        }

        [Fact]
        public async Task TamperProofLogChain_SurvivesRestart_AndDetectsTamperingOnDisk()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_restart_" + Guid.NewGuid().ToString("N"));
            var options = new TumLogOptions { StorageDirectory = tempDir, WormRetentionDays = 90 };

            try
            {
                var chain1 = new TamperProofLogChain(options);
                var r1 = await chain1.AppendEntryAsync(new TumLogEntry
                {
                    EventName = "AUTH.LOGIN",
                    PayloadSanitized = "Initial login",
                    ClientIp = "10.0.0.1",
                    UserId = "alice",
                    StatusCode = 200
                });
                var r2 = await chain1.AppendEntryAsync(new TumLogEntry
                {
                    EventName = "DATA.READ",
                    PayloadSanitized = "Read profile",
                    ClientIp = "10.0.0.1",
                    UserId = "alice",
                    StatusCode = 200
                });

                // Simulate process restart with a fresh TamperProofLogChain instance
                var chain2 = new TamperProofLogChain(options);
                Assert.True(await chain2.VerifyChainIntegrityAsync());
                var reloaded = await chain2.GetRecentEntriesAsync(10);
                Assert.Equal(2, reloaded.Count);

                // Appending after restart must link to r2's hash
                var r3 = await chain2.AppendEntryAsync(new TumLogEntry
                {
                    EventName = "AUTH.LOGOUT",
                    PayloadSanitized = "User logout",
                    ClientIp = "10.0.0.1",
                    UserId = "alice",
                    StatusCode = 200
                });
                Assert.Equal(r2.EntryHashSha256, r3.PreviousEntryHashSha256);
                Assert.True(await chain2.VerifyChainIntegrityAsync());

                // Export audit bundle checks binary Merkle root and honest NTP flag
                string exportJson = await chain2.ExportComplianceAuditLogAsync(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
                Assert.Contains("UNSYNCHRONIZED (Local UTC)", exportJson);
                Assert.Contains("\"ChainIntegrityVerified\": true", exportJson);

                // Tamper with a material field (UserId) on disk
                string jsonlFile = Directory.GetFiles(tempDir, "tumlog_*.jsonl")[0];
                string rawDisk = await File.ReadAllTextAsync(jsonlFile);
                await File.WriteAllTextAsync(jsonlFile, rawDisk.Replace("\"UserId\":\"alice\"", "\"UserId\":\"mallory\""));

                Assert.False(await chain2.VerifyChainIntegrityAsync());

                var chain3 = new TamperProofLogChain(options);
                Assert.False(await chain3.VerifyChainIntegrityAsync());
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task TamperProofLogChain_DetectsDeletedEntryOrDeletedLedgerFile()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_delete_" + Guid.NewGuid().ToString("N"));
            var options = new TumLogOptions { StorageDirectory = tempDir };

            try
            {
                var chain = new TamperProofLogChain(options);
                await chain.AppendEntryAsync(new TumLogEntry { EventName = "E1", PayloadSanitized = "One" });
                await chain.AppendEntryAsync(new TumLogEntry { EventName = "E2", PayloadSanitized = "Two" });
                await chain.AppendEntryAsync(new TumLogEntry { EventName = "E3", PayloadSanitized = "Three" });

                string jsonlFile = Directory.GetFiles(tempDir, "tumlog_*.jsonl")[0];
                var lines = await File.ReadAllLinesAsync(jsonlFile);
                Assert.Equal(3, lines.Length);

                // Delete middle entry
                await File.WriteAllLinesAsync(jsonlFile, new[] { lines[0], lines[2] });
                Assert.False(await chain.VerifyChainIntegrityAsync());

                // Delete entire file on live chain
                File.Delete(jsonlFile);
                Assert.False(await chain.VerifyChainIntegrityAsync());
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        [Fact]
        public void TumPiiSanitizer_Hardening_MasksPlus66Phone_Passport_AndPreservesSecretJsonKey()
        {
            string input = "Phone: +66 81 234 5678, Passport: AB1234567, Payload: {\"password\": \"password\", \"pin\": \"1234\"}";
            var (sanitized, detections) = _sanitizer.SanitizeText(input);

            Assert.DoesNotContain("+66 81 234 5678", sanitized);
            Assert.DoesNotContain("AB1234567", sanitized);
            Assert.Contains("\"password\": \"[REDACTED_SECRET]\"", sanitized);
            Assert.Contains("\"pin\": \"[REDACTED_SECRET]\"", sanitized);
            Assert.Contains(detections, d => d.Type == PiiType.PhoneNumber);
            Assert.Contains(detections, d => d.Type == PiiType.PassportNumber);
            Assert.Contains(detections, d => d.Type == PiiType.SecretOrPassword);
        }

        [Fact]
        public async Task TumLogEngine_SanitizesRequestPathAndUserId_AndHonorsActiveBlockAndUrlEncodedThreats()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_block_" + Guid.NewGuid().ToString("N"));
            var options = new TumLogOptions
            {
                StorageDirectory = tempDir,
                DefenseMode = ThreatDefenseMode.ActiveBlock
            };
            var engine = new TumLogEngine(options: options);

            try
            {
                var entry = new TumLogEntry
                {
                    EventName = "HTTP.REQUEST",
                    RequestPath = "/api/search?citizenId=1100701234561&q=%27%20OR%201%3D1%20--",
                    HttpMethod = "GET",
                    UserId = "1100701234561",
                    ClientIp = "198.51.100.10",
                    PayloadSanitized = "Lookup request"
                };

                var logged = await engine.LogAsync(entry);

                Assert.DoesNotContain("1100701234561", logged.RequestPath);
                Assert.DoesNotContain("1100701234561", logged.UserId);
                Assert.True(logged.PiiRedactedCount >= 2);
                Assert.NotEmpty(logged.SecurityThreats);
                Assert.All(logged.SecurityThreats, t => Assert.Equal("BlockRequested", t.MitigationAction));
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }
    }
}
