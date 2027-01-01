// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Tum.Log.Core.Models.Decoders;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Windows telemetry of an endpoint product (CrowdStrike, Carbon Black and others) holds the facts of a Sysmon event, written
    /// in another way. This writes them the way Windows and Sysmon do, so the Windows rules see one form: the Sysmon event number,
    /// "C:\" for a "\Device\HarddiskVolume3\" path, a folder for a program given by name alone, and the name of the integrity level.
    /// </summary>
    internal static class EndpointSensorFields
    {
        private static readonly Regex DevicePath = new(
            @"^\\Device\\HarddiskVolume\d+\\(?=(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|PerfLogs|Temp)\\)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

        private static readonly string[] PathFields = [TumLogAttributes.Image, TumLogAttributes.ParentImage, "TargetFilename", "ImageLoaded"];

        // Programs of Windows that start others. A rule can ask for their folder; the start of a copy elsewhere has its own event with the full path.
        private static readonly Dictionary<string, string> WindowsFolders = new(StringComparer.OrdinalIgnoreCase)
        {
            ["explorer.exe"] = @"C:\Windows\",
            ["powershell.exe"] = @"C:\Windows\System32\WindowsPowerShell\v1.0\",
            ["wmiprvse.exe"] = @"C:\Windows\System32\wbem\",
            ["TiWorker.exe"] = @"C:\Windows\WinSxS\",
        };

        private static readonly HashSet<string> System32 = new(StringComparer.OrdinalIgnoreCase)
        {
            "cmd.exe", "conhost.exe", "cscript.exe", "csrss.exe", "dllhost.exe", "fodhelper.exe", "lsass.exe", "mmc.exe", "MRT.exe", "msdtc.exe",
            "mshta.exe", "msiexec.exe", "ngen.exe", "regsvr32.exe", "rundll32.exe", "RuntimeBroker.exe", "SearchIndexer.exe", "services.exe",
            "sihost.exe", "smss.exe", "spoolsv.exe", "svchost.exe", "taskeng.exe", "taskhostw.exe", "userinit.exe", "wininit.exe",
            "winlogon.exe", "wscript.exe", "wsmprovhost.exe",
        };

        internal static void Complete(DecoderPackLogSource source, Dictionary<string, string> fields)
        {
            if (!string.Equals(source.Product, "windows", StringComparison.OrdinalIgnoreCase) || fields.ContainsKey("EventID"))
            {
                return;   // a Windows event already has its own number and names
            }

            string? eventId = source.Category switch
            {
                "process_creation" => "1",
                "network_connection" => "3",
                "file_event" => "11",
                "dns_query" => "22",
                _ => null
            };
            if (eventId is null)
            {
                return;
            }

            fields["EventID"] = eventId;
            foreach (string name in PathFields)
            {
                if (fields.TryGetValue(name, out string? path))
                {
                    fields[name] = DevicePath.Replace(path, @"C:\");
                }
            }

            foreach (string name in (string[])[TumLogAttributes.ParentImage, TumLogAttributes.Image])
            {
                if (fields.TryGetValue(name, out string? program) && !program.Contains('\\') && program.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    fields[name] = (WindowsFolders.TryGetValue(program, out string? folder) ? folder : System32.Contains(program) ? @"C:\Windows\System32\" : @"\") + program;
                }
            }

            if (fields.TryGetValue("IntegrityLevel", out string? level))
            {
                fields["IntegrityLevel"] = level switch { "4096" => "Low", "8192" => "Medium", "8448" => "Medium", "12288" => "High", "16384" => "System", _ => level };
            }
        }
    }
}
