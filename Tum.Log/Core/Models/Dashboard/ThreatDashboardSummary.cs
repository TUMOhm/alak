// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Dashboard
{
    /// <summary>
    /// Consolidated SIEM telemetry metrics for the unified web threat dashboard.
    /// </summary>
    public class ThreatDashboardSummary
    {
        public long TotalEventsIngested { get; set; }
        public double CurrentEventsPerSecond { get; set; }
        public int CriticalAlertsCount { get; set; }
        public int HighAlertsCount { get; set; }
        public int MediumAlertsCount { get; set; }
        public int LowAlertsCount { get; set; }
        public int ActiveSigmaRulesCount { get; set; }
        public int TotalPiiRedacted { get; set; }
        public bool ChainIntegrityVerified { get; set; } = true;
        public string GlobalMerkleRoot { get; set; } = string.Empty;
        public Dictionary<string, int> TopAttackerIps { get; set; } = new Dictionary<string, int>();
        public Dictionary<string, int> TopAttackedEndpoints { get; set; } = new Dictionary<string, int>();
        public Dictionary<string, int> MitreTechniquesSummary { get; set; } = new Dictionary<string, int>();
        /// <summary>The latest events a detection rule matched, newest first, so the console can mark them.</summary>
        public List<RecentRuleAlert> RecentRuleAlerts { get; set; } = new List<RecentRuleAlert>();
        public DateTimeOffset LastUpdatedUtc { get; set; } = DateTimeOffset.UtcNow;
    }

    /// <summary>One event a detection rule matched, with the most severe of its rules.</summary>
    public class RecentRuleAlert
    {
        public string LogId { get; set; } = string.Empty;
        public string RuleTitle { get; set; } = string.Empty;
        public string Level { get; set; } = string.Empty;
        public string? ClientIp { get; set; }
        public DateTimeOffset TimestampUtc { get; set; }
        /// <summary>The computer that the event is from, when known.</summary>
        public string? Host { get; set; }
        /// <summary>The program that the event is about, when known.</summary>
        public string? Program { get; set; }
        /// <summary>The rules that the alert rests on.</summary>
        public List<RecentAlertRule> Rules { get; set; } = new List<RecentAlertRule>();
        /// <summary>Somebody marked this as not an attack; the server sends no alert for it.</summary>
        public bool Silenced { get; set; }
    }

    /// <summary>A rule behind a <see cref="RecentRuleAlert"/>.</summary>
    public class RecentAlertRule
    {
        public string Id { get; set; } = string.Empty;
        public string Title { get; set; } = string.Empty;
        public string Level { get; set; } = string.Empty;
    }
}
