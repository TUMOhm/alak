// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { RecentRuleAlert, TumLogEntry } from '../../types/siem';

export interface UrgentAlert {
  key: string;
  title: string;
  level: 'Critical' | 'High';
  count: number;
  clientIp?: string | null;
  /** The newest event of the group. */
  logId: string;
  timestampUtc?: string;
  host?: string | null;
  /** The newest rule alert of the group; missing when no rule matched. */
  alert?: RecentRuleAlert;
}

/**
 * Critical and High alerts grouped by rule, computer and source, worst first, then most frequent. Both lists are newest first.
 * The server's alert list goes further back than the live feed, so an attack stays here after newer events push it out.
 */
export function urgentAlerts(ruleAlerts: RecentRuleAlert[] = [], events: TumLogEntry[] = [], limit = 3): UrgentAlert[] {
  const matched = new Set(ruleAlerts.map((a) => a.logId));
  const threats = events
    .filter((e) => !matched.has(e.logId) && (e.severity === 'Critical' || (e.securityThreats?.length ?? 0) > 0))
    .map((e) => ({ logId: e.logId, ruleTitle: e.eventName, level: 'Critical', clientIp: e.clientIp, timestampUtc: e.timestampUtc }));

  const groups = new Map<string, UrgentAlert>();
  const shown = ruleAlerts.filter((a) => !a.silenced).map((alert) => ({ ...alert, alert }));
  for (const { logId, ruleTitle: title, level, clientIp, timestampUtc, host, alert } of [...shown, ...threats] as typeof shown) {
    if (level !== 'Critical' && level !== 'High') continue;
    const key = `${title}|${host ?? ''}|${clientIp ?? ''}`;
    const group = groups.get(key);
    if (group) group.count += 1;
    else groups.set(key, { key, title, level, count: 1, clientIp, logId, timestampUtc, host, alert });
  }
  return [...groups.values()]
    .sort((a, b) => Number(b.level === 'Critical') - Number(a.level === 'Critical') || b.count - a.count)
    .slice(0, limit);
}
