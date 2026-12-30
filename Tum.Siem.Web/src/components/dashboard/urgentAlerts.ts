// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { RecentRuleAlert, TumLogEntry } from '../../types/siem';

export interface UrgentAlert {
  key: string;
  title: string;
  level: 'Critical' | 'High';
  count: number;
  /** The newest event of the group. */
  event: TumLogEntry;
}

/** Critical and High events grouped by rule and source, worst first, then most frequent. `events` is newest first. */
export function urgentAlerts(events: TumLogEntry[], ruleAlerts: RecentRuleAlert[] = [], limit = 3): UrgentAlert[] {
  const rules = new Map(ruleAlerts.map((a) => [a.logId, a]));
  const groups = new Map<string, UrgentAlert>();
  for (const event of events) {
    const rule = rules.get(event.logId);
    const own = event.severity === 'Critical' || (event.securityThreats?.length ?? 0) > 0;
    const level = own || rule?.level === 'Critical' ? 'Critical' : rule?.level === 'High' ? 'High' : null;
    if (!level) continue;
    const title = rule?.ruleTitle ?? event.eventName;
    const key = `${title}|${event.clientIp ?? ''}`;
    const group = groups.get(key);
    if (group) {
      group.count += 1;
      if (level === 'Critical') group.level = level;
    } else {
      groups.set(key, { key, title, level, count: 1, event });
    }
  }
  return [...groups.values()]
    .sort((a, b) => Number(b.level === 'Critical') - Number(a.level === 'Critical') || b.count - a.count)
    .slice(0, limit);
}
