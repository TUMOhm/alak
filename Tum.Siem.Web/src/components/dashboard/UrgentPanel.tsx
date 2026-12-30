// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useMemo, useState } from 'react';
import { CircleCheck } from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import type { ThreatDashboardSummary, TumLogEntry } from '../../types/siem';
import { fmt, tr, type Language } from '../../i18n/translations';
import { urgentAlerts, type UrgentAlert } from './urgentAlerts';

interface UrgentPanelProps {
  events: TumLogEntry[];
  summary: ThreatDashboardSummary | null;
  lang: Language;
  onCreateIncident?: (event: TumLogEntry) => void;
  onInspectEvent?: (event: TumLogEntry) => void;
}

/** What to deal with first, with the action next to it. */
export const UrgentPanel: React.FC<UrgentPanelProps> = ({ events, summary, lang, onCreateIncident, onInspectEvent }) => {
  const t = tr(lang);
  const items = useMemo(() => urgentAlerts(summary?.recentRuleAlerts, events), [events, summary]);
  const [failedKey, setFailedKey] = useState<string | null>(null);

  if (!summary) return null;

  if (items.length === 0) {
    const earlier = summary.criticalAlertsCount + summary.highAlertsCount;
    return (
      <p className="flex items-center gap-2 text-sm text-[var(--ink-secondary)]">
        {earlier === 0 && <CircleCheck className="w-4 h-4 shrink-0 text-[var(--state-verified)]" />}
        {earlier === 0 ? t.urgentNone : fmt(t.urgentNoneRecent, { count: earlier })}
      </p>
    );
  }

  // The event may have left the live feed; its id still finds it.
  const withEvent = async (item: UrgentAlert, action: (event: TumLogEntry) => void) => {
    setFailedKey(null);
    try {
      const at = item.timestampUtc ? Date.parse(item.timestampUtc) : NaN;
      const around = (ms: number) => (Number.isNaN(at) ? undefined : new Date(at + ms).toISOString());
      const event =
        events.find((e) => e.logId === item.logId) ??
        (await siemApi.queryLogs(`logid:${item.logId}`, 1, 0, around(-60_000), around(60_000))).items[0];
      if (event) action(event);
      else setFailedKey(item.key);
    } catch {
      setFailedKey(item.key);
    }
  };

  return (
    <section aria-labelledby="urgent-title">
      <div className="flex flex-wrap items-baseline gap-x-3 mb-2">
        <h2 id="urgent-title" className="text-lg font-semibold text-[var(--ink-primary)]">{t.urgentTitle}</h2>
        <span className="text-xs text-[var(--ink-muted)]">{t.urgentScope}</span>
      </div>
      <ul className="border-y border-[var(--border-hairline)] divide-y divide-[var(--border-hairline)]">
        {items.map((item, i) => (
          <li key={item.key} className="py-3 flex flex-col sm:flex-row sm:items-center gap-x-4 gap-y-2.5">
            <span className={`stamp self-start sm:self-center sm:w-20 justify-center shrink-0 ${item.level === 'Critical' ? 'stamp-critical' : 'stamp-warning'}`}>
              {item.level}
            </span>
            <div className="min-w-0 flex-1">
              <div className="text-sm font-medium text-[var(--ink-primary)] break-words">{item.title}</div>
              <div className="text-xs font-tabular text-[var(--ink-secondary)] mt-0.5">
                {item.clientIp || '—'} · {fmt(t.urgentTimes, { count: item.count })}
              </div>
              {failedKey === item.key && (
                <div role="alert" className="text-xs text-[var(--state-critical)] mt-1">{t.urgentNotFound}</div>
              )}
            </div>
            <div className="flex gap-2 shrink-0">
              {onInspectEvent && (
                <button
                  type="button"
                  onClick={() => void withEvent(item, onInspectEvent)}
                  className="px-3 py-1.5 rounded-[3px] text-xs font-medium border border-[var(--border-strong)] text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer"
                >
                  {t.urgentInspect}
                </button>
              )}
              {onCreateIncident && (
                <button
                  type="button"
                  onClick={() => void withEvent(item, onCreateIncident)}
                  className={`px-3 py-1.5 rounded-[3px] text-xs font-semibold transition-colors cursor-pointer ${
                    i === 0
                      ? 'bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)]'
                      : 'border border-[var(--border-strong)] text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)]'
                  }`}
                >
                  {t.urgentOpenCase}
                </button>
              )}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
};
