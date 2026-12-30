// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useMemo } from 'react';
import { CircleCheck } from 'lucide-react';
import type { RecentRuleAlert, TumLogEntry } from '../../types/siem';
import { fmt, tr, type Language } from '../../i18n/translations';
import { urgentAlerts } from './urgentAlerts';

interface UrgentPanelProps {
  events: TumLogEntry[];
  ruleAlerts?: RecentRuleAlert[];
  lang: Language;
  onCreateIncident?: (event: TumLogEntry) => void;
  onInspectEvent: (event: TumLogEntry) => void;
}

/** What to deal with first, with the action next to it. */
export const UrgentPanel: React.FC<UrgentPanelProps> = ({ events, ruleAlerts, lang, onCreateIncident, onInspectEvent }) => {
  const t = tr(lang);
  const items = useMemo(() => urgentAlerts(events, ruleAlerts), [events, ruleAlerts]);

  if (items.length === 0) {
    return events.length === 0 ? null : (
      <p className="flex items-center gap-2 text-sm text-[var(--ink-secondary)]">
        <CircleCheck className="w-4 h-4 shrink-0 text-[var(--state-verified)]" />
        {fmt(t.urgentNone, { count: events.length })}
      </p>
    );
  }

  return (
    <section aria-labelledby="urgent-title">
      <div className="flex flex-wrap items-baseline gap-x-3 mb-2">
        <h2 id="urgent-title" className="text-lg font-semibold text-[var(--ink-primary)]">{t.urgentTitle}</h2>
        <span className="text-xs text-[var(--ink-muted)]">{fmt(t.urgentScope, { count: events.length })}</span>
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
                {item.event.clientIp || '—'} · {fmt(t.urgentTimes, { count: item.count })}
              </div>
            </div>
            <div className="flex gap-2 shrink-0">
              <button
                type="button"
                onClick={() => onInspectEvent(item.event)}
                className="px-3 py-1.5 rounded-[3px] text-xs font-medium border border-[var(--border-strong)] text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer"
              >
                {t.urgentInspect}
              </button>
              {onCreateIncident && (
                <button
                  type="button"
                  onClick={() => onCreateIncident(item.event)}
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
