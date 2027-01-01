// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import type { AiTriage } from '../../types/siem';
import { fmt, tr, type Language } from '../../i18n/translations';

/** What the triage agent read, in order, and the playbook it would pick. Nothing here starts anything. */
export const AiTriageSteps: React.FC<{ lang: Language; triage: AiTriage }> = ({ lang, triage }) => {
  const t = tr(lang);
  const tools: Record<string, string> = {
    search_logs: t.triageToolSearch,
    related_events: t.triageToolRelated,
    rule_matches: t.triageToolRules,
    lookup_ioc: t.triageToolIoc,
  };
  const outcomes: Record<string, string> = { ok: t.triageOk, refused: t.triageRefused, invalid: t.triageInvalid, failed: t.triageFailed };

  return (
    <section aria-label={t.triageSteps} className="space-y-2 text-xs">
      <h4 className="font-semibold text-[var(--ink-secondary)]">{t.triageSteps}</h4>
      {triage.steps.length === 0 ? (
        <p className="text-[var(--ink-muted)]">{t.triageNoSteps}</p>
      ) : (
        <ol className="dispatch-well divide-y divide-[var(--border-hairline)]">
          {triage.steps.map((step, i) => (
            <li key={i} className="px-3 py-2 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-tabular text-[var(--ink-muted)]">{i + 1}</span>
                <span className="font-semibold text-[var(--ink-primary)]">{tools[step.tool] ?? step.tool}</span>
                <span className={`stamp ${step.outcome === 'ok' ? 'stamp-verified' : 'stamp-warning'}`}>{outcomes[step.outcome] ?? step.outcome}</span>
                {step.eventsAdded > 0 && <span className="text-[var(--ink-muted)]">{fmt(t.triageAdded, { count: step.eventsAdded })}</span>}
              </div>
              <p className="font-tabular break-all text-[var(--ink-muted)]">{step.argument}</p>
              <p className="break-words text-[var(--ink-primary)]">{step.detail}</p>
            </li>
          ))}
        </ol>
      )}
      {triage.recommendedPlaybook && (
        <p className="text-[var(--ink-primary)]">
          {fmt(t.triagePlaybook, { name: triage.recommendedPlaybook.name, id: triage.recommendedPlaybook.id })}
        </p>
      )}
    </section>
  );
};
