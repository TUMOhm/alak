// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { Download, FileCheck2 } from 'lucide-react';
import { guardrailApi, type AiDecisionTrail } from '../../api/guardrailApi';
import { tr, type Language } from '../../i18n/translations';
import { formatTimestamp } from '../../utils/dateFormat';
import { downloadJson } from '../../utils/downloadJson';
import { BUTTON } from '../guardrails/guardrailUi';

/** For an auditor: what the ledger holds about this analysis or, without one, about the guardrail rules. Read on request, because each read verifies the whole ledger. */
export const AiDecisionRecord: React.FC<{ lang: Language; analysisId?: string }> = ({ lang, analysisId }) => {
  const t = tr(lang);
  const title = analysisId ? t.decisionRecord : t.guardrailHistory;
  const [trail, setTrail] = useState<AiDecisionTrail | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setBusy(true);
    setError(null);
    try {
      setTrail(await guardrailApi.getDecisions(analysisId ?? 'guardrails'));
    } catch (err) {
      setTrail(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label={title} className="space-y-2 pt-4 border-t border-[var(--border-hairline)] text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="font-semibold text-[var(--ink-secondary)]">{title}</h3>
          <p className="text-[var(--ink-muted)] font-tabular break-all">{analysisId ?? t.guardrailHistoryHint}</p>
        </div>
        <div className="flex gap-2">
          <button type="button" disabled={busy} onClick={() => void load()} className={BUTTON}>
            <FileCheck2 className="w-3.5 h-3.5" />
            {busy ? t.decisionReading : trail ? t.responseRefresh : t.decisionRead}
          </button>
          {trail && (
            <button type="button" onClick={() => downloadJson(analysisId ? `ai-decision-${analysisId}.json` : 'guardrail-history.json', trail)} className={BUTTON}>
              <Download className="w-3.5 h-3.5" />
              {t.decisionDownload}
            </button>
          )}
        </div>
      </div>
      {error && (
        <p role="alert" className="text-[var(--state-critical)] break-words">
          {error}
        </p>
      )}
      {trail && (
        <>
          <p role="status">
            <span className={`stamp ${trail.chainIntact ? 'stamp-verified' : 'stamp-critical'}`}>
              {trail.chainIntact ? t.decisionIntact : t.decisionBroken}
            </span>
          </p>
          {trail.entries.length === 0 && <p className="text-[var(--ink-muted)]">{t.guardrailHistoryNone}</p>}
          <ol className="dispatch-well divide-y divide-[var(--border-hairline)]">
            {trail.entries.map((e) => (
              <li key={e.logId} className="px-3 py-2.5 space-y-1">
                <p className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[var(--ink-primary)]">{e.eventName}</span>
                  <span className="text-[var(--ink-muted)]">
                    {formatTimestamp(e.timestampUtc, { locale: lang })}
                    {e.actor && ` · ${e.actor}`}
                  </span>
                </p>
                <p className="text-[var(--ink-secondary)] break-all">{e.detail}</p>
                <p className="text-[var(--ink-muted)] font-tabular break-all">{e.tamperProofHash}</p>
              </li>
            ))}
          </ol>
        </>
      )}
    </section>
  );
};
