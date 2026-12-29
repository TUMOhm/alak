// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { guardrailApi, type GuardrailPack, type GuardrailVerdict } from '../../api/guardrailApi';
import { tr, type Language } from '../../i18n/translations';
import { STAGES, VALUES } from './guardrailState';
import { effectLabel, EFFECT_STAMP, FIELD, PRIMARY, stageLabel } from './guardrailUi';
import { Labelled } from './Labelled';

/** Tries the draft, saved or not, on a made-up sample. The server saves, sends and orders nothing. */
export const GuardrailTryPanel: React.FC<{ lang: Language; draft: GuardrailPack }> = ({ lang, draft }) => {
  const t = tr(lang);
  const [stage, setStage] = useState('pre-llm');
  const [sample, setSample] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ of: string; verdict?: GuardrailVerdict; error?: string } | null>(null);

  const fields = Object.fromEntries(STAGES[stage].fields.filter((f) => sample[f]).map((f) => [f, sample[f]]));
  const current = JSON.stringify([draft, stage, fields]);
  const shown = result?.of === current ? result : null; // a verdict on other rules or another sample is not an answer

  const run = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    try {
      setResult({ of: current, verdict: await guardrailApi.dryRun(draft, stage, fields) });
    } catch (err) {
      setResult({ of: current, error: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={(e) => void run(e)} className="dispatch-surface p-4 space-y-3 text-xs">
      <div>
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.guardrailTry}</h3>
        <p className="text-[var(--ink-muted)] mt-0.5">{t.guardrailTryHint}</p>
      </div>
      <Labelled label={t.guardrailStage}>
        <select value={stage} onChange={(e) => setStage(e.target.value)} className={FIELD}>
          {Object.keys(STAGES).map((s) => (
            <option key={s} value={s}>
              {stageLabel(t, s)}
            </option>
          ))}
        </select>
      </Labelled>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {STAGES[stage].fields.map((f) => (
          <div key={f} className={f === 'text' ? 'sm:col-span-2' : ''}>
            <Labelled label={f}>
              {f === 'text' ? (
                <textarea rows={3} value={sample[f] ?? ''} onChange={(e) => setSample((p) => ({ ...p, [f]: e.target.value }))} className={FIELD} />
              ) : (
                <input placeholder={VALUES[f]} value={sample[f] ?? ''} onChange={(e) => setSample((p) => ({ ...p, [f]: e.target.value }))} className={FIELD} />
              )}
            </Labelled>
          </div>
        ))}
      </div>
      <button type="submit" disabled={busy} className={PRIMARY}>
        {t.guardrailTryRun}
      </button>
      {shown?.error && (
        <p role="alert" className="text-[var(--state-critical)] break-words">
          {shown.error}
        </p>
      )}
      {shown?.verdict && (
        <p role="status" className="flex flex-wrap items-center gap-2 text-[var(--ink-primary)]">
          <span className={`stamp ${EFFECT_STAMP[shown.verdict.effect] ?? ''}`}>{effectLabel(t, shown.verdict.effect)}</span>
          <span className="break-all">{shown.verdict.ruleIds.join(', ')}</span>
        </p>
      )}
    </form>
  );
};
