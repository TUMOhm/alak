// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import type { GuardrailRule } from '../../api/guardrailApi';
import { tr, type Language } from '../../i18n/translations';
import { STAGES, VALUES, withStage } from './guardrailState';
import { BUTTON, effectLabel, FIELD, PRIMARY, stageLabel, useUnloadWarning } from './guardrailUi';
import { Labelled } from './Labelled';

interface GuardrailRuleFormProps {
  lang: Language;
  initial: GuardrailRule;
  takenIds: string[];
  onCancel: () => void;
  onDone: (rule: GuardrailRule) => void;
}

/** Edits one rule of the draft. Nothing reaches the server until the whole draft is saved. */
export const GuardrailRuleForm: React.FC<GuardrailRuleFormProps> = ({ lang, initial, takenIds, onCancel, onDone }) => {
  const t = tr(lang);
  const [rule, setRule] = useState(initial);
  useUnloadWarning(rule !== initial);
  const { fields, effects } = STAGES[rule.stage];
  const conditions = Object.entries(rule.match);
  const free = fields.filter((f) => !(f in rule.match));
  const taken = takenIds.includes(rule.id.trim());

  const patch = (change: Partial<GuardrailRule>) => setRule((prev) => ({ ...prev, ...change }));
  const setCondition = (index: number, field: string, pattern: string) =>
    patch({ match: Object.fromEntries(conditions.map((c, i) => (i === index ? [field, pattern] : c))) });

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onDone({ ...rule, id: rule.id.trim(), description: rule.description?.trim() || null });
      }}
      className="dispatch-well p-4 space-y-4 text-xs"
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Labelled label={t.guardrailId} hint={taken ? t.guardrailIdTaken : t.guardrailIdHint}>
          <input
            required
            pattern="[a-z0-9][a-z0-9\-]{1,62}"
            value={rule.id}
            onChange={(e) => patch({ id: e.target.value })}
            className={FIELD}
          />
        </Labelled>
        <Labelled label={t.guardrailDescription}>
          <input maxLength={300} value={rule.description ?? ''} onChange={(e) => patch({ description: e.target.value })} className={FIELD} />
        </Labelled>
        <Labelled label={t.guardrailStage}>
          <select value={rule.stage} onChange={(e) => setRule((prev) => withStage(prev, e.target.value))} className={FIELD}>
            {Object.keys(STAGES).map((s) => (
              <option key={s} value={s}>
                {stageLabel(t, s)}
              </option>
            ))}
          </select>
        </Labelled>
        <Labelled label={t.guardrailEffect}>
          <select value={rule.effect} onChange={(e) => patch({ effect: e.target.value })} className={FIELD}>
            {effects.map((e) => (
              <option key={e} value={e}>
                {effectLabel(t, e)}
              </option>
            ))}
          </select>
        </Labelled>
      </div>

      <fieldset className="space-y-2">
        <legend className="text-[11px] text-[var(--ink-secondary)] mb-1">{t.guardrailConditions}</legend>
        {conditions.map(([field, pattern], i) => (
          <div key={i} className="flex gap-2">
            <select
              aria-label={`${t.guardrailField} ${i + 1}`}
              value={field}
              onChange={(e) => setCondition(i, e.target.value, pattern)}
              className={`${FIELD} max-w-36`}
            >
              {fields
                .filter((f) => f === field || free.includes(f))
                .map((f) => (
                  <option key={f}>{f}</option>
                ))}
            </select>
            <input
              required
              maxLength={500}
              spellCheck={false}
              aria-label={`${t.guardrailPattern} ${i + 1}`}
              placeholder={VALUES[field] ?? t.guardrailPattern}
              value={pattern}
              onChange={(e) => setCondition(i, field, e.target.value)}
              className={`${FIELD} font-tabular`}
            />
            <button
              type="button"
              disabled={conditions.length === 1}
              aria-label={`${t.guardrailRemoveCondition} ${i + 1}`}
              onClick={() => patch({ match: Object.fromEntries(conditions.filter((_, j) => j !== i)) })}
              className={BUTTON}
            >
              ✕
            </button>
          </div>
        ))}
        <p className="text-[11px] text-[var(--ink-muted)]">{t.guardrailPatternHint}</p>
        <button
          type="button"
          disabled={free.length === 0}
          onClick={() => patch({ match: { ...rule.match, [free[0]]: '' } })}
          className={BUTTON}
        >
          {t.guardrailAddCondition}
        </button>
      </fieldset>

      <div className="flex justify-end gap-2">
        <button type="button" onClick={onCancel} className={BUTTON}>
          {t.responseFormCancel}
        </button>
        <button type="submit" disabled={taken} className={PRIMARY}>
          {t.guardrailDone}
        </button>
      </div>
    </form>
  );
};
