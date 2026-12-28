// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { soarApi, type SoarAutoBlock, type SoarPlaybook } from '../../api/soarApi';
import { tr, type Language } from '../../i18n/translations';
import { isContainment, toRequest } from './soarState';

const FIELD =
  'w-full px-2 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] disabled:opacity-50';
const BUTTON =
  'px-2.5 py-1 rounded-[3px] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] cursor-pointer disabled:opacity-40 disabled:cursor-default';

const ACTIONS = ['block-ip', 'revoke-sessions', 'isolate-host', 'notify'];
const DEFAULT_TARGET: Record<string, string> = { 'revoke-sessions': 'user', 'isolate-host': 'host' };
const AUTO_DEFAULTS: SoarAutoBlock = { mode: 'trial', minutes: 15, minDetections: 3, windowMinutes: 10, maxPerHour: 10, neverBlock: [] };

interface PlaybookFormProps {
  lang: Language;
  initial: SoarPlaybook;
  takenIds: string[];
  /** incidents:write: the server refuses mode "on" without it. */
  canBlockAutomatically: boolean;
  onCancel: () => void;
  onSaved: (saved: SoarPlaybook) => void;
}

const Labelled: React.FC<{ label: string; hint?: string; children: React.ReactNode }> = ({ label, hint, children }) => (
  <label className="block text-[11px] text-[var(--ink-secondary)] space-y-1">
    <span className="block">{label}</span>
    {children}
    {hint && <span className="block text-[var(--ink-muted)]">{hint}</span>}
  </label>
);

/** Creates or edits a playbook. The server validates; its message is shown as it is. */
export const PlaybookForm: React.FC<PlaybookFormProps> = ({ lang, initial, takenIds, canBlockAutomatically, onCancel, onSaved }) => {
  const t = tr(lang);
  const isNew = initial.id === '';
  const [draft, setDraft] = useState(initial);
  const [ruleIds, setRuleIds] = useState(initial.trigger.ruleIds.join('\n'));
  const [standardActions, setStandardActions] = useState(initial.trigger.standardActions.join('\n'));
  const [neverBlock, setNeverBlock] = useState((initial.autoBlock?.neverBlock ?? []).join('\n'));
  const [understood, setUnderstood] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const patch = (change: Partial<SoarPlaybook>) => setDraft((prev) => ({ ...prev, ...change }));
  const auto = draft.autoBlock;
  const patchAuto = (change: Partial<SoarAutoBlock>) => patch({ autoBlock: { ...(auto ?? AUTO_DEFAULTS), ...change } });
  const turnsOn = auto?.mode === 'on' && initial.autoBlock?.mode !== 'on';
  const taken = isNew && takenIds.includes(draft.id.trim()); // PUT would silently replace the other playbook

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      if (!isNew) {
        // Saving replaces the whole playbook: do not bring back what someone else changed since this form opened.
        const live = (await soarApi.getPlaybooks()).find((p) => p.id === initial.id);
        if (JSON.stringify(live) !== JSON.stringify(initial)) throw new Error(t.responseFormStale);
      }
      onSaved(await soarApi.savePlaybook(toRequest(draft, { ruleIds, standardActions, neverBlock })));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setSaving(false);
    }
  };

  const numbers: { key: 'minutes' | 'minDetections' | 'windowMinutes' | 'maxPerHour'; label: string; max: number }[] = [
    { key: 'minutes', label: t.responseFormMinutes, max: 60 },
    { key: 'minDetections', label: t.responseFormMinDetections, max: 100 },
    { key: 'windowMinutes', label: t.responseFormWindow, max: 60 },
    { key: 'maxPerHour', label: t.responseFormMaxPerHour, max: 100 },
  ];

  return (
    <form onSubmit={(e) => void save(e)} className="dispatch-well p-4 space-y-4 text-xs">
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Labelled label={t.responseFormId} hint={taken ? t.responseFormIdTaken : t.responseFormIdHint}>
          <input
            required
            pattern="[a-z0-9][a-z0-9\-]{1,62}"
            disabled={!isNew}
            value={draft.id}
            onChange={(e) => patch({ id: e.target.value })}
            className={FIELD}
          />
        </Labelled>
        <Labelled label={t.responseFormName}>
          <input required maxLength={120} value={draft.name} onChange={(e) => patch({ name: e.target.value })} className={FIELD} />
        </Labelled>
        <Labelled label={t.responseFormRuleIds} hint={t.responseFormListHint}>
          <textarea rows={2} value={ruleIds} onChange={(e) => setRuleIds(e.target.value)} className={FIELD} />
        </Labelled>
        <Labelled label={t.responseFormStandardActions} hint={t.responseFormListHint}>
          <textarea rows={2} value={standardActions} onChange={(e) => setStandardActions(e.target.value)} className={FIELD} />
        </Labelled>
        <Labelled label={t.responseFormMinSeverity}>
          <select
            value={draft.trigger.minSeverity ?? ''}
            onChange={(e) => patch({ trigger: { ...draft.trigger, minSeverity: e.target.value } })}
            className={FIELD}
          >
            <option value="">{t.responseFormAny}</option>
            {['Low', 'Medium', 'High', 'Critical'].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </Labelled>
        <Labelled label={t.responseFormSla}>
          <input
            type="number"
            required
            min={1}
            max={1440}
            value={draft.slaMinutes || ''}
            onChange={(e) => patch({ slaMinutes: Number(e.target.value) })}
            className={FIELD}
          />
        </Labelled>
      </div>

      <fieldset className="space-y-2">
        <legend className="text-[11px] text-[var(--ink-secondary)] mb-1">{t.responseFormSteps}</legend>
        {draft.steps.map((step, i) => {
          const update = (next: typeof step) => patch({ steps: draft.steps.map((s, j) => (j === i ? next : s)) });
          return (
            <div key={i} className="flex gap-2">
              <select
                aria-label={`${t.responseFormAction} ${i + 1}`}
                value={step.action}
                onChange={(e) => update({ action: e.target.value, target: DEFAULT_TARGET[e.target.value] ?? 'client-ip' })}
                className={FIELD}
              >
                {ACTIONS.map((a) => (
                  <option key={a}>{a}</option>
                ))}
              </select>
              <select
                aria-label={`${t.responseFormTarget} ${i + 1}`}
                value={step.target}
                onChange={(e) => update({ ...step, target: e.target.value })}
                className={FIELD}
              >
                {['client-ip', 'user', 'host'].map((a) => (
                  <option key={a}>{a}</option>
                ))}
              </select>
              <button
                type="button"
                disabled={draft.steps.length === 1}
                aria-label={`${t.responseFormRemoveStep} ${i + 1}`}
                onClick={() => patch({ steps: draft.steps.filter((_, j) => j !== i) })}
                className={BUTTON}
              >
                ✕
              </button>
            </div>
          );
        })}
        <button
          type="button"
          disabled={draft.steps.length >= 10}
          onClick={() => patch({ steps: [...draft.steps, { action: 'notify', target: 'client-ip' }] })}
          className={BUTTON}
        >
          {t.responseFormAddStep}
        </button>
      </fieldset>

      {draft.steps.some(isContainment) ? (
        <Labelled label={t.responseFormWebhook} hint={t.responseFormWebhookHint}>
          <input
            type="url"
            required
            placeholder="https://"
            value={draft.webhookUrl ?? ''}
            onChange={(e) => patch({ webhookUrl: e.target.value })}
            className={FIELD}
          />
        </Labelled>
      ) : (
        <label className="flex items-center gap-2 text-[var(--ink-primary)]">
          <input type="checkbox" checked={draft.requiresApproval} onChange={(e) => patch({ requiresApproval: e.target.checked })} />
          {t.responseFormApprovalFirst}
        </label>
      )}

      <fieldset className="space-y-3">
        <Labelled label={t.responseFormAuto} hint={t.responseFormAutoHint}>
          <select
            value={auto?.mode ?? ''}
            onChange={(e) => (e.target.value ? patchAuto({ mode: e.target.value }) : patch({ autoBlock: null }))}
            className={FIELD}
          >
            <option value="">{t.responseFormAutoOff}</option>
            <option value="trial">{t.responseFormAutoTrial}</option>
            <option value="on" disabled={!canBlockAutomatically}>
              {t.responseFormAutoOn}
            </option>
          </select>
        </Labelled>
        {auto && (
          <>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {numbers.map((n) => (
                <Labelled key={n.key} label={n.label}>
                  <input
                    type="number"
                    required
                    min={1}
                    max={n.max}
                    value={auto[n.key] || ''}
                    onChange={(e) => patchAuto({ [n.key]: Number(e.target.value) })}
                    className={FIELD}
                  />
                </Labelled>
              ))}
            </div>
            <Labelled label={t.responseFormNeverBlock} hint={t.responseFormNeverBlockHint}>
              <textarea
                rows={3}
                required={auto.mode === 'on'}
                value={neverBlock}
                onChange={(e) => setNeverBlock(e.target.value)}
                className={`${FIELD} font-tabular`}
              />
            </Labelled>
          </>
        )}
        {turnsOn && (
          <label className="flex items-start gap-2 p-3 rounded-[3px] bg-[var(--state-warning-tint)] border border-[var(--state-warning-border)] text-[var(--ink-primary)]">
            <input type="checkbox" required checked={understood} onChange={(e) => setUnderstood(e.target.checked)} className="mt-0.5" />
            <span>{t.responseFormAutoWarning}</span>
          </label>
        )}
      </fieldset>

      <label className="flex items-center gap-2 text-[var(--ink-primary)]">
        <input type="checkbox" checked={draft.enabled} onChange={(e) => patch({ enabled: e.target.checked })} />
        {t.responseEnabled}
      </label>

      {error && (
        <p role="alert" className="text-[var(--state-critical)]">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <button type="button" onClick={onCancel} className={BUTTON}>
          {t.responseFormCancel}
        </button>
        <button
          type="submit"
          disabled={saving || taken}
          className="px-3 py-1 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-default"
        >
          {t.responseFormSave}
        </button>
      </div>
    </form>
  );
};
