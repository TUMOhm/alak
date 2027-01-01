// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, Download, Plus, ShieldCheck, Upload } from 'lucide-react';
import { GovernanceConflict, guardrailApi, RulesChanged, type GuardrailPack, type GuardrailRule } from '../../api/guardrailApi';
import { fmt, tr, type Language } from '../../i18n/translations';
import { downloadJson } from '../../utils/downloadJson';
import { AiDecisionRecord } from '../ai/AiDecisionRecord';
import { GuardrailRuleForm } from './GuardrailRuleForm';
import { GuardrailTryPanel } from './GuardrailTryPanel';
import { GuardrailWebhookForm } from './GuardrailWebhookForm';
import { Labelled } from './Labelled';
import { AUTONOMY, isPack, MAX_REASON, MAX_RULES, MIN_REASON, NEW_RULE, parsePack, samePack, STAGES } from './guardrailState';
import { autonomyLabel, BUTTON, effectLabel, EFFECT_STAMP, FIELD, PRIMARY, stageLabel, useUnloadWarning } from './guardrailUi';

const EMPTY: GuardrailPack = { rules: [], autonomy: 'suggest' };

/** The tenant's own guardrail rules: edited as a draft, tried on a sample, then saved as a whole. */
export const GuardrailsView: React.FC<{ lang: Language; canReadHistory: boolean }> = ({ lang, canReadHistory }) => {
  const t = tr(lang);
  /** What the server had when the draft began; null when it cannot read its file. */
  const [saved, setSaved] = useState<GuardrailPack | null>(null);
  const [version, setVersion] = useState('');
  const [draft, setDraft] = useState<GuardrailPack>(EMPTY);
  const [loaded, setLoaded] = useState(false);
  /** The rule in the form: its position in the draft, or -1 for a new one. */
  const [editing, setEditing] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  /** What the server says the draft loosens; it saves only with a written reason. */
  const [conflicts, setConflicts] = useState<string[]>([]);
  const [reason, setReason] = useState('');
  const file = useRef<HTMLInputElement>(null);

  const unreadable = loaded && saved === null;
  const dirty = loaded && !samePack(draft, saved ?? EMPTY);

  const act = useCallback(async (action: () => Promise<string | null>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setNotice(await action());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, []);

  const load = useCallback(
    () =>
      act(async () => {
        const { pack, version: read } = await guardrailApi.getPack();
        setSaved(pack);
        setVersion(read);
        setDraft(pack ?? EMPTY);
        setEditing(null);
        setConflicts([]);
        setLoaded(true);
        return null;
      }),
    [act],
  );

  useEffect(() => {
    const first = setTimeout(() => void load(), 0);
    return () => clearTimeout(first);
  }, [load]);

  useUnloadWarning(dirty);

  const save = () =>
    act(async () => {
      const why = conflicts.length > 0 ? reason.trim() : undefined;
      // Saving replaces all rules: the server refuses when someone else changed them since this page loaded them.
      const { pack, version: now } = await guardrailApi.savePack({ ...draft, justification: why }, version).catch((err: unknown) => {
        if (err instanceof RulesChanged) throw new Error(t.guardrailStale);
        if (err instanceof GovernanceConflict) setConflicts(err.conflicts);
        throw err instanceof GovernanceConflict ? new Error(t.guardrailConflict) : err;
      });
      setConflicts([]);
      setReason('');
      setSaved(pack);
      setVersion(now);
      setDraft(pack);
      return fmt(t.guardrailSaved, { count: pack.rules.length });
    });

  const importFile = (chosen: File) =>
    act(async () => {
      const pack = parsePack(await chosen.text(), draft.autonomy);
      if (!pack) throw new Error(t.guardrailImportNotRules);
      await guardrailApi.dryRun(pack, Object.keys(STAGES)[0], {}); // the server checks every rule and names what is wrong
      if (!isPack(pack)) throw new Error(t.guardrailImportNotRules);
      setDraft(pack);
      setConflicts([]);
      setEditing(null);
      return fmt(t.guardrailImported, { count: pack.rules.length });
    });

  const change = (rules: GuardrailRule[]) => {
    setDraft({ ...draft, rules });
    setConflicts([]); // the server looks again at what is saved next
    setEditing(null);
    setNotice(null);
  };

  const form = (index: number) => (
    <GuardrailRuleForm
      key={index}
      lang={lang}
      initial={draft.rules[index] ?? NEW_RULE}
      takenIds={draft.rules.filter((_, i) => i !== index).map((r) => r.id)}
      onCancel={() => setEditing(null)}
      onDone={(rule) => change(index < 0 ? [...draft.rules, rule] : draft.rules.map((r, i) => (i === index ? rule : r)))}
    />
  );

  return (
    <div className="space-y-5">
      <section className="dispatch-surface p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 shrink-0 text-[var(--accent-dispatch)]" />
          <div>
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.navGuardrails}</h2>
            <p className="text-xs text-[var(--ink-muted)] mt-0.5">{t.guardrailIntro}</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            ref={file}
            type="file"
            accept="application/json,.json"
            aria-label={t.guardrailImport}
            className="hidden"
            onChange={(e) => {
              const chosen = e.target.files?.[0];
              e.target.value = ''; // so that the same file can be chosen again
              if (chosen) void importFile(chosen);
            }}
          />
          <button type="button" disabled={!loaded || busy || editing !== null} onClick={() => file.current?.click()} className={BUTTON}>
            <Upload className="w-3.5 h-3.5" />
            {t.guardrailImport}
          </button>
          <button
            type="button"
            disabled={!loaded || draft.rules.length === 0}
            onClick={() => downloadJson('ai-guardrails.json', draft)}
            className={BUTTON}
          >
            <Download className="w-3.5 h-3.5" />
            {t.guardrailExport}
          </button>
        </div>
      </section>

      {[error, unreadable ? t.guardrailUnreadable : null].filter(Boolean).map((message) => (
        <div
          key={message}
          role="alert"
          className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs flex items-center gap-2"
        >
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span className="break-words min-w-0">{message}</span>
        </div>
      ))}
      {notice && (
        <div
          role="status"
          className="px-4 py-2.5 rounded-[3px] bg-[var(--state-verified-tint)] border border-[var(--state-verified-border)] text-[var(--state-verified)] text-xs flex items-center gap-2"
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {!loaded && (
        <div className="flex items-center gap-3 text-xs text-[var(--ink-muted)]">
          {busy ? t.responseLoading : null}
          {error && (
            <button type="button" onClick={() => void load()} className={BUTTON}>
              {t.responseRefresh}
            </button>
          )}
        </div>
      )}

      {loaded && (
        <>
          {(dirty || unreadable) && (
            <div className="px-4 py-2.5 rounded-[3px] bg-[var(--state-warning-tint)] border border-[var(--state-warning-border)] text-xs text-[var(--ink-primary)] flex flex-wrap items-center justify-between gap-2">
              <span>
                {saved
                  ? fmt(t.guardrailUnsaved, { draft: draft.rules.length, saved: saved.rules.length })
                  : fmt(t.guardrailUnreadableSave, { draft: draft.rules.length })}
              </span>
              <span className="flex gap-2">
                <button type="button" disabled={busy} onClick={() => void load()} className={BUTTON}>
                  {t.guardrailDiscard}
                </button>
                <button
                  type="button"
                  disabled={busy || editing !== null || (conflicts.length > 0 && reason.trim().length < MIN_REASON)}
                  onClick={() => void save()}
                  className={PRIMARY}
                >
                  {conflicts.length > 0 ? t.guardrailSaveAnyway : t.guardrailSave}
                </button>
              </span>
            </div>
          )}

          {conflicts.length > 0 && (
            <section
              aria-label={t.guardrailConflictTitle}
              className="px-4 py-3 rounded-[3px] bg-[var(--state-warning-tint)] border border-[var(--state-warning-border)] text-xs text-[var(--ink-primary)] space-y-2"
            >
              <h3 className="font-semibold">{t.guardrailConflictTitle}</h3>
              <ul className="list-disc pl-4 break-words">
                {conflicts.map((conflict) => (
                  <li key={conflict}>{conflict}</li>
                ))}
              </ul>
              <Labelled label={t.guardrailReason} hint={t.guardrailReasonHint}>
                <textarea value={reason} rows={2} maxLength={MAX_REASON} onChange={(e) => setReason(e.target.value)} className={FIELD} />
              </Labelled>
            </section>
          )}

          <section className="dispatch-surface p-4">
            <Labelled label={t.guardrailAutonomy} hint={t.guardrailAutonomyHint}>
              <select
                value={draft.autonomy}
                disabled={busy}
                onChange={(e) => {
                  setDraft({ ...draft, autonomy: e.target.value });
                  setConflicts([]);
                  setNotice(null);
                }}
                className={FIELD}
              >
                {[...new Set([...AUTONOMY, draft.autonomy])].map((level) => (
                  <option key={level} value={level}>
                    {autonomyLabel(t, level)}
                  </option>
                ))}
              </select>
            </Labelled>
          </section>

          <section className="dispatch-surface p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                {t.guardrailRules} ({draft.rules.length})
              </h3>
              <button
                type="button"
                disabled={busy || editing !== null || draft.rules.length >= MAX_RULES}
                onClick={() => setEditing(-1)}
                className={BUTTON}
              >
                <Plus className="w-3.5 h-3.5" />
                {t.guardrailNew}
              </button>
            </div>
            {editing === -1 && form(-1)}
            {draft.rules.length === 0 && editing === null && <p className="text-xs text-[var(--ink-muted)]">{t.guardrailNone}</p>}
            {draft.rules.map((rule, i) =>
              editing === i ? (
                form(i)
              ) : (
                <article key={rule.id} aria-label={rule.id} className="dispatch-well p-3 flex flex-wrap items-start justify-between gap-2 text-xs">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-[var(--ink-primary)] break-all">{rule.id}</span>
                      <span className={`stamp ${EFFECT_STAMP[rule.effect] ?? ''}`}>{effectLabel(t, rule.effect)}</span>
                      <span className="text-[var(--ink-muted)]">{stageLabel(t, rule.stage)}</span>
                    </div>
                    {rule.description && <p className="text-[var(--ink-secondary)] break-words">{rule.description}</p>}
                    <ul>
                      {Object.entries(rule.match).map(([field, pattern]) => (
                        <li key={field} className="font-tabular text-[var(--ink-primary)] break-all">
                          <span className="text-[var(--ink-muted)]">{field}:</span> {pattern}
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={busy || editing !== null}
                      aria-label={`${t.responseEdit} ${rule.id}`}
                      onClick={() => setEditing(i)}
                      className={BUTTON}
                    >
                      {t.responseEdit}
                    </button>
                    <button
                      type="button"
                      disabled={busy || editing !== null}
                      aria-label={`${t.responseDelete} ${rule.id}`}
                      onClick={() => change(draft.rules.filter((_, j) => j !== i))}
                      className={BUTTON}
                    >
                      {t.responseDelete}
                    </button>
                  </div>
                </article>
              ),
            )}
          </section>

          <GuardrailWebhookForm
            lang={lang}
            webhook={draft.webhook}
            disabled={busy}
            onChange={(webhook) => {
              setDraft({ ...draft, webhook });
              setConflicts([]);
              setNotice(null);
            }}
          />

          <GuardrailTryPanel lang={lang} draft={draft} />
        </>
      )}

      {canReadHistory && (
        <div className="dispatch-surface px-4 pb-4">
          <AiDecisionRecord lang={lang} />
        </div>
      )}
    </div>
  );
};
