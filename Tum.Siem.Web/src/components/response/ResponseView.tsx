// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, Plus, RefreshCw, ShieldAlert } from 'lucide-react';
import { siemApi } from '../../api/siemApi';
import { silenceApi, type Silence } from '../../api/silenceApi';
import { soarApi, type SoarBlock, type SoarPlaybook, type SoarRun } from '../../api/soarApi';
import { fmt, tr, type Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';
import type { ContainmentProposal } from '../../types/siem';
import { formatTimestamp } from '../../utils/dateFormat';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';
import { ContainmentProposalCards } from '../ai/ContainmentProposalCards';
import { PlaybookForm } from './PlaybookForm';
import { NEW_PLAYBOOK, trialResult } from './soarState';

const MIN_JUSTIFICATION = 10;
const POLL_MS = 30_000;
const HISTORY = 50;

const BUTTON =
  'px-2.5 py-1 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-default';

const STATUS_STAMP: Record<string, string> = {
  'awaiting-approval': 'stamp-warning',
  running: 'stamp-info',
  completed: 'stamp-verified',
  failed: 'stamp-critical',
};

interface ResponseViewProps {
  lang: Language;
  user: UserProfile | null;
}

/** Asks for a second click before something that cannot be undone here. */
const ConfirmButton: React.FC<{ label: string; confirmLabel: string; disabled?: boolean; onConfirm: () => void }> = ({
  label,
  confirmLabel,
  disabled,
  onConfirm,
}) => {
  const [armed, setArmed] = useState(false);
  return (
    <button
      type="button"
      disabled={disabled}
      onBlur={() => setArmed(false)}
      onClick={() => {
        setArmed(!armed);
        if (armed) onConfirm();
      }}
      className={`${BUTTON} ${armed ? 'text-[var(--state-critical)] border-[var(--state-critical-border)]' : ''}`}
    >
      {armed ? confirmLabel : label}
    </button>
  );
};

/** SOAR runs waiting for a decision, IP blocks in force, and the playbooks behind them. */
export const ResponseView: React.FC<ResponseViewProps> = ({ lang, user }) => {
  const t = tr(lang);
  const canDecide = hasPermission(user, PERMISSIONS.INCIDENTS_WRITE);
  const canReadPlaybooks = hasPermission(user, PERMISSIONS.ALERTS_READ);
  const canReadProposals = hasPermission(user, PERMISSIONS.INCIDENTS_READ);
  const canManage = canReadPlaybooks && hasPermission(user, PERMISSIONS.ALERTS_MANAGE);

  const [runs, setRuns] = useState<SoarRun[]>([]);
  const [blocks, setBlocks] = useState<SoarBlock[]>([]);
  const [playbooks, setPlaybooks] = useState<SoarPlaybook[]>([]);
  const [silences, setSilences] = useState<Silence[]>([]);
  const [proposals, setProposals] = useState<ContainmentProposal[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [justification, setJustification] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());
  const [editing, setEditing] = useState<SoarPlaybook | null>(null);
  const latest = useRef(0);

  // ponytail: every run on each poll (the server keeps at most 2,000); page the endpoint if that gets slow.
  const load = useCallback(async () => {
    const request = ++latest.current;
    try {
      const [r, b, p, s, a] = await Promise.all([
        soarApi.getRuns(),
        soarApi.getBlocks(),
        canReadPlaybooks ? soarApi.getPlaybooks() : Promise.resolve([]),
        canReadPlaybooks ? silenceApi.list() : Promise.resolve([]),
        canReadProposals ? siemApi.getPendingContainmentProposals() : Promise.resolve([]),
      ]);
      if (request !== latest.current) return; // a newer load, e.g. after a decision, has the truth
      setRuns(r);
      setBlocks(b);
      setPlaybooks(p);
      setSilences(s);
      setProposals(a);
      setLoaded(true);
      setLoadError(null);
    } catch (err) {
      if (request === latest.current) setLoadError(err instanceof Error ? err.message : String(err));
    }
  }, [canReadPlaybooks, canReadProposals]);

  useEffect(() => {
    const first = setTimeout(() => void load(), 0);
    const poll = setInterval(() => {
      if (!document.hidden) void load();
    }, POLL_MS);
    return () => {
      clearTimeout(first);
      clearInterval(poll);
    };
  }, [load]);

  const act = async (key: string, action: () => Promise<string>) => {
    setBusy((prev) => new Set(prev).add(key));
    setActionError(null);
    setNotice(null);
    try {
      setNotice(await action());
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      await load(); // also after a refusal: someone else may have decided first
      setBusy((prev) => {
        const next = new Set(prev);
        next.delete(key);
        return next;
      });
    }
  };

  const decide = (run: SoarRun, decision: 'approve' | 'reject') =>
    act(run.id, async () => {
      const done = await soarApi.decide(run.id, decision, (justification[run.id] ?? '').trim());
      if (done.status === 'failed') {
        throw new Error(fmt(t.responseActionFailed, { detail: done.results.filter((s) => !s.succeeded).map((s) => s.detail).join('; ') }));
      }
      return decision === 'approve' ? t.responseApproved : t.responseRejected;
    });

  const release = (block: SoarBlock) =>
    act(`release:${block.runId}`, async () => {
      await soarApi.releaseBlock(block.runId);
      return fmt(t.responseUnblocked, { ip: block.ip });
    });

  const proposalDecided = (p: ContainmentProposal) => {
    const fine = p.status === 'executed' || p.status === 'rejected';
    setNotice(fine ? (p.status === 'rejected' ? t.responseRejected : `${p.target}: ${p.outcome}`) : null);
    setActionError(fine ? null : `${p.target}: ${p.outcome}`);
    void load();
  };

  const waiting = runs.filter((r) => r.status === 'awaiting-approval');
  const history = runs.filter((r) => r.status !== 'awaiting-approval').slice(0, HISTORY);
  const realBlocks = blocks.filter((b) => !b.trial);
  const when = (iso?: string | null) => formatTimestamp(iso, { locale: lang });
  const empty = (text: string) => <p className="text-xs text-[var(--ink-muted)]">{loaded ? text : t.responseLoading}</p>;

  return (
    <div className="space-y-5">
      <section className="dispatch-surface p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <ShieldAlert className="w-5 h-5 text-[var(--ink-secondary)]" />
          <div>
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.navResponse}</h2>
            <p className="text-xs text-[var(--ink-muted)] mt-0.5">{t.responseIntro}</p>
          </div>
        </div>
        <button type="button" onClick={() => void load()} className={BUTTON}>
          <RefreshCw className="w-3.5 h-3.5" />
          {t.responseRefresh}
        </button>
      </section>

      {[loadError && fmt(t.responseLoadFailed, { detail: loadError }), actionError].filter(Boolean).map((message) => (
        <div
          key={message}
          role="alert"
          className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs flex items-center gap-2"
        >
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{message}</span>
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

      <section className="dispatch-surface p-4 space-y-3">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
          {t.responseWaiting} ({waiting.length})
        </h3>
        {waiting.length === 0 && empty(t.responseNothingWaiting)}
        {waiting.map((run) => {
          const text = justification[run.id] ?? '';
          const blocked = busy.has(run.id) || text.trim().length < MIN_JUSTIFICATION;
          return (
            <article key={run.id} aria-label={run.alertTitle} className="dispatch-well p-3 space-y-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="stamp stamp-warning">{run.alertSeverity}</span>
                <span className="font-semibold text-[var(--ink-primary)] break-all">{run.alertTitle}</span>
                {run.escalated && <span className="stamp stamp-critical">{t.responseOverdue}</span>}
              </div>
              <ul className="text-[var(--ink-primary)] list-disc pl-5">
                {run.definition.steps.map((step, i) => (
                  <li key={i}>
                    <span className="font-semibold">{step.action}</span>{' '}
                    <span className="font-tabular break-all">
                      {(step.target === 'client-ip' ? run.clientIp : step.target === 'user' ? run.userId : run.host) || t.responseNoTarget}
                    </span>
                  </li>
                ))}
              </ul>
              <p className="text-[var(--ink-muted)]">
                {fmt(t.responseRunMeta, { playbook: run.playbookName, created: when(run.createdAtUtc), due: when(run.slaDueUtc) })}
              </p>
              {run.autoDecision === 'would-block' && <p className="text-[var(--state-info)]">{t.responseWouldBlock}</p>}
              {run.autoDecision === 'held' && (
                <p className="text-[var(--state-warning)]">{fmt(t.responseHeld, { reason: run.autoReason ?? '' })}</p>
              )}
              {canDecide && (
                <div className="space-y-1.5">
                  {run.definition.steps.some((s) => s.action === 'block-ip') && (
                    <p className="text-[var(--state-warning)]">{t.responseApproveNoEnd}</p>
                  )}
                  <textarea
                    aria-label={fmt(t.responseReasonFor, { alert: run.alertTitle })}
                    placeholder={t.responseReasonHint}
                    value={text}
                    onChange={(e) => setJustification((prev) => ({ ...prev, [run.id]: e.target.value }))}
                    rows={2}
                    className="w-full px-2 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-[var(--ink-primary)]"
                  />
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={blocked}
                      onClick={() => void decide(run, 'approve')}
                      className="px-2.5 py-1 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-default"
                    >
                      {t.responseApprove}
                    </button>
                    <button type="button" disabled={blocked} onClick={() => void decide(run, 'reject')} className={BUTTON}>
                      {t.responseReject}
                    </button>
                  </div>
                </div>
              )}
            </article>
          );
        })}
      </section>

      {proposals.length > 0 && (
        <section className="dispatch-surface p-4">
          <ContainmentProposalCards proposals={proposals} canDecide={canDecide} lang={lang} onDecided={proposalDecided} />
        </section>
      )}

      <section className="dispatch-surface p-4 space-y-3">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.responseBlocks}</h3>
        {realBlocks.length === 0 && empty(t.responseNoBlocks)}
        {realBlocks.map((block) => (
          <div key={`${block.runId} ${block.ip}`} className="dispatch-well p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-tabular font-semibold text-[var(--ink-primary)] break-all">{block.ip}</span>
                <span className="stamp">{block.automatic ? t.responseAutomatic : t.responseByAnalyst}</span>
                {!block.releasedAtUtc && block.unconfirmed && <span className="stamp stamp-warning">{t.responseUnconfirmed}</span>}
                {!block.releasedAtUtc && block.releaseFailures > 0 && (
                  <span className="stamp stamp-critical">{fmt(t.responseStillBlocked, { count: block.releaseFailures })}</span>
                )}
              </div>
              <p className="text-[var(--ink-muted)]">
                {block.playbookId} · {when(block.blockedAtUtc)} →{' '}
                {block.releasedAtUtc
                  ? fmt(t.responseReleased, { time: when(block.releasedAtUtc), by: block.releasedBy ?? '' })
                  : block.expiresAtUtc
                    ? when(block.expiresAtUtc)
                    : t.responseNoEnd}
              </p>
            </div>
            {canDecide &&
              !block.releasedAtUtc &&
              (block.expiresAtUtc ? (
                <button type="button" disabled={busy.has(`release:${block.runId}`)} onClick={() => void release(block)} className={BUTTON}>
                  {t.responseUnblock}
                </button>
              ) : (
                <ConfirmButton
                  label={t.responseUnblock}
                  confirmLabel={t.responseConfirm}
                  disabled={busy.has(`release:${block.runId}`)}
                  onConfirm={() => void release(block)}
                />
              ))}
          </div>
        ))}
      </section>

      {canReadPlaybooks && (
        <section className="dispatch-surface p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.responsePlaybooks}</h3>
            {canManage && !editing && (
              <button type="button" onClick={() => setEditing(NEW_PLAYBOOK)} className={BUTTON}>
                <Plus className="w-3.5 h-3.5" />
                {t.responseNewPlaybook}
              </button>
            )}
          </div>
          {editing && (
            <PlaybookForm
              key={editing.id}
              lang={lang}
              initial={editing}
              takenIds={playbooks.map((p) => p.id)}
              canBlockAutomatically={canDecide}
              onCancel={() => setEditing(null)}
              onSaved={(saved) => {
                setEditing(null);
                setActionError(null);
                setNotice(fmt(t.responseSaved, { name: saved.name }));
                void load();
              }}
            />
          )}
          {playbooks.length === 0 && !editing && empty(t.responseNoPlaybooks)}
          {playbooks.map((p) => {
            const trial = trialResult(runs, p.id);
            return (
              <div key={p.id} className="dispatch-well p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-[var(--ink-primary)]">{p.name}</span>
                    <span className={`stamp ${p.enabled ? 'stamp-verified' : ''}`}>{p.enabled ? t.responseEnabled : t.responseDisabled}</span>
                    {p.autoBlock && (
                      <span className={`stamp ${p.autoBlock.mode === 'on' ? 'stamp-critical' : 'stamp-info'}`}>
                        {p.autoBlock.mode === 'on' ? fmt(t.responseAutoOn, { minutes: p.autoBlock.minutes }) : t.responseAutoTrial}
                      </span>
                    )}
                  </div>
                  <p className="text-[var(--ink-muted)]">
                    {p.id} · {p.steps.map((s) => s.action).join(' → ')}
                  </p>
                  {trial.total > 0 && <p className="text-[var(--ink-secondary)]">{fmt(t.responseTrialResult, trial)}</p>}
                </div>
                {canManage && (
                  <div className="flex gap-2">
                    <button type="button" disabled={editing !== null} onClick={() => setEditing(p)} className={BUTTON}>
                      {t.responseEdit}
                    </button>
                    <ConfirmButton
                      label={t.responseDelete}
                      confirmLabel={t.responseConfirm}
                      disabled={editing !== null || busy.has(`delete:${p.id}`)}
                      onConfirm={() =>
                        void act(`delete:${p.id}`, async () => {
                          await soarApi.deletePlaybook(p.id);
                          return fmt(t.responseDeleted, { name: p.name });
                        })
                      }
                    />
                  </div>
                )}
              </div>
            );
          })}
        </section>
      )}

      {canReadPlaybooks && (
        <section className="dispatch-surface p-4 space-y-3">
          <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{t.silenceList}</h3>
          {silences.length === 0 && empty(t.silenceListEmpty)}
          {silences.map((s) => (
            <div key={s.id} className="dispatch-well p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="space-y-1 min-w-0">
                <p className="font-semibold text-[var(--ink-primary)] break-words">{s.name}</p>
                <p className="text-[var(--ink-secondary)] break-all">
                  {[s.ruleIds?.join(', '), s.ruleId, s.titlePattern, s.targetHost, s.program, s.sourceIpCidr, s.serviceName].filter(Boolean).join(' · ')}
                </p>
                <p className="text-[var(--ink-muted)] break-words">
                  {fmt(t.silenceMeta, { by: s.createdBy, until: when(s.expiresAtUtc) })} · {s.reason}
                </p>
              </div>
              {canManage && (
                <button
                  type="button"
                  disabled={busy.has(`silence:${s.id}`)}
                  onClick={() =>
                    void act(`silence:${s.id}`, async () => {
                      await silenceApi.undo(s.id);
                      return fmt(t.silenceUndone, { name: s.name });
                    })
                  }
                  className={BUTTON}
                >
                  {t.silenceUndo}
                </button>
              )}
            </div>
          ))}
        </section>
      )}

      <section className="dispatch-surface p-4 space-y-3">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{fmt(t.responseHistory, { count: HISTORY })}</h3>
        {history.length === 0 && empty(t.responseNoHistory)}
        <ul className="divide-y divide-[var(--border-hairline)]">
          {history.map((run) => (
            <li key={run.id} className="py-2 text-xs space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`stamp ${STATUS_STAMP[run.status] ?? ''}`}>{run.status}</span>
                <span className="text-[var(--ink-primary)] break-all">{run.alertTitle}</span>
                <span className="text-[var(--ink-muted)]">{when(run.createdAtUtc)}</span>
              </div>
              {run.decidedBy && (
                <p className="text-[var(--ink-muted)] break-words">
                  {run.decidedBy}
                  {run.justification && ` · ${run.justification}`}
                </p>
              )}
              {run.results.map((s, i) => (
                <p key={i} className={s.succeeded ? 'text-[var(--ink-secondary)]' : 'text-[var(--state-critical)]'}>
                  {s.action} {s.target}: {s.callbackDetail || s.detail}
                </p>
              ))}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
};
