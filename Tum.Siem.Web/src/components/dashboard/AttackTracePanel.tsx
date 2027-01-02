// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { Route } from 'lucide-react';
import { siemApi, type AttackTrace } from '../../api/siemApi';
import { tr, type Language } from '../../i18n/translations';

/** Follows one event to the other computers it is joined with. Mount it with the event's id as key. */
export const AttackTracePanel: React.FC<{ logId: string; lang: Language }> = ({ logId, lang }) => {
  const [trace, setTrace] = useState<AttackTrace | null>(null);
  const [state, setState] = useState<'idle' | 'busy' | 'failed'>('idle');
  const text = tr(lang);

  const load = async () => {
    setState('busy');
    try {
      setTrace(await siemApi.traceEvent(logId));
      setState('idle');
    } catch {
      setState('failed');
    }
  };

  if (!trace) {
    return (
      <div>
        <button
          type="button"
          onClick={load}
          disabled={state === 'busy'}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-[3px] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs font-medium text-[var(--ink-primary)] cursor-pointer disabled:opacity-60"
        >
          <Route className="w-3.5 h-3.5 text-[var(--ink-secondary)]" />
          <span>{state === 'busy' ? text.attackTraceBusy : text.attackTraceStart}</span>
        </button>
        {state === 'failed' && <p role="alert" className="mt-1.5 text-[var(--state-critical)]">{text.attackTraceFailed}</p>}
      </div>
    );
  }

  return (
    <section aria-label={text.attackTraceTitle}>
      <h3 className="text-[11px] font-medium text-[var(--ink-secondary)] mb-1.5">{text.attackTraceTitle}</h3>
      {trace.steps.length <= 1 && <p className="text-[var(--ink-secondary)] mb-2">{text.attackTraceNothing}</p>}
      {trace.computers.length > 1 && (
        <p className="mb-2 font-mono text-[11px] text-[var(--ink-primary)] break-words">{trace.computers.join(' → ')}</p>
      )}
      <ol className="border-l border-[var(--border-strong)] ml-1.5 space-y-3">
        {trace.steps.map((step) => (
          <li key={step.logId} aria-current={step.logId === trace.logId ? 'step' : undefined} className="pl-3.5 relative">
            <span
              aria-hidden="true"
              className={`absolute -left-[5px] top-1 w-2.5 h-2.5 rounded-full border ${
                step.likely
                  ? 'bg-[var(--bg-surface)] border-[var(--ink-muted)]'
                  : 'bg-[var(--ink-secondary)] border-[var(--ink-secondary)]'
              }`}
            />
            <div className="font-tabular text-[11px] text-[var(--ink-muted)]">
              {new Date(step.atUtc).toISOString().replace('T', ' ').slice(0, 19)} · {step.likely ? text.attackTraceLikely : text.attackTraceConfirmed}
              {step.logId === trace.logId && ` · ${text.attackTraceThis}`}
            </div>
            <div className={`text-[var(--ink-primary)] ${step.logId === trace.logId ? 'font-semibold' : ''}`}>
              {step.rule ?? (step.eventName === 'AUTH.LOGIN' ? text.attackTraceSignIn : step.eventName)}
            </div>
            <div className="font-mono text-[11px] text-[var(--ink-secondary)] break-all">
              {[step.fromIp, step.computer, step.toIp].filter(Boolean).join(' → ')}
              {step.user && ` (${step.user})`}
            </div>
          </li>
        ))}
      </ol>
      <div className="mt-3 space-y-1 text-[11px] text-[var(--ink-secondary)]">
        {trace.shared.length > 0 && <p>{text.attackTraceShared} {trace.shared.join(', ')}</p>}
        {trace.incomplete && <p>{text.attackTraceIncomplete}</p>}
        <p>{text.attackTraceLimits}</p>
      </div>
    </section>
  );
};
