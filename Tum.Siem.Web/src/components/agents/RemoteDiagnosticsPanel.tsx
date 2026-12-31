// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { endpointDepthApi, type DiagnosticsRequest, type RemoteDiagnosticsStatus } from '../../api/endpointDepthApi';
import type { AgentItem } from '../../api/operationsApi';
import { type Language, fmt, tr } from '../../i18n/translations';

interface RemoteDiagnosticsPanelProps {
  lang: Language;
  agents: AgentItem[];
  canManage: boolean;
}

const POLL_MS = 5000;
const isOpen = (r: DiagnosticsRequest) => r.state === 'queued' || r.state === 'sent';
const button =
  'text-xs px-2 py-1 rounded-[3px] border border-[var(--border-strong)] text-[var(--ink-secondary)] hover:text-[var(--accent-dispatch)] disabled:opacity-50 cursor-pointer';

/** Four read-only checks that an agent runs when it accepts the server's signed request. Hidden while the server has them switched off. */
export const RemoteDiagnosticsPanel: React.FC<RemoteDiagnosticsPanelProps> = ({ lang, agents, canManage }) => {
  const [status, setStatus] = useState<RemoteDiagnosticsStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [chosen, setChosen] = useState('');
  const text = tr(lang);
  // Codes come from the agent, which may be newer than this page: an unknown one is shown as it is.
  const label = (prefix: string, code: string) => (text as Record<string, string>)[`${prefix}_${code}`] ?? code;

  const latest = useRef(0);
  const load = useCallback(async () => {
    const mine = ++latest.current;   // answers can overtake each other: only the last question counts
    try {
      const next = await endpointDepthApi.getRemoteDiagnostics();
      if (mine !== latest.current) return;
      setStatus(next);
      setError(null);
    } catch (err) {
      if (mine === latest.current) setError(err instanceof Error ? err.message : 'Unable to load remote diagnostics');
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => void load(), 0);
    return () => clearTimeout(timer);
  }, [load]);

  const waiting = status?.enabled === true && status.requests.some(isOpen);
  useEffect(() => {
    if (!waiting) return undefined;
    const timer = setInterval(() => void load(), POLL_MS);
    return () => clearInterval(timer);
  }, [waiting, load]);

  if (!status && error) {
    return (
      <section className="dispatch-surface p-4 sm:p-5 flex flex-wrap items-center gap-2" aria-label={text.diagTitle}>
        <p role="alert" className="text-xs text-[var(--state-critical)] break-words">{text.diagTitle}: {error}</p>
        <button type="button" onClick={() => void load()} className={button}>{text.diagRefresh}</button>
      </section>
    );
  }
  if (!status?.enabled) return null;

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await action();
      await load();
    } catch (err) {
      await load();
      setError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  const hostname = (id: string) => agents.find((a) => a.agentId === id)?.hostname ?? id;
  const time = (utc: string) => new Date(utc).toLocaleString(lang === 'th' ? 'th-TH' : 'en-GB');
  const listening = status.listeningAgentIds;
  const target = listening.includes(chosen) ? chosen : (listening[0] ?? '');

  return (
    <section className="dispatch-surface p-4 sm:p-5 space-y-3" aria-label={text.diagTitle}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-[var(--ink-primary)] flex items-center gap-2">
          {text.diagTitle}
          <span className="stamp stamp-warning">{text.diagExperimental}</span>
        </h3>
        <div className="flex gap-1.5">
          <button type="button" onClick={() => void run(async () => undefined)} disabled={busy} className={button}>
            {text.diagRefresh}
          </button>
          {canManage && !status.pause && status.tenantPauses.some((p) => p.reason === 'limit') && (
            <button type="button" onClick={() => void run(endpointDepthApi.resumeRemoteDiagnostics)} disabled={busy} className={button}>
              {text.diagResumeLimit}
            </button>
          )}
          {canManage && (
            <button
              type="button"
              onClick={() => void run(status.pause ? endpointDepthApi.resumeRemoteDiagnostics : endpointDepthApi.pauseRemoteDiagnostics)}
              disabled={busy}
              className={button}
            >
              {status.pause ? text.diagResume : text.diagPause}
            </button>
          )}
        </div>
      </div>
      <p role="note" className="text-xs px-3 py-2 rounded-[3px] border border-[var(--state-warning)] text-[var(--ink-secondary)]">{text.diagWarning}</p>
      {error && <p role="alert" className="text-xs text-[var(--state-critical)] break-words">{error}</p>}
      {status.pause && (
        <p role="status" className="text-xs text-[var(--state-warning)]">
          {fmt(text.diagPaused, { reason: label('diagPause', status.pause.reason), by: status.pause.by ?? '-', time: time(status.pause.atUtc) })}
        </p>
      )}
      {status.tenantPauses.length > 0 && (
        <p className="text-xs text-[var(--ink-muted)]">
          {fmt(text.diagTenantPauses, { list: status.tenantPauses.map((p) => `${p.tenantId} (${label('diagPause', p.reason)})`).join(', ') })}
        </p>
      )}

      {listening.length === 0 ? (
        <p className="text-xs text-[var(--ink-muted)]">{text.diagNoAgents}</p>
      ) : (
        canManage && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label htmlFor="diag-agent" className="text-[var(--ink-secondary)]">{text.diagAgent}</label>
            <select
              id="diag-agent"
              value={target}
              onChange={(e) => setChosen(e.target.value)}
              className="max-w-full px-2 py-1 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-[var(--ink-primary)]"
            >
              {listening.map((id) => <option key={id} value={id}>{hostname(id)}</option>)}
            </select>
            <button
              type="button"
              onClick={() => void run(() => endpointDepthApi.requestRemoteDiagnostics(target))}
              disabled={busy || status.pause != null || status.requests.some((r) => r.agentId === target && isOpen(r))}
              className={button}
            >
              {text.diagRun}
            </button>
          </div>
        )
      )}

      {status.requests.length > 0 && (
        <ul className="dispatch-well divide-y divide-[var(--border-hairline)] max-h-[28rem] overflow-y-auto">
          {status.requests.map((r, i) => (
            <li key={r.requestId} className="px-3 py-2 text-xs">
              <details open={i === 0 && r.findings.length > 0}>
                <summary className="cursor-pointer text-[var(--ink-secondary)]">
                  <span className="font-semibold text-[var(--ink-primary)]">{hostname(r.agentId)}</span>
                  {' · '}{label('diagState', r.state)}
                  {r.refusal && `: ${label('diagRefusal', r.refusal)}`}
                  {r.findings.some((f) => f.status === 'problem') && (
                    <span className="text-[var(--state-critical)]">
                      {' · '}{fmt(text.diagProblems, { count: r.findings.filter((f) => f.status === 'problem').length })}
                    </span>
                  )}
                  <span className="text-[var(--ink-muted)]">{' · '}{time(r.requestedAtUtc)}{' · '}{r.requestedBy}</span>
                </summary>
                {r.findings.length > 0 && (
                  <ul className="mt-2 space-y-1">
                    {r.findings.map((f, n) => (
                      <li key={n} className="flex flex-wrap items-baseline gap-x-2 break-all">
                        <span className={`stamp ${f.status === 'ok' ? 'stamp-verified' : f.status === 'problem' ? 'stamp-critical' : 'stamp-info'}`}>{label('diagStatus', f.status)}</span>
                        <span className="text-[var(--ink-muted)]">{label('diagCheck', f.check)}</span>
                        <span className="text-[var(--ink-primary)]">{label('diagCode', f.code)}</span>
                        {f.subject && <span className="text-[var(--ink-secondary)]">{f.subject}</span>}
                        {f.value && <span className="font-tabular text-[var(--ink-secondary)]">{f.value}</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </details>
            </li>
          ))}
        </ul>
      )}

      {status.publicKey && (
        <details className="text-xs text-[var(--ink-secondary)]">
          <summary className="cursor-pointer">{text.diagSetup}</summary>
          <p className="mt-2">{text.diagSetupHint}</p>
          <pre className="dispatch-well mt-2 p-2 whitespace-pre-wrap break-all">{`"remoteDiagnostics": true,\n"remoteDiagnosticsPublicKey": "${status.publicKey}"`}</pre>
        </details>
      )}
    </section>
  );
};
