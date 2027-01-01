// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { endpointDepthApi, type AgentUpdateStatus } from '../../api/endpointDepthApi';
import { fmt, tr, type Language } from '../../i18n/translations';

const BUTTON =
  'px-3 py-1.5 min-h-9 rounded-[3px] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 disabled:cursor-default';
const PRIMARY = `${BUTTON} bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] hover:opacity-90`;
const SECONDARY = `${BUTTON} bg-[var(--bg-surface)] text-[var(--ink-primary)] border border-[var(--border-strong)]`;

/** Shown only when the server carries an agent version and something can be done or decided. */
export const AgentUpdatePanel: React.FC<{ lang: Language; canManage: boolean }> = ({ lang, canManage }) => {
  const t = tr(lang);
  const [status, setStatus] = useState<AgentUpdateStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await endpointDepthApi.getAgentUpdates());
    } catch {
      // The rest of the page reports an unreachable server.
    }
  }, []);

  useEffect(() => {
    const first = setTimeout(() => void refresh(), 0);
    const timer = setInterval(() => void refresh(), 15_000);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
    };
  }, [refresh]);

  if (!status?.version || status.agents.length === 0) return null;

  const run = async (action: () => Promise<AgentUpdateStatus>) => {
    setBusy(true);
    setError(null);
    try {
      setStatus(await action());
    } catch (err) {
      setError(err instanceof Error ? err.message : t.updatesFailed);
    } finally {
      setBusy(false);
    }
  };

  const copy = (text: string) => {
    void navigator.clipboard.writeText(text);
    setCopied(text);
    setTimeout(() => setCopied(null), 2000);
  };

  const { version, rollout, agents } = status;
  const count = (state: string) => agents.filter((a) => a.state === state).length;
  const current = count('current');
  const waiting = count('outdated') + count('updating') + count('failed');
  const byHand = agents.filter((a) => a.state === 'by-hand');
  const failed = agents.filter((a) => a.state === 'failed' && !rollout?.stoppedReason?.startsWith(`${a.hostname}: `));
  const running = !!rollout && !rollout.stoppedReason && waiting > 0;
  const commands = [
    { label: 'Linux', text: status.linuxCommand },
    { label: 'Windows (PowerShell, Administrator)', text: status.windowsCommand },
  ].filter((c): c is { label: string; text: string } => !!c.text);

  return (
    <section className="dispatch-surface p-4 space-y-3" aria-label={t.agentUpdateTitle}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1 min-w-0 flex-1 basis-64">
          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.agentUpdateTitle}</h2>
          <p className="text-xs text-[var(--ink-secondary)]" aria-live="polite">
            {current === agents.length
              ? fmt(t.agentUpdateAllCurrent, { version })
              : fmt(t.agentUpdateProgress, { current, total: agents.length, version })}
            {running && ` ${rollout.openToAll ? t.agentUpdateOthers : fmt(t.agentUpdateFirst, { count: rollout.firstComputers })}`}
          </p>
        </div>
        {canManage && (
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-2 min-h-9 text-xs text-[var(--ink-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={status.automatic}
                disabled={busy}
                onChange={(e) => {
                  const on = e.target.checked;
                  void run(() => endpointDepthApi.setAutomaticAgentUpdates(on));
                }}
              />
              <span>{t.agentUpdateAutomatic}</span>
            </label>
            {running ? (
              <button type="button" disabled={busy} onClick={() => void run(endpointDepthApi.stopAgentUpdate)} className={SECONDARY}>
                {t.agentUpdateStop}
              </button>
            ) : (
              waiting > 0 && (
                <button type="button" disabled={busy} onClick={() => void run(endpointDepthApi.startAgentUpdate)} className={PRIMARY}>
                  <Download className="w-3.5 h-3.5" />
                  <span>{fmt(t.agentUpdateStart, { count: waiting })}</span>
                </button>
              )
            )}
          </div>
        )}
      </div>

      {error && <p role="alert" className="text-xs text-[var(--state-critical)]">{error}</p>}
      {rollout?.stoppedReason && waiting > 0 && (
        <p className="text-xs text-[var(--state-critical)] break-words">{fmt(t.agentUpdateStopped, { reason: rollout.stoppedReason })}</p>
      )}
      {failed.map((a) => (
        <p key={a.agentId} className="text-xs text-[var(--state-critical)] break-words">
          {a.hostname}: {a.error}
        </p>
      ))}

      {byHand.length > 0 && (
        <details className="text-xs text-[var(--ink-secondary)]">
          <summary className="cursor-pointer py-1.5">{fmt(t.agentUpdateByHand, { count: byHand.length })}</summary>
          <div className="space-y-3 pt-2">
            <p>{t.agentUpdateByHandWhy}</p>
            <p className="text-[var(--ink-primary)] break-words">{byHand.map((a) => a.hostname).join(', ')}</p>
            {commands.map((c) => (
              <div key={c.label} className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span>{c.label}</span>
                  <button type="button" onClick={() => copy(c.text)} className={SECONDARY}>
                    {copied === c.text ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copied === c.text ? t.agentUpdateCopied : t.agentUpdateCopy}</span>
                  </button>
                </div>
                <pre className="overflow-auto p-3 font-mono bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)]">
                  {c.text}
                </pre>
              </div>
            ))}
          </div>
        </details>
      )}
    </section>
  );
};
