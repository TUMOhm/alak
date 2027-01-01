// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { fmt, tr, type Language } from '../../i18n/translations';
import { sortCollectors, type AgentCollector } from './agentCollectors';

interface AgentCollectorsPanelProps {
  lang: Language;
  collectors?: AgentCollector[] | null;
  /** False when the agent no longer reports: the states are then the last ones it sent. */
  reporting: boolean;
}

export function AgentCollectorsPanel({ lang, collectors, reporting }: AgentCollectorsPanelProps) {
  const t = tr(lang);
  if (!collectors || collectors.length === 0) {
    return <p className="py-6 text-center text-xs text-[var(--ink-muted)]">{t.agentsCollectorsNone}</p>;
  }

  const stamps: Record<string, { cls: string; label: string }> = {
    running: { cls: 'stamp-verified', label: t.agentsCollectorRunning },
    stopped: { cls: 'stamp-critical', label: t.agentsCollectorStopped },
    unavailable: { cls: 'stamp-warning', label: t.agentsCollectorUnavailable },
    off: { cls: 'stamp-info', label: t.agentsCollectorOff },
  };
  const sees: Record<string, string> = {
    'Windows Event Log': t.agentsSeesWindowsEventLog,
    'systemd journal': t.agentsSeesJournal,
    'Log files': t.agentsSeesLogFiles,
    'File integrity': t.agentsSeesFileIntegrity,
    YARA: t.agentsSeesYara,
    Falco: t.agentsSeesFalco,
    'Network connections': t.agentsSeesNetwork,
    'Kernel sensor': t.agentsSeesKernelSensor,
    'Decoy files': t.agentsSeesDecoys,
  };

  return (
    <div className="space-y-2">
      {!reporting && <p className="text-xs text-[var(--state-warning)]">{t.agentsCollectorsLastKnown}</p>}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead className="bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] text-[11px] text-[var(--ink-muted)]">
            <tr>
              <th className="py-2 px-3">{t.agentsCollectorSource}</th>
              <th className="py-2 px-3">{t.agentsStatus}</th>
              <th className="py-2 px-3">{t.agentsCollectorNote}</th>
              <th className="py-2 px-3 text-right">{t.agentsCollectorLost}</th>
              <th className="py-2 px-3">{t.agentsCollectorSince}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-hairline)]">
            {sortCollectors(collectors).map((c) => {
              const stamp = stamps[c.state ?? ''] ?? { cls: 'stamp-info', label: c.state || '—' };
              const lost = c.lostEvents ?? 0;
              return (
                <tr key={c.name} className="align-top">
                  <td className="py-2 px-3">
                    <div className="font-semibold text-[var(--ink-primary)]">{c.name}</div>
                    <div className="text-[11px] text-[var(--ink-muted)]">{sees[c.name ?? '']}</div>
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    <span className={`stamp ${stamp.cls}`}>{stamp.label}</span>
                  </td>
                  <td className="py-2 px-3 text-[var(--ink-secondary)] break-words max-w-[420px]">{c.reason || '—'}</td>
                  <td className={`py-2 px-3 text-right font-tabular ${lost > 0 ? 'text-[var(--state-warning)]' : 'text-[var(--ink-primary)]'}`}>
                    {lost.toLocaleString('en-US')}
                  </td>
                  <td className="py-2 px-3 whitespace-nowrap font-tabular text-[var(--ink-muted)]">
                    {c.sinceUtc ? new Date(c.sinceUtc).toISOString().replace('T', ' ').slice(0, 19) : '—'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** Under the agent's status: shown only when something that is switched on does not work. */
export function FailedCollectorsStamp({ lang, failed }: { lang: Language; failed: number }) {
  return failed > 0 ? <span className="stamp stamp-warning">{fmt(tr(lang).agentsCollectorsFailed, { failed })}</span> : null;
}
