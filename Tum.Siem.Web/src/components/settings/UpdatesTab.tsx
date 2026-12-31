// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useCallback, useEffect, useState } from 'react';
import { Download, RefreshCw } from 'lucide-react';
import { ApiError, operationsApi, type PublishedRelease, type UpdateStatus } from '../../api/operationsApi';
import { fmt, tr, type Language } from '../../i18n/translations';
import { formatTimestamp } from '../../utils/dateFormat';
import { updateResultText } from './updateResult';

const PRIMARY_BUTTON =
  'px-3 py-1.5 min-h-9 rounded-[3px] text-xs font-medium inline-flex items-center gap-1.5 bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] hover:opacity-90 disabled:opacity-50 cursor-pointer disabled:cursor-default';

export const UpdatesTab: React.FC<{ lang: Language; canStart: boolean }> = ({ lang, canStart }) => {
  const t = tr(lang);
  const [status, setStatus] = useState<UpdateStatus | null>(null);
  const [unreachable, setUnreachable] = useState(false);
  const [release, setRelease] = useState<PublishedRelease | null | undefined>(undefined);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await operationsApi.getUpdateStatus());
      setUnreachable(false);
    } catch {
      setUnreachable(true); // expected while the new version starts
    }
  }, []);

  useEffect(() => {
    const first = setTimeout(() => void refresh(), 0);
    const timer = setInterval(() => void refresh(), 10_000);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
    };
  }, [refresh]);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof Error ? err.message : t.updatesFailed);
    } finally {
      setBusy(false);
    }
  };

  const check = () => run(async () => setRelease(await operationsApi.checkForUpdate()));

  const start = (event: React.FormEvent) => {
    event.preventDefault();
    void run(async () => {
      try {
        setStatus(await operationsApi.startUpdate(release!.version, password));
        setRelease(undefined);
      } catch (err) {
        throw err instanceof ApiError && err.status === 403 ? new Error(t.updatesWrongPassword) : err;
      } finally {
        setPassword('');
      }
    });
  };

  const result = status?.lastResult ? updateResultText(status.lastResult, t) : null;
  const commands = release ? `git fetch --tags\ngit checkout v${release.version}\n./scripts/upgrade.sh` : '';

  return (
    <section className="dispatch-surface p-4 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">{t.updatesTitle}</h2>
          <p className="text-xs text-[var(--ink-secondary)]">
            {status ? fmt(t.updatesCurrent, { version: status.currentVersion }) : ' '}
          </p>
          <p className="text-xs text-[var(--ink-secondary)]">{t.updatesPrivacy}</p>
        </div>
        {canStart && (
          <button type="button" onClick={() => void check()} disabled={busy || !!status?.updatingTo} className={PRIMARY_BUTTON}>
            <RefreshCw className="w-3.5 h-3.5" />
            <span>{t.updatesCheck}</span>
          </button>
        )}
      </div>

      <div aria-live="polite" className="space-y-2 text-xs">
        {status?.updatingTo && (
          <p className="text-[var(--ink-primary)]">
            {fmt(unreachable ? t.updatesRestarting : t.updatesRunning, { version: status.updatingTo })}
          </p>
        )}
        {unreachable && !status?.updatingTo && <p className="text-[var(--state-critical)]">{t.updatesFailed}</p>}
        {error && <p className="text-[var(--state-critical)]">{error}</p>}
        {release === null && <p className="text-[var(--state-verified)]">{t.updatesNewest}</p>}
        {result && !status?.updatingTo && (
          <p className={result.ok ? 'text-[var(--state-verified)]' : 'text-[var(--state-critical)]'}>{result.text}</p>
        )}
      </div>

      {release && !status?.updatingTo && (
        <div className="border-t border-[var(--border-hairline)] pt-4 space-y-3">
          <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
            {fmt(t.updatesAvailable, { version: release.version })}
          </h3>
          <p className="text-xs text-[var(--ink-secondary)]">
            {release.publishedAtUtc && `${formatTimestamp(release.publishedAtUtc)} · `}
            <a href={release.url} target="_blank" rel="noopener noreferrer" className="underline">
              {t.updatesNotesLink}
            </a>
          </p>
          {release.notes && (
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words p-3 text-xs bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-secondary)]">
              {release.notes}
            </pre>
          )}

          {status?.helperReady ? (
            <form onSubmit={start} className="space-y-3">
              <p className="text-xs text-[var(--state-warning)]">{t.updatesPause}</p>
              <div className="flex flex-wrap items-end gap-2">
                <label className="text-xs text-[var(--ink-secondary)] space-y-1">
                  <span className="block">{t.updatesPassword}</span>
                  <input
                    type="password"
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="px-2.5 py-1.5 min-h-9 bg-[var(--bg-well)] border border-[var(--border-strong)] focus:border-[var(--accent-dispatch)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                  />
                </label>
                <button type="submit" disabled={busy || !password} className={PRIMARY_BUTTON}>
                  <Download className="w-3.5 h-3.5" />
                  <span>{fmt(t.updatesStart, { version: release.version })}</span>
                </button>
              </div>
            </form>
          ) : (
            <div className="space-y-2 text-xs text-[var(--ink-secondary)]">
              <p>{t.updatesByHand}</p>
              <pre className="overflow-auto p-3 font-mono bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)]">
                {commands}
              </pre>
              <p>{t.updatesInstallHelper}</p>
              <pre className="overflow-auto p-3 font-mono bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-primary)]">
                sudo scripts/updater.sh install
              </pre>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
