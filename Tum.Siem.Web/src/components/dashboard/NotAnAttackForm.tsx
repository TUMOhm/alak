// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { silenceApi, silenceScope } from '../../api/silenceApi';
import { fmt, tr, type Language } from '../../i18n/translations';
import type { RecentRuleAlert } from '../../types/siem';

interface NotAnAttackFormProps {
  alert: RecentRuleAlert;
  lang: Language;
  onCancel: () => void;
  onDone: () => void;
}

/** Shows exactly what will no longer raise an alert, and asks for how long. */
export const NotAnAttackForm: React.FC<NotAnAttackFormProps> = ({ alert, lang, onCancel, onDone }) => {
  const t = tr(lang);
  const [days, setDays] = useState(90);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scope = silenceScope(alert);
  if (!scope) return null;

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const where = scope.targetHost ?? scope.sourceIpCidr ?? scope.program;
      await silenceApi.create(scope, `${alert.ruleTitle} (${where})`, reason.trim() || t.silenceDefaultReason, days);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const rows: [string, string | null | undefined][] = [
    [t.silenceRule, alert.rules?.map((r) => r.title || r.id).join(', ')],
    [t.silenceComputer, scope.targetHost],
    [t.silenceProgram, scope.program],
    [t.silenceAddress, scope.sourceIpCidr],
  ];
  const field = 'mt-1 w-full px-2 py-1.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] text-[var(--ink-primary)]';

  return (
    <form onSubmit={(e) => void save(e)} aria-label={t.silenceButton} className="dispatch-well basis-full p-3 space-y-3 text-xs">
      <p className="text-[var(--ink-primary)]">{t.silenceIntro}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        {rows.filter(([, value]) => value).map(([label, value]) => (
          <React.Fragment key={label}>
            <dt className="text-[var(--ink-secondary)]">{label}</dt>
            <dd className="text-[var(--ink-primary)] break-all">{value}</dd>
          </React.Fragment>
        ))}
      </dl>
      <p className="text-[var(--ink-secondary)]">{t.silenceStillAlerts}</p>
      <div className="grid gap-3 sm:grid-cols-[10rem_1fr]">
        <label className="text-[var(--ink-secondary)]">
          {t.silenceFor}
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} className={field}>
            {[30, 90, 365].map((n) => (
              <option key={n} value={n}>{fmt(t.silenceDays, { count: n })}</option>
            ))}
          </select>
        </label>
        <label className="text-[var(--ink-secondary)]">
          {t.silenceReason}
          <input value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} className={field} />
        </label>
      </div>
      {error && <p role="alert" className="text-[var(--state-critical)]">{error}</p>}
      <div className="flex gap-2">
        <button
          type="submit"
          disabled={busy}
          className="px-3 py-1.5 rounded-[3px] font-semibold bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] cursor-pointer disabled:opacity-40"
        >
          {t.silenceConfirm}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="px-3 py-1.5 rounded-[3px] border border-[var(--border-strong)] text-[var(--ink-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
        >
          {t.silenceCancel}
        </button>
      </div>
    </form>
  );
};
