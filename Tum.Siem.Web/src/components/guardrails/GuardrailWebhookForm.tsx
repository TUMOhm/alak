// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import type { GuardrailWebhook } from '../../api/guardrailApi';
import { tr, type Language } from '../../i18n/translations';
import { Labelled } from './Labelled';
import { NEW_WEBHOOK, STAGES } from './guardrailState';
import { FIELD, stageLabel } from './guardrailUi';

interface Props {
  lang: Language;
  webhook?: GuardrailWebhook;
  disabled: boolean;
  onChange: (webhook?: GuardrailWebhook) => void;
}

/** The tenant's own policy service. The server checks the settings when the rules are saved. */
export const GuardrailWebhookForm: React.FC<Props> = ({ lang, webhook, disabled, onChange }) => {
  const t = tr(lang);
  return (
    <section className="dispatch-surface p-4 space-y-3 text-xs">
      <label className="flex items-center gap-2 font-semibold text-[var(--ink-primary)]">
        <input type="checkbox" checked={!!webhook} disabled={disabled} onChange={(e) => onChange(e.target.checked ? NEW_WEBHOOK : undefined)} />
        {t.guardrailWebhook}
      </label>
      <p className="text-[var(--ink-muted)]">{t.guardrailWebhookHint}</p>
      {webhook && (
        <fieldset disabled={disabled} className="grid gap-3 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <Labelled label={t.guardrailWebhookUrl} hint={t.guardrailWebhookUrlHint}>
              <input
                type="url"
                value={webhook.url}
                placeholder="https://"
                onChange={(e) => onChange({ ...webhook, url: e.target.value })}
                className={FIELD}
              />
            </Labelled>
          </div>
          <div role="group" aria-label={t.guardrailStage} className="sm:col-span-2 flex flex-wrap gap-x-4 gap-y-2 text-[var(--ink-primary)]">
            {Object.keys(STAGES).map((stage) => (
              <label key={stage} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={webhook.stages.includes(stage)}
                  onChange={(e) =>
                    onChange({ ...webhook, stages: Object.keys(STAGES).filter((s) => (s === stage ? e.target.checked : webhook.stages.includes(s))) })
                  }
                />
                {stageLabel(t, stage)}
              </label>
            ))}
          </div>
          <Labelled label={t.guardrailWebhookOnError}>
            <select value={webhook.onError} onChange={(e) => onChange({ ...webhook, onError: e.target.value })} className={FIELD}>
              <option value="deny">{t.guardrailWebhookDeny}</option>
              <option value="allow">{t.guardrailWebhookAllow}</option>
            </select>
          </Labelled>
          <Labelled label={t.guardrailWebhookTimeout}>
            <input
              type="number"
              min={500}
              max={10000}
              step={500}
              value={webhook.timeoutMs}
              onChange={(e) => onChange({ ...webhook, timeoutMs: Number(e.target.value) })}
              className={FIELD}
            />
          </Labelled>
        </fieldset>
      )}
    </section>
  );
};
