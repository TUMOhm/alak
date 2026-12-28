// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import type { ThreatDashboardSummary, SystemStatus } from '../../types/siem';
import { fmt, tr, translations, type Language } from '../../i18n/translations';

interface MetricCardsProps {
  summary: ThreatDashboardSummary | null;
  status: SystemStatus | null;
  lang?: Language;
}

export const MetricCards: React.FC<MetricCardsProps> = ({ summary, status, lang = 'th' }) => {
  const t = translations[lang];

  const totalEvents = summary ? summary.totalEventsIngested : null;
  const severeAlerts = summary ? summary.criticalAlertsCount + summary.highAlertsCount : null;
  const activeRules = status?.activeSigmaRules ?? summary?.activeSigmaRulesCount ?? null;
  const piiRedacted = summary ? summary.totalPiiRedacted : null;
  const eps = summary ? summary.currentEventsPerSecond : null;

  return (
    <section
      data-tour="metric-strip"
      aria-label={tr(lang).metricCardsSystemTelemetryStrip}
      className="dispatch-strip grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4"
    >
      {/* 1. Ingestion Traffic */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricTotalLogs}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span className="text-[1.75rem] leading-tight font-semibold text-[var(--ink-primary)] font-tabular tracking-tight">
            {totalEvents !== null ? totalEvents.toLocaleString() : 'N/A'}
          </span>
          {totalEvents !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsEvents}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {eps !== null ? `${eps.toFixed(1)} EPS` : t.metricCardsNoData}
        </div>
      </div>

      {/* 2. Critical & High Alerts */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricSevereAlerts}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span
            className={`text-[1.75rem] leading-tight font-semibold font-tabular tracking-tight ${
              severeAlerts !== null && severeAlerts > 0
                ? 'text-[var(--state-critical)]'
                : 'text-[var(--ink-primary)]'
            }`}
          >
            {severeAlerts !== null ? severeAlerts.toLocaleString() : 'N/A'}
          </span>
          {severeAlerts !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsAlerts}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {summary
            ? fmt(t.metricCardsCriticalHigh, { critical: summary.criticalAlertsCount, high: summary.highAlertsCount })
            : t.metricCardsNoData}
        </div>
      </div>

      {/* 3. Active Sigma Rules */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricActiveRules}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span className="text-[1.75rem] leading-tight font-semibold text-[var(--ink-primary)] font-tabular tracking-tight">
            {activeRules !== null ? activeRules : 'N/A'}
          </span>
          {activeRules !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsActive}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {status ? t.metricCardsRulesLoaded : t.metricCardsNoData}
        </div>
      </div>

      {/* 4. Masked PII (PDPA) */}
      <div className="bg-[var(--bg-surface)] px-4 sm:px-5 py-4 flex flex-col justify-between gap-2 min-w-0">
        <span className="text-xs text-[var(--ink-secondary)] font-medium">
          {t.metricPiiRedacted}
        </span>
        <div className="flex items-baseline gap-2 flex-wrap">
          <span
            className={`text-[1.75rem] leading-tight font-semibold font-tabular tracking-tight ${
              piiRedacted !== null && piiRedacted > 0
                ? 'text-[var(--state-verified)]'
                : 'text-[var(--ink-primary)]'
            }`}
          >
            {piiRedacted !== null ? piiRedacted.toLocaleString() : 'N/A'}
          </span>
          {piiRedacted !== null && (
            <span className="text-xs text-[var(--ink-muted)]">
              {tr(lang).metricCardsRedacted}
            </span>
          )}
        </div>
        <div className="text-xs font-tabular text-[var(--ink-secondary)]">
          {status?.chainIntact
            ? t.metricCardsChainVerified
            : status
            ? t.metricCardsChainUnverified
            : t.metricCardsNoData}
        </div>
      </div>
    </section>
  );
};
