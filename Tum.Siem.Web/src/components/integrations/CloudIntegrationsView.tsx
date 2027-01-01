// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState, useEffect, useCallback } from 'react';
import {
  CloudCog,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  Save,
  Play,
  PlugZap,
} from 'lucide-react';
import {
  waveCApi,
  type CloudConnectorItem,
  type CloudConnectorSyncResult,
  type ConnectorFieldSchema,
  type ConnectorSettingName,
} from '../../api/waveCApi';
import { tr, type Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';
import { hasPermission, PERMISSIONS } from '../../utils/permissions';

interface CloudIntegrationsViewProps {
  lang: Language;
  user: UserProfile | null;
}

interface DraftState {
  enabled: boolean;
  endpointUrl: string;
  targetScope: string;
  directoryId: string;
  clientId: string;
  accessToken: string;
}

const draftOf = (c: CloudConnectorItem): DraftState => ({
  enabled: c.enabled,
  endpointUrl: c.endpointUrl,
  targetScope: c.targetScope,
  directoryId: c.directoryId,
  clientId: c.clientId,
  accessToken: '',
});

function statusText(lang: Language, status: string): string {
  const t = tr(lang);
  const texts: Record<string, string> = {
    NotConfigured: t.cloudIntegrationsStatusNotConfigured,
    Disabled: t.cloudIntegrationsStatusDisabled,
    Configured: t.cloudIntegrationsStatusConfigured,
    Connected: t.cloudIntegrationsStatusConnected,
    Unavailable: t.cloudIntegrationsStatusUnavailable,
  };
  return texts[status] ?? status.toUpperCase();
}

/** The fields of the sign-in as a Microsoft application are the console's own text; the others are named by the pack. */
function fieldTitle(lang: Language, c: CloudConnectorItem, name: ConnectorSettingName, field: ConnectorFieldSchema): string {
  if (!c.configSchema.properties.directoryId) return field.title;
  if (name === 'directoryId') return tr(lang).cloudIntegrationsDirectoryId;
  if (name === 'clientId') return tr(lang).cloudIntegrationsClientId;
  if (name === 'accessToken') return tr(lang).cloudIntegrationsClientSecretOrToken;
  return field.title;
}

function getStatusStamp(status: string): string {
  const s = status.toLowerCase();
  if (s === 'connected') return 'stamp-verified';
  if (s === 'unavailable') return 'stamp-critical';
  if (s === 'configured') return 'stamp-info';
  return 'stamp-warning';
}

export const CloudIntegrationsView: React.FC<CloudIntegrationsViewProps> = ({ lang, user }) => {
  const canOperate = hasPermission(user, PERMISSIONS.INTEGRATIONS_OPERATE);

  const [connectors, setConnectors] = useState<CloudConnectorItem[]>([]);
  const [drafts, setDrafts] = useState<Record<string, DraftState>>({});
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionResult, setActionResult] = useState<Record<string, CloudConnectorSyncResult>>({});
  const [saveNotice, setSaveNotice] = useState<string | null>(null);

  const loadConnectors = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await waveCApi.getConnectors();
      setConnectors(list);
      const nextDrafts: Record<string, DraftState> = {};
      for (const c of list) {
        nextDrafts[c.connectorId] = draftOf(c);
      }
      setDrafts(nextDrafts);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load cloud & container connectors');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadConnectors();
    }, 0);
    return () => clearTimeout(timer);
  }, [loadConnectors]);

  const updateDraft = (id: string, patch: Partial<DraftState>) => {
    setDrafts((prev) => ({
      ...prev,
      [id]: { ...(prev[id] ?? { enabled: false, endpointUrl: '', targetScope: '', directoryId: '', clientId: '', accessToken: '' }), ...patch },
    }));
  };

  const handleSave = async (c: CloudConnectorItem) => {
    if (!canOperate) return;
    const d = drafts[c.connectorId];
    if (!d) return;
    setBusyId(c.connectorId);
    setSaveNotice(null);
    setError(null);
    try {
      await waveCApi.updateConnector(c.connectorId, {
        enabled: d.enabled,
        endpointUrl: d.endpointUrl,
        // A scope saved for an earlier version of the pack has no field any more; sending it would be refused.
        targetScope: c.configSchema.properties.targetScope ? d.targetScope : undefined,
        directoryId: d.directoryId.trim() || undefined,
        clientId: d.clientId.trim() || undefined,
        accessToken: d.accessToken.trim() || undefined,
      });
      setSaveNotice(tr(lang).cloudIntegrationsSaveDone.replace('{name}', c.displayName));
      await loadConnectors();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed updating connector');
    } finally {
      setBusyId(null);
    }
  };

  const clearActionResultAndReload = async (id: string) => {
    setActionResult((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
    await loadConnectors().catch(() => undefined);
  };

  const handleTest = async (id: string) => {
    if (!canOperate) return;
    setBusyId(id);
    setError(null);
    try {
      const res = await waveCApi.testConnector(id);
      setActionResult((prev) => ({ ...prev, [id]: res }));
      await loadConnectors();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Connectivity test failed';
      await clearActionResultAndReload(id);
      setError(msg);
    } finally {
      setBusyId(null);
    }
  };

  const handleSync = async (id: string) => {
    if (!canOperate) return;
    setBusyId(id);
    setError(null);
    try {
      const res = await waveCApi.syncConnector(id);
      setActionResult((prev) => ({ ...prev, [id]: res }));
      await loadConnectors();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Sync failed';
      await clearActionResultAndReload(id);
      setError(msg);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <section className="dispatch-surface p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <CloudCog className="w-5 h-5 text-[var(--ink-secondary)]" />
          <div>
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {tr(lang).cloudIntegrationsCloudContainerAuditCollectorsDockerGithub}
            </h2>
            <p className="text-xs text-[var(--ink-muted)] mt-0.5">
              {tr(lang).cloudIntegrationsConnectLiveExternalApisWithSSRF}
            </p>
            <p className="text-xs text-[var(--ink-muted)] mt-0.5">{tr(lang).cloudIntegrationsSyncedByThemselves}</p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => void loadConnectors()}
          disabled={loading}
          className="px-3 py-1.5 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{tr(lang).cloudIntegrationsRefresh}</span>
        </button>
      </section>

      {error && (
        <div className="px-4 py-3 rounded-[3px] bg-[var(--state-critical-tint)] border border-[var(--state-critical-border)] text-[var(--state-critical)] text-xs font-tabular flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {saveNotice && (
        <div className="px-4 py-2.5 rounded-[3px] bg-[var(--state-verified-tint)] border border-[var(--state-verified-border)] text-[var(--state-verified)] text-xs font-tabular flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{saveNotice}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {connectors.map((c) => {
          const d = drafts[c.connectorId] ?? draftOf(c);
          const res = actionResult[c.connectorId];
          const isBusy = busyId === c.connectorId;

          return (
            <form
              key={c.connectorId}
              aria-label={c.displayName}
              onSubmit={(e) => {
                e.preventDefault();
                void handleSave(c);
              }}
              className="dispatch-surface p-4 space-y-3 text-xs"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="stamp stamp-info">{c.category}</span>
                    <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{c.displayName}</h3>
                  </div>
                  <p className="text-[11px] text-[var(--ink-muted)] mt-1">{c.description}</p>
                </div>
                <span className={`stamp shrink-0 ${getStatusStamp(c.status)}`}>{statusText(lang, c.status)}</span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {(Object.entries(c.configSchema.properties) as [ConnectorSettingName, ConnectorFieldSchema][]).map(([name, field]) => {
                  const id = `${name}-${c.connectorId}`;
                  const saved = name === 'accessToken' && c.hasAccessToken;
                  const required = c.configSchema.required.includes(name);
                  return (
                    <div key={name}>
                      <label htmlFor={id} className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                        {fieldTitle(lang, c, name, field)} {saved ? tr(lang).cloudIntegrationsSaved.replace('{mask}', c.accessTokenMasked ?? '') : required ? '' : tr(lang).cloudIntegrationsOptional}
                      </label>
                      <input
                        id={id}
                        type={name === 'accessToken' ? 'password' : field.format === 'uri' ? 'url' : 'text'}
                        value={d[name]}
                        disabled={!canOperate}
                        required={d.enabled && required && !saved}
                        pattern={field.pattern}
                        maxLength={field.maxLength}
                        title={field.description}
                        // The pattern is checked on the raw text, and the server trims the scope: trim it here too.
                        onChange={(e) => updateDraft(c.connectorId, { [name]: name === 'targetScope' || name === 'directoryId' || name === 'clientId' ? e.target.value.trim() : e.target.value })}
                        placeholder={saved ? tr(lang).cloudIntegrationsKeepToken : field.format === 'uri' ? 'https://...' : undefined}
                        autoComplete="off"
                        className="w-full px-2.5 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] font-tabular text-xs"
                      />
                    </div>
                  );
                })}
                {c.configSchema.properties.directoryId && (
                  <p className="sm:col-span-2 text-[11px] text-[var(--ink-muted)]">{tr(lang).cloudIntegrationsSignInHint}</p>
                )}
                <div className="flex items-end pb-1">
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={d.enabled}
                      disabled={!canOperate}
                      onChange={(e) => updateDraft(c.connectorId, { enabled: e.target.checked })}
                      className="accent-[var(--accent-dispatch)]"
                    />
                    <span className="font-medium text-[var(--ink-primary)]">{tr(lang).cloudIntegrationsEnable}</span>
                  </label>
                </div>
              </div>

              {(c.lastStatusMessage || res) && (
                <div className="dispatch-well p-2.5 text-[11px] font-tabular text-[var(--ink-secondary)]">
                  <div>{res ? res.message : c.lastStatusMessage}</div>
                  {c.lastSyncUtc && (
                    <div className="text-[10px] text-[var(--ink-muted)] mt-0.5">
                      {tr(lang).cloudIntegrationsLastSync
                        .replace('{time}', new Date(c.lastSyncUtc).toISOString().replace('T', ' ').slice(0, 19))
                        .replace('{count}', String(c.lastSyncedEventsCount))}
                    </div>
                  )}
                </div>
              )}

              {canOperate && (
                <div className="flex flex-wrap items-center justify-end gap-2 pt-2 border-t border-[var(--border-hairline)]">
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleTest(c.connectorId)}
                    className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
                  >
                    <PlugZap className="w-3 h-3 text-[var(--ink-secondary)]" />
                    <span>{tr(lang).cloudIntegrationsTest}</span>
                  </button>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleSync(c.connectorId)}
                    className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-well)] hover:bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
                  >
                    <Play className="w-3 h-3 text-[var(--state-verified)]" />
                    <span>{tr(lang).cloudIntegrationsSyncNow}</span>
                  </button>
                  <button
                    type="submit"
                    disabled={isBusy}
                    className="px-3 py-1 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
                  >
                    <Save className="w-3 h-3" />
                    <span>{tr(lang).cloudIntegrationsSave}</span>
                  </button>
                </div>
              )}
            </form>
          );
        })}
      </div>
    </div>
  );
};
