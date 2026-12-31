// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useEffect, useState } from 'react';
import {
  Shield,
  Crosshair,
  Search,
  Network,
  Grid3x3,
  Briefcase,
  FileCode,
  Workflow,
  ShieldAlert,
  ShieldCheck,
  Server,
  FileCheck2,
  Factory,
  Cpu,
  Scale,
  ClipboardList,
  Boxes,
  CloudCog,
  Settings,
  PencilRuler,
  Layers,
  X,
} from 'lucide-react';
import { formatEditionBadge, type UiExtensionModule } from '../../extensions/extensionRegistry';
import type { SystemCapabilities } from '../../api/capabilitiesApi';
import { getFooterLicenseDisplay } from '../../utils/footerLicense';
import type { SystemStatus } from '../../types/siem';
import type { UserProfile } from '../../types/auth';
import { fmt, tr, translations, type Language } from '../../i18n/translations';
import { TAB_ROUTES } from '../../utils/router';
import { isOtNavVisible } from '../../utils/otVisibility';
import { ALL_PERMISSION_CODES, canAccessTab, getEffectivePermissions } from '../../utils/permissions';

export type ActiveTab =
  | 'radar'
  | 'hunting'
  | 'explorer'
  | 'graph'
  | 'mitre'
  | 'incidents'
  | 'response'
  | 'rules'
  | 'decoders'
  | 'decoderStudio'
  | 'posture'
  | 'agents'
  | 'fim'
  | 'ot'
  | 'ai'
  | 'guardrails'
  | 'compliance'
  | 'audit'
  | 'deployment'
  | 'integrations'
  | 'settings';

interface SidebarProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  status: SystemStatus | null;
  /** The page shows a warning about the system itself, so the sidebar must not say that all is well. */
  hasSystemWarning: boolean;
  user: UserProfile | null;
  lang: Language;
  isMobileOpen?: boolean;
  onCloseMobile?: () => void;
  enabledExtensions?: UiExtensionModule[];
  activeExtensionId?: string | null;
  onSelectExtension?: (ext: UiExtensionModule) => void;
  edition?: string;
  capabilities?: SystemCapabilities | null;
  showOtSidebar?: boolean;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onTabChange,
  status,
  hasSystemWarning,
  user,
  lang,
  isMobileOpen = false,
  onCloseMobile,
  enabledExtensions = [],
  activeExtensionId = null,
  onSelectExtension,
  edition,
  capabilities,
  showOtSidebar = false,
}) => {
  const t = translations[lang];
  // Stays mounted until the slide-out animation ends.
  const [drawerMounted, setDrawerMounted] = useState(isMobileOpen);
  if (isMobileOpen && !drawerMounted) setDrawerMounted(true);

  useEffect(() => {
    if (!isMobileOpen) return;
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCloseMobile?.();
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', handleEsc);
    };
  }, [isMobileOpen, onCloseMobile]);

  type NavGroup = {
    id: string;
    titleEn: string;
    titleTh: string;
    items: { id: ActiveTab; label: string; icon: React.FC<{ className?: string }> }[];
  };

  const navGroups: NavGroup[] = [
    {
      id: 'triage',
      titleEn: 'Monitor & Triage',
      titleTh: 'เฝ้าระวังและคัดกรอง',
      items: [
        { id: 'radar', label: t.navRadar, icon: Shield },
        { id: 'incidents', label: t.navIncidents, icon: Briefcase },
        { id: 'response', label: t.navResponse, icon: ShieldAlert },
        { id: 'ai', label: t.navAi, icon: Cpu },
        { id: 'guardrails', label: t.navGuardrails, icon: ShieldCheck },
      ],
    },
    {
      id: 'investigate',
      titleEn: 'Investigate & Hunt',
      titleTh: 'สืบค้นและล่าภัยคุกคาม',
      items: [
        { id: 'explorer', label: t.navExplorer, icon: Search },
        { id: 'hunting', label: t.navHunting, icon: Crosshair },
        { id: 'graph', label: t.navGraph, icon: Network },
        { id: 'mitre', label: t.navMitre, icon: Grid3x3 },
      ],
    },
    {
      id: 'detections',
      titleEn: 'Detections & Posture',
      titleTh: 'กฎตรวจจับและจุดเสี่ยง',
      items: [
        { id: 'rules', label: t.navRules, icon: FileCode },
        { id: 'decoders', label: t.navDecoders, icon: Workflow },
        { id: 'decoderStudio', label: t.navDecoderStudio, icon: PencilRuler },
        { id: 'posture', label: t.navPosture, icon: ShieldCheck },
        { id: 'agents', label: t.navAgents, icon: Server },
        { id: 'fim', label: t.navFim, icon: FileCheck2 },
        { id: 'ot', label: t.navOt, icon: Factory },
      ],
    },
    {
      id: 'governance',
      titleEn: 'Compliance & WORM',
      titleTh: 'กำกับดูแลและพยานหลักฐาน',
      items: [
        { id: 'compliance', label: t.navCompliance, icon: Scale },
        { id: 'audit', label: t.navAudit, icon: ClipboardList },
      ],
    },
    {
      id: 'platform',
      titleEn: 'Platform & Admin',
      titleTh: 'แพลตฟอร์มและตั้งค่า',
      items: [
        { id: 'deployment', label: t.navDeployment, icon: Boxes },
        { id: 'integrations', label: t.navIntegrations, icon: CloudCog },
        { id: 'settings', label: t.navSettings, icon: Settings },
      ],
    },
  ];

  const visibleGroups = navGroups
    .map((group) => ({
      ...group,
      items: group.items.filter(
        (item) => canAccessTab(user, item.id) && (item.id !== 'ot' || isOtNavVisible(showOtSidebar, activeTab))
      ),
    }))
    .filter((group) => group.items.length > 0);
  const grantedPermCount = getEffectivePermissions(user).length;
  const totalPermCount = ALL_PERMISSION_CODES.length;

  const healthy = !hasSystemWarning && status?.status === 'Operational';

  const chainLabel = status
    ? status.chainIntact
      ? 'Verified'
      : 'Unverified'
    : 'Unavailable';

  const sidebarContent = (
    <div className="flex flex-col h-full w-full select-none">
      {/* Brand Header */}
      <div className="h-14 px-5 flex items-center justify-between border-b border-[var(--border-hairline)] shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <img
            src="/logo.png"
            alt="ALAK"
            className="w-6 h-6 object-contain shrink-0"
          />
          <span className="text-sm font-semibold tracking-tight text-[var(--ink-primary)] truncate">
            {t.brandName}
          </span>
          {formatEditionBadge(edition) && (
            <span className="px-1.5 py-0.5 text-[9px] font-semibold rounded-[2px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] shrink-0">
              {formatEditionBadge(edition)}
            </span>
          )}
        </div>

        {onCloseMobile && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="lg:hidden p-1.5 text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* Grouped Route Navigation (5 SOC domains; wraps cleanly without ellipsis truncation) */}
      <nav aria-label="Main navigation" className="flex-1 overflow-y-auto py-2 px-3 space-y-2">
        {visibleGroups.map((group) => (
          <div key={group.id} className="space-y-0.5">
            <div className="px-2.5 pb-1 text-[11px] font-medium text-[var(--ink-muted)]">
              {lang === 'th' ? group.titleTh : group.titleEn}
            </div>
            {group.items.map((item) => {
              const Icon = item.icon;
              const isActive = !activeExtensionId && activeTab === item.id;
              return (
                <a
                  key={item.id}
                  href={TAB_ROUTES[item.id]}
                  onClick={(e) => {
                    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                    e.preventDefault();
                    onTabChange(item.id);
                    onCloseMobile?.();
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`w-full flex items-center gap-2.5 px-2.5 py-[5px] rounded-[3px] text-left text-[13px] leading-snug transition-colors duration-150 cursor-pointer ${
                    isActive
                      ? 'bg-[var(--bg-elevated)] shadow-[inset_2px_0_0_var(--accent-dispatch)] text-[var(--ink-primary)] font-medium'
                      : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] hover:bg-[var(--bg-surface)] font-normal'
                  }`}
                >
                  <Icon
                    className={`w-4 h-4 shrink-0 ${
                      isActive ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-muted)]'
                    }`}
                  />
                  <span className="break-words">{item.label}</span>
                </a>
              );
            })}
          </div>
        ))}
        {enabledExtensions.length > 0 && onSelectExtension && (
          <div className="space-y-0.5">
            <div className="px-2.5 pb-1 text-[11px] font-medium text-[var(--ink-muted)]">
              {enabledExtensions[0]?.groupLabel ?? 'Extensions'}
            </div>
            {enabledExtensions.map((ext) => {
              const isActive = activeExtensionId === ext.id;
              return (
                <a
                  key={ext.id}
                  href={ext.routePath}
                  onClick={(e) => {
                    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                    e.preventDefault();
                    onSelectExtension(ext);
                    onCloseMobile?.();
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`w-full flex items-center gap-2.5 px-2.5 py-[5px] rounded-[3px] text-left text-[13px] leading-snug transition-colors duration-150 cursor-pointer ${
                    isActive
                      ? 'bg-[var(--bg-elevated)] shadow-[inset_2px_0_0_var(--accent-dispatch)] text-[var(--ink-primary)] font-medium'
                      : 'text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] hover:bg-[var(--bg-surface)] font-normal'
                  }`}
                >
                  <Layers
                    className={`w-4 h-4 shrink-0 ${
                      isActive ? 'text-[var(--accent-dispatch)]' : 'text-[var(--ink-muted)]'
                    }`}
                  />
                  <span className="break-words">{ext.navLabel}</span>
                </a>
              );
            })}
          </div>
        )}
      </nav>

      {/* Bottom Custody & Operator Readout (flat hairline rows, no nested boxes) */}
      <div className="mt-auto border-t border-[var(--border-hairline)] px-5 py-2.5 space-y-2">
        {/* One line while all is well; opens by itself when one of these is wrong. */}
        <details open={status?.status !== 'Operational'}>
          <summary className="flex items-center gap-2 text-xs text-[var(--ink-secondary)] cursor-pointer rounded-[3px]">
            <span
              aria-hidden="true"
              className={`w-2 h-2 rounded-full shrink-0 ${healthy ? 'bg-[var(--state-verified)]' : 'bg-[var(--state-critical)]'}`}
            />
            {healthy ? t.sidebarHealthy : t.sidebarNeedsAttention}
          </summary>
        <dl className="space-y-2 text-xs mt-3">
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">{t.engineStatus}</dt>
            <dd>
              <span className={`stamp ${status?.status === 'Operational' ? 'stamp-verified' : status ? 'stamp-warning' : 'stamp-critical'}`}>
                {status ? status.status : 'Offline'}
              </span>
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">{t.wormSeal}</dt>
            <dd
              className={`font-tabular text-[11px] font-semibold ${
                status?.chainIntact ? 'text-[var(--state-verified)]' : 'text-[var(--ink-secondary)]'
              }`}
            >
              {chainLabel}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">{t.retention}</dt>
            <dd className="font-tabular text-[11px] text-[var(--ink-primary)]">
              {status?.wormRetentionDays != null ? `${status.wormRetentionDays} ${t.days}` : 'N/A'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">{t.sigmaRules}</dt>
            <dd className="font-tabular text-[11px] text-[var(--ink-primary)]">
              {status?.activeSigmaRules != null ? `${status.activeSigmaRules}` : 'N/A'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-[var(--ink-muted)]">{t.controlPlane}</dt>
            <dd
              className={`font-tabular text-[11px] truncate ${
                status?.controlPlaneHealthy === false
                  ? 'text-[var(--state-critical)] font-semibold'
                  : status?.controlPlaneBackend === 'PostgreSQL'
                    ? 'text-[var(--state-verified)] font-semibold'
                    : 'text-[var(--ink-primary)]'
              }`}
              title={status?.controlPlaneBackend ?? 'N/A'}
            >
              {status?.controlPlaneBackend ?? 'N/A'}
            </dd>
          </div>
        </dl>
        </details>

        {user && (
          <div className="flex items-baseline justify-between gap-2">
            <div className="text-xs font-medium text-[var(--ink-primary)] truncate">{user.fullName}</div>
            <div
              className="text-[11px] text-[var(--ink-muted)] shrink-0"
              title={fmt(tr(lang).sidebarOfGranularPermissionsGranted, { grantedPermCount, totalPermCount })}
            >
              {user.role}
            </div>
          </div>
        )}

        <div className="text-[10px] text-[var(--ink-muted)] flex items-center justify-between gap-2">
          {(() => {
            const footer = getFooterLicenseDisplay(
              capabilities ?? (edition ? { edition, features: [] } : null),
            );
            if (footer.isCommercial) {
              return (
                <>
                  <span className="truncate">{footer.label}</span>
                  {footer.organization && (
                    <span className="truncate text-[var(--ink-secondary)]">{footer.organization}</span>
                  )}
                </>
              );
            }
            return (
              <>
                <span>{footer.label}</span>
                <a
                  href="https://github.com/TUMOhm/alak"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline hover:text-[var(--ink-primary)] truncate"
                >
                  {tr(lang).sidebarSource}
                </a>
              </>
            );
          })()}
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:flex w-56 bg-[var(--bg-rail)] border-r border-[var(--border-hairline)] shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {drawerMounted && (
        <div
          className="drawer fixed inset-0 z-50 lg:hidden"
          data-closing={!isMobileOpen}
          inert={!isMobileOpen}
          onAnimationEnd={(e) => {
            if (!isMobileOpen && e.animationName === 'drawer-out') setDrawerMounted(false);
          }}
        >
          <button
            type="button"
            aria-label={tr(lang).sidebarCloseMenu}
            className="drawer-scrim fixed inset-0 w-full h-full bg-black/70 border-0 p-0"
            onClick={onCloseMobile}
          />
          <div className="drawer-panel fixed inset-y-0 left-0 w-72 max-w-[85vw] bg-[var(--bg-rail)] border-r border-[var(--border-strong)] flex flex-col z-50">
            {sidebarContent}
          </div>
        </div>
      )}
    </>
  );
};
