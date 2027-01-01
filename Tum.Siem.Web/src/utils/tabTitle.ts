// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { ActiveTab } from '../components/layout/Sidebar';
import { translations, type Language } from '../i18n/translations.ts';

/** A page has the same name in the menu, the header and the browser tab. */
export function tabTitle(tab: ActiveTab, lang: Language): string {
  const t = translations[lang];
  const titles: Record<ActiveTab, string> = {
    radar: t.navRadar,
    hunting: t.navHunting,
    explorer: t.navExplorer,
    graph: t.navGraph,
    mitre: t.navMitre,
    incidents: t.navIncidents,
    response: t.navResponse,
    rules: t.navRules,
    decoders: t.navDecoders,
    decoderStudio: t.navDecoderStudio,
    posture: t.navPosture,
    agents: t.navAgents,
    fim: t.navFim,
    ot: t.navOt,
    ai: t.navAi,
    guardrails: t.navGuardrails,
    compliance: t.navCompliance,
    audit: t.navAudit,
    deployment: t.navDeployment,
    integrations: t.navIntegrations,
    settings: t.navSettings,
  };
  return titles[tab];
}
