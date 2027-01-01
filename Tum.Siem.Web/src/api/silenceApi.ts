// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { RecentRuleAlert } from '../types/siem';
import { authorizedFetch } from './oidcApi.ts';
import { parseErrorDetail } from './waveCApi.ts';

export interface Silence {
  id: string;
  name: string;
  reason: string;
  ruleId?: string | null;
  ruleIds?: string[] | null;
  titlePattern?: string | null;
  sourceIpCidr?: string | null;
  targetHost?: string | null;
  serviceName?: string | null;
  program?: string | null;
  enabled: boolean;
  createdAtUtc: string;
  expiresAtUtc: string;
  createdBy: string;
}

export type SilenceScope = Pick<Silence, 'ruleIds' | 'targetHost' | 'program' | 'sourceIpCidr'>;

/**
 * The same rules, on the same computer, by the same program. The address counts only when the program is not known:
 * it changes by itself on many networks. Null when nothing narrows it down, as that would silence a rule everywhere.
 */
export function silenceScope(alert: RecentRuleAlert): SilenceScope | null {
  const ruleIds = (alert.rules ?? []).map((r) => r.id).filter(Boolean);
  const targetHost = alert.host || undefined;
  const program = alert.program || undefined;
  const sourceIpCidr = program ? undefined : alert.clientIp || undefined;
  return ruleIds.length > 0 && (targetHost || program || sourceIpCidr) ? { ruleIds, targetHost, program, sourceIpCidr } : null;
}

async function send(path: string, method = 'GET', body?: unknown): Promise<Response> {
  const res = await authorizedFetch(`/api/alerts/suppressions${path}`, {
    method,
    ...(body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  });
  if (!res.ok) throw new Error(await parseErrorDetail(res));
  return res;
}

export const silenceApi = {
  list: async () => ((await (await send('')).json()) as { rules: Silence[] }).rules.filter((s) => s.enabled),
  create: async (scope: SilenceScope, name: string, reason: string, days: number) =>
    void (await send('', 'POST', {
      ...scope,
      name: name.slice(0, 160),
      reason,
      // A minute less: the server counts from its own clock and refuses more than 365 days.
      expiresAtUtc: new Date(Date.now() + days * 86_400_000 - 60_000).toISOString(),
    })),
  /** Switched off, not deleted: whoever may silence an alert may also undo it, and the record stays. */
  undo: async (id: string) => void (await send(`/${encodeURIComponent(id)}`, 'PUT', { enabled: false })),
};
