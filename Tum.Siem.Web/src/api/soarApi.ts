// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch } from './oidcApi.ts';
import { parseErrorDetail } from './waveCApi.ts';

export interface SoarStep {
  action: string;
  target: string;
}

export interface SoarAutoBlock {
  mode: string;
  minutes: number;
  minDetections: number;
  windowMinutes: number;
  maxPerHour: number;
  neverBlock: string[];
}

export interface SoarPlaybook {
  id: string;
  name: string;
  enabled: boolean;
  trigger: { ruleIds: string[]; standardActions: string[]; minSeverity?: string | null };
  steps: SoarStep[];
  requiresApproval: boolean;
  slaMinutes: number;
  webhookUrl?: string | null;
  autoBlock?: SoarAutoBlock | null;
}

export interface SoarStepResult {
  action: string;
  target: string;
  succeeded: boolean;
  detail: string;
  callbackStatus?: string | null;
  callbackDetail?: string | null;
}

export interface SoarRun {
  id: string;
  playbookId: string;
  playbookName: string;
  alertTitle: string;
  alertSeverity: string;
  clientIp?: string | null;
  userId?: string | null;
  host?: string | null;
  status: string;
  createdAtUtc: string;
  slaDueUtc: string;
  escalated: boolean;
  decidedBy?: string | null;
  justification?: string | null;
  autoDecision?: string | null;
  autoReason?: string | null;
  results: SoarStepResult[];
  definition: SoarPlaybook;
}

export interface SoarBlock {
  runId: string;
  playbookId: string;
  ip: string;
  automatic: boolean;
  trial: boolean;
  blockedAtUtc: string;
  expiresAtUtc?: string | null;
  releasedAtUtc?: string | null;
  releasedBy?: string | null;
  releaseFailures: number;
  unconfirmed: boolean;
}

async function send(path: string, method = 'GET', body?: unknown): Promise<Response> {
  const res = await authorizedFetch(`/api/soar/${path}`, {
    method,
    ...(body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  });
  if (!res.ok) throw new Error(await parseErrorDetail(res));
  return res;
}

export const soarApi = {
  getPlaybooks: async () => (await (await send('playbooks')).json()) as SoarPlaybook[],
  savePlaybook: async (p: SoarPlaybook) =>
    (await (await send(`playbooks/${encodeURIComponent(p.id)}`, 'PUT', p)).json()) as SoarPlaybook,
  deletePlaybook: async (id: string) => void (await send(`playbooks/${encodeURIComponent(id)}`, 'DELETE')),
  getRuns: async () => (await (await send('runs')).json()) as SoarRun[],
  decide: async (runId: string, decision: 'approve' | 'reject', justification: string) =>
    (await (await send(`runs/${encodeURIComponent(runId)}/${decision}`, 'POST', { justification })).json()) as SoarRun,
  getBlocks: async () => (await (await send('blocks')).json()) as SoarBlock[],
  releaseBlock: async (runId: string) =>
    (await (await send(`blocks/${encodeURIComponent(runId)}/release`, 'POST')).json()) as SoarBlock,
};
