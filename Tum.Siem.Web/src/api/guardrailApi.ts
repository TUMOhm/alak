// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { authorizedFetch } from './oidcApi.ts';
import { parseErrorDetail } from './waveCApi.ts';

export interface GuardrailRule {
  id: string;
  stage: string;
  effect: string;
  description?: string | null;
  /** Field name to regular expression. Every one must match. */
  match: Record<string, string>;
}

/** The tenant's own policy service, asked after the rules; its answer can only tighten. */
export interface GuardrailWebhook {
  url: string;
  stages: string[];
  /** deny or allow: what counts when no valid answer comes in time. */
  onError: string;
  timeoutMs: number;
}

export interface GuardrailPack {
  rules: GuardrailRule[];
  /** observe, suggest or assist: what the AI may set in motion on its own. */
  autonomy: string;
  webhook?: GuardrailWebhook;
  /** Sent when a change loosens the saved rules; the server seals it in the ledger and never returns it. */
  justification?: string;
}

/** The change loosens the saved rules, so the server wants a written reason. */
export class GovernanceConflict extends Error {
  readonly conflicts: string[];
  constructor(message: string, conflicts: string[]) {
    super(message);
    this.conflicts = conflicts;
  }
}

export interface GuardrailVerdict {
  effect: string;
  ruleIds: string[];
  reason?: string | null;
}

export interface AiDecisionEntry {
  logId: string;
  timestampUtc: string;
  eventName: string;
  actor?: string | null;
  detail: string;
  tamperProofHash: string;
  previousEntryHash: string;
}

export interface AiDecisionTrail {
  analysisId: string;
  /** Whether the whole ledger verified in the pass that read these entries. */
  chainIntact: boolean;
  entries: AiDecisionEntry[];
}

/** A misspelt property comes back as a validation problem, which names it in "errors" and not in "detail". */
async function errorOf(res: Response): Promise<Error> {
  const body = (await res.clone().json().catch(() => null)) as { errors?: Record<string, string[]>; conflicts?: string[] } | null;
  if (res.status === 409 && body?.conflicts) return new GovernanceConflict(await parseErrorDetail(res), body.conflicts);
  const all = Object.entries(body?.errors ?? {});
  const inJson = all.filter(([key]) => key.startsWith('$')); // beside these the server only adds "The request field is required."
  const errors = (inJson.length > 0 ? inJson : all).flatMap(([, messages]) => messages);
  return new Error(errors.length > 0 ? errors.join(' ') : await parseErrorDetail(res));
}

/** Someone else saved other rules since this page read them; nothing was saved. */
export class RulesChanged extends Error {}

/** The saved rules and the version the server gave them. Null rules: it cannot read them and denies everything until they are saved again. */
export interface SavedRules {
  pack: GuardrailPack | null;
  version: string;
}

async function send(path: string, method: string, body: unknown, version?: string): Promise<Response> {
  const res = await authorizedFetch(`/api/ai/${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(version ? { 'If-Match': version } : {}) },
    body: JSON.stringify(body),
  });
  if (res.status === 412) throw new RulesChanged();
  if (!res.ok) throw await errorOf(res);
  return res;
}

export const guardrailApi = {
  getPack: async (): Promise<SavedRules> => {
    const res = await authorizedFetch('/api/ai/guardrails');
    if (!res.ok && res.status !== 409) throw await errorOf(res);
    return { pack: res.ok ? ((await res.json()) as GuardrailPack) : null, version: res.headers.get('ETag') ?? '' };
  },
  /** Replaces the rules only while they are still the given version. */
  savePack: async (pack: GuardrailPack, version: string) => {
    const res = await send('guardrails', 'PUT', pack, version);
    return { pack: (await res.json()) as GuardrailPack, version: res.headers.get('ETag') ?? '' };
  },
  dryRun: async (pack: GuardrailPack, stage: string, fields: Record<string, string>) =>
    (await (await send('guardrails/dry-run', 'POST', { pack, stage, fields })).json()) as GuardrailVerdict,
  /** One analysis, or 'guardrails' for the latest verdicts and rule changes. */
  getDecisions: async (analysisId: string): Promise<AiDecisionTrail> => {
    const res = await authorizedFetch(`/api/ai/decisions/${encodeURIComponent(analysisId)}`);
    if (!res.ok) throw await errorOf(res);
    return (await res.json()) as AiDecisionTrail;
  },
};
