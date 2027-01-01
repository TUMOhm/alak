// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { GuardrailPack, GuardrailRule } from '../../api/guardrailApi.ts';

/** What the server accepts per stage (GuardrailService.cs); it has the last word. */
export const STAGES: Record<string, { fields: string[]; effects: string[] }> = {
  'pre-llm': { fields: ['text', 'destination', 'provider', 'model', 'purpose'], effects: ['warn', 'deny'] },
  'pre-action': {
    fields: ['action', 'target', 'source', 'playbook', 'severity', 'client-ip', 'user', 'host', 'alert'],
    effects: ['warn', 'require_approval', 'deny'],
  },
};

/** Fields that only ever hold one of a few values, shown as an example. */
export const VALUES: Record<string, string> = {
  destination: 'local / external',
  purpose: 'analysis / hunt-query',
  source: 'playbook / ai',
};

export const MAX_RULES = 100;

export const NEW_RULE: GuardrailRule = { id: '', stage: 'pre-llm', effect: 'warn', description: '', match: { text: '' } };

/** Moves a rule to another stage: conditions that stage does not have go, and an effect it does not have becomes the strictest. */
export function withStage(rule: GuardrailRule, stage: string): GuardrailRule {
  const { fields, effects } = STAGES[stage];
  const kept = Object.entries(rule.match).filter(([field]) => fields.includes(field));
  return {
    ...rule,
    stage,
    effect: effects.includes(rule.effect) ? rule.effect : 'deny',
    match: kept.length > 0 ? Object.fromEntries(kept) : { [fields[0]]: '' },
  };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Reads an exported file. Null when it is not a rule file at all. Unknown and missing properties stay as they are, so
 * the server names a misspelt one instead of this page quietly dropping it; `isPack` has to hold before the rules are shown.
 */
export function parsePack(text: string): GuardrailPack | null {
  let value: unknown;
  try {
    value = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return null;
  }
  const ruleShaped = isRecord(value) && Array.isArray(value.rules) && value.rules.every(isRecord);
  return ruleShaped ? (value as unknown as GuardrailPack) : null;
}

/** Whether every rule has what this page shows, under the names it uses. */
export const isPack = (pack: GuardrailPack): boolean =>
  pack.rules.every(
    (rule) =>
      [rule.id, rule.stage, rule.effect].every((v) => typeof v === 'string') &&
      (rule.description == null || typeof rule.description === 'string') &&
      isRecord(rule.match) &&
      Object.values(rule.match).every((v) => typeof v === 'string'),
  );

export const samePack = (a: GuardrailPack | null, b: GuardrailPack | null): boolean => JSON.stringify(a) === JSON.stringify(b);
