// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { SoarPlaybook, SoarRun, SoarStep } from '../../api/soarApi.ts';

/** Every action except notify changes something outside the SIEM; the server makes those wait for an analyst. */
export const isContainment = (step: SoarStep): boolean => step.action !== 'notify';

export const NEW_PLAYBOOK: SoarPlaybook = {
  id: '',
  name: '',
  enabled: true,
  trigger: { ruleIds: [], standardActions: [], minSeverity: null },
  steps: [{ action: 'block-ip', target: 'client-ip' }],
  requiresApproval: true,
  slaMinutes: 15,
  webhookUrl: null,
};

/** A form keeps lists as typed text; splitting on every keystroke would eat the separator. */
export const splitList = (text: string): string[] => [...new Set(text.split(/[\s,]+/).filter(Boolean))];

/** What the server expects: a containment playbook always requires approval, and "off" sends no autoBlock at all. */
export function toRequest(
  draft: SoarPlaybook,
  lists: { ruleIds: string; standardActions: string; neverBlock: string },
): SoarPlaybook {
  return {
    ...draft,
    id: draft.id.trim(),
    name: draft.name.trim(),
    trigger: {
      ruleIds: splitList(lists.ruleIds),
      standardActions: splitList(lists.standardActions),
      minSeverity: draft.trigger.minSeverity || null,
    },
    requiresApproval: draft.requiresApproval || draft.steps.some(isContainment),
    webhookUrl: draft.webhookUrl?.trim() || null,
    autoBlock: draft.autoBlock ? { ...draft.autoBlock, neverBlock: splitList(lists.neverBlock) } : undefined,
  };
}

/** Blocks a trial would have made, how many an analyst has decided, and how many of those were wrong. */
export function trialResult(runs: SoarRun[], playbookId: string): { total: number; decided: number; wrong: number } {
  const trial = runs.filter((r) => r.playbookId === playbookId && r.autoDecision === 'would-block');
  return {
    total: trial.length,
    decided: trial.filter((r) => r.status !== 'awaiting-approval').length,
    wrong: trial.filter((r) => r.status === 'rejected').length,
  };
}
