// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NEW_PLAYBOOK, toRequest, trialResult } from '../../Tum.Siem.Web/src/components/response/soarState.ts';
import type { SoarRun } from '../../Tum.Siem.Web/src/api/soarApi.ts';
import { canAccessTab } from '../../Tum.Siem.Web/src/utils/permissions.ts';
import type { UserProfile } from '../../Tum.Siem.Web/src/types/auth.ts';

const lists = { ruleIds: 'web-sqli, web-xss\nweb-sqli', standardActions: '', neverBlock: '198.51.100.0/24\n\n203.0.113.7' };

test('a containment playbook always asks for approval and "off" sends no autoBlock', () => {
  const sent = toRequest({ ...NEW_PLAYBOOK, id: ' sqli ', requiresApproval: false, autoBlock: null }, lists);
  assert.equal(sent.requiresApproval, true);
  assert.equal(sent.id, 'sqli');
  assert.deepEqual(sent.trigger.ruleIds, ['web-sqli', 'web-xss']);
  assert.ok(!('autoBlock' in JSON.parse(JSON.stringify(sent))));
});

test('a notify-only playbook may run without approval, and the never-block list is split', () => {
  const autoBlock = { mode: 'trial', minutes: 15, minDetections: 3, windowMinutes: 10, maxPerHour: 10, neverBlock: [] };
  const sent = toRequest({ ...NEW_PLAYBOOK, steps: [{ action: 'notify', target: 'client-ip' }], requiresApproval: false, autoBlock }, lists);
  assert.equal(sent.requiresApproval, false);
  assert.deepEqual(sent.autoBlock?.neverBlock, ['198.51.100.0/24', '203.0.113.7']);
});

test('a trial counts only its own would-be blocks, and a rejected one as wrong', () => {
  const run = (playbookId: string, status: string, autoDecision?: string) => ({ playbookId, status, autoDecision }) as SoarRun;
  const runs = [
    run('a', 'rejected', 'would-block'),
    run('a', 'completed', 'would-block'),
    run('a', 'awaiting-approval', 'would-block'),
    run('a', 'rejected', 'held'),
    run('b', 'rejected', 'would-block'),
  ];
  assert.deepEqual(trialResult(runs, 'a'), { total: 3, decided: 2, wrong: 1 });
});

test('whoever may approve a run can open the page', () => {
  const user = (permissions: string[]) => ({ permissions }) as unknown as UserProfile;
  assert.equal(canAccessTab(user(['incidents:write']), 'response'), true);
  assert.equal(canAccessTab(user(['alerts:read']), 'response'), true);
  assert.equal(canAccessTab(user(['incidents:read']), 'response'), false);
});
