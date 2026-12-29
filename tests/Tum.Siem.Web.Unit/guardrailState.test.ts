// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isPack, NEW_RULE, parsePack, withStage } from '../../Tum.Siem.Web/src/components/guardrails/guardrailState.ts';
import { canAccessTab } from '../../Tum.Siem.Web/src/utils/permissions.ts';
import type { UserProfile } from '../../Tum.Siem.Web/src/types/auth.ts';

test('a rule that moves to another stage never gets weaker there', () => {
  const action = { ...NEW_RULE, stage: 'pre-action', effect: 'require_approval', match: { action: '^block-ip$' } };
  const moved = withStage(action, 'pre-llm');
  assert.equal(moved.effect, 'deny');
  assert.deepEqual(moved.match, { text: '' }); // empty, so the form asks for it before the rule can be used
  assert.equal(withStage({ ...action, effect: 'warn' }, 'pre-llm').effect, 'warn');
  assert.equal(withStage(action, 'post-action').effect, 'warn'); // all there is: nothing is left to stop
});

test('an import keeps a misspelt property for the server to refuse, and rejects what is not a rule file', () => {
  const rule = { id: 'no-falcon', stage: 'pre-llm', effect: 'deny', match: { text: 'falcon' } };
  const misspelt = JSON.stringify({ rules: [{ ...rule, efect: 'warn' }], autonomy: 'observe' });
  assert.equal(JSON.stringify(parsePack('\uFEFF' + misspelt, 'assist')), misspelt);
  assert.equal(parsePack(JSON.stringify({ rules: [rule] }), 'observe')?.autonomy, 'observe'); // an older file has no level
  for (const bad of ['', '[]', 'null', '{}', '{"rules":{}}', '{"rules":[null]}', '{"rules":[],"autonomy":2}', '{"rules":[],"webhook":{"url":"https://x"}}']) {
    assert.equal(parsePack(bad, 'suggest'), null, bad);
  }
  assert.equal(isPack({ rules: [rule], autonomy: 'suggest' }), true);
  for (const change of [{ effect: undefined, efect: 'deny' }, { match: { text: 1 } }, { match: undefined }, { id: undefined, Id: 'no-falcon' }]) {
    const pack = parsePack(JSON.stringify({ rules: [{ ...rule, ...change }] }), 'suggest');
    assert.ok(pack); // the server gets to name what is wrong
    assert.equal(isPack(pack), false, JSON.stringify(change));
  }
});

test('the guardrail page needs both permissions the API asks for', () => {
  const user = (permissions: string[]) => ({ permissions }) as unknown as UserProfile;
  assert.equal(canAccessTab(user(['ai:configure', 'alerts:manage']), 'guardrails'), true);
  assert.equal(canAccessTab(user(['ai:configure']), 'guardrails'), false);
  assert.equal(canAccessTab(user(['alerts:manage']), 'guardrails'), false);
});
