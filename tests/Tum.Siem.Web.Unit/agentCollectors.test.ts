// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import test from 'node:test';
import assert from 'node:assert/strict';
import { countCollectors, sortCollectors } from '../../Tum.Siem.Web/src/components/agents/agentCollectors.ts';
import { operationsApi } from '../../Tum.Siem.Web/src/api/operationsApi.ts';

const collectors = [
  { name: 'YARA', state: 'off' },
  { name: 'Log files', state: 'running' },
  { name: 'Kernel sensor', state: 'unavailable', reason: 'bpftrace 0.14.0 is too old' },
  { name: 'File integrity', state: 'stopped' },
  { name: 'New one', state: 'something later' },
];

test('collectors that do not work come first and those that are off come after the running ones', () => {
  assert.deepEqual(sortCollectors(collectors).map((c) => c.name), ['File integrity', 'Kernel sensor', 'Log files', 'YARA', 'New one']);
});

test('a collector that is off is no failure, and an agent without the list has no count', () => {
  assert.deepEqual(countCollectors(collectors), { running: 1, on: 4, failed: 2 });
  assert.deepEqual(countCollectors([]), { running: 0, on: 0, failed: 0 });
  assert.equal(countCollectors(undefined), null);
  assert.equal(countCollectors(null), null);
});

test('the list of agents keeps the collectors that the server sends', async (t) => {
  const g = globalThis as Record<string, unknown>;
  const before = { localStorage: g.localStorage, fetch: g.fetch };
  t.after(() => Object.assign(g, before));
  g.localStorage = { getItem: () => null, setItem: () => undefined, removeItem: () => undefined };
  g.fetch = async () => new Response(JSON.stringify({ agents: [{ agentId: 'a', collectors }, { agentId: 'old' }] }), { headers: { 'content-type': 'application/json' } });
  const { agents } = await operationsApi.getAgents();
  assert.equal(countCollectors(agents[0].collectors)?.failed, 2);
  assert.equal(agents[1].collectors, null);
});
