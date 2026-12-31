// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import { it } from 'node:test';
import { complianceApi } from '../../Tum.Siem.Web/src/api/complianceApi.ts';

it('verifyWorm polls a background verification until its verdict', async (t) => {
  const answers = [
    { status: 202, body: { jobId: 'j1', state: 'running', percentComplete: 0 } },
    { status: 200, body: { jobId: 'j1', state: 'running', percentComplete: 40 } },
    { status: 200, body: { jobId: 'j1', state: 'completed', percentComplete: 100, result: { chainIntact: false, checkedEntries: 7 } } },
    { status: 202, body: { jobId: 'j2', state: 'failed', percentComplete: 10 } },
  ];
  const calls: { url: string; prefer: string | null }[] = [];
  const originalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => 'jwt-worm-token' } });
  t.after(() => {
    if (originalStorage) Object.defineProperty(globalThis, 'localStorage', originalStorage);
    else delete (globalThis as { localStorage?: Storage }).localStorage;
  });
  t.mock.method(globalThis, 'fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), prefer: new Headers(init?.headers).get('Prefer') });
    const { status, body } = answers.shift()!;
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  });

  const seen: number[] = [];
  const result = await complianceApi.verifyWorm((p) => seen.push(p), undefined, 0);
  assert.equal(result.chainIntact, false);
  assert.deepEqual(seen, [0, 40]);
  assert.equal(calls.length, 3);
  assert.equal(calls[0].prefer, 'respond-async');
  assert.match(calls[2].url, /worm\/verify\/j1$/);
  await assert.rejects(complianceApi.verifyWorm(undefined, undefined, 0), /failed/);
});
