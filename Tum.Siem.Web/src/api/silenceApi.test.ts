// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { silenceScope } from './silenceApi.ts';

const alert = { logId: '1', ruleTitle: 'T', level: 'Critical', clientIp: '10.0.0.5', rules: [{ id: 'r1', title: 'T', level: 'Critical' }] };

test('an alert is silenced for its computer and program, or its address, and never everywhere', () => {
  assert.deepEqual(silenceScope({ ...alert, host: 'PC-1', program: 'b.exe' }), {
    ruleIds: ['r1'], targetHost: 'PC-1', program: 'b.exe', sourceIpCidr: undefined,
  });
  assert.equal(silenceScope({ ...alert, host: 'fw' })?.sourceIpCidr, '10.0.0.5');
  assert.equal(silenceScope({ ...alert, clientIp: null }), null);
  assert.equal(silenceScope({ ...alert, rules: [] }), null);
  assert.equal(silenceScope({ ...alert, rules: undefined }), null);
});
