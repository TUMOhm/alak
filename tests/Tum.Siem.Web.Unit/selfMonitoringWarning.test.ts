// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hasSelfMonitoringWarning } from '../../Tum.Siem.Web/src/utils/selfMonitoringFreshness.ts';

const now = Date.parse('2026-12-28T12:00:00Z');
const clear = {
  activeConditionCount: 0,
  silentAssets: [],
  conditions: [{ status: 'healthy' }],
  lastEvaluatedAtUtc: '2026-12-28T11:59:50Z',
  thresholds: { checkIntervalSeconds: 60 },
};

test('the sidebar says all is well only without an issue in a fresh snapshot', () => {
  assert.equal(hasSelfMonitoringWarning(clear, now), false);
  assert.equal(hasSelfMonitoringWarning(null, now), false);
  assert.equal(hasSelfMonitoringWarning({ ...clear, activeConditionCount: 1 }, now), true);
  assert.equal(hasSelfMonitoringWarning({ ...clear, silentAssets: [{}] }, now), true);
  assert.equal(hasSelfMonitoringWarning({ ...clear, conditions: [{ status: 'error' }] }, now), true);
  assert.equal(hasSelfMonitoringWarning({ ...clear, lastEvaluatedAtUtc: '2026-12-28T11:00:00Z' }, now), true);
});
