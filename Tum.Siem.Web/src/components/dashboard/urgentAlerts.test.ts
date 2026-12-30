// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { TumLogEntry } from '../../types/siem';
import { urgentAlerts } from './urgentAlerts.ts';

const ev = (logId: string, clientIp: string, severity = 'Warning') =>
  ({ logId, clientIp, severity, eventName: 'E', securityThreats: [] }) as unknown as TumLogEntry;

test('groups by rule and source, worst first, and leaves out everything below High', () => {
  const events = [ev('1', 'a'), ev('2', 'a'), ev('3', 'b'), ev('4', 'a'), ev('5', 'c'), ev('6', 'c', 'Critical')];
  const rules = [
    { logId: '1', ruleTitle: 'Brute force', level: 'High' },
    { logId: '2', ruleTitle: 'Brute force', level: 'High' },
    { logId: '3', ruleTitle: 'Sudoers', level: 'Critical' },
    { logId: '4', ruleTitle: 'Noise', level: 'Medium' },
  ];
  assert.deepEqual(
    urgentAlerts(events, rules).map((g) => [g.title, g.level, g.count, g.event.logId]),
    [['Sudoers', 'Critical', 1, '3'], ['E', 'Critical', 1, '6'], ['Brute force', 'High', 2, '1']],
  );
  assert.equal(urgentAlerts(events, rules, 1).length, 1);
  assert.deepEqual(urgentAlerts([], undefined), []);
});
