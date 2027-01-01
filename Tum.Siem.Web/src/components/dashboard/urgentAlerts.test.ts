// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import type { TumLogEntry } from '../../types/siem';
import { urgentAlerts } from './urgentAlerts.ts';
import { threatName } from './threatName.ts';

const alert = (logId: string, clientIp: string, ruleTitle: string, level: string) => ({ logId, clientIp, ruleTitle, level });
const event = (logId: string, severity: string) =>
  ({ logId, clientIp: 'c', severity, eventName: 'E', securityThreats: [] }) as unknown as TumLogEntry;

test('groups by rule and source, worst first, and leaves out everything below High', () => {
  const rules = [
    alert('1', 'a', 'Brute force', 'High'),
    alert('2', 'a', 'Brute force', 'High'),
    alert('3', 'b', 'Sudoers', 'Critical'),
    alert('4', 'a', 'Noise', 'Medium'),
  ];
  const events = [event('3', 'Critical'), event('5', 'Warning'), event('6', 'Critical')];
  assert.deepEqual(
    urgentAlerts(rules, events).map((g) => [g.title, g.level, g.count, g.logId]),
    [['Sudoers', 'Critical', 1, '3'], ['E', 'Critical', 1, '6'], ['Brute force', 'High', 2, '1']],
  );
  assert.equal(urgentAlerts(rules, events, 1).length, 1);
  assert.deepEqual(urgentAlerts(), []);
});

test('what was marked as not an attack is gone, and does not come back as a plain critical event', () => {
  const silenced = { ...alert('3', 'b', 'Sudoers', 'Critical'), silenced: true };
  assert.deepEqual(urgentAlerts([silenced], [event('3', 'Critical')]), []);
});

test('the same rule on two computers makes two entries, as each is silenced by itself', () => {
  const on = (logId: string, host: string) => ({ ...alert(logId, 'a', 'Sudoers', 'Critical'), host });
  assert.deepEqual(urgentAlerts([on('1', 'pc-1'), on('2', 'pc-2'), on('3', 'pc-1')]).map((g) => [g.host, g.count]), [['pc-1', 2], ['pc-2', 1]]);
});

test('an attack stays listed after quiet events fill the live feed', () => {
  const quiet = Array.from({ length: 25 }, (_, i) => event(`q${i}`, 'Information'));
  assert.equal(urgentAlerts([alert('1', 'a', 'Sudoers', 'Critical')], quiet)[0].logId, '1');
});

test('a critical event without a rule leaves with the feed, so the empty text only speaks for the rules', () => {
  const critical = event('c1', 'Critical');
  const quiet = Array.from({ length: 25 }, (_, i) => event(`q${i}`, 'Information'));
  assert.equal(urgentAlerts([], [critical]).length, 1);
  assert.equal(urgentAlerts([], quiet).length, 0);
  for (const [lang, rule] of [['en', 'rule'], ['th', 'กฎ']]) {
    const text = JSON.parse(readFileSync(new URL(`../../i18n/locales/${lang}.json`, import.meta.url), 'utf8'));
    for (const key of ['urgentNone', 'urgentNoneRecent']) assert.ok(text[key].includes(rule), `${lang} ${key}`);
  }
});

test('threat numbers from the server get a name', () => {
  assert.equal(threatName(1), 'SQL injection');
  assert.equal(threatName('T1190'), 'T1190');
});
