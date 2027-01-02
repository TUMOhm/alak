// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { expect, test } from '@playwright/test';
import { ADMIN_PASSWORD, signIn } from './helpers';

test('an alert marked as not an attack stays away for that computer and program only, until it is undone', async ({ page }) => {
  await signIn(page, 'admin', ADMIN_PASSWORD);
  const token = await page.evaluate(() => localStorage.getItem('tum_siem_token'));
  // Not the 13 digits themselves: one in ten is a valid Thai ID number, which the server masks.
  const host = `silence-${Date.now().toString(36)}`;
  const program = `/opt/${host}/bash`;

  // Critical, and often enough to be among the three that the overview lists.
  const send = async (image: string, times: number) => {
    for (let i = 0; i < times; i++) {
      const res = await page.request.post('/api/logs/ingest', {
        headers: { Authorization: `Bearer ${token}` },
        data: {
          eventName: 'PROCESS.EXEC',
          severity: 'Warning',
          payloadSanitized: `${image} -c id`,
          attributes: {
            Hostname: host,
            ParentImage: '/usr/sbin/nginx',
            Image: image,
            'logsource.product': 'linux',
            'logsource.category': 'process_creation',
          },
        },
      });
      expect(res.ok(), await res.text()).toBeTruthy();
    }
  };
  const shown = async () => {
    const res = await page.request.get('/api/dashboard/summary', { headers: { Authorization: `Bearer ${token}` } });
    const alerts = ((await res.json()).recentRuleAlerts as { host?: string; program?: string; silenced: boolean }[]);
    return alerts.filter((a) => a.host === host);
  };

  await send(program, 12);
  await page.goto('/radar');
  const row = page.locator('li', { hasText: host });
  await row.getByRole('button', { name: /^(Not an attack|ไม่ใช่การโจมตี)$/ }).click();
  const form = row.locator('form');
  await expect(form).toContainText(host);
  await expect(form).toContainText(program);
  await form.locator('button[type="submit"]').click();
  await expect(row).toHaveCount(0);

  // The same again stays silent; another program on the same computer does not.
  await send(program, 1);
  await send('/tmp/other/bash', 1);
  const after = await shown();
  expect(after.filter((a) => a.program === program).every((a) => a.silenced)).toBe(true);
  expect(after.filter((a) => a.program === '/tmp/other/bash').map((a) => a.silenced)).toEqual([false]);

  await page.goto('/response');
  const silence = page.locator('.dispatch-well', { hasText: program });
  await silence.getByRole('button').click();
  await expect(silence).toHaveCount(0);
  expect((await shown()).every((a) => !a.silenced)).toBe(true);
});
