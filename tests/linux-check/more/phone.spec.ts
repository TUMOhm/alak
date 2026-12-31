// Throwaway: every view at phone width: content is there and the page does not scroll sideways.
import { test, expect } from '@playwright/test';
import { ADMIN_PASSWORD, VIEWS, signIn } from './helpers';
test('phone width', async ({ page }) => {
  test.setTimeout(300_000); const bad: string[] = []; page.on('pageerror', (e) => bad.push(`${page.url()} ${e.message}`));
  await signIn(page, 'admin', ADMIN_PASSWORD); await page.setViewportSize({ width: 390, height: 844 });
  for (const v of VIEWS) {
    await page.goto(`/${v}`); await page.waitForTimeout(1500); await expect(page.locator('main')).toBeVisible();
    const w = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth); if (w > 1) bad.push(`${v} is ${w} px too wide`);
  }
  expect(bad).toEqual([]);
});
