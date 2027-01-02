// Throwaway: what somebody sees who opens the path alert and traces it back.
import { createRequire } from 'node:module';
const { chromium } = createRequire(process.env.NODE_PATH + '/x.js')('@playwright/test');
const pw = process.env.TUM_ADMIN_PASSWORD, B = 'http://127.0.0.1:5200'; let bad = 0;
const must = (ok, what) => { console.log((ok ? 'PASS | ' : 'FAIL | ') + what); if (!ok) bad++; };
const b = await chromium.launch();
for (const [lang, size] of [['en', { width: 1280, height: 900 }], ['th', { width: 390, height: 844 }]]) {
  const c = await b.newContext({ viewport: size, locale: lang === 'th' ? 'th-TH' : 'en-US' }), p = await c.newPage(); const errors = []; p.on('pageerror', (e) => errors.push(String(e)));
  const shot = (n) => p.screenshot({ path: `${process.env.SHOTS}/${lang}-${n}.png` });
  try {
    await p.goto(B + '/'); await p.locator('#login-username').waitFor({ timeout: 20000 });
    await p.fill('#login-username', 'admin'); await p.fill('#login-password', pw); await p.click('form button[type="submit"]');
    const tour = p.locator('button[aria-label="Close tour"], button[aria-label="ปิดทัวร์"]'); if (await tour.waitFor({ timeout: 6000 }).then(() => true, () => false)) await tour.click();
    const row = p.locator('li', { hasText: 'Attack path:' }).first(); await row.waitFor({ timeout: 30000 }); must(true, `${lang}: the path alert is in the urgent list`); await shot('1-list');
    await row.locator('button', { hasText: /Look|Inspect|Details|ดู/i }).first().click();
    const d = p.locator('[role=dialog]'); await d.waitFor({ timeout: 10000 }); await shot('2-event');
    await d.locator('button:has(svg.lucide-route)').click(); await d.locator('ol li').first().waitFor({ timeout: 30000 });
    const steps = await d.locator('ol li').count(); await d.locator('ol').scrollIntoViewIfNeeded(); must(steps >= 3, `${lang}: the timeline has ${steps} steps`); await shot('3-trace');
    await d.locator('section p').last().scrollIntoViewIfNeeded(); await shot('4-end'); console.log((await d.locator('section').innerText()).slice(0, 1800));
    const wide = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth); must(wide <= 0, `${lang}: nothing runs out of the page (${wide})`); must(!errors.length, `${lang}: no script error ${errors[0] ?? ''}`);
  } catch (e) { must(false, `${lang}: ${String(e).slice(0, 300)}`); await shot('error'); console.log((await p.locator('body').innerText().catch(() => '')).slice(0, 1500)); }
  await c.close();
}
await b.close(); process.exit(bad ? 1 : 0);
