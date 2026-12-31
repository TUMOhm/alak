// Throwaway: what an administrator does under Settings > Updates.
import { createRequire } from 'node:module';
const { chromium } = createRequire(process.env.NODE_PATH + '/x.js')('@playwright/test');
const pw = process.env.TUM_ADMIN_PASSWORD, B = 'http://127.0.0.1:5200', FROM = process.env.FROM ?? '2.1.0', TO = process.env.TO ?? '2.1.1';
const b = await chromium.launch(), p = await b.newPage({ viewport: { width: 1280, height: 900 }, locale: 'en-US' });
const shot = (n) => p.screenshot({ path: `${process.env.SHOTS}/${n}.png` });
async function open() {
  await p.goto(B + '/');
  if (await p.locator('#login-username').isVisible({ timeout: 5000 }).catch(() => false) || await p.locator('#login-username').waitFor({ timeout: 5000 }).then(() => true, () => false)) {
    await p.fill('#login-username', 'admin'); await p.fill('#login-password', pw);
    await p.click('form button[type="submit"]');
    await p.locator('nav[aria-label="Main navigation"]').waitFor({ timeout: 20000 });
  }
  const tour = p.locator('button[aria-label="Close tour"], button[aria-label="ปิดทัวร์"]');
  if (await tour.waitFor({ timeout: 3000 }).then(() => true, () => false)) await tour.click();
  await p.goto(B + '/settings?section=updates');
  const tab = p.locator('button[role=tab]:has(svg.lucide-download)');
  await tab.waitFor({ timeout: 20000 }); await tab.click();
}
const back = process.env.WANT === 'rolled-back', done = back ? 'p[class*="state-critical"]' : 'p[class*="state-verified"]';
const area = p.locator('section.dispatch-surface:has(svg.lucide-refresh-cw)').last();
const must = (ok, what) => { console.log((ok ? 'ok   ' : 'FAIL ') + what); if (!ok) throw new Error(what); };
try {
  await open();
  must((await area.innerText()).includes(FROM), 'the page shows the running version ' + FROM);
  await area.locator('button:has(svg.lucide-refresh-cw)').click();
  await p.waitForFunction((v) => document.body.innerText.includes(v), TO, { timeout: 30000 });
  must(true, 'the real GitHub names ' + TO);
  if (process.argv[2] === 'before') {
    must(/updater\.sh install/.test(await area.innerText()) && await area.locator('input[type=password]').count() === 0, 'without the helper: the commands, no button');
    await shot('1-no-helper');
  } else {
    await area.locator('input[type=password]').waitFor({ timeout: 40000 });
    await shot('2-ready');
    await area.locator('input[type=password]').fill('wrong-' + pw); await area.locator('button[type=submit]').click();
    await p.waitForTimeout(2500); await shot('3-wrong-password');
    must(await area.locator('input[type=password]').count() === 1, 'a wrong password starts nothing');
    await area.locator('input[type=password]').fill(pw); await area.locator('button[type=submit]').click();
    await area.locator('input[type=password]').waitFor({ state: 'detached', timeout: 15000 });
    await shot('4-running'); console.log('page: ' + (await area.innerText()).replace(/\n/g, ' | '));
    const t = Date.now(); let last = '';
    while (Date.now() - t < 3000000) {
      const s = (await area.innerText({ timeout: 3000 }).catch(() => '(page left)')).replace(/\n/g, ' | ');
      if (s !== last) { console.log(Math.round((Date.now() - t) / 1000) + 's ' + s); last = s; await shot('5-' + Math.round((Date.now() - t) / 1000)); }
      if (s === '(page left)') await open().catch(() => {});
      if (await area.locator(done, { hasText: TO }).count().catch(() => 0)) break;
      await p.waitForTimeout(2000);
    }
    await shot('6-done');
    must(await area.locator(done, { hasText: TO }).count() === 1, `the open page says: ${process.env.WANT}`);
    await open(); const v = back ? FROM : TO; must((await area.innerText()).includes(v), 'after signing in again it shows ' + v); await shot('7-after');
  }
} catch (e) { await shot('error-' + process.argv[2]); console.log((await p.locator('body').innerText().catch(() => '')).slice(0, 1500)); throw e; } finally { await b.close(); }
