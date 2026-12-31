// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
//
// The shipped example workflows in a real n8n. usage: LAB_DIR=<folder> N8N_JS=<n8n's bin/n8n> [REAL=1] node run.mjs <example>...
// sim-*.mjs stand in for a product, after the vendor's documentation; a pass does not prove the real product. real-*.mjs talk to the product itself.
import fs from 'node:fs'; import path from 'node:path'; import http from 'node:http'; import crypto from 'node:crypto'; import { spawn, spawnSync } from 'node:child_process'; import { page } from './simlib.mjs';
const PKG = path.resolve(import.meta.dirname, '../../../integrations/n8n-nodes-tum-opensiem'), EX = PKG + '/examples/', DIR = process.env.LAB_DIR, KEY = 'lab-key-' + crypto.randomBytes(16).toString('hex');
const BIN = process.env.N8N_JS, HOME = DIR + '/n8n-home';
const env = { ...process.env, N8N_USER_FOLDER: HOME, N8N_LISTEN_ADDRESS: '127.0.0.1', N8N_HOST: '127.0.0.1', N8N_PORT: '5688', N8N_RUNNERS_BROKER_PORT: '5689', N8N_DIAGNOSTICS_ENABLED: 'false', N8N_VERSION_NOTIFICATIONS_ENABLED: 'false', N8N_TEMPLATES_ENABLED: 'false', N8N_PERSONALIZATION_ENABLED: 'false', N8N_PUBLIC_API_DISABLED: 'true' };
const sleep = ms => new Promise(r => setTimeout(r, ms)); let bad = 0, good = 0;
const ok = (c, m, x = '') => { c ? good++ : bad++; console.log(c ? 'PASS' : 'FAIL', String(m).replace(/[\r\n]+/g, ' '), c ? '' : String(x).slice(0, 6000)); };
const ids = process.argv.slice(2); const sims = Object.fromEntries(await Promise.all(ids.map(async i => [i, (await import(fs.existsSync(`${import.meta.dirname}/real-${i}.mjs`) && process.env.REAL ? `./real-${i}.mjs` : `./sim-${i}.mjs`)).default])));
for (const s of Object.values(sims)) Object.assign(env, s.env);
const cli = (...a) => { const r = spawnSync('node', [BIN, ...a], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); if (r.status) throw new Error(a.join(' ') + '\n' + (r.stdout + r.stderr).slice(-1500)); return r.stdout; };
// the SIEM side: takes signed callbacks
const calls = []; const siem = http.createServer((q, s) => { let b = ''; q.on('data', d => b += d).on('end', () => { const t = q.headers['x-tum-timestamp']; calls.push({ url: q.url, ok: q.headers['x-tum-signature'] === 'sha256=' + crypto.createHmac('sha256', KEY).update(`${t}.${b}`).digest('hex'), body: JSON.parse(b) }); s.end('{}'); }); }).listen(5399, '127.0.0.1');
const creds = [{ id: 'tumcred000000001', name: 'TUM-OpenSIEM SOAR', type: 'tumOpenSiemApi', data: { baseUrl: 'http://127.0.0.1:5399', signingKey: KEY } }], flows = [];
let n = 0; for (const id of ids) {
  const sim = sims[id]; try { await sim.start?.(); } catch (e) { ok(false, id + ': did not start', e.stack); delete sims[id]; continue; } let text = fs.readFileSync(`${EX}block-ip-${id}.workflow.json`, 'utf8').replaceAll('\r\n', '\n'); for (const [a, b] of sim.replace ?? []) { if (!text.includes(a)) throw new Error(`${id}: ${a} is not in the workflow`); text = text.replaceAll(a, b); }
  const w = JSON.parse(text); w.id = `simflow${String(++n).padStart(9, '0')}`; w.active = false; sim.flow = w.id;
  w.nodes.forEach((x, i) => { x.id = `n${i}`; for (const [k, v] of Object.entries(x.credentials ?? {})) { if (k === 'tumOpenSiemApi') { v.id = creds[0].id; continue; } let c = creds.find(c => c.type === k && c.flow === id && c.name === v.name); if (!c) creds.push(c = { id: `simcred${String(creds.length).padStart(9, '0')}`, name: v.name, type: k, flow: id, data: typeof sim.credentials[k] === 'function' ? sim.credentials[k]() : sim.credentials[k] }); v.id = c.id; } }); flows.push(w);
}
ids.splice(0, ids.length, ...ids.filter(i => sims[i]));
for (const x of ['', '-shm', '-wal']) fs.rmSync(`${HOME}/.n8n/database.sqlite${x}`, { force: true });
fs.mkdirSync(HOME + '/.n8n/nodes', { recursive: true });
if (!fs.existsSync(HOME + '/.n8n/nodes/node_modules/n8n-nodes-tum-opensiem')) spawnSync('npm', ['install', '--install-links', '--no-audit', '--no-fund', PKG], { cwd: HOME + '/.n8n/nodes', shell: true, stdio: 'inherit' });
fs.writeFileSync(DIR + '/c.json', JSON.stringify(creds.map(({ flow, ...c }) => c))); fs.writeFileSync(DIR + '/f.json', JSON.stringify(flows));
cli('import:credentials', '--input=' + DIR + '/c.json'); cli('import:workflow', '--input=' + DIR + '/f.json'); for (const f of flows) cli('publish:workflow', '--id=' + f.id); fs.rmSync(DIR + '/c.json');
const n8n = spawn('node', [BIN, 'start'], { env, stdio: ['ignore', fs.openSync(DIR + '/n8n.log', 'w'), 'ignore'] });
const hook = id => `http://127.0.0.1:5688/webhook/tum-opensiem-${id}/soar`; let d = 0;
/** One signed order; answers the callback, or undefined when none came. */
const order = async (id, action, target, forGood) => { const deliveryId = `run${++d}.0`, body = JSON.stringify({ action, target, deliveryId, callbackPath: `/api/soar/runs/run${d}/callback`, ...(forGood ? {} : { expiresAtUtc: new Date(Date.now() + 36e5).toISOString() }) }), t = String(Math.floor(Date.now() / 1000));
  const r = await fetch(hook(id), { method: 'POST', body, headers: { 'content-type': 'application/json', 'x-tum-timestamp': t, 'x-tum-signature': 'sha256=' + crypto.createHmac('sha256', KEY).update(`${t}.${body}`).digest('hex') } }); if (r.status !== 200) return { status: 'http ' + r.status };
  for (const e = Date.now() + 180000; Date.now() < e; await sleep(100)) { const c = calls.find(c => c.body.deliveryId === deliveryId); if (c) return { ...c.body, signed: c.ok }; } };
/** What n8n saw in its latest run: shown once per product, at its first failure. */
const seen = async () => { await sleep(1500); const { DatabaseSync } = await import('node:sqlite'); const d = new DatabaseSync(HOME + '/.n8n/database.sqlite', { readOnly: true }), r = d.prepare('select data from execution_data order by executionId desc limit 1').get(); d.close(); return JSON.parse(r.data).filter(x => typeof x === 'string' && x.length < 800 && !x.startsWith('=')).join(' | ').slice(0, 5000); };
try {
  const up = async () => { for (const e = Date.now() + 120000; Date.now() < e; await sleep(500)) if ((await Promise.all(ids.map(i => fetch(hook(i), { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }).then(r => r.status, () => 0)))).every(s => s === 401)) return true; };
  ok(await up(), 'n8n ready, unsigned messages refused by every workflow');
  for (const id of ids) { const s = sims[id], A = '8.8.30.1', B = '8.8.30.2', say = (c, m, x) => ok(c, `${id}: ${m}`, JSON.stringify(x)), o = (a, t, g) => order(id, a, t, g); let r;
    if (id !== 'opnsense') for (const t of ['0.0.0.0/0', '10.0.0.0/8', '2001:db8::1', '8.8.30.9/write+erase', 'web01']) for (const a of ['block-ip', 'unblock-ip']) { const n = s.log?.length; r = await o(a, t); say(r?.status === 'failed' && s.log?.length === n, `${a} ${t}: refused, nothing sent`, [r, s.log?.slice(-2)]); }
    if (s.test) { await s.test({ order: o, say, sleep }); continue; }
    r = await o('block-ip', A); if (r?.status !== 'succeeded') console.log('     n8n saw:', await seen().catch(String)); say(r?.status === 'succeeded' && r.signed && (await s.blocked()).includes(A), 'block', [r, (await s.blocked()), s.log?.slice(-5)]);
    r = await o('block-ip', B, true); say(r?.status === 'succeeded' && (await s.blocked()).includes(A) && (await s.blocked()).includes(B), 'second address without an end, the first stays', [r, (await s.blocked()), s.log?.slice(-5)]);
    r = await o('block-ip', A); say(r?.status === (s.repeat ?? 'succeeded') && (await s.blocked()).includes(A), `block again: ${s.repeat ?? 'succeeded'}`, [r, (await s.blocked()), s.log?.slice(-5)]);
    r = await o('unblock-ip', A); say(r?.status === 'succeeded' && !(await s.blocked()).includes(A) && (await s.blocked()).includes(B), 'unblock, the other stays', [r, (await s.blocked()), s.log?.slice(-5)]);
    r = await o('unblock-ip', A); say(['succeeded', 'failed'].includes(r?.status) && !(await s.blocked()).includes(A), `unblock again: answers "${r?.status}"`, [r, (await s.blocked())]);
    if (s.foreign) { const C = '8.8.30.3'; await o('block-ip', C); await s.foreign(C); r = await o('unblock-ip', C); say(r?.status === 'succeeded' && !(await s.blocked()).includes(C) && await s.foreignStays(C), 'unblock leaves a ban that the product made itself', [r, s.log?.slice(-5)]); }
    const t0 = Date.now(), many = Array.from({ length: 10 }, (_, i) => `8.8.31.${i + 1}`); const rs = await Promise.all(many.map(ip => o('block-ip', ip)));
    const there = await s.blocked(); say(rs.every((r, i) => r?.status === 'succeeded' && there.includes(many[i])), '10 at once: all reported and on the firewall', [rs.map(r => r?.status), (await s.blocked())]);
    console.log('     10 at once took', Math.round((Date.now() - t0) / 1000), 's'); for (const fault of s.faults ?? ['auth', 'down']) { s.fault = fault; await s.setFault?.(fault); r = await o('block-ip', '8.8.32.1'); say(r?.status === 'failed', `${fault}: block reported failed`, r); r = await o('unblock-ip', B); say(r?.status === (s.faultUnblockOk?.includes(fault) ? 'succeeded' : 'failed'), `${fault}: unblock reported ${r?.status}`, r); s.fault = ''; }
    if (!process.env.REAL && id !== 'list') {
      // Whatever the step at which the answers turn into web pages: "succeeded" only when the product really did it.
      const C = '8.8.32.2'; for (const [a, undo] of [['block-ip', 'unblock-ip'], ['unblock-ip', 'block-ip']]) {
        if (a === 'unblock-ip') await o(undo, C); page.seen = 0; r = await o(a, C); await sleep(300); const needs = page.seen; say(r?.status === 'succeeded', `${a}: ${needs} requests`, r);
        for (let left = 0; left < needs; left++) { await o(undo, C); page.left = left; r = await o(a, C); page.left = Infinity; const done = (await s.blocked()).includes(C) === (a === 'block-ip');
          say(r?.status === 'failed' || (r?.status === 'succeeded' && done), `a web page from request ${left + 1} of ${needs} on: ${a} reported ${r?.status}, done: ${done}`, r); } } }
  }
} catch (e) { bad++; console.log('ERR', e); } finally { n8n.kill(); siem.close(); }
console.log(bad ? `${bad} NOT PASSED, ${good} passed` : `ALL ${good} PASSED`); process.exit(bad ? 1 : 0);
