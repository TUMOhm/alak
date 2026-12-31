// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
// VyOS started from its live image in a virtual machine; vyos.py sets it up over the serial console.
import crypto from 'node:crypto'; import https from 'node:https'; import { execFileSync } from 'node:child_process';
const key = crypto.randomBytes(16).toString('hex'), U = 'https://127.0.0.1:5421';
// The machine makes a new self-signed certificate at its first start: take that one, and accept no other from then on.
let ca; const cert = () => ca ??= execFileSync('openssl', ['s_client', '-connect', new URL(U).host], { input: '', encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] }).match(/-----BEGIN CERTIFICATE-----[^]+?-----END CERTIFICATE-----/)[0];
const call = (p, data) => new Promise((done, fail) => https.request(U + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, ca: cert(), checkServerIdentity: () => undefined /* its name is not 127.0.0.1 */ }, async r => {
  try { let b = ''; for await (const x of r) b += x; done(JSON.parse(b)); } catch (e) { fail(e); } }).on('error', fail).end(JSON.stringify({ ...data, key })));
export default { replace: [['https://vyos.example.internal', U]], credentials: { httpCustomAuth: { json: JSON.stringify({ body: { key } }) } }, faults: ['down'], env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' },
  async blocked() { const r = await call('/retrieve', { op: 'returnValues', path: ['firewall', 'group', 'address-group', 'TUM-BLOCKED', 'address'] }); if (!r.success) throw new Error('VyOS: ' + r.error); return [r.data].flat(); },
  setFault: () => execFileSync('sudo', ['pkill', 'qemu']), start: () => execFileSync('python3', [import.meta.dirname + '/vyos.py', process.env.VYOS_ISO, key], { stdio: 'inherit' }) };
