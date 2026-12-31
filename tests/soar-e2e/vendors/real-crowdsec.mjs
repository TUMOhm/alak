// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import crypto from 'node:crypto'; import { D, until } from './reallib.mjs';
const pw = crypto.randomBytes(16).toString('hex'), C = 'lab-crowdsec';
const bans = f => [...new Set((JSON.parse(D('exec', C, 'cscli', 'decisions', 'list', '-o', 'json')) ?? []).flatMap(a => a.decisions).filter(f).map(d => d.value))];
export default { replace: [['https://crowdsec.example.internal:8080', 'http://127.0.0.1:5420']], credentials: { httpCustomAuth: { json: JSON.stringify({ body: { machine_id: 'n8n', password: pw } }) } }, faults: ['down'], setFault: () => D('stop', '-t', '1', C),
  blocked: () => bans(d => d.scenario === 'tum-opensiem/block-ip'), foreign: ip => D('exec', C, 'cscli', 'decisions', 'add', '-i', ip, '-d', '4h', '-t', 'ban', '-R', 'manual'), foreignStays: ip => bans(d => d.scenario === 'manual').includes(ip),
  async start() { D('run', '-d', '--name', C, '-p', '127.0.0.1:5420:8080', '-e', 'DISABLE_ONLINE_API=true', '-e', 'DISABLE_AGENT=true', '-v', '/var/lib/crowdsec/data', 'crowdsecurity/crowdsec:v1.8.3'); await until(C, () => fetch('http://127.0.0.1:5420/health').then(r => r.ok)); D('exec', C, 'cscli', 'machines', 'add', 'n8n', '--password', pw, '-f', '/dev/null'); } };
