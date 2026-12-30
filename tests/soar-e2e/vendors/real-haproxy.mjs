// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import fs from 'node:fs'; import crypto from 'node:crypto'; import { D, net, attacker, until, agree } from './reallib.mjs';
const C = 'lab-haproxy', I = 'haproxytech/haproxy-alpine:s6-3.2.31', U = 'http://127.0.0.1:5425', pw = crypto.randomBytes(16).toString('hex'), H = { Authorization: 'Basic ' + Buffer.from('n8n:' + pw).toString('base64') }, P = '/v3/services/haproxy/runtime/maps/tum-blocked.map/entries', E = '/usr/local/etc/haproxy';
const status = ip => attacker(ip, 'curl', '-s', '-m', '5', '-o', '/dev/null', '-w', '%{http_code}', 'http://8.8.30.22/');
export default { replace: [['https://haproxy.example.internal:5555', U]], credentials: { httpBasicAuth: { user: 'n8n', password: pw } }, faults: ['down'], setFault: () => D('stop', '-t', '1', C),
  async start() { net(); const d = process.env.LAB_DIR + '/haproxy'; D('create', '--name', C, '-p', '127.0.0.1:5425:5555', I); D('cp', `${C}:${E}`, d); fs.mkdirSync(d + '/maps', { recursive: true }); fs.writeFileSync(d + '/maps/tum-blocked.map', '');
    fs.writeFileSync(d + '/dataplaneapi.yml', fs.readFileSync(d + '/dataplaneapi.yml', 'utf8').replace('name: admin', 'name: n8n').replace('password: admin', 'password: ' + pw));
    const cfg = fs.readFileSync(d + '/haproxy.cfg', 'utf8'); fs.writeFileSync(d + '/haproxy.cfg', cfg.slice(0, cfg.indexOf('frontend ')) + `frontend web\n  bind *:80\n  mode http\n  http-request deny if { src,map_str(${E}/maps/tum-blocked.map) -m found }\n  http-request return status 200\n`);
    D('cp', d + '/.', `${C}:${E}`); D('network', 'connect', '--ip', '8.8.30.22', 'lab-net', C); D('start', C); await until(C, () => fetch(U + P, { headers: H }).then(r => r.status === 200)); await until(C, () => status('8.8.30.1') === '200'); },
  async blocked() { const l = await (await fetch(U + P, { headers: H })).json(); return agree(l.map(e => e.key), ip => status(ip) === '200'); } };
