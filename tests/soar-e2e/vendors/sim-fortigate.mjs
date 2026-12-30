// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from './simlib.mjs';
const addr = new Map(), group = new Set(), S = { fault: null, log: [], faults: ['auth', 'right', 'nogroup', 'down'], replace: [['https://fortigate.example.internal', 'http://127.0.0.1:5401']], credentials: { httpHeaderAuth: { name: 'Authorization', value: 'Bearer sim-token' } },
  blocked: () => [...group].map(n => addr.get(n)?.split(' ')[0]),
  start: () => serve(5401, ({ m, p, qs, h, b }) => {
    const env = (http_status, more = {}) => [http_status, { http_method: m, revision: 'r', ...more, status: http_status === 200 ? 'success' : 'error', http_status, vdom: 'root', path: 'firewall', name: p.split('/')[5], serial: 'FGVMSIM', version: 'v7.6.0', build: 1 }];
    if (S.fault === 'down') return null; if (S.fault === 'auth' || h.authorization !== 'Bearer sim-token') return [401, '<html>Authorization Required</html>', 'text/html'];
    if (S.fault === 'right' && m !== 'GET') return env(403); if (qs.get('vdom') !== 'root') return env(403);
    const [, , , , , kind, name, sub, member] = p.split('/'), j = b ? json(b) : undefined; if (b && !j) return env(424); S.log.push([m, p, b]);
    if (kind === 'address') {
      if (m === 'POST') { if (!/^\d+(\.\d+){3}\/32$/.test(j.subnet) || j.name.length > 79) return env(500, { error: -8 }); if (addr.has(j.name)) return env(500, { error: -5 }); addr.set(j.name, j.subnet.replace('/32', ' 255.255.255.255')); return env(200, { mkey: j.name }); }
      if (!addr.has(name)) return env(404); if (m === 'GET') return env(200, { results: [{ name, subnet: addr.get(name), type: 'ipmask' }] });
      if (m === 'DELETE') { if (group.has(name)) return env(500, { error: -23 }); addr.delete(name); return env(200); }
    }
    if (kind === 'addrgrp') {
      if (name !== 'tum-blocked' || S.fault === 'nogroup') return env(404); if (m === 'GET' && !sub) return env(200, { results: [{ name, member: [...group].map(name => ({ name, q_origin_key: name })) }] });
      if (sub === 'member' && m === 'POST') { if (!addr.has(j.name)) return env(500, { error: -3 }); if (group.has(j.name)) return env(500, { error: -5 }); group.add(j.name); return env(200); }
      if (sub === 'member' && m === 'DELETE') return group.delete(member) ? env(200) : env(404);
    }
    return env(405);
  }) };
export default S;
