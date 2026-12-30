// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve } from './simlib.mjs';
const g = new Set(), S = { fault: null, log: [], faults: ['auth', 'right', 'nogroup', 'down'], replace: [['https://bigip.example.internal', 'http://127.0.0.1:5405']], credentials: { f5BigIpApi: { username: 'n8n', password: 'sim', allowedHttpRequestDomains: 'all' } }, blocked: () => [...g].map(a => a.replace('/32', '')),
  start: () => serve(5405, ({ m, p, qs, h, b }) => { const e = (code, message) => [code, { code, message, errorStack: [], apiError: 3 }]; if (S.fault === 'down') return null; if (S.fault === 'auth' || h.authorization !== 'Basic ' + Buffer.from('n8n:sim').toString('base64')) return e(401, 'Authorization failed'); if (S.fault === 'right' && m !== 'GET') return e(403, 'Operation is not supported');
    if (p !== '/mgmt/tm/ltm/data-group/internal/~Common~tum_blocked' || S.fault === 'nogroup') return e(404, '01020036:3: The requested value list was not found.'); S.log.push([m, qs.get('options')]);
    if (m === 'PATCH') { const x = /^records (add|delete) \{ ([\d.]+\/32)( \{ \})? \}$/.exec(qs.get('options') ?? ''); if (!x || b !== '{}' || (x[1] === 'add') !== !!x[3]) return e(400, 'Syntax Error'); if (x[1] === 'add') { if (g.has(x[2])) return e(409, '01020066:3: already exists'); g.add(x[2]); } else if (!g.delete(x[2])) return e(404, 'not found'); } else if (m !== 'GET') return e(405, 'no');
    return [200, { kind: 'tm:ltm:data-group:internal:internalstate', name: 'tum_blocked', type: 'ip', ...(g.size ? { records: [...g].map(name => ({ name, data: '' })) } : {}) }]; }) };
export default S;
