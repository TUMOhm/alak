// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from "./simlib.mjs";
let a = ['192.0.2.1'], d = ['placeholder']; const S = { fault: null, log: [], faults: ['auth', 'right', 'nogroup', 'down'], replace: [['https://pfsense.example.internal', 'http://127.0.0.1:5411']], credentials: { httpHeaderAuth: { name: 'X-API-Key', value: 'sim-key' } }, blocked: () => { if (!a.includes('192.0.2.1')) throw new Error('lost'); return a; },
  start: () => serve(5411, ({ m, p, qs, h, b }) => { const r = (code, data, response_id = 'SUCCESS') => [code, { code, status: code === 200 ? 'ok' : 'error', response_id, message: '', data }]; if (S.fault === 'down') return null; if (S.fault === 'auth' || h['x-api-key'] !== 'sim-key') return r(401, {}); if (S.fault === 'right' && m !== 'GET') return r(403, {}); if (p === '/api/v2/firewall/aliases' && m === 'GET') return r(200, S.fault === 'nogroup' || qs.get('name') !== 'tum_blocked' ? [] : [{ id: 0, name: 'tum_blocked', type: 'host', address: a, detail: d }]);
    if (p === '/api/v2/firewall/alias' && m === 'PATCH') { const j = json(b); S.log.push(j); if (j.id !== 0 || j.detail.length > j.address.length || new Set(j.address).size !== j.address.length) return r(400, {}, 'TOO_MANY_ALIAS_DETAILS'); a = j.address; d = j.detail; return r(200, { id: 0 }); } return r(404, {}); }) };
export default S;
