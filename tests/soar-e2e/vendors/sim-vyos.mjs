// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from "./simlib.mjs";
const g = new Set(), S = { fault: null, log: [], faults: ['auth', 'commit', 'down'], replace: [['https://vyos.example.internal', 'http://127.0.0.1:5410']], credentials: { httpCustomAuth: { json: '{"body":{"key":"sim-key"}}' } }, blocked: () => [...g],
  start: () => serve(5410, ({ m, p, h, b }) => { const j = h['content-type']?.startsWith('application/json') ? json(b) : null, r = (c, data, error = null) => [c, { success: c === 200, data, error }]; if (S.fault === 'down') return null; if (S.fault === 'auth' || j?.key !== 'sim-key') return r(401, null, 'Valid API key is required'); if (m !== 'POST' || !j) return r(400, null, 'bad'); S.log.push([p, j]); if (p === '/config-file' && j.op === 'save') return r(200, 'Saved');
    if (j.path?.slice(0, 5).join('/') !== 'firewall/group/address-group/TUM-BLOCKED/address') return r(400, null, 'bad path'); const i = j.path[5]; if (p === '/retrieve' && j.op === 'exists') return r(200, g.has(i)); if (p !== '/configure') return r(404, null, 'x'); if (S.fault === 'commit') return r(400, null, 'commit failed'); if (j.op === 'set') { if (g.has(i)) return r(400, null, 'already defined'); g.add(i); } else if (!g.delete(i)) return r(400, null, 'is empty or missing'); return r(200, null); }) };
export default S;
