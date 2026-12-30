// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from './simlib.mjs';
const g = new Set(), S = { fault: null, log: [], faults: ['auth', 'right', 'down'], replace: [['https://stormshield.example.internal', 'http://127.0.0.1:5436']], credentials: { httpHeaderAuth: { name: 'Authorization', value: 'Bearer sim' } }, blocked: () => [...g],
  start: () => serve(5436, ({ m, p, h, b }) => { const e = (c, code) => [c, { success: false, result: { code, message: 'x' } }], B = '/papi/v1/banned-ip-list/addresses/', i = p.slice(B.length); if (S.fault === 'down') return null; if (S.fault === 'auth' || h.authorization !== 'Bearer sim') return e(401, 'EAUTH'); if (S.fault === 'right') return e(403, 'EPERM'); if (!p.startsWith(B) || !i) return e(400, 'EINVAL'); S.log.push([m, p, b]);
    if (m === 'PUT') { if (!Number.isInteger(json(b)?.duration_s)) return e(400, 'EINVAL'); g.add(i); return [201, { success: true, result: { code: 'ESUCCESS' } }]; } if (m === 'DELETE') { g.delete(i); return [204, '']; } return g.has(i) ? [200, { success: true, result: { data: { address: i } } }] : e(404, 'ENOTFOUND'); }) };
export default S;
