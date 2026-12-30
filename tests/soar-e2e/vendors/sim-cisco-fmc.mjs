// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from "./simlib.mjs";
import crypto from 'node:crypto'; const set = new Set(), tok = new Set(), D = 'e276abec-e0f2-11e3-8169-6d9ed49b625f', S = { fault: null, log: [], faults: ['auth', 'right', 'down'], replace: [['https://fmc.example.internal', 'http://127.0.0.1:5407']], credentials: { httpBasicAuth: { user: 'n8n', password: 'sim' } }, blocked: () => [...set],
  start: () => serve(5407, ({ m, p, qs, h, b }) => { const e = (c, d) => [c, { error: { category: 'FRAMEWORK', messages: [{ description: d }], severity: 'ERROR' } }]; if (S.fault === 'down') return null;
    if (p === '/api/fmc_platform/v1/auth/generatetoken' && m === 'POST') { if (S.fault === 'auth' || h.authorization !== 'Basic ' + Buffer.from('n8n:sim').toString('base64')) return e(401, 'Invalid credentials'); const x = crypto.randomUUID(); tok.add(x); return [204, '', undefined, { 'X-auth-access-token': x, DOMAIN_UUID: D }]; }
    if (!tok.has(h['x-auth-access-token'])) return e(401, 'Access token invalid.'); if (S.fault === 'right') return e(403, 'The user is not authorized'); if (p !== `/api/fmc_config/v1/domain/${D}/object/dynamicobjects/YOUR_DYNAMIC_OBJECT_ID/mappings` || m !== 'PUT') return e(404, 'not found');
    const j = json(b), a = qs.get('action'); S.log.push([a, b]); if (!['add', 'remove'].includes(a) || j?.type !== 'DynamicObjectMappings' || !j.mappings?.length) return e(400, 'bad'); j.mappings.forEach(i => a === 'add' ? set.add(i) : set.delete(i)); return [200, j]; }) };
export default S;
