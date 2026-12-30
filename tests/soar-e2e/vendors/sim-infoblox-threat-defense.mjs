// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from './simlib.mjs';
const g = new Set(), S = { fault: null, log: [], faults: ['auth', 'nogroup', 'down'], replace: [['https://csp.infoblox.com', 'http://127.0.0.1:5435']], credentials: { httpHeaderAuth: { name: 'Authorization', value: 'Token sim' } }, blocked: () => [...g].map(a => a.replace('/32', '')),
  start: () => serve(5435, ({ m, p, h, b }) => { const e = c => [c, { error: { status: String(c), message: 'x' } }]; if (S.fault === 'down') return null; if (S.fault === 'auth' || h.authorization !== 'Token sim') return e(401); if (S.fault === 'nogroup' || m !== 'PATCH' || p !== '/api/atcfw/v1/named_lists/YOUR_LIST_ID/items') return e(404); const j = json(b); S.log.push(b); (j.inserted_items_described ?? []).forEach(i => g.add(i.item)); (j.deleted_items_described ?? []).forEach(i => g.delete(i.item)); return [200, { inserted_items: [], deleted_items: [], updated_items: [] }]; }) };
export default S;
