// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from './simlib.mjs';
let rules = [], n = 0; const S = { fault: null, log: [], faults: ['auth', 'right', 'down'], replace: [['https://api.cloudflare.com', 'http://127.0.0.1:5402']], credentials: { cloudflareApi: { apiToken: 'sim-token', allowedHttpRequestDomains: 'all' } }, blocked: () => rules.filter(r => r.mode === 'block').map(r => r.configuration.value),
  start: () => serve(5402, ({ m, p, qs, h, b }) => { const out = (c, result, errors = []) => [c, { result, success: c < 300, errors, messages: [], result_info: { page: 1, per_page: 100, count: 0, total_count: 0 } }]; if (S.fault === 'down') return null;
    if (S.fault === 'auth' || h.authorization !== 'Bearer sim-token') return out(400, null, [{ code: 10000, message: 'Authentication error' }]); if (S.fault === 'right') return out(403, null, [{ code: 10000, message: 'Authentication error' }]);
    const B = '/client/v4/accounts/YOUR_ACCOUNT_ID/firewall/access_rules/rules'; S.log.push([m, p, b]); if (!p.startsWith(B)) return out(404, null);
    if (m === 'GET') return out(200, rules.filter(r => r.mode === qs.get('mode') && r.configuration.target === qs.get('configuration.target') && r.configuration.value.startsWith(qs.get('configuration.value'))));
    if (m === 'POST') { const j = json(b); if (j?.configuration?.target !== 'ip' || !/^[\d.]+$/.test(j.configuration.value) || j.mode !== 'block') return out(400, null, [{ code: 10001, message: 'invalid' }]); if (rules.some(r => r.configuration.value === j.configuration.value)) return out(400, null, [{ code: 10009, message: 'firewallaccessrules.api.duplicate_of_existing' }]); rules.push({ id: String(++n).padStart(32, 'a'), ...j }); return out(200, rules.at(-1)); }
    if (m === 'DELETE') { const id = p.slice(B.length + 1), had = rules.length; rules = rules.filter(r => r.id !== id); return had > rules.length ? out(200, { id }) : out(404, null, [{ code: 10001, message: 'not found' }]); } return out(405, null); }) };
export default S;
