// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from './simlib.mjs';
let l = [], n = 0; const S = { fault: null, log: [], faults: ['auth', 'nogroup', 'down'], replace: [['https://api.fastly.com', 'http://127.0.0.1:5433']], credentials: { httpHeaderAuth: { name: 'Fastly-Key', value: 'sim' } }, blocked: () => l.map(e => e.ip),
  start: () => serve(5433, ({ m, p, h, b }) => { const e = c => [c, { msg: 'x' }], A = '/service/YOUR_SERVICE_ID/acl/YOUR_ACL_ID/'; if (S.fault === 'down') return null; if (S.fault === 'auth' || h['fastly-key'] !== 'sim') return e(401); if (S.fault === 'nogroup' || !p.startsWith(A)) return e(404); if (p === A + 'entries') return [200, l]; const j = b ? json(b) : null; S.log.push([m, p, b]); if (m === 'POST' && p === A + 'entry') { if (l.some(x => x.ip === j.ip)) return e(400); l.push({ id: 'e' + ++n, ip: j.ip, subnet: j.subnet, negated: '0' }); return [200, l.at(-1)]; } const id = p.slice(A.length + 6), had = l.length; if (m !== 'DELETE') return e(405); l = l.filter(x => x.id !== id); return had > l.length ? [200, { status: 'ok' }] : e(404); }) };
export default S;
