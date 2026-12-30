// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from './simlib.mjs';
// After RouterOS 7's REST API: a filtered GET answers a list, empty when nothing matches; a duplicate entry is refused.
const g = new Map(); let n = 0;
const S = {
  fault: null, faults: ['auth', 'down'], repeat: 'failed', log: [], replace: [['https://mikrotik.example.internal', 'http://127.0.0.1:5441']],
  credentials: { httpBasicAuth: { user: 'n8n', password: 'sim' } }, blocked: () => [...g.values()],
  start: () => serve(5441, ({ m, p, qs, h, b }) => {
    const e = (code, detail) => [code, { error: code, message: 'x', detail }], base = '/rest/ip/firewall/address-list', id = p.slice(base.length + 1);
    if (S.fault === 'down') return null;
    if (S.fault === 'auth' || h.authorization !== 'Basic ' + btoa('n8n:sim')) return e(401);
    S.log.push([m, p, b]);
    if (m === 'GET') return [200, [...g].filter(([, a]) => a === qs.get('address') && qs.get('list') === 'tum-blocked').map(([k, a]) => ({ '.id': k, address: a, list: 'tum-blocked' }))];
    if (m === 'PUT') { const { address, list } = json(b); if (list !== 'tum-blocked') return e(400); if ([...g.values()].includes(address)) return e(400, 'failure: already have such entry'); g.set(`*${++n}`, address); return [201, { '.id': `*${n}`, address, list }]; }
    if (m === 'DELETE') return g.delete(id) ? [204, ''] : e(404, 'no such item');
    return e(400);
  }),
  test: null,
};
S.test = async ({ order, say }) => {
  let r = await order('block-ip', '8.8.30.1'); say(r?.status === 'succeeded' && r.signed && S.blocked().includes('8.8.30.1'), 'block', [r, S.log]);
  r = await order('block-ip', '8.8.30.1'); say(r?.status === 'failed', 'block again: refused by the router', r);
  r = await order('unblock-ip', '8.8.30.1'); say(r?.status === 'succeeded' && !S.blocked().length, 'unblock', [r, S.log]);
  r = await order('unblock-ip', '8.8.30.1'); say(r?.status === 'succeeded', 'unblock an address that is gone already', r);
  for (S.fault of ['auth', 'down']) for (const a of ['block-ip', 'unblock-ip']) { r = await order(a, '8.8.30.2'); say(r?.status === 'failed', `${S.fault}: ${a} reported failed`, r); }
};
export default S;
