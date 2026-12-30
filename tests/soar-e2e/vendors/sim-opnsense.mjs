// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from './simlib.mjs';
// After OPNsense 26.7's own source (AliasUtilController, FirewallController): with configd down, add and delete still answer "done",
// the list of the alias is empty, the list of aliases is null and kill_states answers "failed".
const g = new Set();
const S = {
  fault: null, log: [], replace: [['https://opnsense.example.internal', 'http://127.0.0.1:5442']],
  credentials: { httpBasicAuth: { user: 'key', password: 'sim' } },
  start: () => serve(5442, ({ m, p, h, b }) => {
    const F = S.fault, up = F !== 'configd';
    if (F === 'down') return null;
    if (F === 'auth' || h.authorization !== 'Basic ' + btoa('key:sim')) return [401, { status: 401, message: 'Authentication Failed' }];
    S.log.push([m, p, b]);
    if (p === '/api/firewall/alias_util/add/tum_blocked' && m === 'POST') { if (up) g.add(json(b).address); if (F === 'after-block') S.fault = 'configd'; return [200, { status: 'done' }]; }
    if (p === '/api/firewall/alias_util/delete/tum_blocked' && m === 'POST') { if (F === 'back-again') S.fault = null; else if (up) g.delete(json(b).address); return [200, { status: 'done' }]; }
    if (p === '/api/firewall/alias_util/aliases') return [200, up ? ['bogons', 'tum_blocked'] : null];
    if (p === '/api/firewall/alias_util/list/tum_blocked') { const rows = up ? [...g].map(ip => ({ ip })) : []; return [200, { total: rows.length, rowCount: rows.length, current: 1, rows }]; }
    if (p === '/api/diagnostics/firewall/kill_states' && m === 'POST') return [200, up ? { result: 'ok', dropped_states: 0 } : { result: 'failed' }];
    return [404, { errorMessage: 'Endpoint not found' }];
  }),
};
S.test = async ({ order, say }) => {
  let r = await order('block-ip', '8.8.30.1'); say(r?.status === 'succeeded' && r.signed && g.has('8.8.30.1'), 'block', [r, S.log]);
  r = await order('block-ip', '8.8.30.10'); say(r?.status === 'succeeded' && g.size === 2, 'second address', r);
  r = await order('unblock-ip', '8.8.30.1'); say(r?.status === 'succeeded' && !g.has('8.8.30.1') && g.has('8.8.30.10'), 'unblock, the other stays', [r, S.log]);
  r = await order('unblock-ip', '8.8.30.1'); say(r?.status === 'succeeded', 'unblock an address that is gone already', r);
  for (const [fault, why] of [['auth'], ['down'], ['configd', 'nothing behind the web server'], ['back-again', 'the removal is lost, then the backend is back']]) { S.fault = fault; r = await order('unblock-ip', '8.8.30.10'); say(r?.status === 'failed' && g.has('8.8.30.10'), `${why ?? fault}: unblock reported failed`, r); }
  for (const fault of ['auth', 'down', 'configd', 'after-block']) { S.fault = fault; r = await order('block-ip', '8.8.30.3'); say(r?.status === 'failed', `${fault}: block reported failed`, r); }
};
export default S;
