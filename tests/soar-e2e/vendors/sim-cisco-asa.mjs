// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { serve, json } from "./simlib.mjs";
const set = new Set(), S = { fault: null, log: [], faults: ['auth', 'right', 'down'], replace: [['https://asa.example.internal', 'http://127.0.0.1:5408']], credentials: { httpBasicAuth: { user: 'n8n', password: 'sim' } }, blocked: () => [...set],
  start: () => serve(5408, ({ m, p, h }) => { const t = x => [200, x + '\n', 'text/plain']; if (S.fault === 'down') return null; if (S.fault === 'auth' || h.authorization !== 'Basic ' + Buffer.from('n8n:sim').toString('base64')) return [401, 'Unauthorized', 'text/html']; if (h['user-agent'] !== 'ASDM' || m !== 'GET') return [403, 'Forbidden', 'text/html'];
    const c = p.replace('/admin/exec/', '').replaceAll('+', ' '); S.log.push(c); if (S.fault === 'right') return t('Command authorization failed'); if (c === 'show shun') return t([...set].map(i => `shun (outside) ${i} 0.0.0.0 0 0 0`).join('\n')); const x = /^(no )?shun ([\d.]+)$/.exec(c); if (!x) return t("ERROR: % Invalid input detected at '^' marker."); x[1] ? set.delete(x[2]) : set.add(x[2]); return t(`Shun ${x[2]} ${x[1] ? 'deleted' : 'added in context: single_vf'}`); }) };
export default S;
