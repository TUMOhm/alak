// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import crypto from 'node:crypto'; import { serve, json } from './simlib.mjs';
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
const rules = new Map(), ops = new Map(); let n = 0; const B = '/compute/v1/projects/YOUR_PROJECT/global/', P = B + 'securityPolicies/YOUR_POLICY/';
// Google's sign-in host is fixed in n8n, so the run uses a header credential instead of the service account.
const S = { fault: null, log: [], faults: ['auth', 'right', 'opfail', 'down'], replace: [['https://compute.googleapis.com', 'http://127.0.0.1:5404'], ['"authentication": "predefinedCredentialType",\n        "nodeCredentialType": "googleApi"', '"authentication": "genericCredentialType",\n        "genericAuthType": "httpHeaderAuth"'], ['"googleApi": {', '"httpHeaderAuth": {']], credentials: { httpHeaderAuth: { name: 'Authorization', value: 'Bearer sim-token' } }, blocked: () => [...rules.values()].map(r => r.match.config.srcIpRanges[0].replace('/32', '')),
  start: () => serve(5404, ({ m, p, qs, h, b }) => { const e = (code, message) => [code, { error: { code, message, errors: [{ message, domain: 'global', reason: 'x' }] } }]; if (S.fault === 'down') return null; if (S.fault === 'auth' || h.authorization !== 'Bearer sim-token') return e(401, 'invalid credentials'); if (S.fault === 'right' && m === 'POST') return e(403, 'Required permission');
    S.log.push([m, p, b]); const op = f => { const name = 'operation-' + ++n; ops.set(name, { left: 1, f }); return [200, { kind: 'compute#operation', name, status: 'RUNNING' }]; }, pr = Number(qs.get('priority'));
    if (p === P + 'getRule' && m === 'GET') return rules.has(pr) ? [200, { kind: 'compute#securityPolicyRule', ...rules.get(pr) }] : e(400, `Invalid value for field 'priority': '${pr}'. The priority does not exist.`);
    if (p === P + 'addRule' && m === 'POST') { const j = json(b); if (!Number.isInteger(j.priority) || j.priority < 0 || j.priority > 2147483647 || j.match.config.srcIpRanges.length > 10) return e(400, 'bad rule'); if (rules.has(j.priority)) return e(400, 'Cannot have rules with the same priorities.'); return op(() => rules.set(j.priority, j)); }
    if (p === P + 'removeRule' && m === 'POST') return rules.has(pr) ? op(() => rules.delete(pr)) : e(400, 'priority does not exist');
    const w = new RegExp(`^${B}operations/([^/]+)/wait$`).exec(p); if (w && m === 'POST') { const o = ops.get(w[1]); if (!o) return e(404, 'no operation'); if (o.left-- > 0) return [200, { name: w[1], status: 'RUNNING' }]; if (S.fault === 'opfail') return [200, { name: w[1], status: 'DONE', error: { errors: [{ code: 'QUOTA_EXCEEDED' }] } }]; o.f(); return [200, { name: w[1], status: 'DONE' }]; }
    return e(404, 'not found'); }) };
export default S;
