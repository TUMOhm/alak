// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import crypto from 'node:crypto'; import { serve, json } from './simlib.mjs';
let list = ['203.0.113.0/24'], lock = crypto.randomUUID(), last = 0; const S = { fault: null, log: [], faults: ['auth', 'right', 'down'], replace: [['https://wafv2.ap-southeast-1.amazonaws.com/', 'http://127.0.0.1:5403/']], credentials: { aws: { region: 'ap-southeast-1', accessKeyId: 'AKIDSIM', secretAccessKey: 'sim', temporaryCredentials: false, customEndpoints: false, allowedHttpRequestDomains: 'all' } }, blocked: () => { if (!list.includes('203.0.113.0/24')) throw new Error('lost the entry of the admin'); return list.map(a => a.replace('/32', '')); },
  start: () => serve(5403, ({ m, p, h, b }) => { const e = (c, t) => [c, { __type: t, message: t }, 'application/x-amz-json-1.1']; if (S.fault === 'down') return null; S.auth = h.authorization;
    if (S.fault === 'auth' || !/^AWS4-HMAC-SHA256 Credential=AKIDSIM\/\d+\/ap-southeast-1\//.test(h.authorization ?? '')) return e(400, 'UnrecognizedClientException'); if (S.fault === 'right') return e(400, 'AccessDeniedException');
    const j = json(b), op = h['x-amz-target']; S.log.push([op, b]); if (m !== 'POST' || !/^application\/x-amz-json-1\.1/.test(h['content-type'])) return e(400, 'SerializationException'); if (j?.Id !== 'YOUR_IP_SET_ID' || j.Scope !== 'REGIONAL') return e(400, 'WAFNonexistentItemException');
    if (op === 'AWSWAF_20190729.GetIPSet') return [200, { IPSet: { Name: j.Name, Id: j.Id, ARN: 'arn', Description: 'x', IPAddressVersion: 'IPV4', Addresses: list }, LockToken: lock }, 'application/x-amz-json-1.1'];
    if (op === 'AWSWAF_20190729.UpdateIPSet') { if (Date.now() - last < 1000) return e(400, 'ThrottlingException'); if (j.LockToken !== lock) return e(400, 'WAFOptimisticLockException'); if (!j.Addresses.every(a => /^[\d.]+\/\d+$/.test(a))) return e(400, 'WAFInvalidParameterException'); list = j.Addresses; lock = crypto.randomUUID(); last = Date.now(); return [200, { NextLockToken: lock }, 'application/x-amz-json-1.1']; }
    return e(400, 'UnknownOperationException'); }) };
export default S;
