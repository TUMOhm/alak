// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
// moto: an independent implementation of the AWS API, with its lock tokens.
import { execFileSync } from 'node:child_process'; import { setTimeout as sleep } from 'node:timers/promises';
const U = 'http://127.0.0.1:5423/', call = async (op, body) => (await fetch(U, { method: 'POST', headers: { 'X-Amz-Target': 'AWSWAF_20190729.' + op, 'Content-Type': 'application/x-amz-json-1.1', Authorization: 'AWS4-HMAC-SHA256 Credential=lab/20260101/ap-southeast-1/wafv2/aws4_request, SignedHeaders=host, Signature=x' }, body: JSON.stringify(body) })).json();
const S = { replace: [['https://wafv2.ap-southeast-1.amazonaws.com/', 'http://wafv2.ap-southeast-1.amazonaws.com:5423/']], credentials: { aws: { region: 'ap-southeast-1', accessKeyId: 'lab', secretAccessKey: 'lab', temporaryCredentials: false, customEndpoints: false, allowedHttpRequestDomains: 'all' } }, faults: ['down'], setFault: () => execFileSync('docker', ['stop', '-t', '1', 'lab-moto']),
  // n8n signs for the service that the host name shows, so the name stays and points here
  async start() { execFileSync('sudo', ['sh', '-c', 'echo 127.0.0.1 wafv2.ap-southeast-1.amazonaws.com >> /etc/hosts']); execFileSync('docker', ['run', '-d', '--name', 'lab-moto', '-p', '127.0.0.1:5423:5000', 'motoserver/moto:latest']); for (let i = 0; i < 60; i++) { await sleep(1000); if (await fetch(U + 'moto-api/').then(r => r.ok, () => false)) break; }
    const r = await call('CreateIPSet', { Name: 'tum-blocked', Scope: 'REGIONAL', IPAddressVersion: 'IPV4', Addresses: ['203.0.113.0/24'], Description: 'lab' }); S.id = r.Summary.Id; S.replace.push(['YOUR_IP_SET_ID', S.id]); },
  async blocked() { const l = (await call('GetIPSet', { Name: 'tum-blocked', Scope: 'REGIONAL', Id: S.id })).IPSet.Addresses; if (!l.includes('203.0.113.0/24')) throw new Error('lost the entry of the admin'); return l.map(a => a.replace('/32', '')); } };
export default S;
