// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import fs from 'node:fs'; import { execFileSync } from 'node:child_process'; import { D, net, attacker, agree } from './reallib.mjs';
const DIR = process.env.LAB_DIR, reach = ip => attacker(ip, 'nc', '-z', '-w', '2', '8.8.30.20', '22') !== null;
export default { replace: [], credentials: { sshPrivateKey: () => ({ host: '127.0.0.1', port: 2222, username: 'n8n', privateKey: fs.readFileSync(DIR + '/id', 'utf8'), passphrase: '' }) }, faults: ['down'], setFault: () => D('stop', '-t', '1', 'nft-server'),
  start() { net(); D('build', '-q', '-t', 'lab-nft', import.meta.dirname + '/nftables'); execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', DIR + '/id']);
    D('create', '--name', 'nft-server', '--cap-add', 'NET_ADMIN', '-p', '127.0.0.1:2222:22', 'lab-nft'); D('network', 'connect', '--ip', '8.8.30.20', 'lab-net', 'nft-server'); D('cp', import.meta.dirname + '/../../../integrations/n8n-nodes-tum-opensiem/examples/tum-block.sh', 'nft-server:/usr/local/sbin/tum-block'); D('cp', DIR + '/id.pub', 'nft-server:/etc/ssh/n8n.pub'); D('start', 'nft-server'); },
  blocked: () => agree([...D('exec', 'nft-server', 'sh', '-c', 'nft list set inet tum blocked 2>/dev/null || true').matchAll(/(?:\d{1,3}\.){3}\d{1,3}/g)].map(m => m[0]), reach) };
