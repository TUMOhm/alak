// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import fs from 'node:fs'; import { execFileSync } from 'node:child_process';
const D = (...a) => execFileSync('docker', a, { encoding: 'utf8' }), DIR = process.env.LAB_DIR, reach = ip => { try { D('exec', ip === '8.8.30.1' ? 'nft-a' : 'nft-b', 'nc', '-z', '-w', '2', '8.8.30.20', '22'); return true; } catch { return false; } };
const S = { replace: [], credentials: { sshPrivateKey: () => ({ host: '127.0.0.1', port: 2222, username: 'n8n', privateKey: fs.readFileSync(DIR + '/id', 'utf8'), passphrase: '' }) }, faults: ['down'], setFault: () => D('stop', '-t', '1', 'nft-server'),
  start() { D('build', '-q', '-t', 'lab-nft', import.meta.dirname + '/nftables'); D('network', 'create', '--subnet', '8.8.30.0/24', '--gateway', '8.8.30.254', '--internal', 'nft-net'); D('network', 'create', 'nft-mgmt');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', DIR + '/id']);
    D('create', '--name', 'nft-server', '--cap-add', 'NET_ADMIN', '-p', '127.0.0.1:2222:22', '--network', 'nft-mgmt', 'lab-nft'); D('network', 'connect', '--ip', '8.8.30.20', 'nft-net', 'nft-server'); D('cp', import.meta.dirname + '/../../../integrations/n8n-nodes-tum-opensiem/examples/tum-block.sh', 'nft-server:/usr/local/sbin/tum-block'); D('cp', DIR + '/id.pub', 'nft-server:/etc/ssh/n8n.pub'); D('start', 'nft-server');
    for (const [n, ip] of [['nft-a', '8.8.30.1'], ['nft-b', '8.8.30.2']]) D('run', '-d', '--name', n, '--network', 'nft-net', '--ip', ip, '--entrypoint', 'sleep', 'lab-nft', '3600'); },
  blocked() { const l = [...D('exec', 'nft-server', 'sh', '-c', 'nft list set inet tum blocked 2>/dev/null || true').matchAll(/\d+\.\d+\.\d+\.\d+/g)].map(m => m[0]); for (const ip of ['8.8.30.1', '8.8.30.2']) if (reach(ip) === l.includes(ip)) throw new Error(`${ip}: the list and the packets disagree`); return l; } };
export default S;
