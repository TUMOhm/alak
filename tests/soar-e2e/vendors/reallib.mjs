// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import { execFileSync } from 'node:child_process'; import { setTimeout as sleep } from 'node:timers/promises';
export const D = (...a) => execFileSync('docker', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
/** Two machines on the internet, 8.8.30.1 and .2, on a network without a way out. */
let made; export const net = () => { if (made) return; made = true; D('network', 'create', '--subnet', '8.8.30.0/24', '--gateway', '8.8.30.254', '--internal', 'lab-net'); for (const n of [1, 2]) D('run', '-d', '--name', 'attacker' + n, '--network', 'lab-net', '--ip', '8.8.30.' + n, '--entrypoint', 'sleep', 'curlimages/curl:8.18.0', '7200'); };
export const attacker = (ip, ...command) => { try { return D('exec', 'attacker' + ip.at(-1), ...command); } catch { return null; } };
/** Waits until f is true, and shows the container's log when it never is. */
export const until = async (container, f, seconds = 120) => { for (let i = 0; i < seconds; i++) { try { if (await f()) return; } catch { /* still starting */ } await sleep(1000); } throw new Error(container + ' did not get ready:\n' + execFileSync('sh', ['-c', `docker logs --tail 60 ${container} 2>&1`], { encoding: 'utf8' })); };
/** The product's own list must agree with what the two machines can really reach. */
export const agree = (list, reach) => { for (const ip of ['8.8.30.1', '8.8.30.2']) if (reach(ip) === list.includes(ip)) throw new Error(`${ip}: the list and the traffic disagree`); return list; };
