// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import fs from 'node:fs'; import { execFileSync } from 'node:child_process';
const PS = s => execFileSync('powershell', ['-NoProfile', '-Command', s], { encoding: 'utf8' });
export default { replace: [], credentials: { sshPrivateKey: () => ({ host: '127.0.0.1', port: 22, username: process.env.USERNAME, privateKey: fs.readFileSync(process.env.LAB_DIR + '/id', 'utf8'), passphrase: '' }) }, faults: ['down'], setFault: () => PS('Stop-Service sshd -Force'),
  blocked: () => PS("Get-NetFirewallRule -Group 'TUM-OpenSIEM' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.Action -eq 'Block' -and $_.Enabled -eq 'True' } | Get-NetFirewallAddressFilter | ForEach-Object { $_.RemoteAddress }").split(/\s+/).filter(Boolean) };
