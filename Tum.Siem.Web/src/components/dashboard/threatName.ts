// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

/** Names for the numbers of the server's ThreatType enum. */
const THREAT_NAMES: Record<string, string> = {
  1: 'SQL injection',
  2: 'Cross-site scripting',
  3: 'Path traversal',
  4: 'Command injection',
  5: 'Brute force',
  6: 'Tampering',
};

export const threatName = (type: number | string): string => THREAT_NAMES[type] ?? String(type);
