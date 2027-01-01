// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';

export const Labelled: React.FC<{ label: string; hint?: string; children: React.ReactNode }> = ({ label, hint, children }) => (
  <label className="block text-[11px] text-[var(--ink-secondary)] space-y-1">
    <span className="block">{label}</span>
    {children}
    {hint && <span className="block text-[var(--ink-muted)]">{hint}</span>}
  </label>
);
