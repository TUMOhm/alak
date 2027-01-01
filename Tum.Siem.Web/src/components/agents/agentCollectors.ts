// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

export interface AgentCollector {
  name?: string | null;
  /** 'running', 'stopped', 'unavailable' or 'off'. */
  state?: string | null;
  reason?: string | null;
  lostEvents?: number;
  sinceUtc?: string | null;
}

const ORDER = ['stopped', 'unavailable', 'running', 'off'];

/** What needs attention first, then what runs, then what is off. */
export function sortCollectors(collectors: AgentCollector[]): AgentCollector[] {
  const rank = (c: AgentCollector) => {
    const at = ORDER.indexOf(c.state ?? '');
    return at < 0 ? ORDER.length : at;
  };
  return [...collectors].sort((a, b) => rank(a) - rank(b) || (a.name ?? '').localeCompare(b.name ?? ''));
}

/** Null when the agent never reported its collectors (an older agent, or one that just started). */
export function countCollectors(collectors: AgentCollector[] | null | undefined): { running: number; on: number; failed: number } | null {
  if (!collectors) return null;
  const on = collectors.filter((c) => c.state !== 'off');
  return {
    running: on.filter((c) => c.state === 'running').length,
    on: on.length,
    failed: on.filter((c) => c.state === 'stopped' || c.state === 'unavailable').length,
  };
}
