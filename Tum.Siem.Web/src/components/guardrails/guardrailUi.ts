// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { useEffect } from 'react';
import type { tr } from '../../i18n/translations';

type Strings = ReturnType<typeof tr>;

export const FIELD =
  'w-full px-2 py-1.5 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)] disabled:opacity-50';
export const BUTTON =
  'px-2.5 py-1 rounded-[3px] border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-xs text-[var(--ink-primary)] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-default';
export const PRIMARY =
  'px-3 py-1 rounded-[3px] bg-[var(--accent-dispatch)] text-[var(--accent-dispatch-ink)] text-xs font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-default';

export const EFFECT_STAMP: Record<string, string> = {
  none: 'stamp-verified',
  warn: 'stamp-info',
  require_approval: 'stamp-warning',
  deny: 'stamp-critical',
};

/** The browser asks before it reloads or closes the tab while something is unsaved. */
export function useUnloadWarning(unsaved: boolean) {
  useEffect(() => {
    if (!unsaved) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [unsaved]);
}

export const stageLabel = (t: Strings, stage: string): string =>
  ({ 'pre-llm': t.guardrailStageLlm, 'pre-tool': t.guardrailStageTool, 'pre-action': t.guardrailStageAction, 'post-action': t.guardrailStageAfter })[stage] ?? stage;

export const autonomyLabel = (t: Strings, level: string): string =>
  ({ observe: t.guardrailObserve, suggest: t.guardrailSuggest, assist: t.guardrailAssist })[level] ?? level;

export const effectLabel = (t: Strings, effect: string): string =>
  ({
    none: t.guardrailEffectNone,
    warn: t.guardrailEffectWarn,
    require_approval: t.guardrailEffectApproval,
    deny: t.guardrailEffectDeny,
  })[effect] ?? effect;
