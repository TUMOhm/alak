// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { UpdateStatus } from '../../api/operationsApi';
import { fmt, type tr } from '../../i18n/translations';

/** What the code from scripts/updater.sh means; a code from a newer helper is shown as it is. */
export function updateResultText(
  { version, code }: NonNullable<UpdateStatus['lastResult']>,
  t: ReturnType<typeof tr>
): { ok: boolean; text: string } {
  const reasons: Record<string, string> = {
    updated: t.updatesResultUpdated,
    'rolled-back': t.updatesResultRolledBack,
    unchanged: t.updatesResultUnchanged,
    'needs-help': t.updatesResultNeedsHelp,
    'other-image': t.updatesResultOtherImage,
    'not-newer': t.updatesResultNotNewer,
    'not-published': t.updatesResultNotPublished,
    'download-failed': t.updatesResultDownloadFailed,
    'wrong-digest': t.updatesResultWrongDigest,
    'local-changes': t.updatesResultLocalChanges,
  };
  return { ok: code === 'updated', text: fmt(reasons[code] ?? t.updatesResultOther, { version, code }) };
}
