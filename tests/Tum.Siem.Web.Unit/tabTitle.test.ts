// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import { it } from 'node:test';
import assert from 'node:assert/strict';
import { translations } from '../../Tum.Siem.Web/src/i18n/translations.ts';
import { tabTitle } from '../../Tum.Siem.Web/src/utils/tabTitle.ts';

it('names a page as its menu entry does, in the chosen language', () => {
  assert.equal(tabTitle('radar', 'en'), translations.en.navRadar);
  assert.equal(tabTitle('settings', 'th'), translations.th.navSettings);
});
