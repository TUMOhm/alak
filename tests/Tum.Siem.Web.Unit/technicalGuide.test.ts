// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
// @ts-expect-error plain JavaScript module without type declarations
import { LANGUAGES, readFacts, readFeatures, renderBody } from '../../scripts/build-technical-guide.mjs';

const source = (lang: string) => fs.readFileSync(new URL(`../../docs/technical-guide/${lang}.html`, import.meta.url), 'utf8');
const all = (text: string, pattern: RegExp) => [...text.matchAll(pattern)].map((m) => m[1]);

test('the guide prints every capability of docs/FEATURES.md with its status, in both languages', () => {
  const rows = fs.readFileSync(new URL('../../docs/FEATURES.md', import.meta.url), 'utf8').match(/^\| \*\*/gm) ?? [];
  const features = readFeatures().flatMap((s: { rows: unknown[] }) => s.rows);
  assert.equal(features.length, rows.length);
  for (const lang of LANGUAGES) {
    const body = renderBody(lang);
    assert.doesNotMatch(body, /\{\{|undefined|NaN/);
    assert.equal(all(body, /<table class="features">.*?<tbody>(.*?)<\/tbody>/g).join('').match(/<tr>/g)?.length, features.length);
  }
});

test('both languages have the same sections and use the same facts', () => {
  const [en, th] = LANGUAGES.map(source);
  assert.deepEqual(all(th, /<h2 id="([\w-]+)"/g), all(en, /<h2 id="([\w-]+)"/g));
  assert.deepEqual(all(th, /\{\{(\w+)\}\}/g).sort(), all(en, /\{\{(\w+)\}\}/g).sort());
  assert.equal(all(th, /(<li>)/g).length, all(en, /(<li>)/g).length);
});

test('a source document that lost its columns stops the build', () => {
  assert.throws(() => readFeatures('## 1. Platform\n| **Agent** | works fine | yes |\n'), /no longer has the expected/);
  assert.throws(() => readFeatures('nothing here'), /no longer has the expected/);
  assert.match(readFacts().sigmaPassed, /^[\d,]+$/);
});
