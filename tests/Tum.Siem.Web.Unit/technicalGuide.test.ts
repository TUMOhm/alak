// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
// @ts-expect-error plain JavaScript module without type declarations
import { inlineImages, LANGUAGES, readFacts, readFeatures, renderBody } from '../../scripts/build-technical-guide.mjs';

const source = (lang: string) => fs.readFileSync(new URL(`../../docs/technical-guide/${lang}.html`, import.meta.url), 'utf8');
const all = (text: string, pattern: RegExp) => [...text.matchAll(pattern)].map((m) => m[1]);

test('the guide prints every capability of docs/FEATURES.md with its status, in both languages', () => {
  // Every table line, less the header and the separator of each table.
  const lines = fs.readFileSync(new URL('../../docs/FEATURES.md', import.meta.url), 'utf8').split(/^## 1\. /m)[1];
  const rows = (lines.match(/^\|/gm) ?? []).length - 2 * (lines.match(/^\| :-/gm) ?? []).length;
  const features = readFeatures().flatMap((s: { rows: unknown[] }) => s.rows);
  assert.equal(features.length, rows);
  for (const lang of LANGUAGES) {
    const body = renderBody(lang);
    assert.doesNotMatch(body, /\{\{|undefined|NaN/);
    assert.equal(all(body, /<table class="features">.*?<tbody>(.*?)<\/tbody>/g).join('').match(/<tr>/g)?.length, features.length);
  }
});

test('the cover finds its logo and console picture', () => {
  for (const lang of LANGUAGES) assert.equal(all(inlineImages(renderBody(lang)), /<img [^>]*src="(data:image\/)/g).length, 2);
});

test('both languages have the same sections and use the same facts', () => {
  const [en, th] = LANGUAGES.map(source);
  assert.deepEqual(all(th, /<h2 id="([\w-]+)"/g), all(en, /<h2 id="([\w-]+)"/g));
  assert.deepEqual(all(th, /\{\{(\w+)\}\}/g).sort(), all(en, /\{\{(\w+)\}\}/g).sort());
  assert.equal(all(th, /(<li>)/g).length, all(en, /(<li>)/g).length);
});

test('a source document that lost its columns stops the build', () => {
  assert.throws(() => readFeatures('## 1. Platform\n| **Agent** | works fine | yes |\n'), /no longer has the expected/);
  assert.throws(() => readFeatures('## 1. Platform\n| **Agent** | `BETA` | yes |\n'), /no longer has the expected/);
  assert.equal(readFeatures('## 1. Platform\n| **Agent** | `PARTIAL` | yes |\n| Console | `PARTIAL` | yes |\n')[0].rows.length, 2);
  assert.throws(() => readFeatures('nothing here'), /no longer has the expected/);
  assert.match(readFacts().sigmaPassed, /^[\d,]+$/);

  const text = (file: string) => fs.readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
  const readme = text('README.md');
  assert.throws(() => readFacts(readme.replaceAll(/\d+ (built-in Sigma YAML)/g, '1,038 $1')), /built-in Sigma rule count/);
  const soak = text('docs/audits/2026-12-08-v201-24h-soak.md');
  assert.throws(() => readFacts(readme, soak.replace(/^(\| \*\*Observed Rate\*\* \|)[^|]*/m, '$1 ')), /missing or empty/);
});
