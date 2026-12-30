// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

// Builds the ALAK Technical Guide PDFs (EN and TH) into artifacts/technical-guide/.
// Every number comes from the repository's own docs at build time. A fact that is no longer there stops the build,
// so the guide cannot print a stale one.
//
//   cd Tum.Siem.Web && npm run docs:guide [-- --channel msedge]

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WEB = path.join(ROOT, 'Tum.Siem.Web');
const GUIDE = path.join(ROOT, 'docs', 'technical-guide');
const SOAK_REPORT = 'docs/audits/2026-12-08-v201-24h-soak.md';

export const LANGUAGES = ['en', 'th'];

const TEXT = {
  en: {
    title: 'Technical Guide',
    columns: ['Capability', 'Status', 'Strongest evidence'],
    metric: ['Measure', 'Result'],
    count: ['Status', 'Capabilities'],
    soak: ['Duration', 'Observed rate', 'Events sent / acknowledged / errors', 'WORM ledger entries', 'ClickHouse rows', 'IDs missing on either side', 'Query probe latency (includes docker exec overhead)'],
  },
  th: {
    title: 'คู่มือทางเทคนิค',
    columns: ['ความสามารถ', 'สถานะ', 'หลักฐานที่หนักแน่นที่สุด'],
    metric: ['รายการวัด', 'ผล'],
    count: ['สถานะ', 'จำนวนความสามารถ'],
    soak: ['ระยะเวลา', 'อัตราที่วัดได้', 'ส่ง / ตอบรับ / ผิดพลาด (เหตุการณ์)', 'รายการในบัญชี WORM', 'แถวใน ClickHouse', 'รหัสที่ขาดในฝั่งใดฝั่งหนึ่ง', 'เวลาตอบของคำค้นทดสอบ (รวมเวลาของ docker exec)'],
  },
};

// The start of each row label in the soak report, in the order of TEXT[lang].soak.
const SOAK_ROWS = ['Duration', 'Observed Rate', 'Total Sent', 'WORM Ledger Entries', 'ClickHouse Rows', 'Store-to-Store ID Parity', 'End-to-End Probe Latency'];

// The statuses scripts/validate-docs.py allows.
const STATUSES = ['IMPLEMENTED', 'PARTIAL', 'IN_PROGRESS', 'PLANNED', 'DEPRECATED'];

const read = (file) => fs.readFileSync(path.join(ROOT, file), 'utf8').replaceAll('\r\n', '\n');
const escapeHtml = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const plain = (s) => s.replaceAll('**', '').replaceAll('`', '').replace(/\[([^[\]]*)\]\([^()]*\)/g, '$1').replaceAll('\\|', '|').trim();
const cells = (line) => line.split(/(?<!\\)\|/).slice(1, -1).map(plain);

function find(text, pattern, what) {
  const match = pattern.exec(text);
  if (!match) throw new Error(`Technical guide: ${what} not found. The source document changed; update scripts/build-technical-guide.mjs.`);
  return match;
}

/** The rows of docs/FEATURES.md, grouped under its numbered headings. */
export function readFeatures(markdown = read('docs/FEATURES.md')) {
  const sections = [];
  for (const line of markdown.split('\n')) {
    const heading = /^## \d+\. (.+)$/.exec(line);
    if (heading) sections.push({ title: plain(heading[1]), rows: [] });
    else if (sections.length && line.startsWith('|') && !/^\| (Feature \||:-)/.test(line)) {
      const [name, status, verification] = cells(line);
      sections.at(-1).rows.push({ name, status, verification });
    }
  }
  const rows = sections.flatMap((s) => s.rows);
  if (!rows.length || rows.some((r) => !STATUSES.includes(r.status) || !r.verification)) {
    throw new Error('Technical guide: docs/FEATURES.md no longer has the expected feature | status | verification columns.');
  }
  return sections.filter((s) => s.rows.length);
}

export function readFacts(readme = read('README.md'), soak = read(SOAK_REPORT)) {
  // The whole number: "1,038" must stop the build, not print "038".
  const count = (what, name) => find(readme, new RegExp(`(?<![\\d.,])(\\d{1,4}) ${what}`), `${name} in README.md`)[1];
  const git = (...args) => execFileSync('git', args, { cwd: ROOT, encoding: 'utf8' }).trim(); // NOSONAR: a developer's own build script; it uses the same git from PATH that checked out the repository
  const sigma = find(readme, /\*\*([\d.]+)% \(([\d,]+) \/ ([\d,]+) rules\)\*\*/, 'SigmaHQ compatibility in README.md');
  const soakTable = soak.split('\n').filter((l) => l.startsWith('| **')).map(cells);
  return {
    version: JSON.parse(read('Tum.Siem.Web/package.json')).version,
    // The commit's own date, so the same commit always gives the same guide.
    commit: git('rev-parse', '--short=8', 'HEAD') + (git('status', '--porcelain', '--untracked-files=no') ? ' + local changes' : ''),
    date: git('log', '-1', '--format=%cs'),
    sigmaPercent: sigma[1],
    sigmaPassed: sigma[2],
    sigmaTotal: sigma[3],
    sigmaBuiltIn: count('built-in Sigma YAML', 'built-in Sigma rule count'),
    decoders: count('built-in structured log decoders', 'decoder count'),
    vendorPacks: count('built-in declarative vendor decoder packs', 'vendor pack count'),
    permissions: count('granular CRUD\\+Action permissions', 'permission count'),
    soakVersion: find(soak, /^# TUM-OpenSIEM v([\d.]+)/m, 'version in the soak report')[1],
    soakRate: find(soak, /24h sustained stability at `(\d+) EPS`/, 'rate in the soak report')[1],
    soakRows: SOAK_ROWS.map((label) => {
      const row = soakTable.find((r) => r[0].startsWith(label));
      if (!row?.[1]) throw new Error(`Technical guide: "${label}" is missing or empty in ${SOAK_REPORT}.`);
      return row[1];
    }),
  };
}

const table = (head, rows, cls = '') =>
  `<table class="${cls}"><thead><tr>${head.map((h) => `<th>${escapeHtml(h)}</th>`).join('')}</tr></thead><tbody>${rows
    .map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;

const stamp = (status) => `<span class="stamp ${status.toLowerCase()}">${status}</span>`;

function dataUri(file, type) {
  return `data:${type};base64,${fs.readFileSync(file).toString('base64')}`;
}

function fontFaces() {
  const dir = path.join(WEB, 'node_modules', '@fontsource', 'sarabun', 'files');
  const range = { thai: 'U+0E01-0E5B,U+200C-200D,U+25CC', latin: 'U+0000-00FF,U+2000-200B,U+2010-206F,U+2190-2193,U+2212' };
  return Object.entries(range).flatMap(([subset, unicode]) => [400, 600, 700].map((weight) =>
    `@font-face{font-family:Sarabun;font-weight:${weight};src:url(${dataUri(path.join(dir, `sarabun-${subset}-${weight}-normal.woff2`), 'font/woff2')}) format('woff2');unicode-range:${unicode}}`)).join('\n');
}

/** The guide's page body for one language, with every placeholder filled in. */
export function renderBody(lang, facts = readFacts(), sections = readFeatures()) {
  const text = TEXT[lang];
  const statuses = Map.groupBy(sections.flatMap((s) => s.rows), (r) => r.status);
  const values = {
    ...facts,
    title: text.title,
    soakTable: table(text.metric, facts.soakRows.map((value, i) => [escapeHtml(text.soak[i]), escapeHtml(value)])),
    statusTable: table(text.count, [...statuses].map(([status, rows]) => [stamp(status), String(rows.length)]), 'narrow'),
    featureTables: sections.map((s) => `<h3>${escapeHtml(s.title)}</h3>${table(text.columns, s.rows.map((r) => [escapeHtml(r.name), stamp(r.status), escapeHtml(r.verification)]), 'features')}`).join('\n'),
  };
  const source = fs.readFileSync(path.join(GUIDE, `${lang}.html`), 'utf8');
  const body = source.replace(/\{\{(\w+)\}\}/g, (_, key) => {
    if (key === 'toc') return '{{toc}}';
    if (typeof values[key] !== 'string') throw new Error(`Technical guide: unknown placeholder {{${key}}} in ${lang}.html.`);
    return values[key];
  });
  const toc = [...body.matchAll(/<h2 id="(?!contents)([\w-]+)">(.*?)<\/h2>/g)].map(([, id, label]) => `<li><a href="#${id}">${label}</a></li>`).join('');
  return body.replace('{{toc}}', `<ol class="toc">${toc}</ol>`);
}

/** Puts the pictures that the page names as asset:… into the page itself. */
export function inlineImages(body) {
  const images = { logo: ['alak-logo-light.svg', 'image/svg+xml'], console: ['screenshot-radar-hud.jpg', 'image/jpeg'] };
  return body.replace(/src="asset:(\w+)"/g, (_, name) => `src="${dataUri(path.join(ROOT, 'docs', 'assets', images[name][0]), images[name][1])}"`);
}

export function renderPage(lang) {
  return `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><title>ALAK ${TEXT[lang].title}</title><style>${fontFaces()}\n${fs.readFileSync(path.join(GUIDE, 'guide.css'), 'utf8')}</style></head><body>${inlineImages(renderBody(lang))}</body></html>`;
}

async function main() {
  const at = process.argv.indexOf('--channel');
  const channel = at > 0 ? process.argv[at + 1] : undefined;
  const { chromium } = createRequire(path.join(WEB, 'package.json'))('@playwright/test');
  const out = path.join(ROOT, 'artifacts', 'technical-guide');
  fs.mkdirSync(out, { recursive: true });
  const { version } = readFacts();
  const browser = await chromium.launch({ channel });
  try {
    for (const lang of LANGUAGES) {
      const page = await browser.newPage();
      await page.route('**/*', (route) => route.abort()); // everything is inlined: the guide never needs the network
      await page.setContent(renderPage(lang));
      await page.evaluate(() => document.fonts.ready);
      const file = path.join(out, `TUM-OpenSIEM-${version}-Technical-Guide-${lang.toUpperCase()}.pdf`);
      await page.pdf({
        path: file, format: 'A4', printBackground: true, tagged: true, outline: true, displayHeaderFooter: true,
        margin: { top: '18mm', bottom: '18mm', left: '17mm', right: '17mm' },
        headerTemplate: '<span></span>',
        footerTemplate: `<div style="width:100%;font:8px sans-serif;color:#667;padding:0 17mm;display:flex;justify-content:space-between"><span>ALAK ${version}</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>`,
      });
      await page.close();
      console.log(path.relative(ROOT, file));
    }
  } finally {
    await browser.close();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
