// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
import http from 'node:http';
/** left: how many requests still get a true answer; after them comes 200 with a web page, as from a proxy or a sign-in page in between. seen: requests so far. */
export const page = { left: Infinity, seen: 0 };
export const serve = (port, f) => new Promise(r => { const s = http.createServer((q, a) => { let b = ''; q.on('data', d => b += d).on('end', async () => { page.seen++; if (page.left-- <= 0) { a.writeHead(200, { 'content-type': 'text/html' }); return a.end('<html><body>Please sign in</body></html>'); } const u = new URL(q.url, 'http://x'); const x = await f({ m: q.method, p: decodeURIComponent(u.pathname), qs: u.searchParams, h: q.headers, b }); if (!x) return q.socket.destroy(); const [code, body, type] = x; a.writeHead(code, { 'content-type': type ?? 'application/json', ...(x[3] ?? {}) }); a.end(typeof body === 'string' ? body : JSON.stringify(body)); }); }).listen(port, '127.0.0.1', () => r(s)); });
export const json = b => { try { return JSON.parse(b); } catch { return undefined; } };
