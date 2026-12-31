// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
const U = 'http://127.0.0.1:5688/webhook/tum-blocked.txt', H = { authorization: 'Basic ' + Buffer.from('fw:lab-reader').toString('base64') };
const P = '192.0.2.1\n', get = async (h = H) => { const r = await fetch(U, { headers: h }); return { s: r.status, t: r.headers.get('content-type'), b: await r.text() }; };
export default { credentials: { httpBasicAuth: { user: 'fw', password: 'lab-reader' } }, async test({ order, say }) {
  let r, g = await get(); say(g.s === 200 && g.b === P && /text\/plain/.test(g.t), 'an empty list still holds the placeholder', g);
  g = await get({}); say(g.s === 401, 'no password: refused', g);
  r = await order('block-ip', '8.8.30.1'); g = await get(); say(r?.status === 'succeeded' && g.b === P + '8.8.30.1\n', 'block', [r, g]);
  r = await order('block-ip', '8.8.30.1'); g = await get(); say(r?.status === 'succeeded' && g.b === P + '8.8.30.1\n', 'block again: listed once', [r, g]);
  const many = Array.from({ length: 60 }, (_, i) => `8.8.31.${i + 1}`); const rs = await Promise.all(many.map(i => order('block-ip', i))); g = await get(); const l = g.b.trim().split('\n');
  say(rs.every(r => r?.status === 'succeeded') && many.every(i => l.includes(i)) && l.length === 62, '60 at once: all listed', [rs.filter(r => r?.status !== 'succeeded').length, l.length]);
  r = await order('unblock-ip', '8.8.30.1'); g = await get(); say(r?.status === 'succeeded' && !g.b.split('\n').includes('8.8.30.1') && g.b.trim().split('\n').length === 61, 'unblock, the others stay', [r, g.b.length]);
  r = await order('unblock-ip', '8.8.30.1'); say(r?.status === 'succeeded', 'unblock an address that is not listed still answers', r);
} };
