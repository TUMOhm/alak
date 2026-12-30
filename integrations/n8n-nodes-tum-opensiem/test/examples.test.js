// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const DIR = path.join(__dirname, '..', 'examples');
const guide = fs.readFileSync(path.join(DIR, 'README.md'), 'utf8');

for (const file of fs.readdirSync(DIR).filter(f => f.endsWith('.workflow.json'))) {
  test(`${file}: every way through ends in a report`, () => {
    const text = fs.readFileSync(path.join(DIR, file), 'utf8');
    const { nodes, connections } = JSON.parse(text);
    const byName = new Map(nodes.map(n => [n.name, n]));
    const next = name => (connections[name]?.main ?? []).map(out => (out ?? []).map(l => l.node));
    const trigger = nodes.find(n => n.type.endsWith('tumOpenSiemTrigger'));
    const isReport = n => n.type.endsWith('.tumOpenSiem');

    const seen = new Set(), queue = [trigger.name];
    while (queue.length) {
      const name = queue.pop();
      if (seen.has(name)) continue;
      seen.add(name);
      const n = byName.get(name), out = next(name);
      assert.ok(n, `a connection leads to "${name}", which does not exist`);
      if (isReport(n)) continue;
      assert.ok(out.flat().length, `"${name}" ends without a report`);
      if (/\.(if|switch)$/.test(n.type)) assert.ok(out[0]?.length && (n.type.endsWith('switch') || out[1]?.length), `"${name}" has an open branch`);
      if (/\.(httpRequest|ssh|dataTable)$/.test(n.type)) assert.ok(n.onError === 'continueErrorOutput' && out[1]?.length, `an error in "${name}" is not reported`);
      queue.push(...out.flat());
    }
    const reports = [...seen].map(n => byName.get(n)).filter(isReport).map(n => n.parameters.status ?? 'succeeded');
    assert.ok(reports.includes('succeeded') && reports.includes('failed'), 'both outcomes are reported');
    assert.ok(/block-ip/.test(text) && /unblock-ip/.test(text), 'handles both orders');
    // Nothing but one address may reach a product: a range would block a network, other text could be read as a command.
    if (!file.includes('opnsense')) {
      const action = byName.get('Action'), rules = action.parameters.rules.values;
      for (const { conditions: { conditions, combinator } } of rules) {
        const guard = conditions.find(c => c.leftValue === '={{ $json.target }}' && c.operator.operation === 'regex');
        assert.ok(guard && combinator === 'and', 'checks the target before it acts');
        const ok = t => new RegExp(guard.rightValue).test(t);
        for (const good of ['203.0.113.7', '8.8.8.8', '255.255.255.255']) assert.ok(ok(good), good);
        for (const bad of ['0.0.0.0', '0.0.0.0/0', '10.0.0.5/8', '10.0.0.05', '256.1.1.1', '1.2.3', '2001:db8::1', '1.2.3.4/write+erase', '1.2.3.4\n5.6.7.8', '1.2.3.4\n', ' 1.2.3.4', 'web01', '']) assert.ok(!ok(bad), JSON.stringify(bad));
      }
      assert.equal(action.parameters.options.fallbackOutput, 'extra');
      assert.deepEqual(next('Action')[rules.length], ['Failed'], 'a refused target is reported');
    }
    assert.ok(!/Date\.now\(\) \+ 864e5/.test(text), 'a block without an end does not stop after a day');
    assert.ok(guide.includes(file), 'is in the list in examples/README.md');
    for (const [, host] of text.matchAll(/https?:\/\/([^/"{ :]+)/g)) assert.match(host, /(\.example\.internal|amazonaws\.com|googleapis\.com|azure\.com|cloudflare\.com|meraki\.com|imperva\.com|fastly\.com|infoblox\.com)$/);
    for (const n of nodes) for (const c of Object.values(n.credentials ?? {})) assert.ok(!c.id, 'no credential id of somebody else');
  });
}
