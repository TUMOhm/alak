#!/usr/bin/env node
// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
//
// How HTTP ingest latency follows the disk's fsync latency (EI-VS Rule 5). Alternates a quiet phase with one where
// two threads write and fsync large files on the ledger's disk, and reports client latency, a 4 KiB fsync probe, the
// handler time the server audited, and whether events the client gave up on were stored anyway.
//
// Run it only against a throwaway server on this machine: it adds events and needs its storage directory.
//   SIEM_TOKEN=... node tests/benchmarks/ingest-disk-stall-bench.mjs <base-url> <storage-dir> <report.json>
// Optional: PHASE_SECONDS (30), ROUNDS (3), CLIENT_TIMEOUT_MS (2000).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { Worker, isMainThread, workerData } from 'node:worker_threads';

if (!isMainThread) {
  const block = Buffer.alloc(64 * 1024 * 1024, 7);
  while (Date.now() < workerData.until) {
    const fd = fs.openSync(workerData.file, 'w');
    for (let i = 0; i < 8; i++) fs.writeSync(fd, block);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
  }
}

const [base, storage, reportFile] = process.argv.slice(2);
const token = process.env.SIEM_TOKEN;
if (!base || !storage || !reportFile || !token) {
  console.error('usage: SIEM_TOKEN=... ingest-disk-stall-bench.mjs <base-url> <storage-dir> <report.json>');
  process.exit(2);
}
const seconds = Number(process.env.PHASE_SECONDS || 30);
const rounds = Number(process.env.ROUNDS || 3);
const timeoutMs = Number(process.env.CLIENT_TIMEOUT_MS || 2000);

const url = new URL(base);
const agent = new http.Agent({ keepAlive: true, maxSockets: 512 });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const since = (t) => Number(process.hrtime.bigint() - t) / 1e6;
const percentile = (sorted, p) => sorted[Math.max(0, Math.ceil(p * sorted.length) - 1)];
const round1 = (v) => Math.round(v * 10) / 10;

/** p50/p90/p99/max, with a 95 % bootstrap interval for the p99. */
function summarize(values) {
  if (values.length === 0) return { n: 0 };
  const sorted = [...values].sort((a, b) => a - b);
  const boot = Array.from({ length: 500 }, () =>
    percentile(sorted.map(() => sorted[Math.floor(Math.random() * sorted.length)]).sort((a, b) => a - b), 0.99)).sort((a, b) => a - b);
  return {
    n: sorted.length, p50: round1(percentile(sorted, 0.5)), p90: round1(percentile(sorted, 0.9)), p99: round1(percentile(sorted, 0.99)),
    p99Ci95: [round1(percentile(boot, 0.025)), round1(percentile(boot, 0.975))], max: round1(sorted.at(-1)),
  };
}

function post(route, body) {
  return new Promise((resolve) => {
    const started = process.hrtime.bigint();
    const data = JSON.stringify(body);
    const req = http.request({
      hostname: url.hostname, port: url.port, path: route, method: 'POST', agent,
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data), Authorization: `Bearer ${token}` },
    }, (res) => {
      res.resume();
      res.on('end', () => { clearTimeout(timer); resolve({ ms: since(started), status: res.statusCode }); });
    });
    const timer = setTimeout(() => req.destroy(new Error('client timeout')), timeoutMs);
    req.on('error', (e) => { clearTimeout(timer); resolve({ ms: since(started), status: e.message }); });
    req.end(data);
  });
}

const run = Date.now().toString(36);
let sequence = 0;
const restEvent = () => ({ eventName: 'BENCH.INGEST', clientIp: '192.0.2.10', requestPath: `/bench/${run}-${++sequence}-end`, payloadSanitized: 'disk stall bench', timestampUtc: new Date().toISOString() });
const otlpBatch = () => ({ resourceLogs: [{ scopeLogs: [{ logRecords: Array.from({ length: 10 }, () => ({ timeUnixNano: `${Date.now()}000000`, severityText: 'INFO', body: { stringValue: 'disk stall bench' } })) }] }] });

async function probeFsync(isOn, samples) {
  const probe = await fs.promises.open(path.join(storage, 'bench-probe.bin'), 'w');
  while (isOn()) {
    const started = process.hrtime.bigint();
    await probe.write(Buffer.alloc(4096, 1), 0, 4096, 0);
    await probe.sync();
    samples.push(since(started));
    await sleep(50);
  }
  await probe.close();
}

/** Waits until the disk has finished the previous phase's writes, so a quiet phase really is quiet. */
async function settle() {
  for (let i = 0; i < 20; i++) {
    const samples = [];
    const end = Date.now() + 3000;
    await probeFsync(() => Date.now() < end, samples);
    if (Math.max(...samples) < 20) return;
  }
  console.error('warning: the disk did not settle within a minute');
}

async function* lines(file) {
  yield* readline.createInterface({ input: fs.createReadStream(file, 'utf8'), crlfDelay: Infinity });
}

async function phase(name, busy) {
  await settle();
  const startedAt = Date.now();
  const hogFiles = busy ? [0, 1].map((i) => path.join(storage, `bench-hog-${i}.bin`)) : [];
  const hogs = hogFiles.map((f) => new Worker(fileURLToPath(import.meta.url), { workerData: { file: f, until: startedAt + seconds * 1000 } }));
  const rest = [], otlp = [], fsync = [], inFlight = [];
  let on = true;
  const probe = probeFsync(() => on, fsync);
  for (let tick = 0; Date.now() < startedAt + seconds * 1000; tick++) {
    for (let i = 0; i < 5; i++) {
      const event = restEvent();
      inFlight.push(post('/api/logs/ingest', event).then((r) => rest.push({ ...r, id: event.requestPath })));
    }
    if (tick % 2 === 0) inFlight.push(post('/v1/logs', otlpBatch()).then((r) => otlp.push(r)));
    await sleep(50);
  }
  await Promise.all(inFlight);
  on = false;
  await probe;
  await Promise.all(hogs.map((w) => w.terminate()));
  for (const f of hogFiles) fs.rmSync(f, { force: true });
  await sleep(5000);   // let the server finish what clients gave up on before reading its files

  const handler = [];
  for await (const line of lines(path.join(storage, 'web_audit_logs.jsonl'))) {
    if (!line.includes('/api/logs/ingest')) continue;
    const record = JSON.parse(line);
    const at = Date.parse(record.timestampUtc ?? record.TimestampUtc);
    if (at >= startedAt) handler.push(record.durationMs ?? record.DurationMs);
  }
  const gaveUp = new Set(rest.filter((r) => r.status === 'client timeout').map((r) => r.id));
  let storedAnyway = 0;
  if (gaveUp.size > 0) {
    for (const file of fs.readdirSync(storage).filter((f) => /^tumlog_.*\.jsonl$/.test(f))) {
      for await (const line of lines(path.join(storage, file))) {
        const id = line.match(/\/bench\/[a-z0-9]+-\d+-end/)?.[0];
        if (id && gaveUp.has(id)) storedAnyway++;
      }
    }
  }
  const count = (list) => ({ ...summarize(list.map((r) => r.ms)), timeouts: list.filter((r) => r.status === 'client timeout').length, otherErrors: list.filter((r) => r.status !== 200 && r.status !== 'client timeout').length });
  const result = { name, rest: count(rest), restHandler: summarize(handler), otlp: count(otlp), fsync4k: summarize(fsync), restTimedOutButStored: storedAnyway };
  console.log(JSON.stringify(result));
  return result;
}

const phases = [];
for (let r = 1; r <= rounds; r++) {
  phases.push(await phase(`quiet ${r}`, false), await phase(`busy disk ${r}`, true));
}
fs.writeFileSync(reportFile, JSON.stringify({ startedRun: run, finishedAtUtc: new Date().toISOString(), node: process.version, platform: process.platform, seconds, timeoutMs, phases }, null, 2));
fs.rmSync(path.join(storage, 'bench-probe.bin'), { force: true });
process.exit(0);
