# HTTP ingest timeouts under disk pressure (2026-12-28)

**Question:** in the v2.1.1 24-hour multi-format soak, 70 of 2,376,204 REST requests and 6 of 1,188,102 OTLP requests timed out, while syslog over UDP and TCP reported none. Why?

**Answer:** the most likely cause is a disk that was briefly slow to `fsync`. HTTP ingest answers only once the event is on disk, so a disk stall becomes request latency. REST waits for two durable files in turn and OTLP for one, which is why REST is hit harder. Syslog has no acknowledgement, so the same stall is invisible to its sender.

**Status:** the mechanism below is measured. That it caused those exact 76 timeouts is an inference: the soak kept no per-request server timings or disk timings.

## Method

`tests/benchmarks/ingest-disk-stall-bench.mjs` against a throwaway server (Release build, empty storage, no ClickHouse). Quiet and busy phases alternate, 3 rounds of 30 s each. Load per phase: about 80 REST requests a second (1 event each) and 8 OTLP requests a second (10 records each). In a busy phase two threads write 512 MiB files and `fsync` them on the same disk. Before each phase the script waits until the disk has settled. Client timeout: 2 s.

Host: Intel Core i5-14400F (16 logical CPUs), 32 GB RAM, Kingston NV3 NVMe SSD, NTFS, Windows 11 (10.0.26200), .NET 8. A shared workstation, so these are not capacity figures.

## Results

Milliseconds, p99 with its 95 % bootstrap interval. Handler time is what the server audited for the request; it includes the ledger write but not the audit write that follows it.

| Phase | 4 KiB fsync p99 | REST p50 | REST p99 | REST handler p99 | OTLP p50 | OTLP p99 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| quiet 1 | 4.9 | 6.4 | 21.1 [19.8, 26.2] | 10.1 | 5.7 | 20.4 [15.3, 80.7] |
| busy 1 | 108.8 | 187.0 | 552.9 [545.9, 605.0] | 337.1 | 97.9 | 354.7 [277.6, 397.4] |
| quiet 2 | 6.1 | 6.7 | 37.9 [34.7, 43.4] | 31.5 | 6.7 | 42.8 [34.6, 59.4] |
| busy 2 | 210.7 | 107.8 | 1152.4 [1121.6, 1212.9] | 707.7 | 73.1 | 713.7 [629.0, 814.2] |
| quiet 3 | 3.5 | 5.2 | 20.4 [15.0, 24.2] | 8.2 | 4.4 | 28.6 [12.8, 55.8] |
| busy 3 | 178.9 | 111.3 | 972.6 [921.8, 1026.9] | 587.4 | 72.2 | 589.0 [512.6, 689.7] |

About 2,400 to 2,570 REST and 240 to 257 OTLP requests per phase. No request failed or timed out.

- With a busy disk, REST p99 is about 5 times the p99 of a single small `fsync`. A request can wait for the group commit already in progress and then its own, first for the ledger and then for the audit file.
- OTLP p99 matches the REST handler p99. The rest of the REST time is the audit write: every `/api/` request is audited durably before its answer, and `/v1/logs` is outside that path.
- In an earlier exploratory run, while the drive was still flushing after the busy phase, the `fsync` probe reached 977 ms and REST reached 5,089 ms: past a 5-second client timeout.

### What it was not

Same server with a 1 GB ledger, one 30 s run per condition:

| Condition | REST p99 | REST max | GC pause in the phase |
| :--- | ---: | ---: | ---: |
| ledger idle | 15.2 | 27.7 | 0 |
| status page triggering chain verification | 8.4 | 16.3 | 136 |
| 1 client verifying the chain in a loop | 6.0 | 9.6 | 144 |
| 4 clients verifying the chain in a loop | 7.0 | 11.7 | 512 |

Neither chain verification nor garbage collection made ingest slower at this size. Not tested: a ledger of 25 GB or more, and ClickHouse merges themselves (the busy phase only imitates their disk load).

### A timed-out event is usually stored

A separate run with a 400 ms client timeout: 131 REST requests timed out, and **all 131 events were in the ledger**. The timeout was reported to the sender, not lost by the server. A client that gives up while its event is still queued can also cancel it, so the outcome is unknown to the sender, not "stored" or "lost". The server counted 113 of the 131 as client timeouts; the others finished before it noticed the disconnect, so that counter is a lower bound.

## What changed, and what did not

- `GET /api/diagnostics/ingest` now reports p50/p95/p99, slow requests, client timeouts and GC pauses, so the next soak can answer this directly.
- [`LOG_INGESTION.md`](../features/LOG_INGESTION.md) now says how to set timeouts and retry without creating duplicates.
- How events are sealed, audited or admitted is unchanged. Two options need a separate decision, because they touch the audit and ingestion guarantees: answering `429` with `Retry-After` once the queue for the disk is too long, and not waiting for the audit write on ingest requests.
