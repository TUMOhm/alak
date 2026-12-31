#!/usr/bin/env bash
# Throwaway: load.sh <events per second> <seconds> <http|syslog>. Then every event must be in the ledger and in ClickHouse.
set -euo pipefail
RATE="$1" SECS="$2" HOW="$3"; export CLICKHOUSE_PASSWORD=ci-only-clickhouse-password REQUIRE_SEQ=1
nproc; free -m | sed -n 2p; df -h / /mnt 2>/dev/null | cat
docker compose up -d --build --quiet-pull --wait --wait-timeout 400 >/dev/null 2>&1 || { docker compose logs --tail 50; exit 1; }
docker rename "$(docker compose ps -q tum-siem-appliance)" tum-siem-appliance 2>/dev/null || true; docker rename "$(docker compose ps -q clickhouse)" tum-clickhouse-sink   # the names the soak scripts expect
bash tests/stress-test/soak-sampler.sh "$SECS" samples.csv & S=$!
if [[ $HOW == http ]]; then python3 tests/linux-check/load/load.py "$RATE" "$SECS" 16 | tee load.txt; SENT="$(cat sealed.txt)"
else TARGET_EPS="$RATE" DURATION_SECONDS="$SECS" SYSLOG_PORT=514 TEST_PROTOCOL=udp-syslog REPORT_FILE="$PWD/report.json" node tests/stress-test/stress-test-50k-eps.mjs | tr '\r' '\n' | tail -15; SENT="$(jq .totalEventsSent report.json)"; fi
kill $S 2>/dev/null || true
ledger() { docker exec tum-siem-appliance sh -c 'cat /app/tum_logs/tumlog_*.jsonl | wc -l'; }
sink() { docker exec tum-clickhouse-sink clickhouse-client --user tum_admin --password "$CLICKHOUSE_PASSWORD" -q 'SELECT count() FROM tum_siem.tum_security_logs'; }
D="$(date +%s)"; for _ in $(seq 40); do L="$(ledger)"; C="$(sink)"; [[ "$L" -ge "$SENT" && "$L" == "$C" ]] && break; sleep 5; done
echo "sent=$SENT ledger=$L clickhouse=$C, caught up after $(($(date +%s) - D)) s"
echo "time,rows,appliance memory,appliance cpu,clickhouse memory,health,query ms"; awk -F, 'NR>1{print $2","$3","$8","$9","$10","$7","$12}' samples.csv | awk -v n="$(wc -l <samples.csv)" 'n<40 || NR%int(n/30+1)==1'
docker inspect -f 'restarts={{.RestartCount}} oom={{.State.OOMKilled}}' tum-siem-appliance tum-clickhouse-sink
docker compose logs tum-siem-appliance 2>&1 | grep -iE "warn|fail|error|drop" | sed -E 's/[0-9]{4,}/N/g' | cut -c1-200 | sort | uniq -c | sort -rn | head -15 || true
df -h / | tail -1
if [[ "$L" -lt 6000000 ]]; then bash tests/stress-test/soak-verify.sh "$RUNNER_TEMP/v"; else [[ "$L" == "$C" ]]; fi
[[ "$L" -ge "$SENT" ]]; echo "ALL OK: $RATE events/s for $SECS s over $HOW"
