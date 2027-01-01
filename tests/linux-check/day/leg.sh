#!/usr/bin/env bash
# Throwaway: leg.sh <leg> <seconds>. Runs in the v2.2.0 checkout with the PUBLISHED image. Keeps the data of the leg before it.
set -euo pipefail
LEG="$1" SECS="$2" V=/var/lib/docker/volumes; IN="$RUNNER_TEMP/in/data.tzst" OUT="$RUNNER_TEMP/out"; mkdir -p "$OUT"
export CLICKHOUSE_PASSWORD=ci-only-clickhouse-password
sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/local/.ghcup; nproc; free -m | sed -n 2p; df -h / | tail -1
docker compose pull -q; docker compose create --no-build >/dev/null 2>&1
if [[ $LEG != 1 ]]; then sudo sh -c "zstd -dc '$IN' | tar x --numeric-owner -C $V"; rm -f "$IN"; fi
T="$(date +%s)"; docker compose up -d --no-build --wait --wait-timeout 1800 >/dev/null 2>&1 || { docker compose logs --tail 60; exit 1; }
echo "healthy after $(($(date +%s) - T)) s"; docker compose images | cat; docker image inspect ghcr.io/tumohm/tum-opensiem:2.2.0 -f '{{json .RepoDigests}}'
docker rename "$(docker compose ps -q tum-siem-appliance)" tum-siem-appliance; docker rename "$(docker compose ps -q clickhouse)" tum-clickhouse-sink
ledger() { docker exec tum-siem-appliance sh -c 'cat /app/tum_logs/tumlog_*.jsonl 2>/dev/null | wc -l'; }
sink() { docker exec tum-clickhouse-sink clickhouse-client --user tum_admin --password "$CLICKHOUSE_PASSWORD" -q 'SELECT count() FROM tum_siem.tum_security_logs'; }
B="$(ledger)"; BC="$(sink)"; echo "leg $LEG starts with ledger=$B clickhouse=$BC"
bash tests/stress-test/soak-sampler.sh "$SECS" "$OUT/samples-$LEG.csv" & S=$!
python3 ../t/tests/linux-check/day/mix.py "$SECS" "$OUT/report-$LEG.json"; cat "$OUT/report-$LEG.json"; echo
SENT="$(jq .totalEventsSent "$OUT/report-$LEG.json")"; kill $S 2>/dev/null || true
D="$(date +%s)"; for _ in $(seq 60); do L="$(ledger)"; C="$(sink)"; [[ $((L - B)) -ge $SENT && "$L" == "$C" ]] && break; sleep 5; done
echo "RESULT leg=$LEG seconds=$SECS sent=$SENT added=$((L - B)) ledger=$L clickhouse=$C caught_up_s=$(($(date +%s) - D))" | tee "$OUT/result-$LEG.txt"
for k in udp tcp rest otlp; do docker exec tum-clickhouse-sink clickhouse-client --user tum_admin --password "$CLICKHOUSE_PASSWORD" -q "SELECT 'STORED $k', count(), countIf(payload_sanitized LIKE '%UNION SELECT%'), countIf(payload_sanitized LIKE '%UNION SELECT%' AND severity IN ('Critical','High')) FROM tum_siem.tum_security_logs WHERE payload_sanitized LIKE '% $k seq=%'"; done | tee -a "$OUT/result-$LEG.txt"
docker inspect -f '{{.Name}} restarts={{.RestartCount}} oom={{.State.OOMKilled}}' tum-siem-appliance tum-clickhouse-sink | tee -a "$OUT/result-$LEG.txt"
awk -F, 'NR==1||NR%30==2' "$OUT/samples-$LEG.csv"; docker compose logs tum-siem-appliance 2>&1 | grep -iE "warn|fail|error|drop" | sed -E 's/[0-9]{4,}/N/g' | cut -c1-200 | sort | uniq -c | sort -rn | head -12 || true
api() { curl -fsS -X "$1" "http://127.0.0.1:5200$2" -H "Authorization: Bearer $TOK" -H 'Prefer: respond-async' -H 'Content-Type: application/json'; }
TOK="$(jq -n --arg p "$TUM_ADMIN_PASSWORD" '{username:"admin",password:$p}' | curl -fsS http://127.0.0.1:5200/api/auth/login -H 'Content-Type: application/json' -d @- | jq -r .token)"
R="$(api POST /api/compliance/worm/verify)"; ID="$(jq -r '.jobId // empty' <<<"$R")"
if [[ -n $ID ]]; then for _ in $(seq 180); do R="$(api GET "/api/compliance/worm/verify/$ID")"; [[ "$(jq -r '.state // "completed"' <<<"$R")" != running ]] && break; sleep 10; done; fi
echo "VERIFY leg=$LEG $(jq -c . <<<"$R" | cut -c1-600)" | tee -a "$OUT/result-$LEG.txt"
[[ $((L - B)) -ge $SENT && "$L" == "$C" ]]; jq -e '(.result // .) | .chainIntact' <<<"$R" >/dev/null
docker compose stop -t 120 >/dev/null 2>&1; df -h / | tail -1
if [[ $LEG != "$LEGS" ]]; then mkdir -p "$RUNNER_TEMP/data"; sudo sh -c "tar c --numeric-owner --exclude=./backingFsBlockDev --exclude=./metadata.db -C $V . | zstd -T0 -3 -q > '$RUNNER_TEMP/data/data.tzst'"; sudo chmod a+r "$RUNNER_TEMP/data/data.tzst"; ls -lh "$RUNNER_TEMP/data"; fi
echo "ALL OK: leg $LEG"
