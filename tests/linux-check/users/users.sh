#!/usr/bin/env bash
# Throwaway: what a person who already uses the product goes through. Runs in the product checkout (HERE = these scripts).
set -euo pipefail
MODE="$1"; HERE="$GITHUB_WORKSPACE/tests/linux-check"; FAILED=0; NEW="$(git rev-parse HEAD)"
export CLICKHOUSE_PASSWORD=ci-only-clickhouse-password COMPOSE_FILE=docker-compose.yml:docker-compose.ci.yml
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; FAILED=1; }; expect() { local w="$1"; shift; if "$@"; then ok "$w"; else bad "$w"; fi; }
ch() { docker compose exec -T clickhouse clickhouse-client --user tum_admin --password "$CLICKHOUSE_PASSWORD" -q "$1"; }
rows() { ch 'SELECT count() FROM tum_siem.tum_security_logs'; }
ledger() { docker compose exec -T tum-siem-appliance sh -c 'cat /app/tum_logs/tumlog_*.jsonl | wc -l'; }
up() { for _ in $(seq 60); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && return; sleep 1; done; return 1; }
token() { curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" http://127.0.0.1:5200/api/auth/login | jq -r .token; }
verify() { curl -fsS -m 600 -X POST -H "Authorization: Bearer $(token)" http://127.0.0.1:5200/api/compliance/worm/verify | tee v.json | jq -c '{chainIntact,checkedEntries}'; jq -e .chainIntact v.json >/dev/null; }
same() { local l c; for _ in $(seq 60); do l="$(ledger)"; c="$(rows)"; [[ "$l" == "$c" ]] && { echo "     ledger $l = ClickHouse $c"; return 0; }; sleep 3; done; echo "     ledger $l, ClickHouse $c"; return 1; }
load() { python3 "$HERE/load/load.py" "$1" "$2" 8 | tail -1; }
trap 'docker compose logs --tail 40 2>/dev/null || true' ERR
printf 'services:\n  tum-siem-appliance:\n    image: tum-opensiem:new\n' >"$RUNNER_TEMP/new.yml"
cp tests/upgrade/upgrade_data.py "$RUNNER_TEMP/"; docker build -q -t tum-opensiem:new . >/dev/null
case "$MODE" in
v*)
  git checkout -q "${MODE%%+*}"; docker compose pull -q; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -3
  LOGS="$(python3 "$RUNNER_TEMP/upgrade_data.py" create)"; python3 "$HERE/users/snap.py" seed || true
  if [[ $MODE == *+big ]]; then load 8000 250; expect "all of it in ClickHouse before the upgrade" same; LOGS="$(ledger)"; fi
  python3 "$HERE/users/snap.py" save Tum.Siem.Server/Controllers before.json
  git checkout -q "$NEW"; S=$(date +%s); COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/new.yml" ./scripts/upgrade.sh; echo "     upgrade took $(($(date +%s) - S)) s with $LOGS log entries"; du -sh upgrade-backups
  expect "users, case, channel, logs" python3 "$RUNNER_TEMP/upgrade_data.py" check "$LOGS"
  python3 "$HERE/users/snap.py" save Tum.Siem.Server/Controllers new.json
  python3 - before.json new.json <<'PY'
import json, sys
a, b = (json.load(open(f)) for f in sys.argv[1:3]); print("new endpoints that do not answer 200:", {p: s for p, (s, _) in b.items() if s != 200 and p not in a})
PY
  # The old paths, also those that the new version may have dropped.
  git checkout -q "${MODE%%+*}"; python3 "$HERE/users/snap.py" save Tum.Siem.Server/Controllers after.json; git checkout -q "$NEW"
  expect "every page's data answers and no setting is lost" python3 "$HERE/users/snap.py" compare before.json after.json
  expect "ledger and ClickHouse agree" same; expect "the ledger is intact" verify
  export COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/new.yml"; load 500 20; expect "new logs go in after the upgrade" same ;;
crash)
  export COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/new.yml"; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -2
  python3 "$HERE/load/load.py" 2000 150 8 >load.txt & L=$!
  pid() { docker inspect -f '{{.State.Pid}}' "$(docker compose ps -q "$1")"; }
  for n in 1 2 3; do sleep 15; sudo kill -9 "$(pid tum-siem-appliance)"; sleep 2; expect "crash $n of the SIEM under load: it starts again by itself" up; done
  sleep 10; sudo kill -9 "$(pid clickhouse)"; sleep 20; docker compose up -d --no-build --wait --wait-timeout 120 >/dev/null 2>&1; ok "ClickHouse was killed under load"
  docker compose stop clickhouse >/dev/null 2>&1; sleep 25; docker compose start clickhouse >/dev/null 2>&1; ok "ClickHouse was away for 25 s"
  wait $L; cat load.txt; SENT="$(cat sealed.txt)"
  expect "ledger and ClickHouse agree afterwards" same; N="$(ledger)"; expect "every confirmed event is there ($SENT confirmed, $N stored)" test "$N" -ge "$SENT"
  expect "the ledger is intact" verify; expect "no event twice in ClickHouse" test "$(rows)" = "$(ch 'SELECT uniqExact(log_id) FROM tum_siem.tum_security_logs')"
  docker compose logs tum-siem-appliance 2>&1 | grep -iE "corrupt|torn|recover|truncat" | cut -c1-240 | sort | uniq -c | head ;;
disk)
  export COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/new.yml" TUM_WORM_VOLUME=small_ledger
  truncate -s 120M disk.img; mkfs.ext4 -q disk.img; D="$(sudo losetup -f --show disk.img)"
  docker volume create --driver local --opt type=ext4 --opt device="$D" small_ledger >/dev/null
  docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -3
  docker run --rm -v small_ledger:/l busybox:1.36 sh -c 'dd if=/dev/zero of=/l/ballast bs=1M count=70 2>/dev/null; df -h /l | tail -1'
  load 2000 60; docker run --rm -v small_ledger:/l busybox:1.36 df -h /l | tail -1; SENT="$(cat sealed.txt)"
  curl -sS -o full.json -w '     one more event while full: HTTP %{http_code}\n' -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' -d '{"eventName":"FULL.TEST","severity":"Information","clientIp":"8.8.8.8","payloadSanitized":"x"}' http://127.0.0.1:5200/api/logs/ingest; head -c 400 full.json; echo
  expect "it still answers while the disk is full" up; expect "sign-in works while the disk is full" test -n "$(token)"
  curl -fsS http://127.0.0.1:5200/api/status | head -c 900; echo
  docker compose restart tum-siem-appliance >/dev/null 2>&1; expect "it starts with a full disk" up
  docker run --rm -v small_ledger:/l busybox:1.36 rm /l/ballast; sleep 5
  load 500 20; expect "logs go in again once there is room" test "$(cat sealed.txt)" -ge 9000
  N="$(ledger)"; expect "every confirmed event is there ($SENT before, $N in all)" test "$N" -ge "$((SENT + $(cat sealed.txt)))"
  expect "ledger and ClickHouse agree" same; expect "the ledger is intact" verify
  docker compose logs tum-siem-appliance 2>&1 | grep -iE "space|full|IOException" | cut -c1-220 | sort | uniq -c | sort -rn | head -6 ;;
esac
[[ $FAILED == 0 ]]; echo "ALL OK: $MODE"
