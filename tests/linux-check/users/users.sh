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
cp docker-compose.ci.yml tests/upgrade/upgrade_data.py "$RUNNER_TEMP/"; sed -i "s/timeout=30/timeout=600/" "$RUNNER_TEMP/upgrade_data.py"; export COMPOSE_FILE="docker-compose.yml:$RUNNER_TEMP/docker-compose.ci.yml"; if [[ -n "${PUBLISHED:-}" ]]; then printf 'services: {}\n' >"$RUNNER_TEMP/new.yml"; else docker build -q -t tum-opensiem:new . >/dev/null; fi
case "$MODE" in
v*)
  [[ $MODE == *+fix ]] && FIX=1
  git checkout -q "${MODE%%+*}"; if [[ $MODE == v2.0.0* ]]; then docker compose build -q; else docker compose pull -q; fi; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -3
  LOGS="$(python3 "$RUNNER_TEMP/upgrade_data.py" create)"; python3 "$HERE/users/snap.py" seed || true
  if [[ $MODE == *+big ]]; then load 8000 250; expect "all of it in ClickHouse before the upgrade" same; LOGS="$(ledger)"; fi
  python3 "$HERE/users/snap.py" save Tum.Siem.Server/Controllers before.json
  git checkout -q "$NEW"; if [[ -n "${FIX:-}" ]]; then python3 "$HERE/users/trial.py" scripts/upgrade.sh; cp scripts/upgrade.sh "$RUNNER_TEMP/"; git checkout -q scripts/upgrade.sh; cp "$RUNNER_TEMP/upgrade.sh" scripts/upgrade.sh; fi
  S=$(date +%s); COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/new.yml" ./scripts/upgrade.sh; echo "     upgrade took $(($(date +%s) - S)) s with $LOGS log entries"; du -sh upgrade-backups
  if [[ -n "${PUBLISHED:-}" ]]; then
    git ls-tree --name-only "${MODE%%+*}" scripts/upgrade.sh | grep -q . && echo "     ${MODE} already has upgrade.sh" || echo "     ${MODE} has no upgrade.sh: git checkout must come first"
    I="$(docker inspect -f '{{.Config.Image}} {{.Image}}' "$(docker compose ps -q tum-siem-appliance)")"; R="$(docker image inspect -f '{{join .RepoDigests " "}}' "${I#* }")"; echo "     runs ${I%% *}, $R"
    expect "it runs exactly the published image" grep -qF "$PUBLISHED" <<<"$R"
  fi
  expect "users, case, channel, logs" python3 "$RUNNER_TEMP/upgrade_data.py" check "$LOGS"
  python3 "$HERE/users/snap.py" save Tum.Siem.Server/Controllers new.json
  python3 - before.json new.json <<'PY'
import json, sys
a, b = (json.load(open(f)) for f in sys.argv[1:3]); print("new endpoints that do not answer 200:", {p: s for p, (s, _) in b.items() if s != 200 and p not in a})
PY
  git checkout -q scripts/upgrade.sh; echo "     .env afterwards:"; cat .env 2>/dev/null || true
  # The old paths, also those that the new version may have dropped.
  git checkout -q "${MODE%%+*}"; python3 "$HERE/users/snap.py" save Tum.Siem.Server/Controllers after.json; git checkout -q "$NEW"
  expect "every page's data answers and no setting is lost" python3 "$HERE/users/snap.py" compare before.json after.json
  expect "ledger and ClickHouse agree" same; expect "the ledger is intact" verify
  export COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/new.yml"; load 500 20; expect "new logs go in after the upgrade" same ;;
moved)
  # 2.1.0, then 2.1.1 by hand (starts empty), then the script of this version, then the steps in docs/UPGRADE.md.
  git checkout -q v2.1.0; docker compose pull -q; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1
  LOGS="$(python3 "$RUNNER_TEMP/upgrade_data.py" create)"; echo "     2.1.0 holds $LOGS log entries"
  git checkout -q v2.1.1; docker compose pull -q; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1; load 500 5; sleep 5
  if python3 "$RUNNER_TEMP/upgrade_data.py" check "$LOGS" >/dev/null 2>&1; then bad "2.1.1 by hand starts empty (the case to test)"; else ok "2.1.1 by hand starts empty (the case to test)"; fi
  git checkout -q "$NEW"; export COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/new.yml"; ./scripts/upgrade.sh | tee up.txt
  expect "the note about the older data" grep -q '^\[NOTE\] The volume tum_siem_worm_storage' up.txt; NEWER="$(ledger)"
  docker volume ls --filter name=tum_siem_ --format '     {{.Name}}'
  printf 'TUM_CH_DATA_VOLUME=tum_siem_clickhouse_data\nTUM_WORM_VOLUME=tum_siem_worm_storage\n' >>.env; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1
  expect "the guide's steps bring the older data back" python3 "$RUNNER_TEMP/upgrade_data.py" check "$LOGS"; expect "its ledger is intact" verify; expect "its ledger and ClickHouse agree" same
  sed -i '/^TUM_CH_DATA_VOLUME=/d; /^TUM_WORM_VOLUME=/d' .env; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1
  expect "without the lines the newer data is back ($NEWER entries before)" test "$(ledger)" -ge "$NEWER" ;;
broken)
  # A new version that stops at once: how long until the script says so, and does going back work.
  git checkout -q v2.1.1; docker compose pull -q; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1; LOGS="$(python3 "$RUNNER_TEMP/upgrade_data.py" create)"
  printf 'FROM tum-opensiem:new\nENTRYPOINT ["sh","-c","echo broken; exit 1"]\n' | docker build -q -t tum-opensiem:broken - >/dev/null; sed 's/:new/:broken/' "$RUNNER_TEMP/new.yml" >"$RUNNER_TEMP/broken.yml"
  git checkout -q "$NEW"; S=$(date +%s); if ALAK_START_TIMEOUT=240 COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/broken.yml" ./scripts/upgrade.sh; then bad "a broken version is refused"; else ok "a broken version is refused"; fi
  T=$(($(date +%s) - S)); echo "     it took $T s with a limit of 240 s; restarts so far: $(docker inspect -f '{{.RestartCount}}' "$(docker compose ps -aq tum-siem-appliance)")"; expect "a version that keeps crashing is noticed before the limit" test "$T" -lt 200
  ./scripts/upgrade.sh --restore "$(ls -d upgrade-backups/*/ | tail -1)" --yes; git checkout -q v2.1.1; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1
  expect "the old version is back with its data" python3 "$RUNNER_TEMP/upgrade_data.py" check "$LOGS" ;;
hiccup)
  # A new version that stops once at its first start and then runs: the upgrade must go on.
  git checkout -q v2.1.1; docker compose pull -q; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1; LOGS="$(python3 "$RUNNER_TEMP/upgrade_data.py" create)"
  printf 'FROM tum-opensiem:new\nENTRYPOINT ["sh","-c","[ -f /app/tum_logs/.once ] || { touch /app/tum_logs/.once; echo hiccup; sleep 2; exit 1; }; exec dotnet Tum.Siem.Server.dll"]\n' | docker build -q -t tum-opensiem:hiccup - >/dev/null; sed 's/:new/:hiccup/' "$RUNNER_TEMP/new.yml" >"$RUNNER_TEMP/hiccup.yml"
  git checkout -q "$NEW"; export COMPOSE_FILE="$COMPOSE_FILE:$RUNNER_TEMP/hiccup.yml"; expect "one stop at the start does not end the upgrade" ./scripts/upgrade.sh
  expect "it did stop once" test "$(docker inspect -f '{{.RestartCount}}' "$(docker compose ps -aq tum-siem-appliance)")" = 1; expect "users, case, channel, logs" python3 "$RUNNER_TEMP/upgrade_data.py" check "$LOGS" ;;
slow)
  # How long a restart takes with a large ledger, on 2.1.1 and on this version.
  python3 "$HERE/users/snap.py" save Tum.Siem.Server/Controllers /dev/null 2>/dev/null || true
  for v in v2.1.1 new; do
    git checkout -q "$([[ $v == new ]] && echo "$NEW" || echo $v)"; F="$COMPOSE_FILE"; [[ $v == new ]] && F="$F:$RUNNER_TEMP/new.yml"; export COMPOSE_FILE="$F"
    docker compose pull -q --policy missing || true; docker compose up -d --no-build --wait --wait-timeout 900 2>&1 | tail -1
    for n in 1 2 3; do load 8000 125; same >/dev/null || true
      docker compose stop tum-siem-appliance >/dev/null 2>&1; S=$(date +%s); T0="$(date -u +%FT%TZ)"; docker compose start tum-siem-appliance >/dev/null 2>&1
      H=never; for _ in $(seq 900); do curl -fsS -m 3 http://127.0.0.1:5200/health >/dev/null 2>&1 && { H=$(($(date +%s) - S)); break; }; sleep 1; done
      echo "     $v with $(ledger) entries: answers $H s after the start, Docker says $(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q tum-siem-appliance)"), $(curl -fsS -m 300 http://127.0.0.1:5200/api/status | jq -c '{chainIntact}')"
      docker compose logs -t --since "$T0" tum-siem-appliance 2>&1 | cut -c1-230 | sed -n '1,6p;$p'
    done; docker compose down -v >/dev/null 2>&1
  done ;;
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
