#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# CI only: scripts/updater.sh with real containers, a real registry and a real repository. Three made-up versions of this
# checkout: 9.9.8 runs, with the updater of 2.2.0 and the names of that time; 9.9.9 is a good update; 9.9.10 never gets healthy. Needs CLICKHOUSE_PASSWORD, TUM_ADMIN_PASSWORD,
# COMPOSE_FILE and RUNNER_TEMP, as in ci.yml. It commits to the checkout, so do not run it in a working copy.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
[[ "${CI:-}" == true ]] || { echo "For CI only."; exit 1; }

WORK="$RUNNER_TEMP/updater"
export ALAK_UPDATE_IMAGE=localhost:5000/tum-opensiem
export ALAK_UPDATE_NEW_IMAGE=localhost:5000/alak
export ALAK_UPDATE_REPO="$WORK/remote.git"
export ALAK_UPDATE_DOWNLOADS="file://$WORK/downloads"
APP=tum-siem-appliance
export ALAK_START_TIMEOUT=180   # 9.9.10 never gets healthy; do not wait the full time for it
mkdir -p "$WORK"
cp tests/upgrade/upgrade_data.py "$WORK/"

docker run -d --name registry -p 127.0.0.1:5000:5000 registry:2
for version in 9.9.8 9.9.9; do docker build -q --build-arg "SIEM_RELEASE_VERSION=$version" -t "$ALAK_UPDATE_IMAGE:$version" .; done
printf 'FROM %s:9.9.9\nENTRYPOINT ["sleep", "infinity"]\n' "$ALAK_UPDATE_IMAGE" | docker build -q -t "$ALAK_UPDATE_IMAGE:9.9.10" -

git config user.email ci@example.com
git config user.name ci
git clone -q --bare . "$ALAK_UPDATE_REPO"
for version in 9.9.10 9.9.9 9.9.8; do   # 9.9.8 last: it stays checked out
  docker push -q "$ALAK_UPDATE_IMAGE:$version"
  docker tag "$ALAK_UPDATE_IMAGE:$version" "$ALAK_UPDATE_NEW_IMAGE:$version" && docker push -q "$ALAK_UPDATE_NEW_IMAGE:$version"
  if [[ "$version" == 9.9.8 ]]; then
    git show v2.2.0:scripts/updater.sh >scripts/updater.sh
    sed -i '/container_name:/d' docker-compose.yml
  fi
  sed -i -E "s#image: \S*tum-opensiem\S*#image: \${ALAK_IMAGE:-$ALAK_UPDATE_IMAGE}:$version#" docker-compose.yml
  git commit -qam "version $version"
  git push -q "$ALAK_UPDATE_REPO" "HEAD:refs/tags/v$version"
  mkdir -p "$WORK/downloads/v$version"
  docker inspect -f '{{join .RepoDigests "\n"}}' "$ALAK_UPDATE_IMAGE:$version" | grep "^$ALAK_UPDATE_IMAGE@" >"$WORK/downloads/v$version/IMAGE_DIGEST.txt"
done
docker image rm "$ALAK_UPDATE_IMAGE:9.9.9" "$ALAK_UPDATE_IMAGE:9.9.10" "$ALAK_UPDATE_NEW_IMAGE:9.9.9" "$ALAK_UPDATE_NEW_IMAGE:9.9.10" >/dev/null   # the update has to download them

docker compose up -d --no-build --wait --wait-timeout 300
LOGS="$(python3 "$WORK/upgrade_data.py" create)"

# As systemd does it: start again whenever it stops.
(while :; do ./scripts/updater.sh run; sleep 1; done) >"$WORK/updater.log" 2>&1 &
HELPER=$!
trap 'kill "$HELPER" 2>/dev/null; echo "--- updater.log"; cat "$WORK/updater.log"' EXIT

status() {
  local token
  token="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" http://127.0.0.1:5200/api/auth/login | jq -r .token)" &&
    curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:5200/api/settings/update
}

for _ in $(seq 30); do [[ "$(status | jq -r .helperReady)" == true ]] && break; sleep 2; done
[[ "$(status | jq -r .helperReady)" == true ]] || { echo "The console does not see the helper."; exit 1; }

in_ledger() {   # the console records a result within half a minute
  for _ in $(seq 20); do
    docker compose exec -T "$APP" grep -rqF "$1" /app/tum_logs && return
    sleep 3
  done
  echo "FAIL: not in the ledger: $1"
  exit 1
}

expect() {   # <requested version> <result code> <version that runs afterwards>
  # Written the way UpdateService does it; the API in front of it has its own tests.
  docker compose exec -T "$APP" sh -c 'echo "$1" >/tmp/alak-update/request.new && mv /tmp/alak-update/request.new /tmp/alak-update/request' sh "$(openssl rand -hex 16) $1"
  local now=""
  for _ in $(seq 120); do
    now="$(status 2>/dev/null | jq -r '"\(.lastResult.version) \(.lastResult.code) \(.currentVersion)"' || true)"
    [[ "$now" == "$1 $2 $3" ]] && break
    sleep 5
  done
  [[ "$now" == "$1 $2 $3" ]] || { echo "FAIL $1: expected $2 on $3, the console says: $now"; exit 1; }
  docker compose ps --format '{{.Name}} {{.Image}}' "$APP" | grep -Fx "alak $ALAK_UPDATE_NEW_IMAGE:$3"
  python3 "$WORK/upgrade_data.py" check "$LOGS"
  in_ledger "to=$1 result=$2"
  echo "ok $1 $2"
}
expect 9.9.9 updated 9.9.9
expect 9.9.10 rolled-back 9.9.9
in_ledger "to=9.9.9 result=updated"   # still there after going back
echo "Both results are in the ledger."
