#!/usr/bin/env bash
# Throwaway: the update button with nothing made up but the running version. The code of 2.2.0 runs here as "2.1.9" (built here,
# never pushed); the helper then takes the real tag, digest and image of 2.2.0 from GitHub and ghcr.io. No overrides.
set -euo pipefail
HERE="$GITHUB_WORKSPACE/tests/linux-check" I=ghcr.io/tumohm/tum-opensiem W="$RUNNER_TEMP/up" APP=tum-siem-appliance
mkdir -p "$W/shots"; cp tests/upgrade/upgrade_data.py "$HERE/button/click.mjs" "$W/"
printf 'CLICKHOUSE_PASSWORD=ci-only-clickhouse-password\nTUM_ADMIN_PASSWORD=%s\n' "$TUM_ADMIN_PASSWORD" >.env
(cd Tum.Siem.Web && npm ci --ignore-scripts --no-audit --no-fund --loglevel error && ./node_modules/.bin/playwright install --with-deps chromium >/dev/null) &
docker build -q --build-arg SIEM_RELEASE_VERSION=2.1.9 -t "$I:2.1.9" .; wait $!
git config user.email ci@example.com; git config user.name ci
sed -i -E "s#image: \S+tum-opensiem:\S+#image: $I:2.1.9#" docker-compose.yml; git commit -qam "as version 2.1.9"; git tag -d v2.2.0
docker compose up -d --no-build --pull never --wait --wait-timeout 300 2>&1 | tail -1 || docker compose up -d --no-build --wait --wait-timeout 300
LOGS="$(python3 "$W/upgrade_data.py" create)"
export NODE_PATH="$PWD/Tum.Siem.Web/node_modules" SHOTS="$W/shots" FROM=2.1.9 TO=2.2.0 WANT=updated
node "$W/click.mjs" before
sudo ./scripts/updater.sh install; S=$(date +%s); R=0
node "$W/click.mjs" update || R=1
echo "the whole update took $(($(date +%s) - S)) s"; echo "--- helper"; sudo journalctl -u alak-updater --no-pager -o cat | cut -c1-200 | tail -30
C="$(docker compose ps -q "$APP")"; docker inspect -f '{{.Config.Image}}' "$C" | grep -Fx "$I:2.2.0"
docker image inspect -f '{{join .RepoDigests " "}}' "$(docker inspect -f '{{.Image}}' "$C")" | grep -F "$(curl -fsSL https://github.com/TUMOhm/alak/releases/download/v2.2.0/IMAGE_DIGEST.txt)" && echo "ok   it runs the published image"
python3 "$W/upgrade_data.py" check "$LOGS" && echo "ok   logs, users, case, channel"
for _ in $(seq 40); do docker compose exec -T "$APP" grep -rqF "to=2.2.0 result=updated" /app/tum_logs && break; sleep 3; done
docker compose exec -T "$APP" grep -rqF "to=2.2.0 result=updated" /app/tum_logs && echo "ok   the result is in the ledger"
[[ $R == 0 ]]; echo "ALL OK: update button, published 2.2.0"
