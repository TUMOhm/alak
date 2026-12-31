#!/usr/bin/env bash
# Throwaway: installs scripts/updater.sh as a real systemd service and starts an update from the console in a browser.
# The console asks the real GitHub, which names v2.1.1, so this checkout runs as 2.1.0 and a local v2.1.1 is the update.
set -euo pipefail
B=localhost:5000/alak W="$RUNNER_TEMP/up" APP=tum-siem-appliance
mkdir -p "$W/shots" "$W/downloads/v2.1.1"
cp tests/upgrade/upgrade_data.py tests/linux-check/click.mjs "$W/"
printf 'CLICKHOUSE_PASSWORD=ci-only-clickhouse-password\nTUM_ADMIN_PASSWORD=%s\n' "$TUM_ADMIN_PASSWORD" >.env   # as a user has it; systemd has no shell variables
docker run -d --name registry -p 127.0.0.1:5000:5000 registry:2
for v in 2.1.0 2.1.1; do docker build -q --build-arg "SIEM_RELEASE_VERSION=$v" -t "$B:$v" .; done
git config user.email ci@example.com; git config user.name ci
git tag -d v2.1.1; git clone -q --bare . "$W/remote.git"
for v in 2.1.1 2.1.0; do
  docker push -q "$B:$v"
  sed -i -E "s#image: \S+(tum-opensiem|/alak):\S+#image: $B:$v#" docker-compose.yml
  git commit -qam "version $v"
  [[ $v == 2.1.0 ]] || git push -q "$W/remote.git" "HEAD:refs/tags/v$v"
  [[ $v == 2.1.0 ]] || docker inspect -f '{{index .RepoDigests 0}}' "$B:$v" >"$W/downloads/v$v/IMAGE_DIGEST.txt"
done
docker image rm "$B:2.1.1" >/dev/null
docker compose up -d --no-build --wait --wait-timeout 300
LOGS="$(python3 "$W/upgrade_data.py" create)"

(cd Tum.Siem.Web && npm ci --ignore-scripts --no-audit --no-fund --loglevel error && ./node_modules/.bin/playwright install --with-deps chromium >/dev/null)
export NODE_PATH="$PWD/Tum.Siem.Web/node_modules" SHOTS="$W/shots"
node "$W/click.mjs" before

sudo mkdir -p /etc/systemd/system/alak-updater.service.d
printf '[Service]\nEnvironment=ALAK_UPDATE_IMAGE=%s ALAK_UPDATE_REPO=%s ALAK_UPDATE_DOWNLOADS=file://%s\n' "$B" "$W/remote.git" "$W/downloads" |
  sudo tee /etc/systemd/system/alak-updater.service.d/test.conf
sudo ./scripts/updater.sh install
systemctl is-active alak-updater; systemctl is-enabled alak-updater; ps -o user=,args= -p "$(systemctl show -p MainPID --value alak-updater)"

node "$W/click.mjs" update
docker compose ps --format '{{.Image}}' "$APP" | grep -Fx "$B:2.1.1"
python3 "$W/upgrade_data.py" check "$LOGS"
for _ in $(seq 20); do docker compose exec -T "$APP" grep -rqF 'to=2.1.1 result=updated' /app/tum_logs && break; sleep 3; done
docker compose exec -T "$APP" grep -rqF 'to=2.1.1 result=updated' /app/tum_logs
sleep 8; systemctl is-active alak-updater   # it stops after an update and systemd starts it again
echo "restarts: $(systemctl show -p NRestarts --value alak-updater)"; [[ "$(systemctl show -p NRestarts --value alak-updater)" -ge 1 ]]
sudo ./scripts/updater.sh uninstall
[[ ! -e /etc/systemd/system/alak-updater.service ]]; ! systemctl is-active alak-updater
echo "ALL OK: update button"
