#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# Checks in seconds that scripts/upgrade.sh keeps the data volumes of the running version. "docker compose config" is the
# real one, on the real Compose file; the rest of Docker is a stand-in that stops the upgrade before the download. The last
# case goes on, to a new version that crashes.
# The job docker-upgrade-smoke in ci.yml does the whole upgrade with real containers.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export STUB; STUB="$(mktemp -d)"
trap 'rm -rf "$STUB"' EXIT
export REAL_DOCKER; REAL_DOCKER="$(command -v docker)"
export CLICKHOUSE_PASSWORD=test TUM_ADMIN_PASSWORD=test COMPOSE_PROJECT_NAME=product COMPOSE_FILE=docker-compose.yml
mkdir -p "$STUB/bin" "$STUB/app/scripts"
cp "$ROOT/scripts/upgrade.sh" "$STUB/app/scripts/"
cp "$ROOT/docker-compose.yml" "$STUB/app/"
cat >"$STUB/bin/docker" <<'X'
#!/usr/bin/env bash
case "$*" in
  "compose config"*) exec "$REAL_DOCKER" "$@" ;;
  "compose ps -aq"*) echo cid ;;
  *Config.Image*) echo img:1 ;;
  *RestartCount*)   # one line per look; printed last, since the caller does not wait and the next case writes the file anew
    line="$(head -n 1 "$STUB/health")"; [ "$(wc -l <"$STUB/health")" = 1 ] || sed -i 1d "$STUB/health"; echo "$line" ;;
  "inspect "*) cat "$STUB/mounts" ;;
  "volume inspect tum_siem_worm_storage") [ -f "$STUB/leftover" ] ;;
  "compose pull"*) echo "went on to the download"; [ -f "$STUB/health" ] || exit 9 ;;
  "compose stop" | "compose up -d") ;;
  "run "*) echo data | gzip ;;
  *) echo "unexpected: docker $*" >&2; exit 1 ;;
esac
X
chmod +x "$STUB/bin/docker" "$STUB/app/scripts/upgrade.sh"
export PATH="$STUB/bin:$PATH"
cd "$STUB/app"

fail() { echo "FAIL: $1"; echo "--- output"; cat "$STUB/out"; echo "--- .env"; cat .env; exit 1; }
run() { ./scripts/upgrade.sh >"$STUB/out" 2>&1 || true; }
goes_on() { grep -q "went on to the download" "$STUB/out" || fail "$1: the upgrade stopped"; }
has() { grep -qF -- "$2" "$STUB/out" || fail "$1: no '$2'"; }

printf 'tum_siem_clickhouse_data /var/lib/clickhouse\ntum_siem_worm_storage /app/tum_logs\n' >"$STUB/mounts"
printf 'OTHER=1' >.env   # no line end
run; goes_on "from 2.1.0"
[[ "$(cat .env)" = "$(printf 'OTHER=1\nTUM_CH_DATA_VOLUME=tum_siem_clickhouse_data\nTUM_WORM_VOLUME=tum_siem_worm_storage')" ]] || fail "from 2.1.0: wrong .env"
for name in tum_siem_clickhouse_data tum_siem_worm_storage; do docker compose config | grep "name: $name" >/dev/null || fail "$name is not used"; done

cp .env "$STUB/before"; run; goes_on "a second time"
cmp -s .env "$STUB/before" || fail "a second time: .env changed"

printf 'product_clickhouse_data /var/lib/clickhouse\nproduct_worm_storage /app/tum_logs\nproduct_data_protection_keys /app/.aspnet/DataProtection-Keys\n' >"$STUB/mounts"
echo OTHER=1 >.env; run; goes_on "from 2.1.1"
[[ "$(cat .env)" = OTHER=1 ]] || fail "from 2.1.1: .env changed"
! grep -q NOTE "$STUB/out" || fail "from 2.1.1: a note without a reason"

touch "$STUB/leftover"; run; goes_on "with older data beside it"; has "with older data beside it" "[NOTE] The volume tum_siem_worm_storage"

printf 'tum_siem_clickhouse_data /var/lib/clickhouse\nmine /app/tum_logs\n' >"$STUB/mounts"   # the first one alone would be written
echo TUM_WORM_VOLUME=another >.env; run; has "a wrong setting" "TUM_WORM_VOLUME names another one"
[[ "$(cat .env)" = TUM_WORM_VOLUME=another ]] || fail "a wrong setting: .env changed"
! grep -q "went on" "$STUB/out" || fail "a wrong setting: the upgrade went on"

printf 'product_clickhouse_data /var/lib/clickhouse\nproduct_worm_storage /app/tum_logs\n' >"$STUB/mounts"
echo OTHER=1 >.env; printf 'restarting unhealthy 1\nrunning starting 2\nrestarting unhealthy 3\n' >"$STUB/health"; SECONDS=0; run
has "a version that crashes" "crashes at the start"; has "a version that crashes" "To go back: scripts/upgrade.sh --restore"
((SECONDS < 60)) || fail "a version that crashes: noticed too late"

echo "running unhealthy 0" >"$STUB/health"; run
has "a version that does not answer" "The server does not answer."
echo "All checks passed."
