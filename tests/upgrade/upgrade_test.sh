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
export ALAK_UPDATE_NEW_IMAGE=ghcr.io/tumohm/alak
mkdir -p "$STUB/bin" "$STUB/app/scripts"
cp "$ROOT/scripts/upgrade.sh" "$STUB/app/scripts/"
cp "$ROOT/docker-compose.yml" "$STUB/app/"
cat >"$STUB/bin/docker" <<'X'
#!/usr/bin/env bash
case "$*" in
  "compose config"* | "compose --env-file "*) exec "$REAL_DOCKER" "$@" ;;
  "compose ps -aq"*) echo cid ;;
  *Config.Image*) echo img:1 ;;
  *com.docker.compose.project*\ cid) echo product ;;
  "ps -a --filter name=^/alak$ "*) cat "$STUB/owner" 2>/dev/null || true ;;
  "pull -q $ALAK_UPDATE_NEW_IMAGE:"*) [ -f "$STUB/new-image" ] ;;
  "image inspect "*" $ALAK_UPDATE_NEW_IMAGE:"*) cat "$STUB/new-image" ;;
  "image inspect "*) echo same ;;
  *RestartCount*)   # one line per look; printed last, since the caller does not wait and the next case writes the file anew
    line="$(head -n 1 "$STUB/health")"; [ "$(wc -l <"$STUB/health")" = 1 ] || sed -i 1d "$STUB/health"; echo "$line" ;;
  "inspect "*) cat "$STUB/mounts" ;;
  "volume inspect tum_siem_worm_storage") [ -f "$STUB/leftover" ] ;;
  "compose pull"*) echo "went on to the download"; [ -f "$STUB/health" ] || exit 9 ;;
  "compose stop" | "compose up -d") ;;
  "compose exec "*) echo '{"version":"9.9.9","chainIntact":true}' ;;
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
[[ "$(cat .env)" = "$(printf 'OTHER=1\nALAK_CH_DATA_VOLUME=tum_siem_clickhouse_data\nALAK_WORM_VOLUME=tum_siem_worm_storage')" ]] || fail "from 2.1.0: wrong .env"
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
# The names of 2.x in .env. Passwords with signs that Compose, sed or the shell could take for something else.
unset TUM_ADMIN_PASSWORD
echo "running healthy 0" >"$STUB/health"
old_env="$(printf '# mine\nTUM_ADMIN_PASSWORD='"'"'a&b/c\\1 $HOME=TUM_X'"'"'\nexport TUM_AUTH_SECRET=s3cret\nTUM_MINE=1\nOTHER=TUM_ADMIN_PASSWORD')"
new_env="$(printf '# mine\nALAK_ADMIN_PASSWORD='"'"'a&b/c\\1 $HOME=TUM_X'"'"'\nexport ALAK_AUTH_SECRET=s3cret\nTUM_MINE=1\nOTHER=TUM_ADMIN_PASSWORD')"
rm -rf upgrade-backups; echo "$old_env" >.env; chmod 600 .env; docker compose config >"$STUB/config"; run; has "old names" "[DONE]"
[[ "$(cat .env)" = "$new_env" ]] || fail "old names: wrong .env"
docker compose config | cmp -s - "$STUB/config" || fail "old names: Compose reads other values"
[[ "$(cat upgrade-backups/*/env)" = "$old_env" ]] || fail "old names: the backup has no copy of .env"
[[ "$(uname)" != Linux ]] || [[ "$(stat -c %a .env)" = 600 && "$(stat -c %a upgrade-backups/*/env)" = 600 ]] || fail "old names: others can read a password"
! grep -q 's3cret\|a&b' "$STUB/out" || fail "old names: a password was printed"
backup="$(echo upgrade-backups/*)"; echo LATER=1 >>.env
./scripts/upgrade.sh --restore "$backup" --yes >"$STUB/out" 2>&1 || fail "going back"
[[ "$(cat .env)" = "$old_env" ]] || fail "going back: the old version cannot read .env"
grep -q LATER=1 "$backup/env-replaced" || fail "going back: the newer .env is lost"

printf 'ALAK_ADMIN_PASSWORD=new\nTUM_ADMIN_PASSWORD=old\n' >.env; cp .env "$STUB/before"; sleep 1; run; has "both names" "[DONE]"
cmp -s .env "$STUB/before" || fail "both names: .env changed"
docker compose config | grep 'ALAK_ADMIN_PASSWORD: new$' >/dev/null || fail "both names: the new one does not count"

echo TUM_ADMIN_PASSWORD=old >.env; cp .env "$STUB/before"; sleep 1
# shellcheck disable=SC2016
printf 'services:\n  tum-siem-appliance:\n    labels: {mine: "${TUM_ADMIN_PASSWORD:-none}"}\n' >docker-compose.own.yml
COMPOSE_PATH_SEPARATOR=: COMPOSE_FILE=docker-compose.yml:docker-compose.own.yml run; has "a Compose file with an old name" "[NOTE] The names in .env still begin with TUM_"
cmp -s .env "$STUB/before" || fail "a Compose file with an old name: .env changed"
! ls upgrade-backups/*/env-new >/dev/null 2>&1 || fail "a copy of .env is left"

# The new name of the image counts only if it is the same image; the new name of the containers only if it is free.
settings="$(printf 'ALAK_ADMIN_PASSWORD=x\nALAK_IMAGE=ghcr.io/tumohm/alak')"
echo ALAK_ADMIN_PASSWORD=x >.env; cp .env "$STUB/before"
echo another >"$STUB/new-image"; sleep 1; run; has "another image" "[DONE]"; cmp -s .env "$STUB/before" || fail "another image: .env changed"
echo same >"$STUB/new-image"; echo "alak product" >"$STUB/owner"; sleep 1; run; has "the new names" "[DONE]"
[[ "$(cat .env)" = "$settings" ]] || fail "the new names: wrong .env"
docker compose config --images | grep -q '^ghcr.io/tumohm/alak:' || fail "the new names: Compose uses the old image"
docker compose config | grep 'container_name: alak$' >/dev/null || fail "the new names: the container is called otherwise"
echo "alak somebody-else" >"$STUB/owner"; sleep 1; run; has "a second appliance" "[DONE]"
[[ "$(cat .env)" = "$settings"$'\nALAK_CONTAINER_NAME=product' ]] || fail "a second appliance: wrong .env"
cp .env "$STUB/before"; sleep 1; run; has "the new names again" "[DONE]"; cmp -s .env "$STUB/before" || fail "the new names again: .env changed"
echo ALAK_ADMIN_PASSWORD=x >.env; cp .env "$STUB/before"; echo "running unhealthy 0" >"$STUB/health"; sleep 1; run
cmp -s .env "$STUB/before" || fail "a version that does not answer: .env has names it did not earn"
echo "All checks passed."
