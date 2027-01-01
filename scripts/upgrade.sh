#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# Upgrades a Docker Compose appliance to the version of this checkout, with a backup first. See docs/UPGRADE.md.
#   scripts/upgrade.sh                      back up, start this version, check it
#   scripts/upgrade.sh --restore <backup>   put a backup back and start the version it was made with
set -euo pipefail

APP=tum-siem-appliance
START_TIMEOUT="${ALAK_START_TIMEOUT:-900}"   # seconds; the server reads the log ledger before it answers
HELPER=busybox:1.36   # already used by docker-compose.yml
# The two names of the same image. Overridden only by the tests.
OLD_IMAGE="${ALAK_UPDATE_IMAGE:-ghcr.io/tumohm/tum-opensiem}"
NEW_IMAGE="${ALAK_UPDATE_NEW_IMAGE:-ghcr.io/tumohm/alak}"

die() { echo "[ERROR] $*" >&2; exit 1; }

# "<volume> <mount path>" of the data volumes of this project's containers; ClickHouse's own log files are left out.
data_volumes() {
  local ids
  ids="$(docker compose ps -aq clickhouse "$APP")"
  [[ -n "$ids" ]] || die "No containers of this project found. Run this in the folder that you started the appliance from."
  # shellcheck disable=SC2086
  docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{.Destination}}{{println}}{{end}}{{end}}' $ids |
    awk 'NF == 2 && $2 != "/var/log/clickhouse-server"' | sort -u
}

in_env() { grep -Eqs "^[[:space:]]*(export[[:space:]]+)?$1=" .env; }

add_to_env() {   # <name=value>
  [[ ! -s .env || -z "$(tail -c 1 .env)" ]] || echo >>.env   # the last line may have no line end
  echo "$1" >>.env
}

uses_volume() { docker compose config | tr -d '"' | grep -E "^ +name: $1\$" >/dev/null; }   # not -q: it would break the pipe

# Up to 2.1.0 the volumes had fixed names; since 2.1.1 they are named after the project. Without this, the new version
# would start on new, empty volumes. The names go to .env, so that later "docker compose" commands use them too.
keep_volumes() {   # <volumes>
  local name path setting given missing=""
  while read -r name path; do
    case "$path" in
      /var/lib/clickhouse) setting=ALAK_CH_DATA_VOLUME ;;
      /app/tum_logs) setting=ALAK_WORM_VOLUME ;;
      /app/.aspnet/DataProtection-Keys) setting=ALAK_DP_KEYS_VOLUME ;;
      *) continue ;;
    esac
    uses_volume "$name" && continue
    for given in "$setting" "TUM_${setting#ALAK_}"; do   # the name of this version, and the one up to 2.x
      if [[ -n "${!given:-}" ]] || grep -Eqs "^[[:space:]]*(export[[:space:]]+)?$given=[^[:space:]]" .env; then
        die "The appliance keeps its data in the volume $name, but $given names another one. Correct $given (in .env or your shell) and try again. Nothing was changed."
      fi
    done
    missing+="$setting $name"$'\n'
  done <<<"$1"

  while read -r setting name; do   # only now, when no setting is in the way
    [[ -n "$setting" ]] || continue
    add_to_env "$setting=$name"
    uses_volume "$name" || die "The new version would not use your data in the volume $name. Set $setting=$name where your other settings are, and try again. The appliance still runs."
    echo "      Your data stays in the volume $name ($setting in .env)."
  done <<<"$missing"

  # Somebody who went from 2.1.0 to 2.1.1 without this step has the older data here.
  if ! grep -q '^tum_siem_worm_storage ' <<<"$1" && docker volume inspect tum_siem_worm_storage >/dev/null 2>&1; then
    echo "[NOTE] The volume tum_siem_worm_storage holds data of 2.1.0 or older that this appliance does not use."
    echo "       If data went missing in an earlier upgrade, see \"Data missing after 2.1.1\" in docs/UPGRADE.md."
  fi
}

# Up to 2.x the settings began with TUM_. This version reads both names; .env gets the new ones, but only once the new
# version runs, because the old one does not know them. Never prints a value: these are passwords.
rename_settings() {   # <backup folder>
  local name file now new="$1/env-new" edits=()
  grep -Eqs '^[[:space:]]*(export[[:space:]]+)?TUM_' .env || return 0
  # Only names that the Compose files here know by their new name, and that .env does not have yet.
  for name in $(cat docker-compose*.yml | grep -oE 'ALAK_[A-Z0-9_]+' | sort -u); do
    grep -Eq "^[[:space:]]*(export[[:space:]]+)?$name=" .env ||
      edits+=(-e "s/^([[:space:]]*(export[[:space:]]+)?)TUM_${name#ALAK_}=/\\1$name=/")
  done
  ((${#edits[@]})) || return 0
  file="$(readlink -f .env)"
  cp -p "$file" "$new" && sed -E "${edits[@]}" "$file" >"$new" || { rm -f "$new"; return 1; }
  now="$(docker compose config)"
  if cmp -s "$file" "$new"; then
    rm -f "$new"
  elif [[ -n "$now" && "$now" == "$(docker compose --env-file "$new" config 2>/dev/null)" ]]; then
    mv -f "$new" "$file" || return 1
    echo "      The names in .env now begin with ALAK_ instead of TUM_. Your old .env is $1/env."
  else
    rm -f "$new"
    echo "[NOTE] The names in .env still begin with TUM_, because a Compose file of your own uses them. They keep working."
  fi
}

# Up to 2.x the image was called tum-opensiem. This start already uses the new names; they go to .env once it runs well.
NAMES=()
use_new_names() {
  local version project owner id_format='{{.Id}}'
  version="$(docker compose config --images | sed -n "s|^$OLD_IMAGE:||p" | head -n 1)"
  # Only if it is the very same image, so that the checks of the old name count for the new one too.
  if [[ -n "$version" && -z "${ALAK_IMAGE:-}" ]] && ! in_env ALAK_IMAGE && docker pull -q "$NEW_IMAGE:$version" >/dev/null 2>&1 &&
    [[ "$(docker image inspect -f "$id_format" "$NEW_IMAGE:$version")" == "$(docker image inspect -f "$id_format" "$OLD_IMAGE:$version")" ]]; then
    export ALAK_IMAGE="$NEW_IMAGE"
    NAMES+=("ALAK_IMAGE=$NEW_IMAGE")
  fi
  # The containers are called alak, unless a second appliance on this computer has that name.
  [[ -z "${ALAK_CONTAINER_NAME:-}" ]] && ! in_env ALAK_CONTAINER_NAME || return 0
  project="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$(docker compose ps -aq "$APP")")"
  owner="$(docker ps -a --filter 'name=^/alak$' --format '{{.Names}} {{.Label "com.docker.compose.project"}}')"
  if [[ -n "$owner" && "$owner" != "alak $project" ]]; then
    export ALAK_CONTAINER_NAME="$project"
    NAMES+=("ALAK_CONTAINER_NAME=$project")
  fi
}

# Not "up --wait": that would sit out the whole time while Docker restarts a version that crashes again and again.
start() {
  local id state health restarts until=$((SECONDS + START_TIMEOUT))
  docker compose up -d || return 1
  id="$(docker compose ps -aq "$APP")"
  while ((SECONDS < until)); do
    read -r state health restarts < <(docker inspect -f '{{.State.Status}} {{.State.Health.Status}} {{.RestartCount}}' "$id") || return 1
    [[ "$health" != healthy ]] || return 0
    # Between two restarts Docker says "unhealthy" too; that is not yet a server that runs and does not answer.
    [[ "$state $health" != "running unhealthy" ]] || { echo "[ERROR] The server does not answer." >&2; return 1; }
    ((restarts < 3)) || { echo "[ERROR] The server crashes at the start: docker compose logs $APP" >&2; return 1; }
    sleep 3
  done
  echo "[ERROR] The server did not answer within $START_TIMEOUT seconds." >&2
  return 1
}

check() {
  local status="" until=$((SECONDS + START_TIMEOUT))
  # "false" can also mean that the first check of the ledger is still running, which takes longer with more logs.
  until [[ "$status" == *'"chainIntact":true'* ]]; do
    ((SECONDS < until)) || return 1
    [[ -z "$status" ]] || sleep 5
    status="$(docker compose exec -T "$APP" wget -qO- http://localhost:5200/api/status 2>/dev/null)" || status=none
  done
  echo "[OK] Running, version $(sed -E 's/.*"version":"([^"]*)".*/\1/' <<<"$status"), log ledger intact."
}

upgrade() {
  local volumes old_image dir
  docker compose config -q
  volumes="$(data_volumes)"
  [[ -n "$volumes" ]] || die "No data volumes found; nothing was changed."
  keep_volumes "$volumes"
  old_image="$(docker inspect -f '{{.Config.Image}}' "$(docker compose ps -aq "$APP")")"

  echo "[1/4] Downloading the new version while the old one keeps running"
  docker compose pull -q --policy missing
  use_new_names

  dir="upgrade-backups/$(date -u +%Y%m%dT%H%M%SZ)"
  echo "[2/4] Stopping, then backing up to $dir"
  (umask 077 && mkdir -p "$dir")
  # From here to the new start, any failure starts the old containers again.
  trap 'echo "[ERROR] The backup failed. Starting the old version again; its data was not changed." >&2; docker compose start' ERR
  docker compose stop
  echo "$old_image" >"$dir/image"
  [[ ! -f .env ]] || (umask 077 && cat .env >"$dir/env")
  local name path
  while read -r name path; do
    echo "      $name"
    # In "sh -c", because Git Bash on Windows would rewrite a bare /data to a Windows path.
    (umask 077 && docker run --rm -v "$name:/data:ro" "$HELPER" sh -c 'tar -C /data -czf - .' </dev/null >"$dir/$name.tar.gz")
    gzip -t "$dir/$name.tar.gz"
  done <<<"$volumes"
  echo "$volumes" >"$dir/volumes"   # written last: a folder without it is an unfinished backup
  trap - ERR

  echo "[3/4] Starting the new version (this can take minutes with many logs)"
  if start && echo "[4/4] Checking" && check; then
    rename_settings "$dir" || echo "[NOTE] .env could not be changed. Its old names, with TUM_, keep working."
    for name in ${NAMES[@]+"${NAMES[@]}"}; do add_to_env "$name" || echo "[NOTE] .env could not be changed. Add this line to it: $name"; done
    echo "[DONE] Backup kept in $dir. It holds your logs and keys: move it somewhere safe or delete it."
  else
    die "The new version did not pass the check. To go back: scripts/upgrade.sh --restore $dir"
  fi
}

restore() {
  local dir="${1%/}" image name path
  [[ -f "$dir/volumes" && -f "$dir/image" ]] || die "$dir is not a finished backup of this script."
  image="$(<"$dir/image")"
  while read -r name path; do gzip -t "$dir/$name.tar.gz"; done <"$dir/volumes"

  echo "This replaces the current data with the backup. Everything recorded since then is lost."
  if [[ "${2:-}" != "--yes" ]]; then
    read -r -p "Type RESTORE to go on: " answer
    [[ "$answer" == RESTORE ]] || die "Nothing was changed."
  fi
  docker compose stop
  while read -r name path; do
    echo "      $name"
    docker run --rm -i -v "$name:/data" "$HELPER" \
      sh -c 'find /data -mindepth 1 -delete && tar -C /data -xzf -' <"$dir/$name.tar.gz"
  done <"$dir/volumes"
  if [[ -f "$dir/env" ]] && ! cmp -s .env "$dir/env"; then   # the old version reads only the names of its time
    [[ ! -f .env ]] || (umask 077 && cat .env >"$dir/env-replaced")
    cat "$dir/env" >.env
    echo "[OK] .env is as it was before the upgrade. The newer one is $dir/env-replaced."
  fi
  echo "[OK] Data restored. Now start the version it belongs to ($image):"
  echo "     git checkout v${image##*:} && docker compose up -d"
}

cd "$(dirname "${BASH_SOURCE[0]}")/.."
command -v docker >/dev/null || die "Docker was not found."
case "${1:-}" in
  "") upgrade ;;
  --restore) [[ -n "${2:-}" ]] || die "Which backup? See the folders in upgrade-backups/."; restore "$2" "${3:-}" ;;
  *) die "Usage: scripts/upgrade.sh [--restore <backup folder>]" ;;
esac
