#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# Lets an administrator start an upgrade from the web console (Linux with systemd). See docs/UPGRADE.md.
#   sudo scripts/updater.sh install     run it as a service from now on
#   sudo scripts/updater.sh uninstall   remove the service
#   scripts/updater.sh once|run         look for a request once, or keep looking
#
# The console has no access to Docker: it only leaves "<id> <version>" in its own container. Nothing in that request is
# trusted. This script upgrades to a published, newer version of the image that is already running, or does nothing.
set -uo pipefail

APP=tum-siem-appliance
SERVICE=/etc/systemd/system/alak-updater.service
START_TIMEOUT="${ALAK_START_TIMEOUT:-900}"   # seconds, as in upgrade.sh
BOX=/tmp/alak-update   # inside the container, so a request never outlives it
LAST=upgrade-backups/last-update
# Overridden only by the tests.
IMAGE="${ALAK_UPDATE_IMAGE:-ghcr.io/tumohm/tum-opensiem}"
NEW_IMAGE="${ALAK_UPDATE_NEW_IMAGE:-ghcr.io/tumohm/alak}"   # the same image by its name since 3.0
REPO="${ALAK_UPDATE_REPO:-https://github.com/TUMOhm/alak.git}"
DOWNLOADS="${ALAK_UPDATE_DOWNLOADS:-https://github.com/TUMOhm/alak/releases/download}"

die() { echo "[ERROR] $*" >&2; exit 1; }

report() {   # <id> <version> <code>; the console explains each code
  echo "Update to $2: $3"
  (umask 077 && mkdir -p upgrade-backups && echo "$1 $2 $3" >"$LAST")
}

newer() { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" == "$1" ]]; }

update() {   # <id> <version>
  local id="$1" version="$2" running image digest previous before backup
  running="$(docker inspect -f '{{.Config.Image}}' "$(docker compose ps -aq "$APP")")"
  image="${running%:*}"
  [[ "$image" == "$IMAGE" || "$image" == "$NEW_IMAGE" ]] || { report "$id" "$version" other-image; return; }
  newer "$version" "${running##*:}" || { report "$id" "$version" not-newer; return; }

  # Only a published release has this file. It names the exact image that the release built, by its old name.
  digest="$(curl -fsSL --max-time 60 "$DOWNLOADS/v$version/IMAGE_DIGEST.txt")" || { report "$id" "$version" not-published; return; }
  [[ "$digest" =~ ^"$IMAGE"@sha256:[0-9a-f]{64}$ ]] || { report "$id" "$version" not-published; return; }
  docker pull -q "$image:$version" || { report "$id" "$version" download-failed; return; }
  docker inspect -f '{{join .RepoDigests "\n"}}' "$image:$version" | grep -Fxq "$image@${digest#*@}" || { report "$id" "$version" wrong-digest; return; }

  previous="$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)"
  # Git refuses a tag that differs from the one already here, and a checkout that would overwrite local changes.
  git fetch -q --no-tags "$REPO" "refs/tags/v$version:refs/tags/v$version" || { report "$id" "$version" download-failed; return; }
  git checkout -q "v$version" || { report "$id" "$version" local-changes; return; }
  if ! docker compose config --images | grep -Fxq "$image:$version"; then
    git checkout -q "$previous"
    report "$id" "$version" other-image
    return
  fi

  before="$(backups)"
  if ./scripts/upgrade.sh; then
    report "$id" "$version" updated
    return
  fi

  backup="$(comm -13 <(echo "$before") <(backups))"
  if [[ -z "$backup" ]]; then   # it stopped before the new version started; the old one runs on its own data
    git checkout -q "$previous"
    docker compose up -d --no-build --wait --wait-timeout "$START_TIMEOUT" && report "$id" "$version" unchanged || report "$id" "$version" needs-help
  elif ./scripts/upgrade.sh --restore "$backup" --yes && git checkout -q "$previous" &&
    docker compose up -d --no-build --wait --wait-timeout "$START_TIMEOUT"; then
    report "$id" "$version" rolled-back
  else
    report "$id" "$version" needs-help
  fi
}

# upgrade.sh writes "volumes" last, so only a finished backup counts.
backups() { find upgrade-backups -mindepth 2 -maxdepth 2 -name volumes -printf '%h\n' 2>/dev/null | sort; }

# Tells the console that this script is alive, hands over the last result, and takes a request if there is one.
poll() {
  local request id version
  # shellcheck disable=SC2016
  request="$(docker compose exec -T "$APP" sh -c '
    mkdir -p "$1" && touch "$1/helper" || exit 1
    [ -z "$2" ] || [ "$(cat "$1/result" 2>/dev/null)" = "$2" ] || echo "$2" >"$1/result"
    [ -f "$1/request" ] && head -c 100 "$1/request" && rm -f "$1/request"
    exit 0' sh "$BOX" "$(cat "$LAST" 2>/dev/null)" </dev/null 2>/dev/null)" || return 1
  [[ -n "$request" ]] || return 1
  [[ "$request" =~ ^([0-9a-f]{32})\ ([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})$ ]] || { echo "Ignored a malformed request."; return 1; }
  id="${BASH_REMATCH[1]}" version="${BASH_REMATCH[2]}"
  update "$id" "$version"
}

install_service() {
  local owner
  [[ "$(id -u)" == 0 ]] || die "Run it with sudo."
  [[ -d /run/systemd/system ]] || die "This needs systemd. Upgrade with scripts/upgrade.sh instead."
  [[ "$PWD" =~ ^[A-Za-z0-9/._-]+$ ]] || die "The folder name may only have letters, digits and / . _ -"
  command -v curl >/dev/null || die "curl was not found."
  [[ -e .git ]] || die "This folder is not a git clone, which the update needs. Upgrade by hand: docs/UPGRADE.md."
  owner="$(stat -c %U .)"   # git refuses a folder that belongs to somebody else
  runuser -u "$owner" -- docker compose ps -q "$APP" | grep -q . ||
    die "$owner, the owner of this folder, sees no running appliance here. Start it, or give $owner access to Docker."
  cat >"$SERVICE" <<UNIT
[Unit]
Description=ALAK updates started from the web console
After=docker.service network-online.target
Wants=network-online.target

[Service]
User=$owner
WorkingDirectory=$PWD
ExecStart=$PWD/scripts/updater.sh run
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload && systemctl enable alak-updater && systemctl restart alak-updater ||
    die "The service did not start: journalctl -u alak-updater"
  echo "[OK] Installed. The console shows the update button under Settings > Updates."
}

main() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
  command -v docker >/dev/null || die "Docker was not found."
  case "${1:-}" in
    install) install_service ;;
    uninstall) systemctl disable --now alak-updater; rm -f "$SERVICE"; systemctl daemon-reload ;;
    once) poll && poll; true ;;   # the second one hands the result to the console
    # An update can bring a new version of this script, so stop after one: systemd starts it again.
    run) until poll; do sleep 10; done ;;
    *) die "Usage: scripts/updater.sh install|uninstall|once|run" ;;
  esac
}

main "$@"; exit
