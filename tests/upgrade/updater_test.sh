#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# Checks every decision of scripts/updater.sh in seconds, with stand-ins for Docker and upgrade.sh.
# updater_e2e.sh does the same with real containers.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export STUB; STUB="$(mktemp -d)"
trap 'rm -rf "$STUB"' EXIT
mkdir -p "$STUB/bin" "$STUB/box" "$STUB/app/scripts"
cp "$ROOT/scripts/updater.sh" "$STUB/app/scripts/"
cd "$STUB/app"
git init -q -b main .
git config user.email test@example.com; git config user.name test; git config core.autocrlf false
# The version is the content of VERSION; a file named BROKEN or NOBACKUP makes that version fail in that way.
cat >scripts/upgrade.sh <<'X'
#!/usr/bin/env bash
version="$(cat VERSION)"
if [ "${1:-}" = --restore ]; then echo "$2" >>"$STUB/restored"; exit; fi
[ ! -f NOBACKUP ] || exit 1
mkdir -p "upgrade-backups/$version" && echo x >"upgrade-backups/$version/volumes"
sed -i "s/:.*/:$version/" "$STUB/running"
[ ! -f BROKEN ]
X
cat >"$STUB/bin/docker" <<'X'
#!/usr/bin/env bash
case "$*" in
  "compose ps -aq"*) echo cid ;;
  *Config.Image*) cat "$STUB/running" ;;
  "pull "*) ;;
  *RepoDigests*9.9.11) echo "img@sha256:other" ;;
  *RepoDigests*\ new:*) echo "new@sha256:$(printf '0%.0s' $(seq 64))" ;;
  *RepoDigests*) echo "img@sha256:$(printf '0%.0s' $(seq 64))" ;;
  "compose config --images") sed "s/:.*/:$(cat VERSION)/" "$STUB/running" ;;
  "compose up"*) sed -i "s/:.*/:$(cat VERSION)/" "$STUB/running" ;;
  "compose exec"*) sh -c "$7" sh "$STUB/box" "${10}" ;;
  *) echo "unexpected: docker $*" >&2; exit 1 ;;
esac
X
chmod +x scripts/*.sh "$STUB/bin/docker"
echo upgrade-backups/ >.gitignore
echo 9.9.8 >VERSION
git add . && git commit -qm 9.9.8 && git clone -q --bare . "$STUB/remote.git"
publish() {   # <version> [marker file]
  echo "$1" >VERSION; [ -z "${2:-}" ] || touch "$2"
  git add . && git commit -qm "$1" && git push -q "$STUB/remote.git" "HEAD:refs/tags/v$1"
  git reset -q --hard main~1
  mkdir -p "$STUB/downloads/v$1"
  echo "img@sha256:$(printf '0%.0s' $(seq 64))" >"$STUB/downloads/v$1/IMAGE_DIGEST.txt"
}
publish 9.9.9; publish 9.9.10 BROKEN; publish 9.9.11; publish 9.9.12 NOBACKUP
echo img:9.9.8 >"$STUB/running"
export PATH="$STUB/bin:$PATH" ALAK_UPDATE_IMAGE=img ALAK_UPDATE_NEW_IMAGE=new ALAK_UPDATE_REPO="$STUB/remote.git" ALAK_UPDATE_DOWNLOADS="file://$(cygpath -m "$STUB" 2>/dev/null || echo "$STUB")/downloads"

n=0
expect() {   # <requested version> <result code> <version that runs afterwards> [name of the image]
  n=$((n + 1))
  local id; id="$(printf '%032x' "$n")"
  echo "$id $1" >"$STUB/box/request"
  ./scripts/updater.sh once >"$STUB/log" 2>&1
  local got; got="$(cat "$STUB/box/result") $(cat "$STUB/running") $(head -n 1 VERSION)"
  [ "$got" = "$id $1 $2 ${4:-img}:$3 $3" ] || { cat "$STUB/log"; echo "FAIL $1: expected $2 on $3, got $got"; exit 1; }
  [ ! -f "$STUB/box/request" ] || { echo "FAIL $1: the request is still there"; exit 1; }
  echo "ok $1 $2"
}
expect 9.9.7 not-newer 9.9.8
expect 9.9.20 not-published 9.9.8
expect 9.9.11 wrong-digest 9.9.8
expect 9.9.12 unchanged 9.9.8
echo dirty >>VERSION; expect 9.9.9 local-changes 9.9.8; git checkout -q VERSION
expect 9.9.9 updated 9.9.9
expect 9.9.10 rolled-back 9.9.9
[ "$(cat "$STUB/restored")" = upgrade-backups/9.9.10 ]
git checkout -q main; echo new:9.9.8 >"$STUB/running"   # an appliance that has the new name
expect 9.9.11 wrong-digest 9.9.8 new
expect 9.9.9 updated 9.9.9 new
echo other:1 >"$STUB/running"; echo "$(printf 'b%.0s' $(seq 32)) 9.9.11" >"$STUB/box/request"
./scripts/updater.sh once >/dev/null; grep -q other-image "$STUB/box/result"
echo '9.9.9; touch pwned' >"$STUB/box/request"; ./scripts/updater.sh once >/dev/null
[ ! -e pwned ]
[ -f "$STUB/box/helper" ]
# The console has a text for every code.
for code in $(grep -oE '"\$version" [a-z-]+' "$ROOT/scripts/updater.sh" | awk '{print $2}' | sort -u); do
  grep -qE "^ +'?$code'?: t\." "$ROOT/Tum.Siem.Web/src/components/settings/updateResult.ts" || { echo "FAIL: the console has no text for $code"; exit 1; }
done
echo "All checks passed."
