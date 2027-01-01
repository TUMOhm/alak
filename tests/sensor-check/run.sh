#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# Live test of the agent's kernel sensor (TUM_ENABLE_KERNEL_SENSOR) on a throwaway Ubuntu machine, such as a CI runner:
# a real server, a real agent as root, and a web page of our own that runs commands. All data is made up.
#   run.sh build               publish server and agent from this checkout (no root)
#   sudo run.sh test [names]   set the machine up, run scenario.py (all of it, or only the named parts), clean up
# It installs packages, adds a user and an address: do not run it on a computer you care about.
set -euo pipefail

ROOT="${PRODUCT:?}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${AGENT_LIVE_OUT:-$ROOT/artifacts/agent-live}"

build() {
  grep -q EnableKernelSensor "$ROOT/Tum.Siem.Agent/Configuration/AgentOptions.cs" || { echo "This checkout has no kernel sensor: merge that branch first." >&2; exit 2; }
  cd "$ROOT"
  # As release.yml publishes them, so CPU and memory are those of the shipped agent.
  dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj -c Release -r linux-$( [ "$(uname -m)" = aarch64 ] && echo arm64 || echo x64 ) --no-self-contained -o "$OUT/server"
  [ -d "$OUT/server/rules" ] || cp -r rules "$OUT/server/rules"
  dotnet publish Tum.Siem.Agent/Tum.Siem.Agent.csproj -c Release -r linux-$( [ "$(uname -m)" = aarch64 ] && echo arm64 || echo x64 ) --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o "$OUT/agent"
}

test_live() {
  [ "$(id -u)" = 0 ] || { echo "Run this part as root." >&2; exit 2; }
  [ -x "$OUT/agent/Tum.Siem.Agent" ] && [ -f "$OUT/server/Tum.Siem.Server.dll" ] || { echo "Run '$0 build' first." >&2; exit 2; }

  # Outside any home directory: the web server's account has to reach it.
  W="$(mktemp -d /var/tmp/agent-live.XXXXXX)"; chmod 755 "$W"
  export AL_WORK="$W" AL_ROOT="$ROOT" AL_AGENT="$OUT/agent/Tum.Siem.Agent" AL_RESULTS="$OUT/results"
  export AL_SERVER=http://127.0.0.1:5200 AL_WEB=http://127.0.0.1:8088 AL_ADDRESS=203.0.113.10 AL_USER=somying
  export AL_OWNER="${SUDO_USER:-root}" AL_STORAGE="$W/storage" AL_SERVER_LOG="$W/log/server.log"
  mkdir -p "$W/bin" "$W/log" "$W/www" "$W/storage" "$W/mail" "$W/fim" "$W/keys" "$W/decoy" "$AL_RESULTS"
  chmod 700 "$W/storage" "$W/keys"; chmod 1777 "$W/mail"
  trap cleanup EXIT

  echo "--- packages"
  # Nothing is started by the installation: this test runs its own nginx, php-fpm and sshd.
  POLICY=""; [ -e /usr/sbin/policy-rc.d ] || { POLICY=/usr/sbin/policy-rc.d; printf '#!/bin/sh\nexit 101\n' >"$POLICY"; chmod 755 "$POLICY"; }
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends bpftrace nginx php-fpm openssh-server cron curl git sudo >"$W/log/apt.log" 2>&1 || { tail -n 30 "$W/log/apt.log"; exit 2; }
  [ -z "$POLICY" ] || rm -f "$POLICY"
  systemctl start cron
  PHP_FPM="$(ls /usr/sbin/php-fpm[0-9]* | sort -V | tail -n 1)"
  echo "kernel $(uname -r), $(bpftrace --version), $(basename "$PHP_FPM"), $(nproc) CPUs"

  echo "--- made-up user, address of a documentation network, web server"
  id "$AL_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash -p '*' "$AL_USER"
  mkdir -p "/home/$AL_USER/.aws"
  printf '[default]\naws_access_key_id = not-a-real-key\naws_secret_access_key = not-a-real-secret\n' >"/home/$AL_USER/.aws/credentials"
  chown -R "$AL_USER:" "/home/$AL_USER"
  chmod 755 "/home/$AL_USER" "/home/$AL_USER/.aws"; chmod 644 "/home/$AL_USER/.aws/credentials"   # careless on purpose: the web account can read it
  # 203.0.113.0/24 is TEST-NET-3: public to the detection, owned by nobody. On lo, so packets never leave this machine.
  ip address add "$AL_ADDRESS/32" dev lo
  ip route get "$AL_ADDRESS" | grep -q '^local ' || { echo "$AL_ADDRESS is not local; stopping before anything connects to it." >&2; exit 2; }

  printf '#!/bin/sh\ncat >>%s/mail/sent\n' "$W" >/usr/sbin/sendmail; chmod 755 /usr/sbin/sendmail   # where PHP looks for it by itself
  # Stand-ins that do nothing: only their names and arguments matter.
  for name in mysql sshpass curl redis-cli backup docker; do printf '#!/bin/sh\nexit 0\n' >"$W/bin/$name"; done
  printf '#!/bin/sh\nsleep 1\n' >"$W/bin/slow-backup"
  chmod 755 "$W"/bin/*

  # The deliberately vulnerable page. It listens on 127.0.0.1 only and is gone with the working directory.
  echo '<?php echo shell_exec((string) $_GET["cmd"]);' >"$W/www/run.php"
  echo '<?php echo mail("somying@example.com", "Hello", "An ordinary message") ? "sent" : "failed";' >"$W/www/mail.php"
  cat >"$W/php-fpm.conf" <<X
[global]
pid = $W/php-fpm.pid
error_log = $W/log/php-fpm.log
[www]
user = www-data
group = www-data
listen = $W/php.sock
listen.owner = www-data
pm = static
pm.max_children = 1
env[PATH] = /usr/bin:/bin
php_admin_value[sendmail_path] = /usr/sbin/sendmail -t -i
X
  cat >"$W/nginx.conf" <<X
user www-data;
worker_processes 1;
pid $W/nginx.pid;
error_log $W/log/nginx-error.log;
events { worker_connections 64; }
http {
  access_log $W/log/nginx-access.log;
  server {
    listen 127.0.0.1:8088;
    root $W/www;
    location ~ \.php\$ { include /etc/nginx/fastcgi_params; fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name; fastcgi_pass unix:$W/php.sock; }
  }
}
X
  "$PHP_FPM" --daemonize --fpm-config "$W/php-fpm.conf"
  nginx -c "$W/nginx.conf"

  ssh-keygen -q -t ed25519 -N '' -f "$W/keys/host"
  ssh-keygen -q -t ed25519 -N '' -f "$W/keys/user"
  install -d -m 700 -o "$AL_USER" "/home/$AL_USER/.ssh"
  install -m 600 -o "$AL_USER" "$W/keys/user.pub" "/home/$AL_USER/.ssh/authorized_keys"
  printf 'Port 2222\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s\nUsePAM yes\nPasswordAuthentication no\nSubsystem sftp internal-sftp\n' "$W/keys/host" "$W/sshd.pid" >"$W/sshd.conf"
  mkdir -p /run/sshd
  /usr/sbin/sshd -f "$W/sshd.conf"

  echo "--- server"
  # Passwords exist only in the environment of these processes: a command line would be seen by the sensor under test.
  TUM_ADMIN_PASSWORD="Live!1$(openssl rand -hex 16)"; export TUM_ADMIN_PASSWORD
  TUM_AUTH_SECRET="$(openssl rand -hex 32)"; export TUM_AUTH_SECRET
  # Self-monitoring and the clock check are off: they would raise alerts about the runner (a full disk) and call an NTP server.
  (cd "$OUT/server" && ASPNETCORE_ENVIRONMENT=Production Siem__StorageDirectory="$AL_STORAGE" Siem__SelfMonitoring__Enabled=false \
    Siem__NtpCheckEnabled=false Siem__SelfDefense__CheckIntervalSeconds=5 Auth__TokenLifetimeSeconds=90000 exec dotnet Tum.Siem.Server.dll --urls "$AL_SERVER" >"$AL_SERVER_LOG" 2>&1) &
  SERVER_PID=$!
  for _ in $(seq 60); do curl -fsS "$AL_SERVER/api/status" >/dev/null 2>&1 && break; sleep 1; done
  curl -fsS "$AL_SERVER/api/status" >/dev/null || { echo "The server does not answer:" >&2; tail -n 50 "$AL_SERVER_LOG"; exit 2; }

  python3 -u "$HERE/scenario.py" "$@"
}

cleanup() {
  local status=$?
  set +e
  for f in nginx php-fpm sshd; do [ -s "$W/$f.pid" ] && kill "$(cat "$W/$f.pid")"; done
  [ -z "${SERVER_PID:-}" ] || { kill "$SERVER_PID"; wait "$SERVER_PID"; } 2>/dev/null
  rm -f /etc/cron.d/agent-live; [ -z "${POLICY:-}" ] || rm -f "$POLICY"
  ip address del "$AL_ADDRESS/32" dev lo 2>/dev/null
  userdel -r "$AL_USER" 2>/dev/null
  [ "$AL_OWNER" = root ] || chown -R "$AL_OWNER" "$AL_RESULTS"
  rm -rf "$W"
  exit "$status"
}

case "${1:-}" in
  build) build ;;
  test) shift; test_live "$@" ;;
  *) echo "Usage: $0 build | test [names]" >&2; exit 2 ;;
esac
