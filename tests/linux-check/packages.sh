#!/usr/bin/env bash
# Throwaway: the release packages of the rehearsal on plain Ubuntu, without Docker: server archive, then the agent
# with the one-line installer that the console hands out, real SSH failures and a changed file.
set -euo pipefail
W="$RUNNER_TEMP/pk"; mkdir -p "$W/dl"; cd "$W"
A="$(dirname "$(find "$ASSETS" -name SHA256SUMS.txt -o -name 'agent-manifest.json' | head -1)")"; ls -la "$A"
if [[ -f "$A/SHA256SUMS.txt" ]]; then (cd "$A" && sha256sum -c --ignore-missing SHA256SUMS.txt); fi
mkdir server && tar -xzf "$A"/tum-opensiem-server-*-linux-x64.tar.gz -C server
cp "$A"/tum-siem-agent-*-linux-x64 dl/
python3 - "$A/agent-manifest.json" "$W/manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
for a in m["artifacts"].values(): a["url"] = "https://siem.test/dl/" + a["url"].rsplit("/", 1)[1]
json.dump(m, open(sys.argv[2], "w")); print(m)
PY
echo "127.0.0.1 siem.test" | sudo tee -a /etc/hosts
printf 'siem.test {\n tls internal\n handle_path /dl/* {\n  root * /dl\n  file_server\n }\n handle {\n  reverse_proxy 127.0.0.1:5200\n }\n}\n' >Caddyfile
docker run -d --name caddy --network host -v "$W/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$W/dl:/dl:ro" caddy:2
cd server; chmod +x Tum.Siem.Server
ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:5200 Siem__PublicBaseUrl=https://siem.test \
  Siem__Agent__ReleaseManifestPath="$W/manifest.json" Siem__StorageDirectory="$W/data" Siem__Syslog__UdpPort=5514 Siem__Syslog__TcpPort=5514 \
  ./Tum.Siem.Server >"$W/server.log" 2>&1 &
cd ..
trap 'echo "--- server.log"; tail -40 "$W/server.log"; echo "--- agent"; sudo journalctl -u tum-siem-agent --no-pager | tail -40' EXIT
for _ in $(seq 60); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:5200/ | grep -q '<div id="root">'; echo "ok   the server archive runs and serves the console"
for _ in $(seq 30); do docker cp caddy:/data/caddy/pki/authorities/local/root.crt root.crt 2>/dev/null && break; curl -ks https://siem.test/ >/dev/null || true; sleep 1; done
sudo cp root.crt /usr/local/share/ca-certificates/siem-test.crt; sudo update-ca-certificates >/dev/null
curl -fsS https://siem.test/health; echo

T="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" http://127.0.0.1:5200/api/auth/login | jq -r .token)"
api() { curl -fsS -H "Authorization: Bearer $T" -H 'Content-Type: application/json' "$@"; }
C="$(api -d '{"hostname":"ubuntu-test","osPlatform":"linux"}' http://127.0.0.1:5200/api/agents/enroll | jq -r .linuxInstallCommand)"
[[ "$C" == *"| sudo bash" ]]; bash -c "$C"; echo "ok   the one-line installer"
systemctl is-active tum-siem-agent; systemctl is-enabled tum-siem-agent; /usr/local/bin/Tum.Siem.Agent --status || true
api http://127.0.0.1:5200/api/agents | jq -c .

# What a user sets by hand: which log files and folders to watch.
sudo mkdir -p /srv/watched
sudo python3 - <<'PY'
import json
p = "/etc/tum-siem-agent/appsettings.json"; c = json.load(open(p))
c.update(logFiles=["/var/log/auth.log"], fimPaths=["/srv/watched"], flushIntervalSeconds=2); json.dump(c, open(p, "w"), indent=1)
PY
sudo systemctl restart tum-siem-agent; sleep 5; systemctl is-active tum-siem-agent
sudo apt-get install -qy sshpass openssh-server rsyslog >/dev/null; sudo systemctl start rsyslog ssh || true
printf 'PasswordAuthentication yes\nMaxStartups 100\nPerSourcePenalties no\n' | sudo tee /etc/ssh/sshd_config.d/00-test.conf >/dev/null
sudo sshd -t 2>/dev/null || printf 'PasswordAuthentication yes\nMaxStartups 100\n' | sudo tee /etc/ssh/sshd_config.d/00-test.conf >/dev/null
sudo systemctl restart ssh
for _ in $(seq 12); do sshpass -p not-the-password ssh -4 -o StrictHostKeyChecking=no -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 nosuchuser@127.0.0.1 true 2>/dev/null || true; done
echo changed | sudo tee /srv/watched/file.txt >/dev/null
sudo tail -3 /var/log/auth.log
find_log() { for _ in $(seq 20); do api -G --data-urlencode "query=$1" http://127.0.0.1:5200/api/logs/query | tee q.json | grep -q "$2" && { echo "ok   $3"; return; }; sleep 2; done; echo "FAIL $3"; head -c 1500 q.json; FAILED=1; }
FAILED=0
find_log 'event:AUTH.FAILED' 'nosuchuser' "real SSH failures arrive from the agent, read as failed sign-ins"
find_log 'watched' '/srv/watched/file.txt' "the changed file arrives"
for _ in $(seq 15); do api "http://127.0.0.1:5200/api/alerts/groups?limit=100" >g.json; grep -q "Authentication Failure Burst" g.json && break; sleep 2; done
grep -q "Authentication Failure Burst" g.json && echo "ok   the brute-force alert" || { echo "FAIL the brute-force alert"; head -c 1500 g.json; FAILED=1; }
api -X POST http://127.0.0.1:5200/api/compliance/worm/verify | jq -c '{chainIntact,checkedEntries}'
sudo /usr/local/bin/Tum.Siem.Agent --uninstall
! systemctl is-active tum-siem-agent; [[ ! -e /etc/systemd/system/tum-siem-agent.service ]]; echo "ok   uninstall"
[[ $FAILED == 0 ]]; echo "ALL OK: packages"
