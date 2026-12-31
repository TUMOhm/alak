#!/usr/bin/env bash
# Throwaway: server archive and Linux agent of the published 2.1.1, then only the server becomes 2.1.2, then the agent too.
set -euo pipefail
W="$RUNNER_TEMP/ag"; mkdir -p "$W/dl" "$W/old" "$W/new" "$W/a11"; cd "$W"; FAILED=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; FAILED=1; }; expect() { local w="$1"; shift; if "$@"; then ok "$w"; else bad "$w"; fi; }
gh release download v2.1.1 -R TUMOhm/alak -D a11 -p '*linux-x64*' -p agent-manifest.json
A12="$(dirname "$(find "$ASSETS" -name agent-manifest.json | head -1)")"
tar -xzf a11/tum-opensiem-server-*.tar.gz -C old; tar -xzf "$A12"/tum-opensiem-server-*-linux-x64.tar.gz -C new
mkdir -p dl/1 dl/2; cp a11/tum-siem-agent-2.1.1-linux-x64 dl/1/; cp "$A12"/tum-siem-agent-2.1.2-linux-x64 dl/2/
man() { python3 -c 'import json,sys
m=json.load(open(sys.argv[1]))
for a in m["artifacts"].values(): a["url"]="https://siem.test/dl/"+sys.argv[2]+"/"+a["url"].rsplit("/",1)[1]
json.dump(m,open(sys.argv[3],"w"))' "$@"; }
man a11/agent-manifest.json 1 m1.json; man "$A12/agent-manifest.json" 2 m2.json
echo "127.0.0.1 siem.test" | sudo tee -a /etc/hosts >/dev/null
printf 'siem.test {\n tls internal\n handle_path /dl/* {\n  root * /dl\n  file_server\n }\n handle {\n  reverse_proxy 127.0.0.1:5200\n }\n}\n' >Caddyfile
docker run -d --name caddy --network host -v "$W/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$W/dl:/dl:ro" caddy:2 >/dev/null
export ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:5200 Siem__PublicBaseUrl=https://siem.test Siem__StorageDirectory="$W/data" Siem__Syslog__UdpPort=5514 Siem__Syslog__TcpPort=5514
trap 'tail -30 "$W"/server*.log; sudo journalctl -u tum-siem-agent --no-pager | tail -30' EXIT
serve() { cd "$W/$1"; chmod +x Tum.Siem.Server; Siem__Agent__ReleaseManifestPath="$W/$2" ./Tum.Siem.Server >"$W/server-$1.log" 2>&1 & SRV=$!; cd "$W"; for _ in $(seq 60); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && break; sleep 1; done; T="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" http://127.0.0.1:5200/api/auth/login | jq -r .token)"; }
api() { curl -fsS -H "Authorization: Bearer $T" -H 'Content-Type: application/json' "$@"; }
seen() { for _ in $(seq 25); do api -G --data-urlencode "query=$1" http://127.0.0.1:5200/api/logs/query | jq -e ".totalMatched > 0" >/dev/null && return 0; sleep 2; done; return 1; }
install() { bash -c "$(api -d '{"hostname":"ubuntu-test","osPlatform":"linux"}' http://127.0.0.1:5200/api/agents/enroll | jq -r .linuxInstallCommand)"; }
line() { echo "$(date '+%b %e %H:%M:%S') web01 sshd[99]: Failed password for invalid user $1 from 8.8.41.7 port 4242 ssh2" | sudo tee -a /var/log/watched.log >/dev/null; }
serve old m1.json
for _ in $(seq 30); do docker cp caddy:/data/caddy/pki/authorities/local/root.crt root.crt 2>/dev/null && break; curl -ks https://siem.test/ >/dev/null || true; sleep 1; done
sudo cp root.crt /usr/local/share/ca-certificates/siem-test.crt; sudo update-ca-certificates >/dev/null
sudo touch /var/log/watched.log; sudo mkdir -p /srv/watched; for _ in $(seq 60); do curl -fsS https://siem.test/health >/dev/null 2>&1 && break; sleep 1; done; install; expect "server 2.1.1 and agent 2.1.1" sudo test -s /etc/tum-siem-agent/appsettings.json
CFG=/etc/tum-siem-agent/appsettings.json
sudo python3 -c 'import json;p="'$CFG'";c=json.load(open(p));c.update(logFiles=["/var/log/watched.log"],fimPaths=["/srv/watched"],flushIntervalSeconds=2);json.dump(c,open(p,"w"))'
sudo systemctl restart tum-siem-agent; sleep 6; line userone; expect "2.1.1 to 2.1.1: logs arrive" seen userone
kill $SRV; wait $SRV 2>/dev/null || true; line whiledown; sleep 5; serve new m2.json
expect "the server is 2.1.2 on the same data" grep -q '2\.1\.2' <(curl -fsS http://127.0.0.1:5200/api/status); expect "old logs are still found" seen userone
expect "what happened while the server was down arrives" seen whiledown
line usertwo; expect "agent 2.1.1 keeps working with server 2.1.2" seen usertwo
echo x | sudo tee /srv/watched/two.txt >/dev/null; expect "its file watch works too" seen two.txt
api http://127.0.0.1:5200/api/agents | jq -c '.agents[]|{agentId,status,agentVersion}'
install; sleep 6; expect "the agent is 2.1.2 now" grep -q '2\.1\.2' <(/usr/local/bin/Tum.Siem.Agent --help)
expect "its own settings are kept" sudo grep -q '/srv/watched' $CFG; expect "the service runs" systemctl is-active tum-siem-agent
line userthree; expect "agent 2.1.2: logs arrive" seen userthree
R="$(api -X POST http://127.0.0.1:5200/api/compliance/worm/verify | jq -c '{chainIntact,checkedEntries}')"; echo "     $R"; expect "the ledger is intact over both versions" grep -q '"chainIntact":true' <<<"$R"
[[ $FAILED == 0 ]]; echo "ALL OK: agent"
