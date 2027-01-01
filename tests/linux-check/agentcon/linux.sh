#!/usr/bin/env bash
# Throwaway: the button in the console updates a real agent.
set -euo pipefail
W="$RUNNER_TEMP/con"; mkdir -p "$W"; cd "$W"; FAILED=0; B=http://127.0.0.1:5200 C=/etc/alak-agent BIN=/usr/local/bin/alak-agent
expect() { local w="$1"; shift; if "$@"; then echo "ok   $w"; else echo "FAIL $w"; FAILED=1; fi; }
echo "127.0.0.1 siem.test" | sudo tee -a /etc/hosts >/dev/null
printf 'siem.test {\n tls internal\n handle_path /dl/* {\n  root * /dl\n  file_server\n }\n handle {\n  reverse_proxy 127.0.0.1:5200\n }\n}\n' >Caddyfile
docker run -d --name caddy --network host -v "$W/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$ROOT/rel0:/dl:ro" caddy:2 >/dev/null
export ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=$B Siem__PublicBaseUrl=https://siem.test Siem__StorageDirectory="$W/data" Siem__Syslog__UdpPort=5514 Siem__Syslog__TcpPort=5514 Siem__Agent__ReleaseManifestPath="$ROOT/rel0/agent-manifest.json"
trap 'echo "--- end of the logs"; tail -15 "$W/server.log"; sudo journalctl -u alak-agent -u alak-agent-update --no-pager | tail -60' EXIT
serve() { export Siem__AgentUpdateDirectory="$ROOT/$1"; cd "$ROOT/server"; dotnet Tum.Siem.Server.dll >>"$W/server.log" 2>&1 & SRV=$!; cd "$W"; for _ in $(seq 90); do curl -fsS $B/health >/dev/null 2>&1 && break; sleep 1; done; T="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" $B/api/auth/login | jq -r .token)"; }
stopserver() { kill $SRV; wait $SRV 2>/dev/null || true; }
api() { curl -sS -X "$1" -H "Authorization: Bearer $T" -H 'Content-Type: application/json' "$B/api/agents/$2" ${3:+-d "$3"}; }
st() { api GET update | jq -r '"\(.agents[0].version) \(.agents[0].state)"'; }
wait_for() { local got=''; for _ in $(seq "$2"); do got="$(st)"; [[ "$got" == "$1" ]] && break; sleep 2; done; echo "     wanted '$1', the console says '$got'"; [[ "$got" == "$1" ]]; }
one() { systemctl is-active -q alak-agent && [[ "$(pgrep -fc "^$BIN --config")" == 1 ]] && ! sudo test -e $BIN.old && ! sudo test -e $BIN.new; }
serve rel0
for _ in $(seq 30); do docker cp caddy:/data/caddy/pki/authorities/local/root.crt root.crt 2>/dev/null && break; curl -ks https://siem.test/ >/dev/null || true; sleep 1; done
sudo cp root.crt /usr/local/share/ca-certificates/siem-test.crt; sudo update-ca-certificates >/dev/null
for _ in $(seq 60); do curl -fsS https://siem.test/health >/dev/null 2>&1 && break; sleep 1; done
bash -c "$(api POST enroll '{"hostname":"linux-test","osPlatform":"linux"}' | jq -r .linuxInstallCommand)" >install.log 2>&1 || cat install.log
ID="$(sudo jq -r '.agentId // .AgentId' $C/appsettings.json)"
expect "3.0.0 is installed and current" wait_for "3.0.0 current" 40
echo "== a good release"
stopserver; serve rel1; expect "the console says that it is old" wait_for "3.0.0 outdated" 40
S=$(date +%s); api POST update/start | jq -c .rollout; expect "one click updates it" wait_for "3.0.1 current" 90; echo "     after $(($(date +%s) - S)) s"
expect "the service runs the new program" bash -c "sudo $BIN --status | grep -q v3.0.1"; expect "one agent runs, nothing is left" one
expect "the same identity" test "$(sudo jq -r '.agentId // .AgentId' $C/appsettings.json)" = "$ID"
sleep 35; expect "the download is removed" bash -c "! sudo test -e $C/update"
echo "== a release that cannot reach the server"
stopserver; serve rel2; wait_for "3.0.1 outdated" 40; S=$(date +%s); api POST update/start >/dev/null
expect "it goes back and the console says so" wait_for "3.0.1 failed" 130; echo "     after $(($(date +%s) - S)) s"; api GET update | jq -c '[.rollout.stoppedReason,.agents[0].error]'
expect "the earlier agent runs" one; sleep 40; expect "it does not try again" test "$(sudo journalctl -u alak-agent --no-pager | grep -c 'Updating to version 3.0.2')" = 1
echo "== a release signed with another key, and one changed after signing"
for r in rel3 rel4; do stopserver; serve $r; wait_for "3.0.1 outdated" 40; api POST update/start >/dev/null; expect "$r is refused" wait_for "3.0.1 failed" 40; api GET update | jq -r '.agents[0].error'; done
expect "the agent still runs" one; expect "nobody without the token gets the files" test "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Agent-Token: no' $B/api/agents/$ID/update/linux-x64)" = 401
[[ $FAILED == 0 ]] && echo "ALL OK: console update on Linux"; exit $FAILED
