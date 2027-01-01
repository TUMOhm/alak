#!/usr/bin/env bash
# Throwaway: a real 2.2.0 agent, installed by the real 2.2.0 server, becomes the new agent. OLDSERVER NEWSERVER ASSETS NEWAGENT
set -euo pipefail
W="$RUNNER_TEMP/up"; mkdir -p "$W/dl"; cd "$W"; FAILED=0
OB=/usr/local/bin/Tum.Siem.Agent OC=/etc/tum-siem-agent OU=tum-siem-agent NB=/usr/local/bin/alak-agent NC=/etc/alak-agent NU=alak-agent
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; FAILED=1; }; expect() { local w="$1"; shift; if "$@"; then ok "$w"; else bad "$w"; fi; }
A="$(dirname "$(find "$ASSETS" -name agent-manifest.json | head -1)")"; cp "$A"/tum-siem-agent-*-linux-x64 dl/; cp "$NEWAGENT" dl/alak-agent-3.0.0-linux-x64; chmod 755 dl/*
python3 - "$A/agent-manifest.json" <<'PY'
import json,sys,hashlib
m=json.load(open(sys.argv[1]))
for a in m["artifacts"].values(): a["url"]="https://siem.test/dl/"+a["url"].rsplit("/",1)[1]
json.dump(m,open("old.json","w")); f="dl/alak-agent-3.0.0-linux-x64"; b=open(f,"rb").read()
m["version"]="3.0.0"; m["artifacts"]["linux-x64"].update(url="https://siem.test/"+f,sha256=hashlib.sha256(b).hexdigest(),size=len(b)); json.dump(m,open("new.json","w"))
PY
echo "127.0.0.1 siem.test" | sudo tee -a /etc/hosts >/dev/null
printf 'siem.test {\n tls internal\n handle_path /dl/* {\n  root * /dl\n  file_server\n }\n handle {\n  reverse_proxy 127.0.0.1:5200\n }\n}\n' >Caddyfile
docker run -d --name caddy --network host -v "$W/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$W/dl:/dl:ro" caddy:2 >/dev/null
export ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:5200 Siem__PublicBaseUrl=https://siem.test Siem__StorageDirectory="$W/data" Siem__Syslog__UdpPort=5514 Siem__Syslog__TcpPort=5514
B=http://127.0.0.1:5200
trap 'echo "--- end of the logs"; tail -15 "$W/server.log"; sudo journalctl -u $OU -u $NU --no-pager | tail -60' EXIT
serve() { export Siem__Agent__ReleaseManifestPath="$2"; cd "$1"; dotnet Tum.Siem.Server.dll >>"$W/server.log" 2>&1 & SRV=$!; cd "$W"; for _ in $(seq 90); do curl -fsS $B/health >/dev/null 2>&1 && break; sleep 1; done; T="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" $B/api/auth/login | jq -r .token)"; }
stopserver() { kill $SRV; wait $SRV 2>/dev/null || true; }
enroll() { curl -fsS -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"hostname":"linux-test","osPlatform":"linux"}' $B/api/agents/enroll; }
ledger() { python3 - "$1" "$W/data" <<'PY'
import glob, re, sys, collections
c = collections.Counter()
for f in glob.glob(sys.argv[2] + "/**/tumlog_*.jsonl", recursive=True):
    for l in open(f, encoding="utf-8", errors="replace"):
        m = re.search(sys.argv[1] + r"-(\d+)\b", l)
        if m: c[m.group(1)] += 1
print(len(c), sum(c.values()))
PY
}
say() { for i in $(seq 20); do logger -t myapp "$1-$i"; done; }
settled() { local got=''; for _ in $(seq 40); do got="$(ledger "$1")"; [[ "$got" == "20 20" ]] && break; sleep 2; done; echo "     $1: wanted 20 once each, ledger has (different, all) $got"; [[ "$got" == "20 20" ]]; }
field() { sudo jq -r ".$2 // .${2^}" "$1/appsettings.json"; }
only_new() { ! sudo test -e $OB && ! sudo test -e $OC && ! sudo test -e /etc/systemd/system/$OU.service && ! sudo test -e /etc/systemd/system/$OU.service.d && ! pgrep -f '[T]um.Siem.Agent --config' >/dev/null && ! sudo test -e $NB.old && ! sudo test -e $NB.new && ! sudo test -e $NB.setup && systemctl is-active -q $NU && systemctl is-enabled -q $NU && [[ "$(pgrep -fc "^$NB --config")" == 1 ]]; }
only_old() { ! sudo test -e $NB && ! sudo test -e $NC && ! sudo test -e /etc/systemd/system/$NU.service && systemctl is-active -q $OU && systemctl is-enabled -q $OU && [[ "$(pgrep -fc "^$OB --config")" == 1 ]]; }
state() { sudo find $OC -printf '%p %m %u %s\n' | grep -v cursors | sort; sudo sha256sum $OB $OC/appsettings.json /etc/systemd/system/$OU.service /etc/systemd/system/$OU.service.d/*; }

serve "$OLDSERVER" "$W/old.json"
for _ in $(seq 30); do docker cp caddy:/data/caddy/pki/authorities/local/root.crt root.crt 2>/dev/null && break; curl -ks https://siem.test/ >/dev/null || true; sleep 1; done
sudo cp root.crt /usr/local/share/ca-certificates/siem-test.crt; sudo update-ca-certificates >/dev/null
for _ in $(seq 60); do curl -fsS https://siem.test/health >/dev/null 2>&1 && break; sleep 1; done
bash -c "$(enroll | jq -r .linuxInstallCommand)" >install.log 2>&1 || cat install.log
sudo python3 -c 'import json;p="/etc/tum-siem-agent/appsettings.json";c=json.load(open(p));c.update({"logFiles":["/var/log/own.log"],"flushIntervalSeconds":2,"cursorStateDirectory":"/etc/tum-siem-agent/cursors"});json.dump(c,open(p,"w"))'
sudo touch /var/log/own.log; sudo mkdir -p /etc/systemd/system/$OU.service.d; printf '[Service]\nEnvironment=OWN_MARK=1\nEnvironmentFile=-/etc/tum-siem-agent/own.env\n' | sudo tee /etc/systemd/system/$OU.service.d/own.conf >/dev/null; sudo chmod 600 /etc/systemd/system/$OU.service.d/own.conf
sudo systemctl daemon-reload; sudo systemctl restart $OU; sleep 8; $OB --help | head -1 || true
ID="$(field $OC agentId)"; TOKEN="$(field $OC agentToken)"; say first; expect "the 2.2.0 agent works with the 2.2.0 server" settled first
echo "== the server is updated first"
stopserver; serve "$NEWSERVER" "$W/new.json"; say second; expect "the 2.2.0 agent works with the new server" settled second
state >before.txt; sudo tar -C / -cpf backup.tar usr/local/bin/Tum.Siem.Agent etc/tum-siem-agent etc/systemd/system/$OU.service etc/systemd/system/$OU.service.d
echo "== an update while the server cannot be reached goes back"
stopserver; S=$(date +%s); if sudo dl/alak-agent-3.0.0-linux-x64 --upgrade; then bad "the failed update reports an error"; else ok "the failed update reports an error, after $(($(date +%s) - S)) s"; fi
expect "the old agent runs, and only that" only_old; state >after.txt; expect "its files are as before" diff before.txt after.txt
serve "$NEWSERVER" "$W/new.json"; say third; expect "the old agent reports again" settled third
echo "== the update"
say during & S=$(date +%s); if sudo dl/alak-agent-3.0.0-linux-x64 --upgrade; then ok "the update works, after $(($(date +%s) - S)) s"; else bad "the update works"; fi; wait %% 2>/dev/null || true
expect "the new agent runs, and only that" only_new; expect "the same identity" test "$(field $NC agentId)/$(field $NC agentToken)" = "$ID/$TOKEN"
expect "own settings are kept, with the new folder" bash -c "[[ \"\$(sudo jq -c '[.logFiles,.cursorStateDirectory]' $NC/appsettings.json)\" == '[[\"/var/log/own.log\"],\"/etc/alak-agent/cursors\"]' ]]"
expect "the settings are for root only" bash -c "[[ \"\$(sudo stat -c '%a %U' $NC/appsettings.json $NC /etc/systemd/system/$NU.service.d/own.conf | tr '\n' ' ')\" == '600 root 750 root 600 root ' ]]"; sudo stat -c '%a %U %n' $NC/appsettings.json $NC /etc/systemd/system/$NU.service.d/own.conf
expect "the administrator's own additions to the service are kept" bash -c "sudo cat /proc/\$(pgrep -f '^$NB --config')/environ | tr '\0' '\n' | grep -q '^OWN_MARK=1'"; cat /etc/systemd/system/$NU.service
expect "what was logged during the update arrives once" settled during; say fourth; expect "the new agent reports" settled fourth; $NB --status | head -20
echo "== 3.x over 3.x"
S=$(date +%s); if sudo dl/alak-agent-3.0.0-linux-x64 --upgrade; then ok "again, after $(($(date +%s) - S)) s"; else bad "again"; fi; expect "one agent runs" only_new; say fifth; expect "it reports" settled fifth
printf '#!/bin/sh\nexit 1\n' >broken; cp dl/alak-agent-3.0.0-linux-x64 good
expect "without root it says so and changes nothing" bash -c "! ./good --upgrade && systemctl is-active -q $NU"
sudo $NB --uninstall >/dev/null; expect "uninstall leaves nothing" bash -c "! sudo test -e $NB && ! sudo test -e $NC && ! systemctl is-active -q $NU"
echo "== the installer of the console on a computer with 2.2.0"
sudo tar -C / -xpf backup.tar; sudo systemctl daemon-reload; sudo systemctl enable --now $OU 2>/dev/null; sleep 5; expect "2.2.0 is back for this test" only_old
bash -c "$(enroll | jq -r .linuxInstallCommand)" 2>&1 | tail -25
expect "the new agent runs, and only that" only_new; expect "with a new identity" test "$(field $NC agentId)" != "$ID"; expect "own settings are kept" bash -c "sudo jq -c .logFiles $NC/appsettings.json | grep -q own.log"
say sixth; expect "it reports" settled sixth
[[ $FAILED == 0 ]] && echo "ALL OK: agent update on Linux"; exit $FAILED
