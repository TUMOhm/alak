#!/usr/bin/env bash
# Throwaway: everything the Linux agent does, on a real machine. MODE: sources, failures, many.
set -euo pipefail
MODE="$1"; W="$RUNNER_TEMP/ag"; mkdir -p "$W/dl"; cd "$W"; FAILED=0; CFG=/etc/tum-siem-agent/appsettings.json; BIN=/usr/local/bin/Tum.Siem.Agent
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; FAILED=1; }; expect() { local w="$1"; shift; if "$@"; then ok "$w"; else bad "$w"; fi; }
A="$(dirname "$(find "$ASSETS" -name agent-manifest.json | head -1)")"; cp "${AGENT:-$A/tum-siem-agent-2.2.0-linux-x64}" dl/tum-siem-agent-2.2.0-linux-x64
python3 -c 'import json,sys,hashlib
m=json.load(open(sys.argv[1]))
for a in m["artifacts"].values(): a["url"]="https://siem.test/dl/"+a["url"].rsplit("/",1)[1]
for a in m["artifacts"].values():
    if a["url"].endswith("linux-x64"): a["sha256"]=hashlib.sha256(open("dl/"+a["url"].rsplit("/",1)[1],"rb").read()).hexdigest()
json.dump(m,open("m.json","w"))' "$A/agent-manifest.json"
echo "127.0.0.1 siem.test" | sudo tee -a /etc/hosts >/dev/null
printf 'siem.test {\n tls internal\n handle_path /dl/* {\n  root * /dl\n  file_server\n }\n handle {\n  reverse_proxy 127.0.0.1:5200\n }\n}\n' >Caddyfile
docker run -d --name caddy --network host -v "$W/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$W/dl:/dl:ro" caddy:2 >/dev/null
export ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:5200 Siem__PublicBaseUrl=https://siem.test Siem__StorageDirectory="$W/data" Siem__Syslog__UdpPort=5514 Siem__Syslog__TcpPort=5514 Siem__Agent__ReleaseManifestPath="$W/m.json"
B=http://127.0.0.1:5200
trap 'echo "--- end of the logs"; tail -15 "$W/server.log"; sudo journalctl -u tum-siem-agent --no-pager | tail -40' EXIT
serve() { cd "$SERVER"; dotnet Tum.Siem.Server.dll >>"$W/server.log" 2>&1 & SRV=$!; cd "$W"; for _ in $(seq 60); do curl -fsS $B/health >/dev/null 2>&1 && break; sleep 1; done; T="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" $B/api/auth/login | jq -r .token)"; }
api() { curl -fsS -H "Authorization: Bearer $T" -H 'Content-Type: application/json' "$@"; }
hits() { api -G --data-urlencode "query=$1" $B/api/logs/query | jq -r '.totalMatched // 0'; }
seen() { for _ in $(seq "${2:-20}"); do [[ "$(hits "$1")" -gt 0 ]] && return 0; sleep 2; done; return 1; }
rulehit() { for _ in $(seq 20); do api "$B/api/mitre/techniques/$1/hits" | grep -qF "$2" && return 0; sleep 2; done; return 1; }
alert() { for _ in $(seq 20); do api "$B/api/alerts/groups?limit=100" | grep -qi "$1" && return 0; sleep 2; done; echo "     alerts: $(api "$B/api/alerts/groups?limit=100" | grep -oE '"(title|ruleTitle|ruleName)":"[^"]*"' | sort | uniq -c | head -12)"; return 1; }
enroll() { api -d "{\"hostname\":\"$1\",\"osPlatform\":\"linux\"}" $B/api/agents/enroll; }
setcfg() { sudo python3 -c 'import json,sys;p="'$CFG'";c=json.load(open(p));c.update(json.loads(sys.argv[1]));json.dump(c,open(p,"w"))' "$1"; }
# How often each numbered line is in the ledger itself: "<different numbers> <entries>".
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
settled() { local want="$2" got=''; for _ in $(seq "${3:-40}"); do got="$(ledger "$1")"; [[ "$got" == "$want $want" ]] && break; sleep 3; done; echo "     $1: wanted $want once each, ledger has (different, all) $got"; [[ "$got" == "$want $want" ]]; }
say() { sudo tee -a "$1" >/dev/null; }
serve
for _ in $(seq 30); do docker cp caddy:/data/caddy/pki/authorities/local/root.crt root.crt 2>/dev/null && break; curl -ks https://siem.test/ >/dev/null || true; sleep 1; done
sudo cp root.crt /usr/local/share/ca-certificates/siem-test.crt; sudo update-ca-certificates >/dev/null
for _ in $(seq 60); do curl -fsS https://siem.test/health >/dev/null 2>&1 && break; sleep 1; done
sudo mkdir -p /var/www/html/uploads /srv/watched /var/log/falco; sudo touch /var/log/a.log /var/log/b.log /var/log/falco/events.json
if [[ $MODE != many ]]; then E="$(enroll linux-test)"; ID="$(jq -r .agent.agentId <<<"$E")"; TOKEN="$(jq -r .enrollmentToken <<<"$E")"; bash -c "$(jq -r .linuxInstallCommand <<<"$E")" >install.log 2>&1 || cat install.log; expect "the installer leaves a running service that starts at boot" bash -c "systemctl is-active -q tum-siem-agent && systemctl is-enabled -q tum-siem-agent" || cat install.log; systemctl is-active -q tum-siem-agent || tail -20 install.log; sleep 6; sudo cat $CFG | jq -c 'del(.agentToken,.AgentToken)'; fi

# Sign-in failures of numbered users in the ledger: "<event> <different users> <entries>".
users() { python3 - "$1" "$W/data" <<'PY'
import glob, re, sys, collections
c = collections.defaultdict(collections.Counter)
for f in glob.glob(sys.argv[2] + "/**/tumlog_*.jsonl", recursive=True):
    for l in open(f, encoding="utf-8", errors="replace"):
        e = re.search(r'"eventName"\s*:\s*"([^"]+)"', l, re.I); m = re.search(sys.argv[1] + r"-(\d+)\b", l)
        if e and m: c[e[1]][m[1]] += 1
for e, n in c.items(): print("    ", sys.argv[1], e, len(n), "different,", sum(n.values()), "entries")
PY
}
case "$MODE" in
ssh)
  sudo apt-get install -y -qq sshpass >/dev/null 2>&1; printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/00-test.conf >/dev/null; sudo sshd -T | grep -i persource || true
  echo 'PerSourcePenalties no' | sudo tee /etc/ssh/sshd_config.d/01-test.conf >/dev/null; sudo sshd -t 2>/dev/null || sudo rm /etc/ssh/sshd_config.d/01-test.conf; sudo systemctl restart ssh; IP="$(hostname -I | awk '{print $1}')"
  tryssh() { for i in $(seq 12); do sshpass -p "wrong$i" ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 "$1-$i@$IP" true 2>/dev/null || true; done; sleep 12; echo "     sshd wrote $(sudo journalctl -u ssh --no-pager | grep -c "Failed password for invalid user $1-") failed passwords"; users "$1"; }
  # sshd writes two lines for an unknown user ("Invalid user", "Failed password"); the burst rule counts the second, so that one must be there once per attempt.
  once() { sleep 3; local got; got="$(grep -rhE "Failed password for .*$1-[0-9]+" "$W/data" --include='tumlog_*.jsonl' | grep '"AUTH.FAILED"' | grep -oE "$1-[0-9]+" | sort | uniq -c | awk '{n++; t+=$1} END {print n+0, t+0}')"; local lines; lines="$(grep -rhE "Failed password for .*$1-[0-9]+" "$W/data" --include='tumlog_*.jsonl' | grep -c '"AUTH.FAILED"')"; echo "     $1: failed-password entries read as failed sign-ins: $lines"; [[ "$lines" == 12 && "$got" == 12\ * ]]; }
  echo "== the journal only, as installed"; tryssh jssh; expect "each wrong SSH password is one failed sign-in" once jssh; expect "the brute-force alert" alert 'Authentication Failure Burst'
  logger -t dovecot "imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<jdove-1>, method=PLAIN, rip=203.0.113.7, lip=10.0.0.5"; sleep 8; echo "     (other services from the journal)"; users jdove
  echo "== the agent also reads /var/log/auth.log"; ls -l /var/log/auth.log; setcfg '{"logFiles":["/var/log/auth.log"]}'; sudo systemctl restart tum-siem-agent; sleep 8
  tryssh fssh; echo "     auth.log has $(sudo grep -c 'Failed password for invalid user fssh-' /var/log/auth.log)"; expect "each wrong SSH password is still one failed sign-in" once fssh
  echo "== the file is named in the settings but does not exist"; setcfg '{"logFiles":["/var/log/secure"]}'; sudo systemctl restart tum-siem-agent; sleep 8; tryssh sssh; expect "the journal is used then" once sssh ;;
sources)
  echo "== as installed, no setting touched"
  logger -t myapp "journal-default-1"; expect "the system journal" seen journal-default-1
  sudo apt-get install -y -qq sshpass yara >/dev/null 2>&1; printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/00-test.conf >/dev/null; sudo systemctl restart ssh; IP="$(hostname -I | awk '{print $1}')"
  fails() { sudo journalctl -u ssh --no-pager | grep -c "Failed password" || true; }
  for i in $(seq 40); do [[ "$(fails)" -ge 12 ]] && break; sshpass -p "wrong$i" ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 "nosuch@$IP" true 2>/dev/null || true; done
  echo "     sshd logged $(fails) failed passwords after $i tries"; sudo journalctl -u ssh --no-pager | tail -4 | cut -c1-200
  expect "real failed SSH sign-ins, read as failed sign-ins" seen event:AUTH.FAILED; expect "the brute-force alert" alert 'Authentication Failure Burst'
  sudo -u nobody sudo -n true 2>/dev/null || true
  echo '<?php /* test */' | say /var/www/html/uploads/shell.php; expect "a PHP file in a web upload folder, watched by default" seen shell.php; expect "the web shell rule matches it (a high rule alone sends no alert, by design)" rulehit T1505.003 'PHP Script Written'
  echo "     lines that name a secret file, before Falco runs:"; sudo grep -rhE 'id_rsa|id_ed25519|credentials\.json|/etc/shadow|/etc/passwd|\.env|service-account\.json' "$W/data" --include='tumlog_*.jsonl' | jq -r '[.eventName//.EventName,.payloadSanitized//.PayloadSanitized]|@tsv' 2>/dev/null | cut -c1-500 | sort | uniq -c | head -12
  D="$(api $B/api/agents/$ID/detail)"; jq -c '[paths(scalars)|map(tostring)|join(".")]|map(gsub("[0-9]+";"N"))|unique' <<<"$D" | cut -c1-1800
  I="$(api $B/api/agents/$ID/inventory)"; echo "     packages $(jq '.packages|length' <<<"$I"), ports $(jq '.listeningPorts|length' <<<"$I")"; expect "installed packages and open ports" jq -e '(.packages|length)>50 and (.listeningPorts|length)>0' <<<"$I" >/dev/null
  echo "== all sources switched on"
  printf 'rule TestMark { strings: $a = "ALAK-YARA-TEST-MARK" condition: $a }\n' | say /etc/tum-siem-agent/r.yar
  setcfg '{"logFiles":["/var/log/a.log","/var/log/b.log"],"fimPaths":["/srv/watched"],"flushIntervalSeconds":2,"yaraEnabled":true,"yaraRulesPath":"/etc/tum-siem-agent/r.yar","falcoEnabled":true,"falcoAlertFilePath":"/var/log/falco/events.json","socketCollectorEnabled":true,"socketCollectorIntervalSeconds":5,"enablePostureCollector":true}'
  sudo systemctl restart tum-siem-agent; sleep 8; sudo journalctl -u tum-siem-agent --no-pager | tail -5
  echo one | say /srv/watched/f1; expect "a new file" seen 'event:FIM.FILE_CREATED'; sleep 1; echo two | say /srv/watched/f1; expect "a changed file" seen 'event:FIM.FILE_MODIFIED'
  sudo mv /srv/watched/f1 /srv/watched/f2; expect "a renamed file" seen 'event:FIM.FILE_RENAMED'; sudo rm /srv/watched/f2; expect "a deleted file" seen 'event:FIM.FILE_DELETED'
  sudo mkdir -p /srv/watched/new/deep; sleep 1; echo x | say /srv/watched/new/deep/deepfile; expect "a file in a folder made later" seen deepfile
  echo 'x ALAK-YARA-TEST-MARK x' | say /srv/watched/mark.txt; expect "a YARA match" seen 'event:FIM.YARA_MATCH'
  (python3 -m http.server 8099 --bind 0.0.0.0 >/dev/null 2>&1 &) ; sleep 1; python3 -c "import socket,time;s=socket.create_connection(('$IP',8099));time.sleep(25)" & expect "network connections" seen 'event:AGENT.SOCKET_CONNECTION'
  expect "security settings of the system" seen 'event:AGENT.OS_POSTURE'
  docker run -d --name falco --privileged -v /sys/kernel/tracing:/sys/kernel/tracing:ro -v /var/run/docker.sock:/host/var/run/docker.sock -v /proc:/host/proc:ro -v /etc:/host/etc:ro -v /var/log/falco:/out falcosecurity/falco:latest falco -o engine.kind=modern_ebpf -o json_output=true -o json_include_output_property=true -o json_include_tags_property=true -o file_output.enabled=true -o file_output.keep_alive=false -o file_output.filename=/out/events.json >/dev/null; sleep 15
  for _ in 1 2 3; do docker run --rm alpine cat /etc/shadow >/dev/null; sudo cat /etc/shadow >/dev/null; sleep 2; done; docker logs falco 2>&1 | tail -4; echo "     real Falco wrote $(sudo wc -l </var/log/falco/events.json) alerts"; expect "alerts of a real Falco" seen 'event:FALCO.ALERT'; docker rm -f falco >/dev/null
  echo "== log files"
  echo "plain-1 บันทึกภาษาไทย" | say /var/log/a.log; expect "a line in a log file, with Thai text" seen 'plain-1'; api -G --data-urlencode query=plain-1 $B/api/logs/query | grep -q 'บันทึกภาษาไทย' && ok "the Thai text is whole" || bad "the Thai text is whole"
  sudo mv /var/log/a.log /var/log/a.log.1; echo rotated-1 | say /var/log/a.log; expect "after rotation by rename" seen rotated-1
  sudo cp /var/log/a.log /var/log/a.log.2; sudo truncate -s0 /var/log/a.log; sleep 3; echo truncated-1 | say /var/log/a.log; expect "after rotation by copy and truncate" seen truncated-1
  python3 -c 'print("long-1 "+"x"*200000)' | say /var/log/a.log; echo after-long | say /var/log/a.log; expect "the line after a 200,000 character line" seen after-long
  printf 'binary-1 \x00\xff\xfe\x01 end\n' | say /var/log/a.log; echo after-binary | say /var/log/a.log; expect "the line after broken bytes" seen after-binary
  python3 -c 'print("\n".join("x"*65000 for _ in range(120)))' | say /var/log/a.log; echo after-huge | say /var/log/a.log; expect "the line after 120 lines of 65,000 characters" seen after-huge 60
  echo "== commands"
  $BIN --status | tee st.txt | head -20; expect "--status" grep -qi active st.txt; sudo $BIN --config $CFG --posture-once | head -c 400; echo; expect "--once" sudo $BIN --config $CFG --once
  P="$(pgrep -f "$BIN --config" | head -1)"; echo "     agent: $(ps -o rss=,time= -p "$P")"
  sudo $BIN --uninstall; expect "uninstall leaves nothing" bash -c "! test -e $BIN && ! sudo test -e /etc/tum-siem-agent && ! systemctl is-active -q tum-siem-agent && ! pgrep -f '[T]um.Siem.Agent --config'" ;;
failures)
  setcfg '{"logFiles":["/var/log/a.log","/var/log/b.log"],"fimPaths":["/srv/watched"]}'; sudo systemctl restart tum-siem-agent; sleep 8
  echo "== the server is away for 90 seconds"
  kill $SRV; wait $SRV 2>/dev/null || true; for i in $(seq 300); do echo "away-$i"; done | say /var/log/a.log; for i in $(seq 100); do logger -t myapp "journalgone-$i"; done; echo x | say /srv/watched/awayfile; sleep 90; serve
  expect "300 lines of a log file arrive once each" settled away 300; expect "100 journal entries arrive once each" settled journalgone 100; expect "the changed file arrives" seen awayfile
  echo "== the agent is killed"
  sudo systemctl kill -s KILL tum-siem-agent; sleep 12; echo killed-1 | say /var/log/a.log; expect "it comes back by itself and sends" seen killed-1
  echo "== the agent is stopped, things happen, it starts again (as in a reboot)"
  sudo systemctl stop tum-siem-agent; for i in $(seq 20); do logger -t myapp "jstopped-$i"; echo "fstopped-$i"; done | say /var/log/a.log; echo x | say /srv/watched/stoppedfile; sleep 3; sudo systemctl start tum-siem-agent; sleep 10; logger -t myapp jback-1; expect "new entries after the start" seen jback-1
  expect "journal entries from the time it was stopped" settled jstopped 20 4; expect "log file lines from the time it was stopped" settled fstopped 20 4; expect "a file made while it was stopped" seen stoppedfile 4
  echo "== the same with cursorStateDirectory set, as the guide says"
  setcfg '{"cursorStateDirectory":"/etc/tum-siem-agent/cursors"}'; sudo systemctl restart tum-siem-agent; sleep 8; logger -t myapp cwarm-1; echo cwarmfile-1 | say /var/log/a.log; expect "it runs with the setting" seen cwarm-1; sleep 5; sudo ls -l /etc/tum-siem-agent/cursors
  sudo systemctl stop tum-siem-agent; for i in $(seq 20); do logger -t myapp "cjournal-$i"; echo "clogfile-$i"; done | say /var/log/a.log; sleep 3; sudo systemctl start tum-siem-agent; sleep 10
  expect "with the setting: journal entries from the time it was stopped" settled cjournal 20 8; expect "with the setting: log file lines from the time it was stopped" settled clogfile 20 4; expect "with the setting: nothing sent before is sent again" settled cwarm 1 2
  echo "== a busy log file, settings as installed"
  (for i in $(seq 6000); do echo "busy-$i"; [[ $((i % 100)) == 0 ]] && sleep 1; done | say /var/log/a.log) & sleep 5; echo other-1 | say /var/log/b.log; logger -t myapp jother-1; S=$(date +%s)
  for _ in $(seq 100); do [[ "$(hits other-1)" -gt 0 ]] && break; sleep 2; done; echo "     a line in a second file took $(($(date +%s) - S)) s"; expect "a line in a second file arrives within 30 s" test $(($(date +%s) - S)) -lt 30
  expect "all 6,000 lines arrive once each" settled busy 6000 80; echo "     after $(($(date +%s) - S)) s"
  echo "== trust"
  code() { curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H "X-Agent-Token: $2" -d '{"events":[{"eventId":"t1","eventName":"T","message":"forged-1"}]}' "$B/api/agents/$1/events"; }
  O="$(enroll other | jq -r .agent.agentId)"; expect "a wrong token is refused" test "$(code $ID wrong)" = 401; expect "one agent cannot send as another" test "$(code $O "$TOKEN")" = 401
  sudo env SSL_CERT_FILE=/dev/null SSL_CERT_DIR=/nonexistent $BIN --config $CFG --once >o.txt 2>&1 && bad "an untrusted certificate is refused" || ok "an untrusted certificate is refused"; tail -1 o.txt
  sudo TUM_SERVER_URL=http://siem.test:5200 $BIN --config $CFG --once >o.txt 2>&1 && bad "plain HTTP to another host is refused" || ok "plain HTTP to another host is refused"; tail -1 o.txt
  api -X DELETE $B/api/agents/$ID >/dev/null; expect "the token of a removed agent is refused" test "$(code $ID "$TOKEN")" = 401; echo removed-1 | say /var/log/a.log; sleep 12; expect "nothing arrives from a removed agent" test "$(hits removed-1)" = 0
  R="$(api -X POST $B/api/compliance/worm/verify | jq -c '{chainIntact,checkedEntries}')"; echo "     $R"; expect "the ledger is intact" grep -q '"chainIntact":true' <<<"$R" ;;
many)
  sudo install -m 755 dl/tum-siem-agent-2.2.0-linux-x64 $BIN; N=40; declare -a PIDS
  for i in $(seq $N); do E="$(enroll "host-$i")"; mkdir -p c/$i; touch c/$i/x.log; jq -n --arg id "$(jq -r .agent.agentId <<<"$E")" --arg t "$(jq -r .enrollmentToken <<<"$E")" --arg l "$W/c/$i/x.log" '{serverUrl:"https://siem.test",agentId:$id,agentToken:$t,logFiles:[$l],enableJournald:false,fimWebUploadDefaults:false}' >c/$i/a.json; $BIN --config "$W/c/$i/a.json" >c/$i/out.txt 2>&1 & PIDS[$i]=$!; done; sleep 30
  st() { api $B/api/agents | jq -r '.agents[].status' | sort | uniq -c | tr -s ' \n' ' '; }; echo "     $(st)"; expect "$N agents are active" grep -q "$N active" <<<"$(st)"
  for r in $(seq 5); do for i in $(seq $N); do for k in $(seq 20); do echo "many-$((r * 100000 + i * 100 + k))"; done >>c/$i/x.log; done; sleep 2; done; expect "4,000 lines of $N agents arrive once each" settled many 4000 60
  for i in $(seq 20); do kill ${PIDS[$i]}; done; echo "     waiting for the five minutes after which an agent counts as gone"; sleep 330; echo "     $(st)"; expect "20 stopped agents are shown as disconnected" grep -qi '20 disconnected' <<<"$(st)"; expect "the other 20 stay active" grep -q '20 active' <<<"$(st)"
  echo "     errors of the agents: $(cat c/*/out.txt | grep -ci fail || true); server memory $(ps -o rss= -p $SRV) KB" ;;
esac
if [[ $FAILED == 0 ]]; then echo "ALL OK: agent $MODE"; else exit 1; fi
