#!/usr/bin/env bash
# Throwaway: does it detect? Recorded real Windows attacks, real attack tools against a local app, disguised payloads, and everyday logs that must stay quiet.
set -uo pipefail
H="$GITHUB_WORKSPACE/tests/linux-check/attacks"; W="$RUNNER_TEMP/a"; mkdir -p "$W/upd"; cd "$W"
export ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:5200 Siem__PublicBaseUrl=http://localhost:5200 Siem__StorageDirectory="$W/data" Siem__UpdateDirectory="$W/upd" Siem__Storage__DuckDb__DatabasePath="$W/logs.duckdb" Status__RateLimitPerMinute=50000 Auth__RateLimitPerMinute=5000
if [[ "${RULES:-}" == sigmahq ]]; then git clone -q --depth 1 https://github.com/SigmaHQ/sigma sigma; mkdir ext; cp -r sigma/rules/{windows,web,linux,network,application,cloud} ext/; export Siem__ExternalRulesDirectory="$W/ext" Siem__ExternalRulesMaxDirectoryFiles=10000; echo "SigmaHQ rule files: $(find ext -name '*.yml' | wc -l)"; fi
[ "${1:-}" = rl ] && unset Auth__RateLimitPerMinute
[ "${1:-}" = journal ] && export Siem__PublicBaseUrl=https://localhost:5200
(cd "$SERVER"; exec dotnet Tum.Siem.Server.dll ${WEBROOT:+--webroot "$WEBROOT"} >"$W/server.log" 2>&1) &
for _ in $(seq 60); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && break; sleep 1; done
python3 -c 'import requests' 2>/dev/null || pip install -q --break-system-packages requests; A() { python3 "$H/attacks.py" "$@"; }
ps -o rss= -C dotnet | awk '{s+=$1} END {print "     server memory at the start: " s/1024 " MB"}'; A rules; SECONDS=0
case "$1" in
windows)
  git clone -q --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES samples
  gh release download v0.18.0 -R omerbenamram/evtx -p 'evtx_dump-v0.18.0-x86_64-unknown-linux-gnu' -O evtx_dump; chmod +x evtx_dump
  find samples -name '*.evtx' | while IFS= read -r f; do o="xml/${f#samples/}.xml"; mkdir -p "$(dirname "$o")"; ./evtx_dump --no-indent "$f" >"$o" 2>/dev/null || true; done
  A evtx xml ;;
web)
  echo "== single payloads, plain and disguised"; A web
  echo "== real tools against a local app"
  sudo apt-get update -qq; sudo apt-get install -y -qq nginx sqlmap nikto hydra gobuster >/dev/null 2>&1
  docker run -d --name shop --network host bkimminich/juice-shop >/dev/null
  printf 'server { listen 8088; access_log /var/log/nginx/shop.log combined; location / { proxy_pass http://127.0.0.1:3000; } }' | sudo tee /etc/nginx/conf.d/shop.conf >/dev/null; sudo systemctl restart nginx
  for _ in $(seq 60); do curl -fsS http://127.0.0.1:8088/ >/dev/null 2>&1 && break; sleep 2; done; U=http://127.0.0.1:8088
  slice() { sudo cat /var/log/nginx/shop.log >"$1.log"; sudo truncate -s0 /var/log/nginx/shop.log; }; slice warmup
  for p in / /rest/products/search?q=apple '/rest/products/search?q=green%20union%20jack' /api/Quantitys/ /assets/i18n/en.json /rest/languages /nothing-here '/rest/products/search?q=select%20a%20drink%20from%20the%20menu' /robots.txt; do for _ in 1 2 3; do curl -s -o /dev/null -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0' "$U$p"; done; done; slice browsing; A quiet "ordinary browsing" browsing.log 192.0.2.200
  timeout 120 sqlmap -u "$U/rest/products/search?q=apple" --batch --level 2 --risk 2 --flush-session >/dev/null 2>&1; slice sqlmap; A lines "sqlmap" sqlmap.log 192.0.2.201
  timeout 90 sqlmap -u "$U/rest/products/search?q=apple" --batch --random-agent --tamper=space2comment,randomcase --technique=U --flush-session >/dev/null 2>&1; slice sqlmap2; A lines "sqlmap, disguised, other user agent" sqlmap2.log 192.0.2.202
  timeout 90 nikto -h "$U" -maxtime 80s >/dev/null 2>&1; slice nikto; A lines "nikto" nikto.log 192.0.2.203
  printf 'admin\nlogin\n.env\n.git/config\nbackup.zip\nwp-login.php\nphpmyadmin\nserver-status\n' >w; for i in $(seq 400); do echo "dir$i"; done >>w; gobuster dir -q -u "$U" -w w --exclude-length 0-999999 >/dev/null 2>&1 || xargs -a w -P8 -I{} curl -s -o /dev/null "$U/{}"; slice dirs; A lines "folder guessing" dirs.log 192.0.2.204
  seq 1 60 | sed 's/^/wrong/' >pw; for x in $(cat pw); do curl -s -o /dev/null -H 'Content-Type: application/json' -d "{\"email\":\"admin@juice-sh.op\",\"password\":\"$x\"}" "$U/rest/user/login"; done; slice login; A lines "password guessing on the web login (60 tries)" login.log 192.0.2.205
  echo "== hydra against a real sshd, its own log"; sudo systemctl start ssh; sudo mkdir -p /etc/ssh/sshd_config.d; echo -e 'PasswordAuthentication yes\nPerSourcePenalties no' | sudo tee /etc/ssh/sshd_config.d/00-t.conf >/dev/null; sudo sshd -t 2>/dev/null || echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/00-t.conf >/dev/null; sudo systemctl restart ssh; t0=$(date '+%F %T')
  hydra -l root -P pw -t 4 ssh://127.0.0.1 >/dev/null 2>&1; sleep 2; sudo journalctl -t sshd -t sshd-session --since "$t0" -o short --no-pager | grep -v '^--' >ssh.log; A lines "hydra on SSH" ssh.log 192.0.2.206 ;;
chains) python3 "$H/chains.py" ;;
rl) python3 "$H/rl.py" ;;
path)
  python3 "$H/path.py" "$PRODUCT" one; sleep 3; mkdir -p "$GITHUB_WORKSPACE/shots"; NODE_PATH="$PRODUCT/Tum.Siem.Web/node_modules" SHOTS="$GITHUB_WORKSPACE/shots" node "$H/trace.mjs"; r1=$?
  python3 "$H/path.py" "$PRODUCT"; rc=$((r1 + $?)) ;;
live) python3 "$H/live.py" ;;
pentest) python3 "$H/pentest.py" ;;
journal) bash "$H/jr.sh" ;;
samples) A samples "$PRODUCT/tests/Tum.Log.Tests/Fixtures/DecoderPacks" ;;
quiet)
  echo "== the everyday logs of real machines must raise nothing"
  sudo journalctl -o short --no-pager | grep -v '^--' >journal.log; A quiet "journal of a Linux machine" journal.log
  sudo cat /var/log/syslog >syslog.log 2>/dev/null && A quiet "syslog of a Linux machine" syslog.log; sudo cat /var/log/auth.log >auth.log 2>/dev/null && A quiet "auth.log of a Linux machine" auth.log
  for f in "$GITHUB_WORKSPACE"/quiet/*.xml; do A quiet "Windows Server, $(basename "$f" .xml)" "$f"; done; sleep 5; A severity "$W/data" ;;
esac
echo "     took $SECONDS s"; echo "--- alerts in all"; curl -s -H "Authorization: Bearer $(curl -s -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" http://127.0.0.1:5200/api/auth/login | jq -r .token)" 'http://127.0.0.1:5200/api/alerts/groups?limit=500' | jq -r '.groups[]|"\(.occurrenceCount)x \(.title) \(.riskScore)"' | sort | uniq -c | sort -rn | head -60
echo "--- attack paths"; python3 - <<'P'
import os,requests
B="http://127.0.0.1:5200"; h={"Authorization":"Bearer "+requests.post(B+"/api/auth/login",json={"username":"admin","password":os.environ["TUM_ADMIN_PASSWORD"]}).json()["token"]}
j=requests.get(B+"/api/logs/query?limit=500&query=ATTACK.PATH",headers=h).json(); rows=next((v for v in j.values() if isinstance(v,list)),[]) if isinstance(j,dict) else j
rows=[x for x in rows if "ATTACK.PATH" in str(x.get("eventName"))]; print(len(rows))
for x in rows[:12]: print("  ",str(x.get("payloadSanitized") or x.get("payload") or x)[:1200])
P
exit "${rc:-0}"
