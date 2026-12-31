#!/usr/bin/env bash
# gap 2 end-to-end with a REAL journald. The agent seeds its journal cursor at start, so it only sends
# lines written AFTER it is running: start the agent first, then inject. One address per service.
set -uo pipefail
B=http://127.0.0.1:5200
j() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"; }
LOGIN=$(curl -s -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" "$B/api/auth/login")
TOK=$(echo "$LOGIN" | j 'd.get("token","")'); [ -z "$TOK" ] && { echo "  LOGIN FAILED: ${LOGIN:0:200}"; exit 0; }
EN=$(curl -s -w '\n%{http_code}' -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d '{"hostname":"host-journal-test","osPlatform":"linux"}' "$B/api/agents/enroll")
CODE=$(echo "$EN" | tail -1); BODY=$(echo "$EN" | sed '$d')
AID=$(echo "$BODY" | j 'd.get("agent",{}).get("agentId","")'); ATOK=$(echo "$BODY" | j 'd.get("enrollmentToken","")')
[ -z "$AID$ATOK" ] && { echo "  ENROLL FAILED HTTP $CODE: ${BODY:0:240}"; exit 0; }
echo "  enrolled agent: $AID (enroll HTTP $CODE)"
echo "  building the agent..."
dotnet publish "$PRODUCT/Tum.Siem.Agent/Tum.Siem.Agent.csproj" -c Release -o "$PWD/agentbin" >build.log 2>&1 || { echo "  BUILD FAILED"; tail -15 build.log; exit 0; }
# start the agent FIRST, in the background, so its cursor is set before the lines exist
sudo TUM_SERVER_URL="$B" TUM_AGENT_ID="$AID" TUM_AGENT_TOKEN="$ATOK" TUM_ENABLE_JOURNALD=true \
  TUM_ALLOW_INSECURE_TRANSPORT=true TUM_CURSOR_STATE_DIR="$PWD/cursor" DOTNET_CLI_HOME=/tmp \
  timeout 45 "$(command -v dotnet)" "$PWD/agentbin/Tum.Siem.Agent.dll" >agent.log 2>&1 &
for i in $(seq 20); do grep -qE 'Heartbeat OK|Started agentId' agent.log 2>/dev/null && break; sleep 1; done
echo "  agent up after ~${i}s"
sleep 2
# now inject refused sign-ins, one address per service, 12 each
for i in $(seq 12); do logger -t sshd "Failed password for invalid user admin from 203.0.113.9 port 40$i ssh2"; done
for i in $(seq 12); do logger -t dovecot "imap-login: Disconnected (auth failed, 1 attempts): user=<victim$i>, rip=203.0.113.10, lip=10.0.0.5"; done
for i in $(seq 12); do logger -t postfix/smtpd "warning: unknown[203.0.113.11]: SASL LOGIN authentication failed: UGFzc3dvcmQ6"; done
echo "  journal sanity: $(sudo journalctl -t sshd -t dovecot -t postfix/smtpd --no-pager -n 40 2>/dev/null | grep -cE '203.0.113.(9|10|11)') injected lines visible to journalctl"
sleep 22
sudo pkill -f Tum.Siem.Agent.dll 2>/dev/null || true; wait 2>/dev/null || true
echo "  --- agent log (full)"; sed 's/^/     /' agent.log
echo "$TOK" > .tok
for ip in 203.0.113.9 203.0.113.10 203.0.113.11; do
  curl -s -H "Authorization: Bearer $TOK" "$B/api/alerts/groups?limit=500" | IP="$ip" python3 -c '
import sys,json,os
ip=os.environ["IP"]; g=json.load(sys.stdin)["groups"]
al=sorted({x.get("title","") for x in g if (x.get("sourceIp") or "")==ip})
print(f"  {ip}: " + ("ALERT "+str(al) if al else "NONE"))'
  # for a quiet address, show what the server actually stored
  curl -s -H "Authorization: Bearer $TOK" "$B/api/logs/query?q=$ip&limit=5" | IP="$ip" python3 -c '
import sys,json,os
ip=os.environ["IP"]
try: d=json.load(sys.stdin)
except Exception: print(f"     ({ip} logs: no json)"); sys.exit()
rows=d.get("results") or d.get("items") or d.get("logs") or (d if isinstance(d,list) else [])
if isinstance(rows,list) and rows:
    for r in rows[:5]:
        print(f"     stored {ip}: event={r.get(\"eventName\")} user={r.get(\"userId\") or r.get(\"user\")} ip={r.get(\"clientIp\")}")
else: print(f"     stored {ip}: none found")' 2>/dev/null
done
