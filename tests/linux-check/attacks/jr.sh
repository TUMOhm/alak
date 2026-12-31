#!/usr/bin/env bash
# gap 2 end-to-end with a REAL journald: enroll an agent, write refused sign-ins to the journal,
# run the installed Linux agent, and check the server alerts. Our own test box only.
set -uo pipefail
B=http://127.0.0.1:5200
j() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"; }
LOGIN=$(curl -s -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" "$B/api/auth/login")
TOK=$(echo "$LOGIN" | j 'd.get("token","")')
[ -z "$TOK" ] && { echo "  LOGIN FAILED: ${LOGIN:0:200}"; exit 0; }
EN=$(curl -s -w '\n%{http_code}' -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d '{"hostname":"host-journal-test","osPlatform":"linux"}' "$B/api/agents/enroll")
CODE=$(echo "$EN" | tail -1); BODY=$(echo "$EN" | sed '$d')
echo "  enroll HTTP $CODE; body: ${BODY:0:240}"
AID=$(echo "$BODY" | j 'd.get("agent",{}).get("agentId","")'); ATOK=$(echo "$BODY" | j 'd.get("enrollmentToken","")')
[ -z "$AID$ATOK" ] && { echo "  ENROLL FAILED, stopping"; exit 0; }
echo "  enrolled agent: $AID"
echo "  building the agent..."
dotnet publish "$PRODUCT/Tum.Siem.Agent/Tum.Siem.Agent.csproj" -c Release -o "$PWD/agentbin" >build.log 2>&1 || { echo "  BUILD FAILED"; tail -15 build.log; exit 0; }
# refused sign-ins into the real journal: sshd (default source) + Dovecot + Postfix
for i in $(seq 12); do logger -t sshd "Failed password for invalid user admin from 203.0.113.9 port 40$i ssh2"; done
logger -t sshd "Connection closed by invalid user admin 203.0.113.9 port 4099 [preauth]"
logger -t dovecot "imap-login: Disconnected (auth failed, 1 attempts): user=<victim>, rip=203.0.113.9, lip=10.0.0.5"
logger -t postfix/smtpd "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6"
sleep 2
echo "  journal sanity (can journalctl see the injected lines?):"
sudo journalctl -t sshd --no-pager -n 20 2>&1 | grep -c "203.0.113.9" | sed "s/^/     sshd lines in journal: /"
sudo journalctl --no-pager -n 3 -o short 2>&1 | tail -2 | sed "s/^/     /"
echo "  running the installed agent for 25s against the real journal..."
sudo TUM_SERVER_URL="$B" TUM_AGENT_ID="$AID" TUM_AGENT_TOKEN="$ATOK" TUM_ENABLE_JOURNALD=true \
  TUM_ALLOW_INSECURE_TRANSPORT=true TUM_CURSOR_STATE_DIR="$PWD/cursor" DOTNET_CLI_HOME=/tmp \
  timeout 30 "$(command -v dotnet)" "$PWD/agentbin/Tum.Siem.Agent.dll" >agent.log 2>&1 || true
echo "  --- agent log (full)"; sed 's/^/     /' agent.log
curl -s -H "Authorization: Bearer $TOK" "$B/api/alerts/groups?limit=500" | python3 -c '
import sys,json
g=json.load(sys.stdin)["groups"]
def hit(x):
    t=x.get("title","") or ""; ip=x.get("sourceIp") or ""
    return "203.0.113.9" in ip or any(k in t for k in ("Brute","brute","Authentication","authentication","Spray","spray","SSH","Password"))
al=sorted({(x.get("title",""), x.get("sourceIp")) for x in g if hit(x)})
print("  RESULT journald gap 2:", ("ALERTS: "+str(al)) if al else "NONE")'
