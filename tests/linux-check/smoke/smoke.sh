#!/usr/bin/env bash
# Throwaway: the seven check groups and the raw-log samples of the site, on the PUBLISHED 2.2.0. Runs in the v2.2.0 checkout. $1 = SigmaHQ rules.
set -uo pipefail
export CLICKHOUSE_PASSWORD=ci-only-clickhouse-password; T=../t/tests/linux-check/smoke; BAD=0; B=http://127.0.0.1:5200
ok() { if [[ "$2" == "$3" ]]; then echo "PASS $1 ($2)"; else echo "FAIL $1: got $2, want $3"; BAD=1; fi; }
gh release download v2.2.0 -R "$GITHUB_REPOSITORY" -p IMAGE_DIGEST.txt -O digest.txt; cat digest.txt
cat > ext.yml <<Y
services:
  tum-siem-appliance:
    volumes: ["$1:/ext:ro"]
    environment: ["Siem__ExternalRulesDirectory=/ext", "Siem__ExternalRulesMaxDirectoryFiles=5000"]
Y
up() { docker compose -f docker-compose.yml "$@" up -d --no-build --wait --wait-timeout 900 >/dev/null 2>&1 || { docker compose logs --tail 40; exit 1; }; }
docker compose pull -q; up
D="$(docker image inspect ghcr.io/tumohm/tum-opensiem:2.2.0 -f '{{index .RepoDigests 0}}' | sed 's/.*@//')"; ok "1 digest $D" "$(grep -c "$D" digest.txt | sed 's/[1-9][0-9]*/1/')" 1
H="$(curl -sI $B/; curl -s -o /dev/null -D- $B/health)"; ok "2 health" "$(curl -s -o /dev/null -w '%{http_code}' $B/health)" 200
has() { grep -qiE "$1" <<<"$H" && echo -n 1 || echo -n 0; }
ok "3 headers" "$(has '^x-frame-options: DENY')$(has '^x-content-type-options: nosniff')$(has '^content-security-policy:')" 111
tok() { jq -n --arg u "$1" --arg p "$2" '{username:$u,password:$p}' | curl -fsS $B/api/auth/login -H 'Content-Type: application/json' -d @- | jq -r .token; }
A="$(tok admin "$TUM_ADMIN_PASSWORD")"; req() { curl -s -w '\n%{http_code}' -X "$1" "$B$2" -H "Authorization: Bearer ${4:-$A}" -H 'Content-Type: application/json' -d "${3:-}"; }; code() { tail -1 <<<"$1"; }
req POST /api/users '{"username":"ann","password":"CiOnly-Pass-0123!x","fullName":"ann","role":"SOCAnalyst","department":"SOC","isActive":true}' | tail -1; N="$(tok ann 'CiOnly-Pass-0123!x')"
ok "4 analyst may not enable purple-synthesized" "$(code "$(req PATCH /api/sigma/groups/purple-synthesized/toggle '{"enabled":true}' "$N")")" 403
CID="$(curl -s $B/api/integrations/connectors -H "Authorization: Bearer $A" | jq -r '[..|objects|(.connectorId//.id)//empty][0]')"; echo "connector $CID"
con() { code "$(req PUT "/api/integrations/connectors/$CID" "{\"enabled\":true,\"endpointUrl\":\"$1\",\"targetScope\":\"ci\",\"accessToken\":\"ci-only\"}")"; }
ok "5a loopback" "$(con http://127.0.0.1:8123/ping)" 400; ok "5b metadata" "$(con http://169.254.169.254/latest/meta-data/)" 400
req POST /api/logs/ingest '{"eventName":"HTTP.REQUEST","severity":"Information","clientIp":"8.8.4.4","requestPath":"/","payloadSanitized":"GET /index.html 200"}' | cut -c1-700
req POST /api/logs/ingest '{"eventName":"HTTP.REQUEST","severity":"Information","clientIp":"8.8.4.5","requestPath":"/login","payloadSanitized":"user=admin UNION SELECT null, password FROM users--"}' | cut -c1-900
verify() { curl -s -X POST $B/api/compliance/worm/verify -H "Authorization: Bearer $A"; }
R="$(verify)"; cut -c1-400 <<<"$R"; ok "7 ledger" "$(jq -r .chainIntact <<<"$R")" true
docker compose stop tum-siem-appliance >/dev/null 2>&1; V="$(docker volume ls -q | grep worm)"
docker run --rm -v "$V:/l" busybox:1.36 sh -c 'f=$(ls /l/tumlog_*.jsonl | head -1); cp $f /tmp/keep; sed "s/index.html/index.htmx/" /tmp/keep > /tmp/new; cmp -l /tmp/keep /tmp/new | wc -l; cat /tmp/new > $f'
up; sleep 3; A="$(tok admin "$TUM_ADMIN_PASSWORD")"; ok "ledger with one byte changed" "$(verify | jq -r .chainIntact)" false
docker compose down -v >/dev/null 2>&1; up -f ext.yml; A="$(tok admin "$TUM_ADMIN_PASSWORD")"
echo "rules active: $(curl -s $B/api/status -H "Authorization: Bearer $A" | jq -c '{activeSigmaRules}')"
send() { jq -n --arg l "$1" '{rawLogs:[$l]}' | curl -s $B/api/decoders/ingest -H "Authorization: Bearer $A" -H 'Content-Type: application/json' -d @- >r.json; }
echo "== raw-log samples with SigmaHQ loaded"
while IFS=$'\t' read -r name log; do send "$log"; echo "SAMPLE $name | $(jq -c '.results[0]|del(.entry.redactedDetails)' r.json | cut -c1-1800)"; done <$T/samples.tsv
echo "== real Suricata"; sudo apt-get update -qq; sudo apt-get install -y -qq suricata python3-scapy >/dev/null 2>&1; suricata -V
sudo python3 - <<'P'
from scapy.all import *
c, s = "203.0.113.77", "198.51.100.10"; e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02"); g = b"GET /login?id=1%20UNION%20SELECT%20null,password%20FROM%20users HTTP/1.1\r\nHost: shop.example.test\r\nUser-Agent: curl/8\r\n\r\n"; a = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
up = lambda f, q, k: e/IP(src=c, dst=s)/TCP(sport=40000, dport=80, flags=f, seq=q, ack=k); dn = lambda f, q, k: e/IP(src=s, dst=c)/TCP(sport=80, dport=40000, flags=f, seq=q, ack=k)
G, N = 101 + len(g), 501 + len(a)
p = [e/IP(src=c, dst=s)/UDP(sport=5353, dport=53)/DNS(rd=1, qd=DNSQR(qname="c2.example.test")), up("S", 100, 0), dn("SA", 500, 101), up("A", 101, 501), up("PA", 101, 501)/g, dn("PA", 501, G)/a, up("FA", G, N), dn("FA", N, G + 1), up("A", G + 1, N + 1)]
wrpcap("a.pcap", p)
P
echo 'alert http any any -> any any (msg:"CI UNION SELECT"; http.uri; content:"UNION"; nocase; classtype:web-application-attack; priority:1; sid:1000001; rev:1;)' >ci.rules; mkdir -p sl; sudo suricata -r a.pcap -S ci.rules -l sl -k none 2>&1 | tail -2
while read -r l; do send "$l"; echo "SURICATA $(jq -r .event_type <<<"$l") | $(jq -c '.results[0]|del(.entry)' r.json | cut -c1-500)"; done < <(sudo cat sl/eve.json | grep -v '"event_type":"stats"')
[[ $BAD == 0 ]] && echo "ALL OK"; exit $BAD
