#!/usr/bin/env bash
# Throwaway: ALAK -> n8n with the shipped workflow -> a real firewall ($FW) -> does traffic stop?
# Two clients (8.8.45.11, .12) on the outside, the firewall (8.8.45.1 | 192.168.1.1), a web server (192.168.1.10) inside.
# The runner itself, with ALAK and n8n, is 192.168.1.254 inside. The public addresses exist only in these namespaces.
set -euo pipefail
H="$GITHUB_WORKSPACE/tests/real-firewall"; PKG="$GITHUB_WORKSPACE/integrations/n8n-nodes-tum-opensiem"; W="$RUNNER_TEMP/w"; mkdir -p "$W/n8n" "$W/www"; cd "$W"
export H PKG W KEY=ci-only-webhook-signing-key-0123456789abcdef IPV6=0 URL=http://192.168.1.10/ URL6='http://[fd00:1::10]/' ROUTER=1
N8N=n8nio/n8n:2.50.24@sha256:ea2b05764aefbda3fbe9cea360bb621c4b0b4c2db94e25df838580e4eaa45aae
say() { echo "--- $*"; }
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; echo "$3  $2" | sha256sum -c -; }   # address, file, published checksum

say "packages and network"
sudo apt-get update -qq; sudo apt-get install -y -qq nftables openssh-server socat sshpass python3-pexpect python3-requests >/dev/null
sudo modprobe br_netfilter 2>/dev/null || true; sudo sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 net.ipv6.conf.default.accept_dad=0 || true
for b in br-wan br-lan; do sudo ip link add $b type bridge; sudo ip link set $b up; done
sudo ip addr add 192.168.1.254/24 dev br-lan
leg() { sudo ip link add "$1-$3" type veth peer name "$1-$3p"; sudo ip link set "$1-$3p" master "$2" up; sudo ip link set "$1-$3" netns "${4:-$1}"; }   # namespace, bridge, interface, netns or pid
at() { local n=$1; shift; sudo ip netns exec "$n" "$@"; }
host() {   # name, bridge, IPv4, gateway, IPv6, gateway
  sudo ip netns add "$1"; leg "$1" "$2" e; at "$1" sysctl -qw net.ipv6.conf.all.accept_dad=0 "net.ipv6.conf.$1-e.accept_dad=0"; at "$1" ip link set lo up; at "$1" ip link set "$1-e" up
  at "$1" ip addr add "$3/24" dev "$1-e"; at "$1" ip route add default via "$4"; at "$1" ip -6 addr add "$5/64" dev "$1-e" nodad; at "$1" ip -6 route add default via "$6"; }
host c1 br-wan 8.8.45.11 8.8.45.1 2001:db8:45::11 2001:db8:45::1
host c2 br-wan 8.8.45.12 8.8.45.1 2001:db8:45::12 2001:db8:45::1
host www br-lan 192.168.1.10 192.168.1.1 fd00:1::10 fd00:1::1
echo "the shop is open" >www/index.html
at www python3 -m http.server 80 --bind :: -d "$W/www" >/dev/null 2>&1 &
at www socat TCP6-LISTEN:7777,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &

say "a certificate that n8n trusts, as the README asks"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=CI throwaway CA" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$FW.example.internal" -keyout fw.key -out fw.csr 2>/dev/null
openssl x509 -req -in fw.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile <(printf 'subjectAltName=DNS:%s.example.internal,IP:192.168.1.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE' "$FW") -out fw.crt 2>/dev/null
chmod 644 fw.key ca.crt fw.crt; FWIP=192.168.1.1

say "the firewall: $FW"
source "$H/$FW.sh"     # starts it, prepares it as the README says, writes cred.json: [{type, data}]
export VERSION; echo "VERSION $VERSION"

say "n8n"
sudo chown -R 1000:1000 n8n
n8n() { docker run --rm -u node -v "$W/n8n:/home/node/.n8n" -v "$W:/w:ro" -v "$PKG:/pkg:ro" -e N8N_DIAGNOSTICS_ENABLED=false "$@"; }
n8n --entrypoint sh $N8N -c 'mkdir -p ~/.n8n/nodes && cd ~/.n8n/nodes && cp -r /pkg /tmp/pkg && npm install --install-links /tmp/pkg' 2>&1 | tail -3
python3 - <<'PY'
import json, os
W, FW = os.environ["W"], os.environ["FW"]
w = json.load(open(f"{os.environ['PKG']}/examples/block-ip-{FW}.workflow.json"))
creds = {"tumOpenSiemApi": {"baseUrl": "http://127.0.0.1:5200", "signingKey": os.environ["KEY"]}, **{c["type"]: c["data"] for c in json.load(open(W + "/cred.json"))}}
out = {}
for n in w["nodes"]:      # the only change: which credential each node uses
    for t, c in (n.get("credentials") or {}).items(): c["id"] = "ci" + t; out[t] = {"id": "ci" + t, "name": c["name"], "type": t, "data": creds[t]}
w["id"] = "ciworkflow"; json.dump([w], open(W + "/wf.json", "w")); json.dump(list(out.values()), open(W + "/creds-n8n.json", "w"))
PY
n8n $N8N import:credentials --input=/w/creds-n8n.json 2>&1 | tail -1; n8n $N8N import:workflow --input=/w/wf.json 2>&1 | tail -1; n8n $N8N publish:workflow --id=ciworkflow 2>&1 | tail -1
docker run -d --name n8n --network host --add-host "$FW.example.internal:$FWIP" -v "$W/n8n:/home/node/.n8n" -v "$W/ca.crt:/ca.crt:ro" -e NODE_EXTRA_CA_CERTS=/ca.crt -e N8N_DIAGNOSTICS_ENABLED=false -e EXECUTIONS_DATA_SAVE_ON_SUCCESS=all $N8N >/dev/null
export WEBHOOK="http://127.0.0.1:5678/webhook/$(python3 -c 'import json;print(json.load(open("wf.json"))[0]["nodes"][0]["webhookId"])')/soar"
for _ in $(seq 90); do c=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$WEBHOOK" -d '{}' || true); [ "$c" = 401 ] && break; sleep 1; done
docker logs n8n >n8n.log 2>&1; echo "an unsigned order gets: $c"; [ "$c" = 401 ]

say "ALAK"
export ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:5200 Siem__PublicBaseUrl=https://localhost:5200 Siem__CorsOrigins__0=http://localhost:5200 Siem__Residency__RollupSalt=ci-only-rollup-salt-0123456789 \
 Siem__StorageDirectory="$W/data" Siem__Storage__DuckDb__DatabasePath="$W/logs.duckdb" Siem__SoarWebhookSigningKey=$KEY TUM_RECEIPT_HMAC_KEY=ci-only-receipt-key-0123456789abcdef Status__RateLimitPerMinute=5000 Auth__RateLimitPerMinute=5000
( cd "$GITHUB_WORKSPACE/server"; exec dotnet Tum.Siem.Server.dll ) >server.log 2>&1 &
for _ in $(seq 60); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && break; sleep 1; done
R=0; python3 "$H/chain.py" || R=$?
docker logs n8n >n8n.log 2>&1; docker stop n8n >/dev/null
echo "::group::n8n runs"; sudo python3 - <<'PY' || true
import json, sqlite3
d = sqlite3.connect("n8n/database.sqlite")
for i, st, data in d.execute("select e.id, e.status, x.data from execution_entity e join execution_data x on x.executionId=e.id order by e.id"):
    a = json.loads(data); g = lambda v: a[int(v)] if isinstance(v, str) and v.isdigit() else v
    try:
        rd = g(g(a[0]["resultData"])["runData"]); print(i, st, " > ".join(rd))
        if "Failed" in rd: print("   ", data[:3500])
    except Exception as e: print(i, st, repr(e), data[:600])
PY
echo "::endgroup::"; exit $R
