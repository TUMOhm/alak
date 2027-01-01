cat >acl.json <<'C'
{"users": {"n8n": {"admin": false, "password": "CiOnly-Bunker-1!", "permissions": {"bans": {"*": {"ban_read": true, "ban_created": true, "ban_delete": true}}}}}}
C
source "$H/box.sh" -v "$W/acl.json:/var/lib/bunkerweb/api_acl_bootstrap.json:ro" -v "$W/fw.crt:/fw.crt:ro" -v "$W/fw.key:/fw.key:ro" \
 -e SERVICE_API=yes -e SERVICE_UI=no -e API_USERNAME=admin -e API_PASSWORD='CiOnly-Admin-1!' -e API_LISTEN_ADDR=0.0.0.0 -e API_LISTEN_PORT=8888 -e API_SSL_ENABLED=yes -e API_SSL_CERTFILE=/fw.crt -e API_SSL_KEYFILE=/fw.key -e API_RATE_LIMIT_AUTH=100r/m \
 -e SERVER_NAME=shop -e DISABLE_DEFAULT_SERVER=no -e USE_REVERSE_PROXY=yes -e REVERSE_PROXY_URL=/ -e REVERSE_PROXY_HOST=http://192.168.1.10 -e USE_BLACKLIST=no -e USE_DNSBL=no -e USE_BUNKERNET=no -e SEND_ANONYMOUS_REPORT=no -e USE_LIMIT_REQ=no -e USE_BAD_BEHAVIOR=no -e USE_WHITELIST=no -e USE_ANTIBOT=no \
 bunkerity/bunkerweb-all-in-one:1.6.20@sha256:d4b00a9c6327f888cd16d88bec81751474f3ba86955efe6fcb0b4a41e496f393
# The image listens on 8080; the examples' API address has no port, so 443 leads to the API (a reverse proxy does this in real life).
in_fw nft -f - <<'C'
table ip ci {
  chain p {
    type nat hook prerouting priority -100;
    iifname "fw-w" tcp dport 80 redirect to :8080
    iifname "fw-l" tcp dport 443 redirect to :8888
  }
}
C
for n in c1 c2; do sudo mkdir -p /etc/netns/$n; printf '127.0.0.1 localhost\n8.8.45.1 shop\n' | sudo tee /etc/netns/$n/hosts >/dev/null; done; URL=http://shop/
for _ in $(seq 180); do [ "$(at c1 curl -s -m 3 $URL || true)" = "the shop is open" ] && break; sleep 2; done
curl -sk -u 'n8n:CiOnly-Bunker-1!' -X POST https://192.168.1.1/auth | cut -c1-60; docker logs fw >fw.log 2>&1
jq -n '[{type:"httpBasicAuth",data:{user:"n8n",password:"CiOnly-Bunker-1!"}}]' >cred.json
VERSION="BunkerWeb 1.6.20 (all-in-one)"
