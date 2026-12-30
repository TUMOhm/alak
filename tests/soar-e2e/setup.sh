#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
# Builds and starts the lab on a Linux machine with Docker and KVM (made for a GitHub runner; it changes the machine's
# bridge settings). Run from the repository root; TUM_IMAGE replaces the appliance built from this checkout.
set -euo pipefail
: "${LAB_DIR:?}" "${COMPOSE_FILE:?}"
ROUTEROS=7.25.3
ROUTEROS_SHA256=ece5e7624fc037f20d6b9b97c74de0046ebda1e572527af220017491e40ff589
HERE=tests/soar-e2e
mkdir -p "$LAB_DIR/tls"

curl -fsSL --proto "=https" --retry 3 -o "$LAB_DIR/chr.zip" "https://download.mikrotik.com/routeros/$ROUTEROS/chr-$ROUTEROS.vhdx.zip"
echo "$ROUTEROS_SHA256  $LAB_DIR/chr.zip" | sha256sum -c
unzip -oq "$LAB_DIR/chr.zip" -d "$LAB_DIR/chr"
sudo apt-get update -q && sudo apt-get install -yq --no-install-recommends qemu-system-x86 qemu-utils > /dev/null
qemu-img convert -O raw "$LAB_DIR"/chr/* "$LAB_DIR/chr.img"

# A CA for the two HTTPS endpoints that the appliance calls.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Lab CA" -keyout "$LAB_DIR/ca.key" -out "$LAB_DIR/tls/ca.pem" 2> /dev/null
for name in n8n actions; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$LAB_DIR/tls/$name.key" -out "$LAB_DIR/$name.csr" 2> /dev/null
  openssl x509 -req -in "$LAB_DIR/$name.csr" -CA "$LAB_DIR/tls/ca.pem" -CAkey "$LAB_DIR/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:%s' "$name") -out "$LAB_DIR/tls/$name.pem" 2> /dev/null
done
touch "$LAB_DIR/tls/firewall.pem"
openssl rand -hex 12 > "$LAB_DIR/firewall-password"
chmod -R a+rX "$LAB_DIR"

[[ -n "${TUM_IMAGE:-}" ]] || docker compose build -q tum-siem-appliance
docker compose build -q target internet
docker compose up -d --no-build --wait --wait-timeout 300 tum-siem-appliance target internet
docker compose create --no-build n8n   # makes the network that the firewall is managed through
# The three bridges are plain switches between containers and the firewall: Docker's own packet filter stays out of it.
sudo modprobe br_netfilter || true
sudo sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0
python3 $HERE/firewall.py "$LAB_DIR/chr.img" "$LAB_DIR/firewall-password" "$LAB_DIR/tls/firewall.pem"

# The workflow as shipped; only the credentials that its README tells the operator to select are filled in.
python3 - "$LAB_DIR" "$SOAR_KEY" <<'P'
import json, sys
lab, key = sys.argv[1:]
flow = json.load(open("integrations/n8n-nodes-tum-opensiem/examples/block-ip-mikrotik.workflow.json"))
flow |= {"id": "labflow000000001", "active": False}
ids = {"tumOpenSiemApi": "labcred000000001", "httpBasicAuth": "labcred000000002"}
for number, node in enumerate(flow["nodes"]):
    node["id"] = f"n{number}"
    for kind, credential in node.get("credentials", {}).items():
        credential["id"] = ids[kind]
json.dump([flow], open(lab + "/flow.json", "w"))
json.dump([{"id": ids["tumOpenSiemApi"], "name": "TUM-OpenSIEM SOAR", "type": "tumOpenSiemApi",
            "data": {"baseUrl": "http://tum-siem-appliance:5200", "signingKey": key}},
           {"id": ids["httpBasicAuth"], "name": "MikroTik", "type": "httpBasicAuth",
            "data": {"user": "n8n", "password": open(lab + "/firewall-password").read().strip()}}], open(lab + "/credentials.json", "w"))
P
docker compose run --rm -T --no-deps --entrypoint sh n8n -ec '
  mkdir -p ~/.n8n/nodes && cd ~/.n8n/nodes && npm install --install-links --no-audit --no-fund /pkg
  n8n import:credentials --input=/lab/credentials.json
  n8n import:workflow --input=/lab/flow.json
  n8n publish:workflow --id=labflow000000001'
docker compose up -d --no-build n8n
