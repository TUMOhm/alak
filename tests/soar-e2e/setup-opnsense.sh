#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
# The lab of setup.sh with OPNsense as the firewall. Same rules: a throwaway Linux machine with Docker and KVM, run from
# the repository root, TUM_IMAGE replaces the appliance built from this checkout.
# ponytail: repeats setup.sh's certificates and start; one script with a firewall parameter when both have settled.
set -euo pipefail
: "${LAB_DIR:?}" "${COMPOSE_FILE:?}" "${SOAR_KEY:?}"
OPNSENSE=26.7
OPNSENSE_SHA256=28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d
HERE=tests/soar-e2e
mkdir -p "$LAB_DIR/tls"

curl -fsSL --proto "=https" --retry 3 -o "$LAB_DIR/opnsense.img.bz2" "https://pkg.opnsense.org/releases/$OPNSENSE/OPNsense-$OPNSENSE-nano-amd64.img.bz2"
echo "$OPNSENSE_SHA256  $LAB_DIR/opnsense.img.bz2" | sha256sum -c
bunzip2 -f "$LAB_DIR/opnsense.img.bz2"   # 3 GB; the packed file goes away
sudo apt-get update -q && sudo apt-get install -yq --no-install-recommends qemu-system-x86 > /dev/null

# A CA for the HTTPS endpoint that the appliance calls. The firewall makes its own certificate.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Lab CA" -keyout "$LAB_DIR/ca.key" -out "$LAB_DIR/tls/ca.pem" 2> /dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=n8n" -keyout "$LAB_DIR/tls/n8n.key" -out "$LAB_DIR/n8n.csr" 2> /dev/null
openssl x509 -req -in "$LAB_DIR/n8n.csr" -CA "$LAB_DIR/tls/ca.pem" -CAkey "$LAB_DIR/ca.key" -CAcreateserial -days 2 \
  -extfile <(printf 'subjectAltName=DNS:n8n') -out "$LAB_DIR/tls/n8n.pem" 2> /dev/null
cp "$LAB_DIR/tls/n8n.key" "$LAB_DIR/tls/actions.key"   # the target machine wants a pair of its own; this test never calls it
cp "$LAB_DIR/tls/n8n.pem" "$LAB_DIR/tls/actions.pem"
touch "$LAB_DIR/tls/firewall.pem"
chmod -R a+rX "$LAB_DIR"

[[ -n "${TUM_IMAGE:-}" ]] || docker compose build -q tum-siem-appliance
docker compose build -q target internet
docker compose up -d --no-build --wait --wait-timeout 300 tum-siem-appliance target internet
docker compose create --no-build n8n   # makes the network that the firewall is managed through
# The three bridges are plain switches between containers and the firewall: Docker's own packet filter stays out of it.
sudo modprobe br_netfilter || true
sudo sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0
python3 $HERE/opnsense.py "$LAB_DIR/opnsense.img"

# The workflow as shipped; only the credentials that its README tells the operator to select are filled in.
python3 - "$LAB_DIR" <<'P'
import json, os, sys
lab = sys.argv[1]
flow = json.load(open("integrations/n8n-nodes-tum-opensiem/examples/block-ip-opnsense.workflow.json"))
flow |= {"id": "labflow000000001", "active": False}
ids = {"tumOpenSiemApi": "labcred000000001", "httpBasicAuth": "labcred000000002"}
for number, node in enumerate(flow["nodes"]):
    node["id"] = f"n{number}"
    for kind, credential in node.get("credentials", {}).items():
        credential["id"] = ids[kind]
account = json.load(open(lab + "/firewall-account.json"))
json.dump([flow], open(lab + "/flow.json", "w"))
json.dump([{"id": ids["tumOpenSiemApi"], "name": "TUM-OpenSIEM SOAR", "type": "tumOpenSiemApi",
            "data": {"baseUrl": "http://tum-siem-appliance:5200", "signingKey": os.environ["SOAR_KEY"]}},
           {"id": ids["httpBasicAuth"], "name": "OPNsense", "type": "httpBasicAuth",
            "data": {"user": account["key"], "password": account["secret"]}}], open(lab + "/credentials.json", "w"))
P
docker compose run --rm -T --no-deps --entrypoint sh n8n -ec '
  mkdir -p ~/.n8n/nodes && cd ~/.n8n/nodes && npm install --install-links --no-audit --no-fund /pkg
  n8n import:credentials --input=/lab/credentials.json
  n8n import:workflow --input=/lab/flow.json
  n8n publish:workflow --id=labflow000000001'
docker compose up -d --no-build n8n
