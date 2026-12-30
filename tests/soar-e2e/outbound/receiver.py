# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Receivers of the outbound test. Everything they get is kept for the test at GET /seen.

cloud  Discord and Teams exist only as cloud services. Their stand-ins accept a message only if it follows the vendor's
       documentation (read on 30 December 2026). The other paths misbehave on purpose.
edr    Runs on the workstation, as endpoint protection does: a signed isolate-host cuts this machine off from everything
       except the appliance, and is reported back."""
import collections
import hashlib
import hmac
import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request

KEY = os.environ["SOAR_KEY"].encode()
SIEM = "tum-siem-appliance"
SEEN = []
TRIES = collections.Counter()


def discord(message):
    # docs.discord.com/developers/resources/webhook: "content" has at most 2000 characters; 204 without ?wait=true.
    content = message.get("content")
    return 204 if isinstance(content, str) and 0 < len(content) <= 2000 else 400


def teams(message):
    # learn.microsoft.com, "Create an Incoming Webhook": Workflows webhooks take Adaptive Cards and MessageCards.
    card = message.get("@type") == "MessageCard" and str(message.get("@context", "")).endswith("schema.org/extensions")
    return 202 if card and message.get("summary") and message.get("text") and len(json.dumps(message).encode()) <= 28 * 1024 else 400


def sign(stamp, body):
    return "sha256=" + hmac.new(KEY, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def isolate(order):
    time.sleep(1)   # the appliance first has to store its own result
    done = False
    if order["action"] == "isolate-host" and order["target"] == socket.gethostname():
        siem = socket.gethostbyname(SIEM)
        rules = f"""table inet edr {{
          chain input {{ type filter hook input priority 0; policy drop; iif lo accept; ip saddr {siem} accept; }}
          chain output {{ type filter hook output priority 0; policy drop; oif lo accept; ip daddr {siem} accept; }}
        }}"""
        done = subprocess.run(["nft", "-f", "-"], input=rules, text=True).returncode == 0
    report = json.dumps({"deliveryId": order["deliveryId"], "status": "succeeded" if done else "failed", "detail": "lab EDR"}).encode()
    stamp = str(int(time.time()))
    urllib.request.urlopen(urllib.request.Request(f"http://{SIEM}:5200" + order["callbackPath"], report,
                           {"Content-Type": "application/json", "X-Tum-Timestamp": stamp, "X-Tum-Signature": sign(stamp, report)}))


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self, code, value=None):
        self.send_response(code)
        body = b"" if value is None else json.dumps(value).encode()
        if code != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer(200, SEEN)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            message = json.loads(body)
        except ValueError:
            message = None
        signed = hmac.compare_digest(sign(self.headers.get("X-Tum-Timestamp", ""), body), self.headers.get("X-Tum-Signature", ""))
        code = 200
        if not isinstance(message, dict) or not self.headers.get("Content-Type", "").startswith("application/json"):
            code = 400
        elif self.path == "/discord":
            code = discord(message)
        elif self.path == "/teams":
            code = teams(message)
        elif self.path == "/flaky":   # fails once for each alert; one of the three tries may be lost on the way
            key = self.headers.get("Idempotency-Key")
            TRIES[key] += 1
            code = 500 if TRIES[key] <= 1 else 200
        elif self.path == "/edr":
            code = 200 if signed else 401
        SEEN.append({"path": self.path, "code": code, "signed": signed, "at": time.time(), "body": message, "headers": {k.lower(): v for k, v in self.headers.items()}})
        if self.path == "/hang":
            time.sleep(120)
        self.answer(code)
        if self.path == "/edr" and code == 200:
            threading.Thread(target=isolate, args=(message,)).start()


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128   # one alert goes to every channel at the same time


def serve(port, certificate):
    server = Server(("", port), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(f"/lab/tls/{certificate}.pem", f"/lab/tls/{certificate}.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()


if sys.argv[1] == "cloud":
    threading.Thread(target=serve, args=(8444, "selfsigned")).start()
serve(8443, sys.argv[1])
