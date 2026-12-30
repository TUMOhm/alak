# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""The "identity system" of the lab: an HTTPS endpoint that does what a signed revoke-sessions asks, and reports back.
Everything it receives is kept for the test at GET /seen."""
import hashlib
import hmac
import http.server
import json
import os
import re
import ssl
import subprocess
import time
import urllib.request

KEY = os.environ["SOAR_KEY"].encode()
SEEN = []


def sign(stamp, body):
    return "sha256=" + hmac.new(KEY, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self, code, value):
        body = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))   # the appliance knows at once that the answer is complete
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer(200, SEEN)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        stamp = self.headers.get("X-Tum-Timestamp", "")
        if not hmac.compare_digest(sign(stamp, body), self.headers.get("X-Tum-Signature", "")) or abs(time.time() - int(stamp)) > 300:
            return self.answer(401, {})
        order = json.loads(body)
        SEEN.append(order)
        self.answer(200, {})
        done = False
        if order["action"] == "revoke-sessions" and re.fullmatch("[a-z]+", order["target"]):
            done = subprocess.run(["pkill", "-KILL", "-u", order["target"]]).returncode == 0
        report = json.dumps({"deliveryId": order["deliveryId"], "status": "succeeded" if done else "failed", "detail": order["action"]}).encode()
        stamp = str(int(time.time()))
        time.sleep(1)   # the appliance first has to store its own result
        urllib.request.urlopen(urllib.request.Request("http://tum-siem-appliance:5200" + order["callbackPath"], report,
                               {"Content-Type": "application/json", "X-Tum-Timestamp": stamp, "X-Tum-Signature": sign(stamp, report)}))


server = http.server.ThreadingHTTPServer(("", 8443), Handler)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/lab/tls/actions.pem", "/lab/tls/actions.key")
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
