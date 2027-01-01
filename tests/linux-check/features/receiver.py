# Throwaway: takes webhooks, and serves an indicator feed and a cloud connector's answer.
import json, ssl, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
GOT = []
class H(BaseHTTPRequestHandler):
    def _send(self, o): b = json.dumps(o).encode(); self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        if self.path.startswith("/misp"): self.rfile.read(int(self.headers.get("Content-Length") or 0)); return self.do_GET()
        GOT.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()}); self._send({"ok": True})
    def do_GET(self):
        if self.path == "/got": return self._send(GOT)
        if self.path.startswith("/misp"): return self._send({"response": {"Attribute": [{"type": "ip-dst", "value": "185.199.77.66", "to_ids": True, "category": "Network activity", "uuid": "5f1", "timestamp": "1767000000"}, {"type": "ip-src", "value": "185.199.77.66", "to_ids": True, "uuid": "5f2"}]}})
        self._send({"value": [], "items": [], "records": [], "events": [{"id": "c1", "message": "connector-event-1", "timestamp": "2026-12-31T00:00:00Z"}]})
    def log_message(self, *a): pass
T = ThreadingHTTPServer(("127.0.0.1", 9443), H); X = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); X.load_cert_chain("mail.crt", "mail.key"); T.socket = X.wrap_socket(T.socket, server_side=True)   # alerts only go over HTTPS
threading.Thread(target=T.serve_forever, daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", 9099), H).serve_forever()
