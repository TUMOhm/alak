"""Throwaway: python mix.py <seconds> <out.json>. 275 events/s: UDP 192.5, TCP 41.25, REST 27.5, OTLP 13.75; one in a hundred is an attack. Nothing is sent twice."""
import http.client, json, os, socket, sys, threading, time
SECS, OUT = int(sys.argv[1]), sys.argv[2]; MARK = "user=admin UNION SELECT null, password FROM users--"; lock = threading.Lock()
st = {k: {"sent": 0, "ok": 0, "err": 0, "attacks": 0} for k in ("udp", "tcp", "rest", "otlp")}; why = {}
def conn(): return http.client.HTTPConnection("127.0.0.1", 5200, timeout=60)
def post(c, path, body, tok=None):
    c.request("POST", path, json.dumps(body), {"Content-Type": "application/json", **({"Authorization": "Bearer " + tok} if tok else {})}); r = c.getresponse(); return r.status, r.read()
def login(): return json.loads(post(conn(), "/api/auth/login", {"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]})[1])["token"]
def text(kind, n): return MARK + f" {kind} seq={n}" if n % 100 == 0 else f"user=u{n % 500} signed in {kind} seq={n}"
def line(kind, n): return f"<14>1 {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} 8.{n >> 16 & 127}.{n >> 8 & 255}.{n & 255} app 1234 - - {text(kind, n)}"
t0 = time.time(); stop = t0 + SECS
def run(kind, per_tick, tick, send):
    n = 0; k = 0
    while (due := t0 + k * tick) < stop:
        time.sleep(max(0, due - time.time())); ids = range(n, n + per_tick); n += per_tick; k += 1; s = st[kind]; s["sent"] += per_tick; a = sum(i % 100 == 0 for i in ids)
        try: send(ids); s["ok"] += per_tick; s["attacks"] += a
        except Exception as e:
            s["err"] += per_tick
            with lock: key = f"{kind} {type(e).__name__} {str(e)[:60]}"; why[key] = why.get(key, 0) + 1
def udp():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); run("udp", 77, .4, lambda ids: [u.sendto(line("udp", i).encode(), ("127.0.0.1", 514)) for i in ids])
def tcp():
    box = [None]
    def send(ids):
        if box[0] is None: box[0] = socket.create_connection(("127.0.0.1", 514), 30)
        try: box[0].sendall("".join(line("tcp", i) + "\n" for i in ids).encode())
        except Exception: box[0] = None; raise
    run("tcp", 165, 4, send)
def web(kind, per, tick, path, body):
    box = [conn(), login()]
    def send(ids):
        for again in (0, 1):
            try: code, r = post(box[0], path, body(ids), box[1])
            except Exception: box[0] = conn(); raise
            if code == 401 and not again: box[1] = login(); continue
            if code != 200: raise RuntimeError(f"HTTP {code} {r[:40]!r}")
            return
    run(kind, per, tick, send)
rest = lambda ids: [{"eventName": "HTTP.REQUEST", "severity": "Information", "clientIp": f"8.{i >> 16 & 127}.{i >> 8 & 255}.{i & 255}", "requestPath": "/", "payloadSanitized": text("rest", i)} for i in ids]
otlp = lambda ids: {"resourceLogs": [{"scopeLogs": [{"logRecords": [{"timeUnixNano": str(time.time_ns()), "severityText": "INFO", "body": {"stringValue": text("otlp", i)}} for i in ids]}]}]}
T = [threading.Thread(target=f, args=a) for f, a in ((udp, ()), (tcp, ()), (web, ("rest", 110, 4, "/api/logs/ingest/batch", rest)), (web, ("otlp", 55, 4, "/v1/logs", otlp)))]
[t.start() for t in T]
while any(t.is_alive() for t in T):
    time.sleep(min(600, max(1, SECS / 6))); print(int(time.time() - t0), "s", {k: v["ok"] for k, v in st.items()}, why, flush=True)
json.dump({"seconds": round(time.time() - t0, 1), "by": st, "errors": why, "totalEventsSent": sum(s["ok"] for s in st.values())}, open(OUT, "w"))
