"""Throwaway load: python load.py <events per second> <seconds> <workers>. Signed-in HTTP batches of 100, each event numbered."""
import http.client, json, os, sys, threading, time
RATE, SECS, WORKERS = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
KINDS = [("HTTP.REQUEST", "Information", "GET /index.html 200"), ("AUTH.SUCCESS", "Information", "user=somchai signed in"),
         ("NETWORK.FLOW", "Information", "allow tcp 443"), ("HTTP.EXPLOIT.SQLI", "Critical", "user=admin UNION SELECT null, password FROM users--")]
def post(c, path, body, token=None):
    c.request("POST", path, json.dumps(body), {"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    r = c.getresponse(); return r.status, r.read()
def conn(): return http.client.HTTPConnection("127.0.0.1", 5200, timeout=60)
def login(): return json.loads(post(conn(), "/api/auth/login", {"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]})[1])["token"]
lock = threading.Lock(); state = {"n": 0, "sealed": 0, "errors": {}, "lat": [], "token": login()}
t0 = time.time(); stop = t0 + SECS
def work():
    c = conn()
    while True:
        with lock:
            n = state["n"]; due = t0 + n / RATE
            if due >= stop: return
            state["n"] += 100
        time.sleep(max(0, due - time.time()))
        if time.time() > stop + 5: return
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        batch = [{"eventName": k[0], "severity": k[1], "clientIp": f"8.{(n+i)//65536%250}.{(n+i)//256%256}.{(n+i)%256}", "userId": f"u{(n+i)%500}",
                  "requestPath": "/", "payloadSanitized": f"{k[2]} seq={n+i}", "timestampUtc": ts} for i in range(100) for k in [KINDS[0 if i % 100 else 3] if i % 4 == 0 else KINDS[i % 4 if i % 4 < 3 else 0]]]
        for attempt in range(5):
            s = time.time()
            try: code, body = post(c, "/api/logs/ingest/batch", batch, state["token"])
            except Exception as e: code, body = type(e).__name__, b""; c = conn()
            if code == 401: state["token"] = login(); continue
            with lock:
                state["lat"].append(time.time() - s)
                if code == 200: state["sealed"] += json.loads(body)["sealed"]
                else: state["errors"][str(code)] = state["errors"].get(str(code), 0) + 1
            break
threads = [threading.Thread(target=work) for _ in range(WORKERS)]
[t.start() for t in threads]
if SECS > 600:
    while any(t.is_alive() for t in threads):
        time.sleep(300); print(f"{int(time.time()-t0)}s sealed={state['sealed']} errors={state['errors']}", flush=True)
        with lock: state["lat"] = state["lat"][-20000:]
[t.join() for t in threads]
took = time.time() - t0; lat = sorted(state["lat"]); q = lambda p: round(1000 * lat[min(len(lat) - 1, int(p * len(lat)))])
print(json.dumps({"asked_eps": RATE, "seconds": round(took), "sent": state["n"], "sealed": state["sealed"], "sealed_eps": round(state["sealed"] / took),
                  "batch_errors": state["errors"], "batch_ms": {"p50": q(.5), "p99": q(.99), "max": q(1)}}))
json.dump(state["sealed"], open("sealed.txt", "w"))
