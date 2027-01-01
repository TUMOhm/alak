"""A person approves a block in ALAK. Does the traffic really stop, and come back after the release?"""
import datetime as dt, hashlib, hmac, json, os, subprocess, sys, threading, time, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import requests
B = "http://127.0.0.1:5200"; E = os.environ; KEY = E["KEY"]; N8N = E["WEBHOOK"]; WHY = "a long enough reason for it"; FAILED = []
BAD, GOOD, BAD6 = "8.8.45.11", "8.8.45.12", "2001:db8:45::11"
def ok(what, cond, info=""):
    print(("ok   " if cond else "FAIL ") + what + ("" if cond else f"   [{str(info)[:900]}]"), flush=True)
    if not cond: FAILED.append(what)
    return cond
def until(fn, seconds=40):
    end = time.time() + seconds
    while True:
        v = fn()
        if v or time.time() > end: return v
        time.sleep(1)
T = requests.post(B + "/api/auth/login", json={"username": "admin", "password": E["TUM_ADMIN_PASSWORD"]}).json()["token"]
def call(m, p, body=None): return requests.request(m, B + p, json=body, headers={"Authorization": "Bearer " + T}, timeout=90)
def web(client, url=None):
    r = subprocess.run(["sudo", "ip", "netns", "exec", client, "curl", "-gs", "-m", "4", "-w", "|%{http_code}", url or E["URL"]], capture_output=True, text=True).stdout
    return "open" if r.startswith("the shop is open") and r.endswith("|200") else r[-60:] or "?"
def flows(client, what, url=None): r = until(lambda: web(client, url) == "open", 25); return ok(what, r, web(client, url))
def stopped(client, what, url=None):
    s = until(lambda: web(client, url) != "open", 25); a = [web(client, url) for _ in range(3)]; print("      the client sees:", a[-1].replace("\n", " "))
    return ok(what, s and "open" not in a, a)
class Open:   # a connection that was open before the block
    def __init__(s): s.p = subprocess.Popen(["sudo", "ip", "netns", "exec", "c1", "socat", "-", "TCP:192.168.1.10:7777"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True); s.got = []; threading.Thread(target=lambda: [s.got.append(l.strip()) for l in s.p.stdout], daemon=True).start()
    def alive(s, word):
        try: s.p.stdin.write(word + "\n"); s.p.stdin.flush()
        except OSError: return False
        return bool(until(lambda: word in s.got, 5))
    def close(s): s.p.kill()
def sqli(ip, mark): return {"eventName": "HTTP.REQUEST", "severity": "Information", "applicationName": "shop", "clientIp": ip, "httpMethod": "GET", "requestPath": "/item?id=1' UNION SELECT username,password FROM users--", "payloadSanitized": f"GET /item?id=1' UNION SELECT username,password FROM users-- {mark}"}
def log(**k): r = call("POST", "/api/logs/ingest", k); assert r.ok, r.text
def runs(): return call("GET", "/api/soar/runs").json()
def run(i): return next(r for r in runs() if r["id"] == i)
def attack(ip, mark): time.sleep(12); call("POST", "/api/logs/ingest", {**sqli(ip, mark), "timestampUtc": dt.datetime.now(dt.timezone.utc).isoformat()}); return waiting(ip)
def waiting(ip): return until(lambda: next((r for r in runs() if r["status"] == "awaiting-approval" and r.get("clientIp") == ip), None))
def report(i, action, seconds=120):   # what the automation reported for a step
    r = until(lambda: next((x for x in reversed(run(i)["results"]) if x["action"] == action and x.get("callbackStatus")), None), seconds)
    return r["callbackStatus"] if r else ("no report", run(i)["results"])
def blocks(ip): return [b for b in call("GET", "/api/soar/blocks").json() if b["ip"] == ip and not b.get("releasedAtUtc")]
def release(i, what): r = call("POST", f"/api/soar/blocks/{i}/release"); ok(what, r.status_code == 200, f"{r.status_code} {r.text}")
def playbook(hook=N8N, **k): r = call("PUT", "/api/soar/playbooks/edge", {"id": "edge", "name": "Edge firewall", "enabled": True, "trigger": {"ruleIds": [], "standardActions": [], "minSeverity": "Medium"}, "steps": [{"action": "block-ip", "target": "client-ip"}], "requiresApproval": True, "slaMinutes": 60, "webhookUrl": hook, **k}); ok("the playbook is saved", r.ok, r.text)
def approve(r, what): x = call("POST", f"/api/soar/runs/{r['id']}/approve", {"justification": WHY}); ok(what, x.ok, x.text); return r["id"]
def sign(body, ts): return {"Content-Type": "application/json", "X-Tum-Timestamp": str(ts), "X-Tum-Signature": "sha256=" + hmac.new(KEY.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()}
def section(name):
    def deco(fn):
        print(f"\n== {name}", flush=True)
        try: fn()
        except Exception: ok(f"{name}: ran to the end", False, traceback.format_exc()[-900:])
    return deco
SENT = []
class Recorder(BaseHTTPRequestHandler):   # passes ALAK's order on to n8n byte by byte and keeps it, to deliver it again later
    def do_POST(s):
        b = s.rfile.read(int(s.headers.get("Content-Length") or 0)); h = {k: v for k, v in s.headers.items() if k.lower() not in ("host", "content-length", "connection", "transfer-encoding")}
        r = requests.post(N8N, data=b, headers=h, timeout=30); SENT.append((b, h)); s.send_response(r.status_code); s.send_header("Content-Length", str(len(r.content))); s.end_headers(); s.wfile.write(r.content)
    def log_message(s, *a): pass
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9099), Recorder).serve_forever, daemon=True).start()

@section("before anything")
def _():
    flows("c1", "the attacker reaches the web server"); flows("c2", "another client reaches it")
    if E["ROUTER"] == "1": flows("c1", "the attacker reaches it over IPv6", E["URL6"])

@section("a card of the hunt, approved by a person")
def _():
    at = lambda m: (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=m)).isoformat()
    log(eventName="HTTP.REQUEST", severity="Information", applicationName="shop", clientIp="8.8.45.10", httpMethod="POST", requestPath="/upload.php", timestampUtc=at(-3), payloadSanitized="upload", attributes={"Hostname": "web-1", "BytesReceived": "2000000"})
    for ip in (BAD, GOOD): log(eventName="FIREWALL.ALLOW", severity="Information", applicationName="fw", clientIp="10.9.9.9", timestampUtc=at(-2), payloadSanitized="egress", attributes={"Hostname": "web-1", "DestinationIp": ip})
    until(lambda: {f["entity"] for f in call("POST", "/api/hunting/autonomous/h1-web-upload-rare-egress/run").json().get("findings", [])} >= {BAD, GOOD}, 20)
    P = {p["target"]: p for p in call("GET", "/api/containment/proposals").json()}; ok("the hunt proposes both addresses", {BAD, GOOD} <= set(P), P)
    playbook(autoBlock={"mode": "trial", "minutes": 5, "minDetections": 3, "windowMinutes": 10, "maxPerHour": 5, "neverBlock": [GOOD]}, trigger={"ruleIds": ["a1b2c3d4-e5f6-7890-abcd-ef1234567890"], "standardActions": [], "minSeverity": "Medium"})
    ok("before the approval traffic flows", web("c1") == "open")
    r = call("POST", f"/api/containment/proposals/{P[GOOD]['id']}/approve", {"justification": WHY}); ok("a card for an address on the never-block list is not carried out", "never-block" in r.text and r.json().get("status") == "execution-failed", r.text); ok("and its traffic flows", web("c2") == "open")
    r = call("POST", f"/api/containment/proposals/{P[BAD]['id']}/approve", {"justification": WHY}); ok("the card is carried out", r.ok and r.json()["status"] == "executed", r.text)
    b = until(lambda: blocks(BAD)); ok("the block is listed", b); i = b[0]["runId"]; ok("the workflow reports succeeded", report(i, "block-ip") == "succeeded", report(i, "block-ip", 1))
    stopped("c1", "the attacker cannot connect"); flows("c2", "the other client still can")
    release(i, "release"); ok("the workflow reports the release", report(i, "unblock-ip") == "succeeded", report(i, "unblock-ip", 1)); flows("c1", "the attacker can connect again"); ok("nothing is listed any more", not blocks(BAD), blocks(BAD))

# ALAK folds repeats of an alert (five minutes by default). The same attacker comes back many times here, so the window is the shortest one.
D = call("GET", "/api/alerts/deduplication/policy").json(); r = call("PUT", "/api/alerts/deduplication/policy", {**D, "windowSeconds": 10}); print("alert window:", r.status_code, r.text[:200])
RUN = {}
@section("a playbook run, approved by a person")
def _():
    playbook(); call("POST", "/api/logs/ingest", sqli(BAD, "one")); r = waiting(BAD); ok("the run waits for a person", r); o = Open() if E["ROUTER"] == "1" else None
    if o: ok("a connection is open", o.alive("one"))
    ok("before the approval traffic flows", web("c1") == "open"); i = RUN["i"] = approve(r, "approve"); ok("the workflow reports succeeded", report(i, "block-ip") == "succeeded", report(i, "block-ip", 1)); ok("the run is completed", run(i)["status"] == "completed", run(i))
    stopped("c1", "the attacker cannot connect"); flows("c2", "the other client still can")
    if o: ok("the connection that was open is dead too", not o.alive("two")); o.close()

@section("a second order for an address that is blocked already")
def _():
    r = attack(BAD, "two")
    if not ok("a second run waits", r, [(x["status"], x.get("clientIp")) for x in runs()]): return
    j = approve(r, "approve it too"); ok("the workflow reports succeeded: the address is blocked", report(j, "block-ip") == "succeeded", report(j, "block-ip", 1)); stopped("c1", "the attacker still cannot connect"); RUN["j"] = j

@section("release")
def _():
    for k in ("j", "i"):
        if k in RUN and any(b["runId"] == RUN[k] for b in blocks(BAD)): release(RUN[k], f"release {k}"); ok("the workflow reports the release", report(RUN[k], "unblock-ip") == "succeeded", report(RUN[k], "unblock-ip", 1))
    flows("c1", "the attacker can connect again"); flows("c2", "the other client too")

@section("orders that are not from ALAK, and orders that come twice")
def _():
    body = json.dumps({"action": "block-ip", "target": GOOD, "runId": "x", "deliveryId": "x.0", "callbackPath": "/api/soar/runs/x/callback"}).encode(); now = int(time.time())
    for what, h in (("without a signature", {"Content-Type": "application/json"}), ("with a wrong signature", {**sign(body, now), "X-Tum-Signature": "sha256=" + "0" * 64}), ("signed ten minutes ago", sign(body, now - 600)), ("signed for another address", sign(body.replace(GOOD.encode(), BAD.encode()), now))):
        r = requests.post(N8N, data=body, headers=h); ok(f"an order {what} gets 401", r.status_code == 401, f"{r.status_code} {r.text}")
    time.sleep(4); ok("and blocks nobody", web("c2") == "open")
    playbook("http://127.0.0.1:9099/"); r = attack(BAD, "four")
    if not ok("a run waits", r): return
    i = approve(r, "approve"); ok("blocked", report(i, "block-ip") == "succeeded", report(i, "block-ip", 1)); stopped("c1", "the attacker cannot connect"); b, h = SENT[0]
    r = requests.post(N8N, data=b, headers=h); ok("the same order again is taken", r.ok, f"{r.status_code} {r.text}")
    r = requests.post(N8N, data=b, headers={**h, **sign(b, int(time.time()) + 1)}); ok("a new attempt of the same delivery is taken", r.ok, f"{r.status_code} {r.text}")
    time.sleep(20); ok("the run is still completed", run(i)["status"] == "completed" and report(i, "block-ip") == "succeeded", run(i)); stopped("c1", "the attacker is still blocked"); flows("c2", "the other client is not"); ok("the block is listed once", len(blocks(BAD)) == 1, blocks(BAD))
    release(i, "release"); ok("the workflow reports the release", report(i, "unblock-ip") == "succeeded", report(i, "unblock-ip", 1)); flows("c1", "the attacker can connect again")
    u, uh = SENT[-1]; r = requests.post(N8N, data=u, headers=uh); time.sleep(12); ok("the same release again changes nothing", r.ok and web("c1") == "open" and not blocks(BAD), (r.status_code, blocks(BAD)))
    requests.post(N8N, data=b, headers=h); time.sleep(20); ok("an old order that somebody recorded and sends again does not block a released address", web("c1") == "open", web("c1"))

@section("an IPv6 address")
def _():
    playbook(); call("POST", "/api/logs/ingest", sqli(BAD6, "six")); r = waiting(BAD6)
    if not ok("the run waits for a person", r): return
    i = approve(r, "approve"); s = report(i, "block-ip")
    if E["IPV6"] == "1":
        ok("the workflow reports succeeded", s == "succeeded", s); stopped("c1", "the attacker cannot connect over IPv6", E["URL6"]); flows("c2", "the other client still can", E["URL6"])
        release(i, "release"); ok("the workflow reports the release", report(i, "unblock-ip") == "succeeded", report(i, "unblock-ip", 1)); flows("c1", "the attacker can connect again", E["URL6"])
    else:
        ok("a workflow without IPv6 reports failed", s == "failed", s); ok("and the run says so", run(i)["status"] == "failed", run(i)); print("      listed:", blocks(BAD6))
        if E["ROUTER"] == "1": ok("the traffic does flow, as reported", web("c1", E["URL6"]) == "open")

@section("the never-block list and automatic blocks")
def _():
    playbook(trigger={"ruleIds": ["a1b2c3d4-e5f6-7890-abcd-ef1234567890"], "standardActions": [], "minSeverity": "Medium"}, autoBlock={"mode": "on", "minutes": 5, "minDetections": 3, "windowMinutes": 10, "maxPerHour": 5, "neverBlock": [GOOD]})
    time.sleep(12)
    for ip in (GOOD, BAD):
        for n in range(5): call("POST", "/api/logs/ingest", sqli(ip, f"auto{n}")); time.sleep(.3)
    b = until(lambda: blocks(BAD)); ok("the attacker is blocked without a person", b, [(x["status"], x.get("clientIp"), x.get("autoReason")) for x in runs()])
    if b: ok("the workflow reports succeeded", report(b[0]["runId"], "block-ip") == "succeeded", report(b[0]["runId"], "block-ip", 1)); stopped("c1", "the attacker cannot connect")
    flows("c2", "the address on the never-block list still can, after the same attack"); ok("and is not listed", not blocks(GOOD))
    if b: release(b[0]["runId"], "release"); ok("the workflow reports the release", report(b[0]["runId"], "unblock-ip") == "succeeded", report(b[0]["runId"], "unblock-ip", 1)); flows("c1", "the attacker can connect again")

print(f"\n{E['FW']} {E['VERSION']}: {len(FAILED)} failed"); [print("  FAIL", f) for f in FAILED]; sys.exit(bool(FAILED))
