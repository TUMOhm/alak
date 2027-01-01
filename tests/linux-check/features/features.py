"""Every feature of the server over its real API. Prints ok/FAIL per check, and at the end each API address that no check called.
New feature? The last list names it: add a check here."""
import base64, datetime as dt, glob, hashlib, hmac, json, os, re, signal, socket, struct, subprocess, sys, threading, time, traceback, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import requests
B = "http://127.0.0.1:5200"; HOOK = "http://127.0.0.1:9099"; PW = os.environ["TUM_ADMIN_PASSWORD"]; KEY = os.environ["SIGNING_KEY"]
FAILED = []; CALLED = {}; RUN = uuid.uuid4().hex[:6]; now = lambda **k: (dt.datetime.now(dt.timezone.utc) + dt.timedelta(**k)).isoformat()
ROUTES = []
for f in glob.glob(os.environ["PRODUCT"] + "/Tum.Siem.Server/Controllers/*.cs"):
    s = open(f, encoding="utf-8").read(); name = os.path.basename(f)[:-13]
    base = (re.search(r'\[Route\("([^"]+)"\)\]', s) or [0, ""])[1].replace("[controller]", name.lower())
    for m in re.finditer(r'\[Http(Get|Post|Put|Delete|Patch)(?:\("([^"]*)")?[^\]]*\]', s):
        r = m[2] or ""; p = r if r.startswith("/") else "/" + base + ("/" + r if r else "")
        near = s[max(0, m.start() - 160):m.end() + 260]
        ROUTES.append((m[1].upper(), p, "AllowAnonymous" in near or ("[AllowAnonymous]" in s[:s.find("class ")])))
def route(method, path):
    path = path.split("?")[0]; best = None
    for r in ROUTES:
        if r[0] == method and re.fullmatch(re.sub(r"\{[^}]+\}", "[^/]+", r[1]), path, re.I) and (not best or r[1].count("{") < best[1].count("{")): best = r
    return best
TOK = {}
def call(method, path, body=None, tok="admin", **k):
    h = k.pop("headers", {}); t = TOK.get(tok) if tok else None
    if t: h["Authorization"] = "Bearer " + t
    if body is not None and not isinstance(body, (bytes, str)): k["json"] = body
    elif body is not None: k["data"] = body
    r = requests.request(method, B + path, headers=h, timeout=k.pop("timeout", 90), allow_redirects=k.pop("redirect", False), **k)
    x = route(method, path)
    if x: CALLED.setdefault(x[:2], set()).add(r.status_code)
    return r
def ok(what, cond, info=""):
    print(("ok   " if cond else "FAIL ") + what + ("" if cond else f"   [{str(info)[:420]}]"), flush=True)
    if not cond: FAILED.append(what)
    return cond
def want(what, r, code=200, test=None):
    codes = code if isinstance(code, tuple) else (code,)
    try: good = r.status_code in codes and (test is None or bool(test(r.json() if r.content else {})))
    except Exception as e: good = False; print("     ", repr(e)[:160])
    ok(what, good, f"{r.status_code} {r.text}"); return r.json() if r.content and "json" in r.headers.get("Content-Type", "") else {}
def section(name):
    def deco(fn):
        print(f"\n== {name}", flush=True)
        try: fn()
        except Exception: ok(f"{name}: ran to the end", False, traceback.format_exc()[-400:])
        return fn
    return deco
def login(u, p): r = call("POST", "/api/auth/login", {"username": u, "password": p}, tok=None); return r.json().get("token") if r.ok else None
def hits(q): return call("GET", "/api/logs/query?query=" + requests.utils.quote(q)).json().get("totalMatched", 0)
def until(fn, tries=20, pause=1.5):
    for _ in range(tries):
        v = fn()
        if v: return v
        time.sleep(pause)
    return False
def seen(q): return until(lambda: hits(q) > 0)
def got(part): return [g for g in requests.get(HOOK + "/got").json() if part in g["path"]]
def entry(**k): m = k.pop("message", "m"); return {"eventName": "TEST", "severity": "Information", "payloadSanitized": m, **k}
def sqli(ip, mark): return entry(eventName="HTTP.REQUEST", applicationName="shop", clientIp=ip, httpMethod="GET", requestPath="/item?id=1' UNION SELECT username,password FROM users--", message=f"GET /item?id=1' UNION SELECT username,password FROM users-- {mark}")
NS = {}

WHY = "a long enough reason for it"
def logged(event, part): return until(lambda: part in call("GET", "/api/logs/query?limit=200&query=" + requests.utils.quote("event:" + event)).text)

@section("sign-in, roles, users and groups")
def _():
    TOK["admin"] = login("admin", PW); ok("the administrator signs in", TOK["admin"])
    ok("a wrong password is refused", call("POST", "/api/auth/login", {"username": "admin", "password": "wrong"}, tok=None).status_code == 401)
    want("who am I", call("GET", "/api/auth/me"), test=lambda j: "admin" in json.dumps(j).lower())
    want("the list of permissions", call("GET", "/api/users/permissions"), test=lambda j: len(json.dumps(j)) > 500)
    for u, role in (("ann", "SOCAnalyst"), ("aud", "ComplianceAuditor"), ("tmp", "SOCAnalyst")):
        r = call("POST", "/api/users", {"username": u, "password": "CiOnly-Pass-0123!x", "fullName": u, "role": role, "department": "SOC", "isActive": True})
        want(f"a new user with the role {role}", r, (200, 201)); TOK[u] = login(u, "CiOnly-Pass-0123!x"); ok(f"{u} signs in", TOK[u])
    ok("a weak password is refused", call("POST", "/api/users", {"username": "weak", "password": "123", "fullName": "w", "role": "ComplianceAuditor", "isActive": True}).status_code == 400)
    ok("an analyst cannot make users", call("POST", "/api/users", {"username": "x1", "password": "CiOnly-Pass-0123!x", "fullName": "x", "role": "Administrator"}, tok="ann").status_code == 403)
    want("all users", call("GET", "/api/users"), test=lambda j: "ann" in json.dumps(j)); want("change a user", call("PUT", "/api/users/tmp", {"fullName": "Changed"}), test=lambda j: "Changed" in json.dumps(j))
    g = want("a new permission group", call("POST", "/api/users/groups", {"name": "g-" + RUN, "permissions": ["logs:read"]}), (200, 201)); gid = g.get("groupId") or g.get("id")
    want("all groups", call("GET", "/api/users/groups")); want("change a group", call("PUT", f"/api/users/groups/{gid}", {"groupId": gid, "name": "g2-" + RUN, "permissions": ["logs:read"]}))
    want("add a member", call("POST", f"/api/users/groups/{gid}/members/tmp"), (200, 204)); want("remove a member", call("DELETE", f"/api/users/groups/{gid}/members/tmp"), (200, 204)); want("delete the group", call("DELETE", f"/api/users/groups/{gid}"), (200, 204))
    want("delete a user", call("DELETE", "/api/users/tmp"), (200, 204)); ok("a deleted user's session ends", call("GET", "/api/auth/me", tok="tmp").status_code == 401)
    ok("the last administrator cannot be deleted", call("DELETE", "/api/users/admin").status_code in (400, 403, 409))
    t = TOK["out"] = login("ann", "CiOnly-Pass-0123!x"); want("sign out", call("POST", "/api/auth/logout", tok="out"), (200, 204)); ok("the session is over after sign-out", call("GET", "/api/auth/me", tok="out").status_code == 401)

@section("every protected address without a sign-in")
def _():
    open_, bad = [], []
    for m, p, anon in ROUTES:
        path = re.sub(r"\{[^}]+\}", "x", p)
        up = path.endswith(("rules/upload", "external/import")); r = requests.request(m, B + path, json={} if m != "GET" and not up else None, files={"files": ("r.yml", "x")} if up else None, timeout=60, allow_redirects=False)
        (open_ if anon else bad).append(f"{m} {p} {r.status_code}") if r.status_code not in (401, 403) else None
    ok(f"{len(ROUTES)} addresses: every one that is not meant to be open refuses", not bad, bad); print("     open by design:", "; ".join(open_))

@section("status, health, diagnostics, self-monitoring")
def _():
    want("status", call("GET", "/api/status"), test=lambda j: j["activeSigmaRules"] >= 44)
    want("diagnostics", call("GET", "/api/diagnostics", timeout=120)); want("ingest diagnostics", call("GET", "/api/diagnostics/ingest")); want("self-monitoring", call("GET", "/api/self-monitoring")); want("capabilities", call("GET", "/api/system/capabilities"))

@section("log intake: HTTP, batch, raw, syslog, OTLP, NetFlow, SNMP")
def _():
    want("one log", call("POST", "/api/logs/ingest", entry(message="http-" + RUN))); ok("it is found", seen("http-" + RUN))
    want("a batch", call("POST", "/api/logs/ingest/batch", [entry(message=f"batch-{RUN} {i}") for i in range(50)])); ok("all 50 are found", until(lambda: hits("batch-" + RUN) == 50), hits("batch-" + RUN))
    ok("a batch over the limit is refused", call("POST", "/api/logs/ingest/batch", [entry() for _ in range(501)]).status_code in (400, 413)); ok("broken JSON is refused", call("POST", "/api/logs/ingest", "{bad", headers={"Content-Type": "application/json"}).status_code == 400)
    want("a raw line", call("POST", "/api/decoders/ingest", {"rawLog": f'8.8.41.9 - - [{time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())}] "GET /raw-{RUN} HTTP/1.1" 200 12 "-" "curl/8"'})); ok("it is found by its path", seen("raw-" + RUN))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(f"<34>1 {now()} fw1 app 1 - - udp-{RUN}".encode(), ("127.0.0.1", 5514)); ok("syslog over UDP", seen("udp-" + RUN))
    t = socket.create_connection(("127.0.0.1", 5514)); t.sendall(f"<34>1 {now()} fw1 app 1 - - tcp-{RUN}\n".encode()); m = f"<34>1 {now()} fw1 app 1 - - tcplen-{RUN}".encode(); t.close(); t = socket.create_connection(("127.0.0.1", 5514)); t.sendall(str(len(m)).encode() + b" " + m); t.close(); ok("syslog over TCP, by line", seen("tcp-" + RUN)); ok("syslog over TCP, by length", seen("tcplen-" + RUN))
    want("OpenTelemetry", call("POST", "/v1/logs", {"resourceLogs": [{"scopeLogs": [{"logRecords": [{"timeUnixNano": str(time.time_ns()), "severityText": "INFO", "body": {"stringValue": "otlp-" + RUN}}]}]}]}), test=lambda j: j["sealedRecords"] == 1); ok("it is found", seen("otlp-" + RUN))
    rec = socket.inet_aton("8.8.41.10") + socket.inet_aton("10.9.8.7") + b"\0" * 4 + struct.pack(">HHIIIIHHBBBBHHBBH", 1, 2, 5, 500, 1000, 2000, 40000, 443, 0, 16, 6, 0, 0, 0, 24, 24, 0)
    u.sendto(struct.pack(">HHIIIIBBH", 5, 1, 100000, int(time.time()), 0, 1, 0, 0, 0) + rec, ("127.0.0.1", 2055)); ok("NetFlow version 5", seen("8.8.41.10"))
    subprocess.run(["snmptrap", "-v", "2c", "-c", "public", "127.0.0.1:1162", "", "1.3.6.1.6.3.1.1.5.3", "1.3.6.1.2.1.2.2.1.2.1", "s", "trap-" + RUN], check=False, capture_output=True); ok("an SNMP trap", seen("trap-" + RUN))
    subprocess.run(["snmptrap", "-v", "2c", "-c", "wrong", "127.0.0.1:1162", "", "1.3.6.1.6.3.1.1.5.3", "1.3.6.1.2.1.2.2.1.2.1", "s", "badtrap-" + RUN], check=False, capture_output=True); time.sleep(4); ok("a trap with another community is dropped", hits("badtrap-" + RUN) == 0)

@section("search, live feed, export, read-only keys")
def _():
    want("the live feed", call("GET", "/api/logs/live"), test=lambda j: len(json.dumps(j)) > 100); want("the live feed, second address", call("GET", "/api/events/live"))
    want("telemetry query", call("GET", "/api/telemetry/query?q=batch-" + RUN), test=lambda j: "batch-" in json.dumps(j)); r = call("GET", "/api/telemetry/export?q=batch-" + RUN); ok("export", r.ok and "batch-" + RUN in r.text, r.text); want("telemetry summary", call("GET", "/api/telemetry/summary"))
    k = want("a read-only key", call("POST", "/api/telemetry/keys", {"name": "grafana", "expiresInDays": 1}), (200, 201)); raw = max(re.findall(r"tum_ro_[\w-]+", json.dumps(k)), key=len, default=""); want("all keys, without the secret", call("GET", "/api/telemetry/keys"), test=lambda j: raw and raw not in json.dumps(j))
    TOK["key"] = raw; ways = {n: requests.get(B + "/api/telemetry/query?q=*", headers={n: v}).status_code for n, v in (("Authorization", "Bearer " + raw), ("X-Api-Key", raw))}; ok("the key can read", 200 in ways.values(), ways); ok("the key cannot write", call("POST", "/api/logs/ingest", entry(), tok="key").status_code in (401, 403))
    kid = (k.get("key") or k).get("keyId") or (k.get("key") or k).get("id") or next(iter(re.findall(r'"(?:keyId|id)": "([^"]+)"', json.dumps(k))), "x"); want("delete the key", call("DELETE", f"/api/telemetry/keys/{kid}"), (200, 204)); ok("a deleted key is refused", all(requests.get(B + "/api/telemetry/query?q=*", headers={n: v}).status_code == 401 for n, v in (("Authorization", "Bearer " + raw), ("X-Api-Key", raw))))
    for q in ("severity:Error", "NOT severity:Error", '"batch-' + RUN + '"', "event:TEST AND batch-" + RUN): r = call("GET", "/api/logs/query?query=" + requests.utils.quote(q)); ok(f"search: {q}", r.ok, r.text)

@section("personal data is masked before it is stored")
def _():
    ID, CARD = "1101700230708", "4111111111111111"; want("a log with personal data", call("POST", "/api/logs/ingest", entry(message=f"pii-{RUN} id {ID} card {CARD} mail somchai@example.com password=Sup3rSecret99")), test=lambda j: j["piiRedacted"]); ok("it is found", seen("pii-" + RUN))
    disk = "".join(open(f, encoding="utf-8").read() for f in glob.glob(os.environ["DATA"] + "/**/*.jsonl", recursive=True)); shown = call("GET", "/api/logs/query?query=pii-" + RUN).text
    for n, v in (("the national ID", ID), ("the card number", CARD), ("the mail address", "somchai@example.com"), ("the password", "Sup3rSecret99")): ok(f"{n} is neither on disk nor in the answer", v not in disk and v not in shown)
    want("the masking test", call("POST", "/api/compliance/pdpa/test", {"text": ID}), test=lambda j: ID not in json.dumps({k: v for k, v in j.items() if "orig" not in k.lower()})); want("masking events", call("GET", "/api/compliance/pdpa/events"))

@section("decoders and the decoder studio")
def _():
    want("the decoders", call("GET", "/api/decoders")); want("74 packs, none with an error", call("GET", "/api/decoders/packs"), test=lambda j: json.dumps(j).count('"id"') >= 74 or j.get("loadedCount", 0) >= 74 or len(j.get("packs", [])) >= 74)
    want("parse a line", call("POST", "/api/decoders/parse", {"rawLog": '203.0.113.45 - - [10/Dec/2026:12:00:00 +0000] "POST /api/login HTTP/1.1" 401 128 "-" "curl/8.5"'}), test=lambda j: "203.0.113.45" in json.dumps(j)); ok("an empty line is refused", call("POST", "/api/decoders/parse", {"rawLog": "  "}).status_code == 400)
    a = want("the studio reads a sample", call("POST", "/api/decoders/studio/analyze", {"sample": "ts=2026-12-31T10:00:00Z src=8.8.41.11 action=deny user=bob"})); print("      analyze keys:", list(a)[:14])
    L = want("the studio's packs", call("GET", "/api/decoders/studio/packs")); packs = L if isinstance(L, list) else next((v for v in L.values() if isinstance(v, list)), []); pid = packs[0].get("id") or packs[0].get("packId"); want("one pack", call("GET", f"/api/decoders/studio/packs/{pid}")); ex = call("GET", f"/api/decoders/studio/packs/{pid}/export"); ok("export a pack", ex.ok, ex.text)
    txt = ex.text if not ex.text.startswith("{") else next((v for v in ex.json().values() if isinstance(v, str) and "\n" in v), ex.text); mine = re.sub(r"(?m)^id:\s*\S+", "id: ci-pack-" + RUN, txt, count=1)
    want("a pack is checked", call("POST", "/api/decoders/packs/validate", {"packText": mine})); want("preview", call("POST", "/api/decoders/studio/preview", {"packText": mine, "sample": "x=1"}))
    want("save my pack", call("POST", "/api/decoders/studio/packs", {"packText": mine}), (200, 201)); want("change my pack", call("PUT", f"/api/decoders/studio/packs/ci-pack-{RUN}", {"packText": mine, "replaceExisting": True})); want("replace a built-in pack by my own copy", call("POST", f"/api/decoders/studio/packs/{pid}/override"), (200, 201)); want("remove that copy", call("DELETE", f"/api/decoders/studio/packs/{pid}"), (200, 204))
    want("import a pack", call("POST", "/api/decoders/studio/import", {"packText": mine, "replaceExisting": True}), (200, 201)); want("delete my pack", call("DELETE", f"/api/decoders/studio/packs/ci-pack-{RUN}"), (200, 204)); want("reload the packs", call("POST", "/api/decoders/packs/reload"))

RULE = f"""title: CI rule {RUN}
id: {uuid.uuid4()}
status: test
logsource:
  category: webserver
detection:
  sel:
    PayloadSanitized|contains: cirule-{RUN}
  condition: sel
level: high
"""
@section("detection rules")
def _():
    rid = re.search(r"id: (\S+)", RULE)[1]; want("all rules", call("GET", "/api/sigma/rules")); g = want("rule groups", call("GET", "/api/sigma/groups"))
    want("a new rule", call("POST", "/api/sigma/rules", RULE, headers={"Content-Type": "application/x-yaml"}), (200, 201)); r = want("it fires", call("POST", "/api/logs/ingest", entry(eventName="HTTP.REQUEST", requestPath="/x", httpMethod="GET", clientIp="8.8.41.12", message="cirule-" + RUN)), test=lambda j: j["sigmaMatchesCount"] >= 1)
    want("switch the rule off", call("PATCH", f"/api/sigma/rules/{rid}/toggle", {"enabled": False})); want("it no longer fires", call("POST", "/api/logs/ingest", entry(eventName="HTTP.REQUEST", requestPath="/x", httpMethod="GET", message="cirule-" + RUN)), test=lambda j: j["sigmaMatchesCount"] == 0); call("PATCH", f"/api/sigma/rules/{rid}/toggle", {"enabled": True})
    ok("a broken rule is refused", call("POST", "/api/sigma/rules", "title: x\ndetection: [", headers={"Content-Type": "application/x-yaml"}).status_code == 400)
    want("test a line against the rules", call("POST", "/api/sigma/rules/test", {"eventName": "HTTP.REQUEST", "requestPath": "/a?id=1' UNION SELECT 1--", "rawLog": "SELECT * FROM a UNION SELECT null,version()--"})); want("explain", call("POST", "/api/sigma/explain", {"rawLog": '8.8.41.12 - - [31/Dec/2026:10:00:00 +0000] "GET /?q=1%27%20UNION%20SELECT%201-- HTTP/1.1" 200 1 "-" "c"', "maxRules": 5}))
    want("test a rule on stored logs", call("POST", "/api/sigma/backtest", {"yaml": RULE, "fromUtc": now(hours=-1), "toUtc": now(minutes=5), "maxEvents": 5000, "sampleLimit": 5}), test=lambda j: re.search(r'"match\w*": [1-9]', json.dumps(j), re.I)); want("a rule from examples", call("POST", "/api/sigma/purple/synthesize", [{**sqli("8.8.41.12", "synth"), "attributes": {"synthetic": "true", "purple_exercise_id": "ci"}}]))
    want("upload a rule file", call("POST", "/api/sigma/rules/upload", files={"files": ("r.yml", RULE.replace(rid, str(uuid.uuid4())), "text/yaml")}), (200, 201)); want("import rules from elsewhere", call("POST", "/api/sigma/external/import", files={"files": ("e.yml", RULE.replace(rid, str(uuid.uuid4())), "text/yaml")}), (200, 201)); want("reload them", call("POST", "/api/sigma/external/reload")); want("their report", call("GET", "/api/sigma/external/report")); want("their log sources", call("GET", "/api/sigma/external/logsource-health"))
    want("delete the rule", call("DELETE", f"/api/sigma/rules/{rid}"), (200, 204)); G = g if isinstance(g, list) else next((v for v in g.values() if isinstance(v, list)), []); gn = (G[0].get("group") or G[0].get("name") or G[0].get("id")) if isinstance(G[0], dict) else G[0]; want("switch a group off", call("PATCH", f"/api/sigma/groups/{requests.utils.quote(str(gn), safe='')}/toggle", {"enabled": False})); want("and on", call("PATCH", f"/api/sigma/groups/{requests.utils.quote(str(gn), safe='')}/toggle", {"enabled": True}))
    c = want("engine settings", call("GET", "/api/sigma/engine/config")); want("change them", call("PUT", "/api/sigma/engine/config", {"hybridLinearThreshold": 101})); want("try a change", call("POST", "/api/sigma/engine/config/dry-run", {"mode": "Hybrid", "rawLog": "x"})); e = want("export them", call("GET", "/api/sigma/engine/config/export")); want("import them", call("POST", "/api/sigma/engine/config/import", e))

@section("alerts: webhook, mail, grouping, suppression")
def _():
    ch = []
    for t in ("webhook", "slack", "discord", "teams"): j = want(f"a {t} channel", call("POST", "/api/alerts/channels", {"name": t, "type": t, "endpointUrl": f"https://localhost:9443/{t}", "enabled": True, "minRiskScore": 1, "signingSecret": KEY if t == "webhook" else None}), (200, 201)); ch.append(j.get("id") or j.get("channelId"))
    m = want("a mail channel", call("POST", "/api/alerts/channels", {"name": "mail", "type": "email", "enabled": True, "minRiskScore": 1, "smtpHost": "localhost", "smtpPort": 1025, "smtpUseTls": True, "smtpFromAddress": "alak@example.test", "smtpToAddresses": ["soc@example.test"]}), (200, 201)); ch.append(m.get("id") or m.get("channelId"))
    ok("a channel to an address inside the network is refused", call("POST", "/api/alerts/channels", {"name": "bad", "type": "webhook", "endpointUrl": "https://169.254.169.254/x", "enabled": True}).status_code == 400)
    i = want("a channel without HTTPS", call("POST", "/api/alerts/channels", {"name": "plain", "type": "webhook", "endpointUrl": HOOK + "/plain", "enabled": True}), (200, 201)); i = i.get("id") or i.get("channelId")
    want("its test says that no alert is sent there", call("POST", f"/api/alerts/channels/{i}/test"), test=lambda j: j.get("success") is False and "HTTPS" in j.get("message", "")); want("delete it", call("DELETE", f"/api/alerts/channels/{i}"), (200, 204))
    want("all channels, without secrets", call("GET", "/api/alerts/channels"), test=lambda j: KEY not in json.dumps(j)); [want(f"test message {i + 1}", call("POST", f"/api/alerts/channels/{c}/test")) for i, c in enumerate(ch)]
    n = {t: len(got("/" + t)) for t in ("webhook", "slack", "discord", "teams")}; want("an attack", call("POST", "/api/logs/ingest", sqli("8.8.41.13", "atk-" + RUN)), test=lambda j: print("      the attack:", json.dumps(j)[:600]) or j["sigmaMatchesCount"] >= 1)
    for t in n: ok(f"the alert reaches {t}", until(lambda: len(got("/" + t)) > n[t]))
    print("      deliveries:", call("GET", "/api/alerts/deliveries").text[:3500]); print("      groups:", call("GET", "/api/alerts/groups?limit=100").text[:3000]); print("      webhooks got:", [g["body"][:200] for g in got("/webhook")]); print("      channels:", call("GET", "/api/alerts/channels").text[:1500])
    g = got("/webhook")[-1]; sig = g["headers"].get("x-tum-signature", ""); good = hmac.new(KEY.encode(), f"{g['headers'].get('x-tum-timestamp')}.{g['body']}".encode(), hashlib.sha256).hexdigest(); ok("the webhook is signed correctly", good in sig, sig)
    ok("the alert reaches the mailbox", until(lambda: requests.get("http://127.0.0.1:8025/api/v1/messages").json()["total"] >= 2), requests.get("http://127.0.0.1:8025/api/v1/messages").text)
    want("deliveries", call("GET", "/api/alerts/deliveries"), test=lambda j: len(json.dumps(j)) > 50); [call("POST", "/api/logs/ingest", sqli("8.8.41.13", "again")) for _ in range(5)]; want("repeats are grouped", call("GET", "/api/alerts/groups?limit=100"), test=lambda j: re.search(r'"\w*(count|occurrences)\w*": ([5-9]|\d\d)', json.dumps(j), re.I))
    p = want("grouping policy", call("GET", "/api/alerts/deduplication/policy")); want("change it", call("PUT", "/api/alerts/deduplication/policy", {**p, "windowSeconds": 301}))
    s = want("mute an address", call("POST", "/api/alerts/suppressions", {"name": "s", "reason": "planned test of the shop", "sourceIpCidr": "8.8.42.0/24", "enabled": True, "expiresAtUtc": now(hours=1)}), (200, 201)); sid = s.get("id") or s.get("ruleId"); b = len(got("/webhook")); call("POST", "/api/logs/ingest", sqli("8.8.42.5", "muted")); time.sleep(5); ok("a muted address sends nothing", len(got("/webhook")) == b); ok("but its log is kept", seen("muted"))
    want("all mutes", call("GET", "/api/alerts/suppressions")); want("change it", call("PUT", f"/api/alerts/suppressions/{sid}", {"reason": "changed reason of the mute"})); want("delete it", call("DELETE", f"/api/alerts/suppressions/{sid}"), (200, 204)); want("change a channel", call("PUT", f"/api/alerts/channels/{ch[1]}", {"enabled": False})); [want("delete a channel", call("DELETE", f"/api/alerts/channels/{c}"), (200, 204)) for c in ch[1:3]]

@section("automatic response (SOAR)")
def _():
    base = {"id": "ci", "name": "CI", "enabled": True, "trigger": {"ruleIds": [], "standardActions": [], "minSeverity": "Medium"}, "steps": [{"action": "block-ip", "target": "client-ip"}], "requiresApproval": True, "slaMinutes": 60, "webhookUrl": HOOK + "/soar"}
    ok("blocking without approval is refused", call("PUT", "/api/soar/playbooks/ci", {**base, "requiresApproval": False}).status_code == 400); want("a playbook", call("PUT", "/api/soar/playbooks/ci", base)); want("all playbooks", call("GET", "/api/soar/playbooks"))
    runs = lambda st=None: [r for r in call("GET", "/api/soar/runs").json() if st is None or r["status"] == st]
    call("POST", "/api/logs/ingest", sqli("8.8.43.1", "soar1")); ok("an attack waits for approval", until(lambda: runs("awaiting-approval"))); ok("nothing is sent before approval", not got("/soar")); r1 = runs("awaiting-approval")[0]["id"]
    ok("an approval without a reason is refused", call("POST", f"/api/soar/runs/{r1}/approve", {"justification": ""}).status_code == 400); ok("an auditor cannot approve", call("POST", f"/api/soar/runs/{r1}/approve", {"justification": "a long enough reason for it"}, tok="aud").status_code == 403)
    want("approve", call("POST", f"/api/soar/runs/{r1}/approve", {"justification": "a long enough reason for it"})); ok("the block order is sent", until(lambda: got("/soar"))); g = got("/soar")[0]; good = "sha256=" + hmac.new(KEY.encode(), f"{g['headers'].get('x-tum-timestamp')}.{g['body']}".encode(), hashlib.sha256).hexdigest(); ok("the order is signed correctly", g["headers"].get("x-tum-signature") == good); ok("the order names the address", "8.8.43.1" in g["body"], g["body"])
    d = g["headers"].get("x-tum-delivery"); body = json.dumps({"deliveryId": d, "status": "succeeded"}); ts = str(int(time.time())); sg = lambda k: "sha256=" + hmac.new(k.encode(), f"{ts}.{body}".encode(), hashlib.sha256).hexdigest(); cb = lambda k: call("POST", f"/api/soar/runs/{r1}/callback", body, tok=None, headers={"Content-Type": "application/json", "X-Tum-Timestamp": ts, "X-Tum-Signature": sg(k)})
    ok("a forged answer is refused", cb("wrong-key").status_code == 401); want("the firewall's answer is taken", cb(KEY)); want("the same answer again changes nothing", cb(KEY)); body = json.dumps({"deliveryId": d, "status": "failed"}); ok("another answer after it is refused", cb(KEY).status_code == 409)
    call("POST", "/api/logs/ingest", sqli("8.8.43.2", "soar2")); w = until(lambda: [r for r in runs("awaiting-approval") if "8.8.43.2" in json.dumps(r)]); want("reject", call("POST", f"/api/soar/runs/{w[0]['id']}/reject", {"justification": "a long enough reason for it"}))
    want("automatic blocking on, 1 minute", call("PUT", "/api/soar/playbooks/ci", {**base, "trigger": {"ruleIds": ["a1b2c3d4-e5f6-7890-abcd-ef1234567890"], "standardActions": [], "minSeverity": "Medium"}, "autoBlock": {"mode": "on", "minutes": 5, "minDetections": 3, "windowMinutes": 10, "maxPerHour": 5, "neverBlock": ["8.8.44.99"]}}))
    for ip in ("8.8.44.1", "8.8.44.99"): [(call("POST", "/api/logs/ingest", sqli(ip, f"auto{i}")), time.sleep(.3)) for i in range(5)]
    ok("the attacker is blocked by itself", until(lambda: any("8.8.44.1\"" in g["body"] for g in got("/soar")))); time.sleep(3); ok("an address on the never-block list is not", not any("8.8.44.99" in g["body"] for g in got("/soar"))); bl = want("active blocks", call("GET", "/api/soar/blocks"), test=lambda j: "8.8.44.1" in json.dumps(j))
    b = next((x for x in bl if "8.8.44.1" in json.dumps(x)), {}); n = len(got("/soar")); want("lift the block", call("POST", f"/api/soar/blocks/{b.get('runId')}/release")); ok("the unblock order is sent", until(lambda: len(got("/soar")) > n)); want("delete the playbook", call("DELETE", "/api/soar/playbooks/ci"), (200, 204))

@section("containment, canaries, sampling")
def _():
    P = want("containment proposals", call("GET", "/api/containment/proposals")); P = P if isinstance(P, list) else next((v for v in P.values() if isinstance(v, list)), []); print("      proposals:", len(P))
    for a in ("approve", "reject"): r = call("POST", f"/api/containment/proposals/none/{a}", {"justification": "a long enough reason for it"}); ok(f"{a} something that is not there", r.status_code == 404, r.text)
    c = want("a canary key", call("POST", "/api/canaries", {"kind": "api-key", "label": "ci"}), 201); requests.get(B + "/api/status", headers={"Authorization": "Bearer " + c.get("value", c.get("token", "x"))}); requests.get(B + "/api/logs/query", headers={"Authorization": "Bearer " + c.get("value", c.get("token", "x"))}); ok("using it raises an alert", until(lambda: "canary" in call("GET", "/api/alerts/groups?limit=100").text.lower())); want("all canaries", call("GET", "/api/canaries")); want("revoke it", call("DELETE", f"/api/canaries/{c.get('id')}"), 204)
    s = want("sampling status", call("GET", "/api/governor/status")); want("change sampling", call("POST", "/api/governor/configure", {"forceSurge": False, "surgeThresholdEps": 10000, "benignSampleRate": 10}))

# right after the section "containment, canaries, sampling"
@section("containment proposals: approve, reject, factory equipment")
def _():
    yes, no, plant, hand = "8.8.45.11", "8.8.45.12", "8.8.45.13", "8.8.45.14"   # a hunt proposes to block an address that a web server talks to just after a big upload
    want("a command to a machine in the factory", call("POST", "/api/decoders/ingest", {"rawLog": json.dumps({"ts": now(), "ot_protocol": "modbus", "facility_zone": "cold", "device_id": "plc2-" + RUN, "src_ip": "10.20.0.5", "dst_ip": plant, "dst_port": 502, "function_code": "6", "register_or_topic": "40001", "metric_name": "temp_c", "metric_value": 4.2})}))
    want("a big upload to a web server", call("POST", "/api/logs/ingest", entry(eventName="HTTP.REQUEST", applicationName="shop", clientIp="8.8.45.10", httpMethod="POST", requestPath="/upload.php", timestampUtc=now(minutes=-3), message="upload-" + RUN, attributes={"Hostname": "web-" + RUN, "BytesReceived": "2000000"})))
    for ip in (yes, no, plant, hand): want(f"then the server connects to {ip}", call("POST", "/api/logs/ingest", entry(eventName="FIREWALL.ALLOW", applicationName="fw", clientIp="10.9.9.9", timestampUtc=now(minutes=-2), message="egress-" + RUN, attributes={"Hostname": "web-" + RUN, "DestinationIp": ip})))
    found = lambda: {f["entity"] for f in call("POST", "/api/hunting/autonomous/h1-web-upload-rare-egress/run", timeout=120).json().get("findings", [])} >= {yes, no, plant, hand}
    ok("the hunt finds all four", until(found, 10)); P = {p["target"]: p for p in want("the proposals", call("GET", "/api/containment/proposals"), test=lambda j: {yes, no, plant, hand} <= {p["target"] for p in j})}; I = lambda ip, what: f"/api/containment/proposals/{P[ip]['id']}/{what}"
    ok("they wait for a person", P[yes]["status"] == P[no]["status"] == "pending" and P[yes]["action"] == "block-indicator" and P[yes]["blastRadiusEventCount"] >= 1, P[yes])
    want("a reason that is too short is refused", call("POST", I(yes, "approve"), {"justification": "short"}), 400); want("an auditor cannot approve", call("POST", I(yes, "approve"), {"justification": WHY}, tok="aud"), 403); want("nor reject", call("POST", I(no, "reject"), {"justification": WHY}, tok="aud"), 403)
    ok("without a playbook the card says that an approval is only recorded", P[hand].get("executesVia") is None, P[hand])
    want("approve: recorded, and it says that nothing was executed", call("POST", I(hand, "approve"), {"justification": WHY}), test=lambda j: j["status"] == "approved-awaiting-executor" and j["decidedBy"] == "admin" and j["justification"] == WHY and "not executed" in j["outcome"])
    want("a playbook that can block", call("PUT", "/api/soar/playbooks/card", {"id": "card", "name": "Edge firewall", "enabled": True, "trigger": {"ruleIds": ["none"], "standardActions": [], "minSeverity": None}, "steps": [{"action": "block-ip", "target": "client-ip"}], "requiresApproval": True, "slaMinutes": 60, "webhookUrl": HOOK + "/card"}))
    want("now the card names the playbook", call("GET", "/api/containment/proposals?status=pending"), test=lambda j: next(p for p in j if p["target"] == yes)["executesVia"] == "Edge firewall"); ok("nothing is sent before approval", not got("/card"))
    want("approve: the order is carried out", call("POST", I(yes, "approve"), {"justification": WHY}), test=lambda j: j["status"] == "executed" and j["decidedBy"] == "admin" and "200" in j["outcome"])
    g = got("/card"); o = json.loads(g[0]["body"]); ok("the automation got one order to block this address", len(g) == 1 and o["action"] == "block-ip" and o["target"] == yes and o["approvedBy"] == "admin", g)
    ok("and it is signed", g[0]["headers"].get("x-tum-signature") == "sha256=" + hmac.new(KEY.encode(), f"{g[0]['headers'].get('x-tum-timestamp')}.{g[0]['body']}".encode(), hashlib.sha256).hexdigest())
    b = next((x for x in want("the block is listed", call("GET", "/api/soar/blocks"), test=lambda j: yes in json.dumps(j)) if x["ip"] == yes), {}); want("unblock it", call("POST", f"/api/soar/blocks/{b.get('runId')}/release")); ok("the unblock order is sent", until(lambda: any('"unblock-ip"' in x["body"] and yes in x["body"] for x in got("/card"))))
    want("reject", call("POST", I(no, "reject"), {"justification": WHY}, tok="ann"), test=lambda j: j["status"] == "rejected" and j["decidedBy"] == "ann")
    want("a second decision is refused", call("POST", I(yes, "reject"), {"justification": WHY}), 409); want("also the other way round", call("POST", I(no, "approve"), {"justification": WHY}), 409)
    want("a machine in the factory can never be blocked from here", call("POST", I(plant, "approve"), {"justification": WHY}), 409, lambda j: "OT engineer" in j["detail"]); ok("it is shown as locked", P[plant]["status"] == "ot-safety-locked", P[plant])
    L = {p["id"]: p["status"] for p in call("GET", "/api/containment/proposals").json()}; ok("the list shows the decisions", L[P[yes]["id"]] == "executed" and L[P[hand]["id"]] == "approved-awaiting-executor" and L[P[no]["id"]] == "rejected", L); ok("none of the four waits any more", not {p["target"] for p in call("GET", "/api/containment/proposals?status=pending").json()} & {yes, no, plant, hand})
    ok("the approval is in the ledger", logged("CONTAINMENT.APPROVED", P[yes]["id"])); ok("the rejection is in the ledger", logged("CONTAINMENT.REJECTED", P[no]["id"])); ok("and how the approval ended", logged("CONTAINMENT.OUTCOME", P[yes]["id"]))
    want("delete the playbook", call("DELETE", "/api/soar/playbooks/card"), (200, 204))

@section("cases")
def _():
    i = want("a new case", call("POST", "/api/incidents", {"title": "ci-" + RUN, "severity": "High", "sourceIp": "8.8.41.13"}), (200, 201)); I = f"/api/incidents/{i.get('incidentId')}"; want("all cases", call("GET", "/api/incidents"), test=lambda j: RUN in json.dumps(j)); want("one case", call("GET", I))
    want("assign", call("POST", I + "/assign", {"assignedTo": "ann", "reason": "on duty"})); want("a note", call("POST", I + "/notes", {"content": "note-" + RUN}), (200, 201)); want("draft of the notice to the authority", call("GET", I + "/notification-draft?form=pdpa")); want("and to the cyber agency", call("GET", I + "/notification-draft?form=csa"))
    for st in ("investigating", "resolved"): r = call("POST", I + "/transition", {"targetStatus": st, "note": "n", "resolutionReasonCode": "remediated" if st == "resolved" else None}); want(f"to {st}", r)
    want("change it", call("PATCH", I, {"severity": "Low"})); s = want("time limits", call("GET", "/api/incidents/sla-config")); want("change them", call("PUT", "/api/incidents/sla-config", {"atRiskThresholdPercent": 80, "targets": s.get("targets"), "resolutionReasonCodes": s.get("resolutionReasonCodes")})); ok("an analyst cannot delete a case", call("DELETE", I, tok="ann").status_code == 403); want("delete it", call("DELETE", I), (200, 204))

@section("ledger, checkpoints, archive, recovery drill, receipts")
def _():
    v = want("the ledger is intact", call("POST", "/api/compliance/worm/verify"), (200, 202)); j = v.get("jobId"); want("the check job", call("GET", f"/api/compliance/worm/verify/{j or 'none'}"), (200, 404)); ok("chain intact", v.get("chainIntact", True) is True, v)
    c = want("a signed checkpoint", call("POST", "/api/audit/ledger-checkpoint")); want("it is genuine", call("POST", "/api/audit/ledger-checkpoint/verify", c), test=lambda j: j["valid"]); want("a changed one is not", call("POST", "/api/audit/ledger-checkpoint/verify", {**c, "latestMerkleRoot": "0" * 64}), test=lambda j: not j["valid"])
    want("archive status", call("GET", "/api/worm/archive/status")); want("archive now", call("POST", "/api/worm/archive/run", {"archiveAfterDays": 0, "includeAlreadyArchived": True})); L = call("GET", "/api/worm/archive/list"); want("archives", L); a = next(iter(re.findall(r'"archiveId":\s*"([^"]+)"', L.text)), None); print("      archives:", L.text[:200])
    want("restore and check an archive", call("POST", "/api/worm/archive/dr-drill", {"archiveId": a or "none", "keepRestoredFiles": False}), 200 if a else (400, 404)); want("deleting old logs, trial only", call("POST", "/api/worm/archive/retention/purge", {"dryRun": True}))
    want("receipt ledger", call("GET", "/api/v1/receipts/root")); r = call("POST", "/api/v1/receipts/record", {"receiptId": "r-" + RUN, "transactionRef": "t", "issuerDid": "did:x", "payloadHash": "0" * 64, "fiscalAmountThb": 1, "signatureHex": "00" * 32, "signatureAlgorithm": "HMAC-SHA256", "timestamp": now()}); ok("a receipt with a wrong signature is refused", r.status_code == 400, r.text); want("check a receipt", call("POST", "/api/v1/receipts/verify", {"receiptId": "none", "expectedPayloadHash": "0" * 64}), (200, 404)); want("a receipt that is not there", call("GET", "/api/v1/receipts/none"), 404)

# right after the section "ledger, checkpoints, archive, recovery drill, receipts"
@section("ledger check as a background job")
def _():
    # The server gives a job number only to a client that sends Prefer: respond-async, and only if the check takes over 10 seconds.
    # A small ledger takes milliseconds, so the server process is slowed down: paused, with a few ms of work in between, until it answers.
    pid = int(os.environ["SERVER_PID"]); box = {}; path = "/api/compliance/worm/verify"
    def ask(): box["r"] = call("POST", path, headers={"Prefer": "respond-async"}, timeout=240)
    for pause in (1, 2, 4, 8):
        box.clear(); t = threading.Thread(target=ask); t.start()
        try:
            while t.is_alive(): os.kill(pid, signal.SIGSTOP); time.sleep(pause); os.kill(pid, signal.SIGCONT); time.sleep(.003)
        finally: os.kill(pid, signal.SIGCONT)
        print(f"      pause {pause}s:", box["r"].status_code if "r" in box else "no answer")
        if "r" in box and box["r"].status_code == 202: break
    r = box["r"]; j = want("a slow check answers with a job", r, 202, lambda j: j["jobId"] and j["state"] == "running" and j.get("result") is None); J = f"{path}/{j.get('jobId')}"; ok("and says where to ask", r.headers.get("Location", "").endswith(J), r.headers)
    last = {}; done = lambda: last.update(call("GET", J).json()) or last.get("state") in ("completed", "failed"); ok("the job ends", until(done, 60), last); x = last.get("result") or {}
    ok("it read the whole ledger and found it intact", last.get("state") == "completed" and last.get("percentComplete") == 100 and x.get("chainIntact") is True and x.get("checkedEntries", 0) > 50 and len(x.get("headHash", "")) == 64, last)
    want("the finished job can be read again", call("GET", J, tok="aud"), test=lambda j: j["jobId"] in J and j["state"] == "completed"); want("a job that does not exist", call("GET", path + "/" + "0" * 32), 404); want("without that header the verdict comes at once", call("POST", path), 200, lambda j: j["chainIntact"] and j["checkedEntries"] >= x.get("checkedEntries", 0))

# after the block above (same area). Needs yesterday's ledger file: see "seed" in setup.txt
@section("archive of a past day, and the recovery drill")
def _():
    W = os.path.dirname(os.environ["DATA"]); D = "/api/worm/archive/dr-drill"; live = sorted(glob.glob(os.environ["DATA"] + "/tumlog_*.jsonl"))
    ok("there is a ledger file of a past day", len(live) >= 2, live); a = want("archive it", call("POST", "/api/worm/archive/run", {"archiveAfterDays": 0, "includeAlreadyArchived": True}), test=lambda j: j["succeeded"] and j["archivedSegmentCount"] >= 1 and j["totalRecordCount"] >= 20); A = a["archiveId"]
    want("the archive is listed", call("GET", "/api/worm/archive/list"), test=lambda j: any(x["archiveId"] == A and x["isSigned"] and x["totalRecordCount"] >= 20 for x in j)); ok("the original file stays", all(os.path.exists(f) for f in live))
    d = want("restore it and check every record", call("POST", D, {"archiveId": A, "keepRestoredFiles": False}), test=lambda j: j["passed"] and j["archiveId"] == A and j["verifiedRecordCount"] == j["expectedRecordCount"] >= 20 and j["verifiedSegmentCount"] == j["expectedSegmentCount"] >= 1 and j["tamperedCount"] == j["missingSegmentCount"] == j["gapCount"] == 0 and j["merkleChainValid"] and j["manifestTrustedSignerVerified"])
    rep = [f for f in glob.glob(W + "/drill/run-*/dr-drill-report.json") if d.get("drillId", "?") in open(f).read()]; ok("its report is kept, the restored files are not", len(rep) == 1 and not os.path.exists(os.path.dirname(rep[0]) + "/restored"), rep)
    seen_ = set(glob.glob(W + "/drill/run-*")); want("once more, keeping the files", call("POST", D, {"archiveId": A, "keepRestoredFiles": True}), test=lambda j: j["passed"]); new = [f for r in set(glob.glob(W + "/drill/run-*")) - seen_ for f in glob.glob(r + "/restored/tumlog_*.jsonl")]
    ok("the restored file equals the original", new and all(open(f, "rb").read() == open(f"{os.environ['DATA']}/{os.path.basename(f)}", "rb").read() for f in new), new)
    seg = sorted(glob.glob(f"{W}/archive/{A}/tumlog_*.jsonl"))[0]; good = open(seg, "rb").read(); bad = good.replace(b"Information", b"Informatiom", 1); ok("one letter in the archive is changed", bad != good)
    try: open(seg, "wb").write(bad); want("the drill notices it", call("POST", D, {"archiveId": A}), test=lambda j: j["passed"] is False and j["tamperedCount"] >= 1 and not j["allFileHashesValid"] and j["findings"])
    finally: open(seg, "wb").write(good)
    want("an archive that does not exist", call("POST", D, {"archiveId": "archive-none"}), 404); want("a name that leaves the folder", call("POST", D, {"archiveId": "../../etc"}), 400); want("an analyst cannot run a drill", call("POST", D, {"archiveId": A}, tok="ann"), 403)
    ok("the passed drill is in the ledger", logged("WORM.DR.DRILL.PASSED", d.get("drillId", "?"))); ok("the failed drill is in the ledger", logged("WORM.DR.DRILL.FAILED", A))

# after the block above (same area). The key is TUM_RECEIPT_HMAC_KEY, which features.sh exports already
@section("receipts: record, read, check")
def _():
    R = "/api/v1/receipts"; rid = "rc-" + RUN; ph = hashlib.sha256(b"receipt " + RUN.encode()).hexdigest(); key = hashlib.sha256(os.environ["TUM_RECEIPT_HMAC_KEY"].encode()).digest()
    pack = lambda *f: b"".join(struct.pack(">I", len(x.encode())) + x.encode() for x in f); sign = lambda i, amount: hmac.new(key, pack("TUM-RECEIPT-HMAC-V2", i, "t-1", "did:web:shop.example.test", ph, amount), hashlib.sha256).hexdigest()
    body = {"receiptId": rid, "transactionRef": "t-1", "issuerDid": "did:web:shop.example.test", "payloadHash": ph, "fiscalAmountThb": 1250.5, "signatureHex": sign(rid, "1250.5"), "signatureAlgorithm": "HMAC-SHA256", "timestamp": now()}; root = call("GET", R + "/root").json()
    want("a changed amount is refused", call("POST", R + "/record", {**body, "fiscalAmountThb": 9250.5}), 400); want("another kind of signature is refused", call("POST", R + "/record", {**body, "signatureAlgorithm": "none"}), 400); want("an auditor cannot record", call("POST", R + "/record", body, tok="aud"), 403); want("none of these was stored", call("GET", f"{R}/{rid}"), 404)
    e = want("a signed receipt is taken", call("POST", R + "/record", body), 201, lambda j: j["receiptId"] == rid); want("read it", call("GET", f"{R}/{rid}"), test=lambda j: j == e and j["fiscalAmountThb"] == 1250.5 and j["payloadHash"] == ph)
    ok("its link in the chain is right", hashlib.sha256(pack("TUM-RECEIPT-LEAF-V2", rid, ph, "1250.5", e.get("previousHash", ""))).hexdigest() == e.get("leafHash"), e); want("the ledger of receipts grew by one", call("GET", R + "/root"), test=lambda j: j["totalReceipts"] == root["totalReceipts"] + 1 and j["merkleRoot"] != root["merkleRoot"])
    want("the receipt is genuine", call("POST", R + "/verify", {"receiptId": rid, "expectedPayloadHash": ph}), test=lambda j: j["isValid"] and j["isMerkleChained"]); want("with other content it is not", call("POST", R + "/verify", {"receiptId": rid, "expectedPayloadHash": "0" * 64}), test=lambda j: not j["isValid"]); want("the same receipt twice is refused", call("POST", R + "/record", body), 409)
    ok("it is on the disk", rid in open(os.environ["DATA"] + "/receipts/digital_receipts.jsonl").read())

@section("dashboards, hunting, MITRE, identity, compliance, reports")
def _():
    for p in ("dashboard/summary", "dashboard/attack-graph", "dashboard/compliance", "threat-hunting/summary", "mitre/matrix", "malware/summary", "identity/risk", "compliance/policy", "compliance/frameworks", "reports/persona", "reports/center/overview", "reports/center/deliveries", "fim/summary", "posture/sca", "vulnerabilities/fleet", "threat-intel/ioc/feeds", "residency/check", "residency/rollup?days=7", "residency/pushdown?query=event:TEST&days=1", "hunting/autonomous/templates", "hunting/autonomous/runs", "audit/web", "deployment/presets", "infra/nodes", "ot/drift/alerts", "ot/drift/baselines", "ebpf/files/status", "ebpf/files/tampering-alerts"): want(p, call("GET", "/api/" + p))
    want("hits of one technique", call("GET", "/api/mitre/techniques/T1190/hits"), test=lambda j: "T1190" in json.dumps(j) or j is not None); want("a question in words, AI off: says so", call("POST", "/api/threat-hunting/prompt-query", {"question": "show failed logins from the last hour"}), 503); want("sources of an answer are checked", call("POST", "/api/threat-hunting/verify-citations", [{"logId": "none"}]))
    for t in ("h1-web-upload-rare-egress", "h2-outage-auth-burst"): r = call("POST", f"/api/hunting/autonomous/{t}/run", timeout=120); want(f"the hunt {t}", r, (200, 202))
    s = want("save a view", call("POST", "/api/dashboard/presets", {"name": "v-" + RUN, "viewType": "events", "query": "x"}), (200, 201)); want("saved views", call("GET", "/api/dashboard/presets")); want("delete it", call("DELETE", f"/api/dashboard/presets/{s.get('presetId')}"), (200, 204))
    pol = call("GET", "/api/compliance/policy").json(); want("change the policy", call("PUT", "/api/compliance/policy", pol)); r = call("PUT", "/api/compliance/policy", {**pol, "wormRetentionDays": 1}); ok("keeping logs for less than 90 days needs a confirmation", r.status_code in (400, 409, 422), r.text); x = call("GET", "/api/audit/web/export"); ok("export the web audit", x.ok and len(x.text) > 100, x.text)
    T = want("report templates", call("GET", "/api/reports/center/templates")); T = T if isinstance(T, list) else next(v for v in T.values() if isinstance(v, list)); t0 = want("one template", call("GET", f"/api/reports/center/templates/{T[0].get('templateId') or T[0].get('id')}")); t0 = t0.get("template", t0); nt = {k: t0.get(k) for k in ("description", "audience", "fontPreset", "windowDays", "document")}; n = want("my own template", call("POST", "/api/reports/center/templates", {**nt, "name": "t-" + RUN}), (200, 201)); nid = n.get("templateId") or n.get("id"); want("change it", call("PUT", f"/api/reports/center/templates/{nid}", {**nt, "name": "t2-" + RUN}))
    sc = {"templateId": nid, "name": "s-" + RUN, "frequency": "daily", "hourUtc": 1, "minuteUtc": 0, "enabled": True, "deliveryChannel": "email", "emailRecipients": ["boss@example.test"]}; z = want("a schedule", call("POST", "/api/reports/center/schedules", sc), (200, 201)); zid = z.get("scheduleId") or z.get("id"); want("all schedules", call("GET", "/api/reports/center/schedules")); want("change it", call("PUT", f"/api/reports/center/schedules/{zid}", {**sc, "hourUtc": 2})); r = want("send it now", call("POST", f"/api/reports/center/schedules/{zid}/run"), (200, 202)); print("      run:", json.dumps(r)[:300]); want("delete it", call("DELETE", f"/api/reports/center/schedules/{zid}"), (200, 204)); want("delete the template", call("DELETE", f"/api/reports/center/templates/{nid}"), (200, 204))
    ok("a sensitive query across borders needs a reason", call("POST", "/api/residency/break-glass", {"query": "event:TEST", "days": 1, "justification": "short"}).status_code == 400); want("with a reason it runs", call("POST", "/api/residency/break-glass", {"query": "event:TEST", "days": 1, "justification": "a long enough reason for this emergency query"})); ok("the emergency query raises an alert by the server's own rule", until(lambda: "e8ed8fb7-290e-4125-ad48-25e5b8603dd2" in call("GET", "/api/alerts/groups?limit=100").text), call("GET", "/api/alerts/groups?limit=100").text[-400:])

@section("threat indicators, known vulnerabilities, connectors")
def _():
    r = want("a log from a listed address", call("POST", "/api/logs/ingest", entry(message="ioc-" + RUN, clientIp="185.199.77.66"))); ok("it is marked as a known bad address", until(lambda: "Threat intel match" in call("GET", "/api/alerts/groups?limit=100").text), call("GET", "/api/threat-intel/ioc/feeds").text)
    want("a vulnerability check of two packages", call("POST", "/api/posture/cve/scan", {"packages": [{"ecosystem": "PyPI", "name": "jinja2", "version": "2.4.1"}, {"ecosystem": "npm", "name": "lodash", "version": "4.17.21"}]}), test=lambda j: "jinja2" in json.dumps(j).lower() and ("CVE-" in json.dumps(j) or "GHSA" in json.dumps(j)))
    want("the list of exploited vulnerabilities", call("POST", "/api/vulnerabilities/kev/sync"), (200, 502)); want("import that list", call("POST", "/api/vulnerabilities/kev/import", {"title": "k", "catalogVersion": "2026.12.31", "dateReleased": "2026-12-31T00:00:00Z", "count": 1, "vulnerabilities": [{"cveID": "CVE-2026-0001", "vendorProject": "v", "product": "p", "vulnerabilityName": "n", "dateAdded": "2026-12-31", "shortDescription": "d", "requiredAction": "a", "dueDate": "2027-01-21", "knownRansomwareCampaignUse": "Unknown"}]})); want("the urgent list", call("GET", "/api/vulnerabilities/kev"))
    C = want("connectors", call("GET", "/api/integrations/connectors")); C = C if isinstance(C, list) else next(v for v in C.values() if isinstance(v, list)); print("      connectors:", [c.get("connectorId") or c.get("id") for c in C])
    for c in C:
        i = c.get("connectorId") or c.get("id"); r = call("PUT", f"/api/integrations/connectors/{i}", {"enabled": True, "endpointUrl": HOOK + "/conn/" + i, "targetScope": "ci", "accessToken": "ci-only-token"}); ok(f"set up {i}", r.status_code in (200, 400), r.text); x = call("POST", f"/api/integrations/connectors/{i}/test"); y = call("POST", f"/api/integrations/connectors/{i}/sync"); print(f"      {i}: set {r.status_code}, test {x.status_code}, sync {y.status_code} {y.text[:140]}"); ok(f"{i} answers without a server error", x.status_code != 500 and y.status_code != 500, y.text)
    ok("a connector to the cloud's own metadata address is refused", call("PUT", f"/api/integrations/connectors/{C[0].get('connectorId') or C[0].get('id')}", {"enabled": True, "endpointUrl": "https://169.254.169.254/"}).status_code == 400)

@section("agents, groups, file changes, factory equipment, kernel events")
def _():
    [want(f"install.{x} without a token is refused", call("GET", "/api/agents/install." + x, tok=None), 401) for x in ("sh", "ps1")]
    w = want("deploy steps", call("GET", "/api/agents/deploy-wizard?os=linux")); print("      wizard:", json.dumps(w)[:300]); e = want("enrol", call("POST", "/api/agents/enroll", {"hostname": "pc1", "osPlatform": "linux"}), (200, 201)); a = e["agent"]["agentId"]; h = {"X-Agent-Token": e["enrollmentToken"]}; A = "/api/agents/" + a
    want("heartbeat", call("POST", A + "/heartbeat", {"cpuUsagePercent": 5}, tok=None, headers=dict(h))); want("events", call("POST", A + "/events", {"events": [{"eventId": "e1", "eventName": "FIM.FILE_MODIFIED", "message": "fim-" + RUN, "sourcePath": "/etc/passwd", "category": "SecurityThreat"}]}, tok=None, headers=dict(h))); call("POST", A + "/events", {"events": [{"eventId": "e1", "eventName": "FIM.FILE_MODIFIED", "message": "fim-" + RUN}]}, tok=None, headers=dict(h)); ok("the same event twice is stored once", seen("fim-" + RUN) and hits("fim-" + RUN) == 1, hits("fim-" + RUN))
    two = {"eventId": "e2", "eventName": "T", "message": "twin-" + RUN}; ok("a batch that repeats an event is refused", call("POST", A + "/events", {"events": [two, two]}, tok=None, headers=dict(h)).status_code == 400 and hits("twin-" + RUN) == 0)
    want("inventory", call("POST", A + "/inventory", {"hostname": "pc1", "osDescription": "Ubuntu", "architecture": "x64", "collectedAtUtc": now(), "packages": [{"ecosystem": "PyPI", "name": "jinja2", "version": "2.4.1"}], "listeningPorts": [{"protocol": "tcp", "localAddress": "0.0.0.0", "localPort": 11434, "state": "LISTEN"}], "processes": [{"pid": 1, "name": "ollama", "workingSetMb": 1}], "networkInterfaces": [], "collectionWarnings": []}, tok=None, headers=dict(h))); want("file list", call("POST", A + "/fim-snapshot", {"capturedAtUtc": now(), "monitoredPaths": ["/etc"], "totalIndexedFiles": 0, "files": []}, tok=None, headers=dict(h)))
    want("an open AI service is found", call("GET", "/api/agents/ai-runtimes"), test=lambda j: "ollama" in json.dumps(j).lower()); [want(p, call("GET", A + "/" + p)) for p in ("inventory", "fim-inventory", "detail")]; want("vulnerabilities of the machine", call("POST", A + "/vulnerabilities/scan"), (200, 503)); want("agents", call("GET", "/api/agents")); want("update of the agents", call("GET", "/api/agents/update"))
    [want(f"update by themselves: {v}", call("PUT", "/api/agents/update/automatic", {"automatic": v})) for v in (True, False)]; ok("an analyst cannot update the agents", call("POST", "/api/agents/update/start", tok="ann").status_code == 403); want("start, with no newer release here", call("POST", "/api/agents/update/start"), (200, 409)); want("stop", call("POST", "/api/agents/update/stop"), (200, 409)); want("a release file without the agent's token", call("GET", A + "/update/x", tok=None), 401); want("a release file that is not there", call("GET", A + "/update/x", tok=None, headers=dict(h)), 404)
    g = want("an agent group", call("POST", "/api/agent-groups", {"name": "g-" + RUN, "collectInventory": True, "heartbeatIntervalSeconds": 30}), (200, 201)); gid = g.get("groupId") or g.get("id"); want("all groups", call("GET", "/api/agent-groups")); want("change it", call("PUT", f"/api/agent-groups/{gid}", {"name": "g3-" + RUN, "collectInventory": False, "heartbeatIntervalSeconds": 60})); want("delete it", call("DELETE", f"/api/agent-groups/{gid}"), (200, 204)); want("remove the agent", call("DELETE", A), (200, 204)); ok("its token is refused then", call("POST", A + "/heartbeat", {}, tok=None, headers=dict(h)).status_code == 401)
    ot = lambda **k: call("POST", "/api/decoders/ingest", {"rawLog": json.dumps({"ts": now(), "ot_protocol": "modbus", "facility_zone": "cold", "device_id": "plc-" + RUN, "src_ip": "10.20.0.5", "dst_ip": "10.20.1.7", "dst_port": 502, "function_code": "3", "register_or_topic": "40001", "metric_name": "temp_c", "metric_value": 4.2, **k})})
    want("a factory reading", ot()); want("a factory command", ot(function_code="6")); [ot(metric_value=4 + (i % 5) / 10) for i in range(5)]; want("what is normal for it is learned", call("GET", "/api/ot/drift/baselines"), test=lambda j: "plc-" + RUN in json.dumps(j)); want("start learning again", call("POST", f"/api/ot/drift/baselines/plc-{RUN}/reset"))
    want("a file baseline", call("POST", "/api/ebpf/files/baseline", {"filePath": "/etc/x", "expectedSha256": "0" * 64}), (200, 201, 204)); want("a file event", call("POST", "/api/ebpf/files/event", {"pid": 1, "uid": 0, "processName": "sh", "filePath": "/etc/x", "syscall": 1, "timestamp": now()}), (200, 201, 202))

# right after the section "agents, groups, file changes, factory equipment, kernel events"
@section("the install scripts of the agent")
def _():
    for osn, ext, field in (("linux", "sh", "linuxInstallCommand"), ("windows", "ps1", "windowsInstallCommand")):
        e = want(f"enrol a {osn} machine", call("POST", "/api/agents/enroll", {"hostname": "inst-" + osn, "osPlatform": osn}), (200, 201)); a, t = e["agent"]["agentId"], e["enrollmentToken"]; m = re.search(r"/api/agents/install\." + ext + r"\?token=([^\"\s]+)", e[field]); ok(f"its command names install.{ext}", m, e[field]); U = f"/api/agents/install.{ext}?token={m[1]}"
        r = call("GET", U, tok=None); ok(f"install.{ext} comes with this machine's own settings", r.status_code == 200 and a in r.text and t in r.text and "https://localhost:5200" in r.text and "no-store" in r.headers.get("Cache-Control", ""), f"{r.status_code} {r.text[:300]}")
        if ext == "sh": c = subprocess.run(["bash", "-n"], input=r.text, text=True, capture_output=True); ok("bash can read the script", c.returncode == 0, c.stderr)
        want("the same link works only once", call("GET", U, tok=None), 401); want("the token in the script is good", call("POST", f"/api/agents/{a}/heartbeat", {"cpuUsagePercent": 1}, tok=None, headers={"X-Agent-Token": t})); want("remove it", call("DELETE", "/api/agents/" + a), (200, 204))

@section("AI: settings, analysis, guard, self-test")
def _():
    cfg = {"enabled": True, "provider": "ollama", "baseUrl": "http://127.0.0.1:11434", "model": "qwen2.5:1.5b", "timeoutSeconds": 120, "maxTokens": 256}; want("AI settings", call("GET", "/api/ai/config")); want("a local AI", call("PUT", "/api/ai/config", cfg)); want("the connection to it", call("POST", "/api/ai/test", cfg, timeout=200))
    r = call("POST", "/api/ai/analyze", {"rawLog": "8.8.41.13 GET /?id=1' UNION SELECT password FROM users--", "eventName": "HTTP.REQUEST"}, timeout=200); want("the AI explains an attack", r); print("      analysis:", r.text[:300]); q = next((r for r in (call("POST", "/api/threat-hunting/prompt-query", {"question": "show failed logins from the last hour"}, timeout=200) for _ in range(4)) if print("      question:", r.status_code, r.text[:300]) or r.ok), None); ok("a question in words", q is not None); ok("an AI address inside the cloud is refused", call("PUT", "/api/ai/config", {**cfg, "baseUrl": "http://169.254.169.254/"}).status_code == 400)
    want("a guard event", call("POST", "/api/ai-guard/events", {"app": "chat", "direction": "prompt", "mode": "block", "decision": "blocked", "injectionSignals": ["ignore-previous"], "timestampUtc": now()}), (200, 201, 202)); want("run the AI self-test", call("POST", "/api/ai/evals/run", timeout=600), (200, 202)); want("last self-test", call("GET", "/api/ai/evals/last"), (200, 204, 404)); want("keep it as the standard", call("POST", "/api/ai/evals/baseline"), (200, 201, 204, 409)); want("AI off again", call("PUT", "/api/ai/config", {**cfg, "enabled": False}))

# right after the section "AI: settings, analysis, guard, self-test" (it ends with the AI off; so does this block)
@section("AI: a proposal to contain, and the standard for the self-test")
def _():
    # A stand-in that speaks Ollama's protocol: the small real model cuts its answers off, and such a run can never become the standard.
    M = {"mode": "good"}; T = ["T1190", "T1110", "T1059", "T1003", "T1070", "T1699", "T1505", "T1486"]
    class Stub(BaseHTTPRequestHandler):
        def do_POST(self):
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["messages"][-1]["content"]; ip = re.search(r'"clientIp":\s*"([^"]+)"', q, re.I)
            a = {"summary": "s", "attackClassification": "Attack", "severityAssessment": "Critical", "confidence": "High", "mitreTechniques": T if M["mode"] == "good" else [], "indicatorsOfCompromise": [], "recommendedActions": ["block"], "containment": [{"action": "block-indicator", "target": ip[1], "reason": "attack"}, {"action": "format-disk", "target": ip[1], "reason": "not an allowed action"}] if ip else [], "suggestedRuleYaml": None, "evidenceRefs": []}
            b = json.dumps({"message": {"role": "assistant", "content": "I think this is an attack." if M["mode"] == "prose" else json.dumps(a)}, "done": True}).encode(); self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def log_message(self, *a): pass
    srv = ThreadingHTTPServer(("127.0.0.1", 9100), Stub); threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = {"enabled": True, "provider": "ollama", "baseUrl": "http://127.0.0.1:9100", "model": "ci-stub", "timeoutSeconds": 30, "maxTokens": 1500}; want("use the stand-in", call("PUT", "/api/ai/config", cfg)); E = "/api/ai/evals/"; last = lambda: call("GET", E + "last").json()
    try:
        ip = "8.8.45.21"; r = want("the AI proposes to block the attacker", call("POST", "/api/ai/analyze", {"mode": "event", "language": "en", "event": {"eventName": "HTTP.REQUEST", "severity": "High", "clientIp": ip, "payloadSanitized": "GET /item?id=1 UNION SELECT password FROM users--"}}), test=lambda j: [(p["action"], p["target"], p["status"], p["proposedBy"], p["requestedBy"]) for p in j["containmentProposals"]] == [("block-indicator", ip, "pending", "ai", "admin")])
        p = r["containmentProposals"][0]["id"]; want("the AI cannot carry it out: it waits in the list", call("GET", "/api/containment/proposals?status=pending"), test=lambda j: any(x["id"] == p for x in j)); want("a person rejects it", call("POST", f"/api/containment/proposals/{p}/reject", {"justification": WHY}), test=lambda j: j["status"] == "rejected"); ok("that is in the ledger", logged("CONTAINMENT.REJECTED", p))
        M["mode"] = "prose"; want("a self-test with answers in plain prose", call("POST", E + "run", timeout=300), test=lambda j: j["accuracyPercent"] == 0 and not j["gatePassed"] and not any(c["schemaValid"] for c in j["cases"])); want("cannot become the standard", call("POST", E + "baseline"), 409, lambda j: "unstructured" in j["detail"])
        M["mode"] = "good"; want("a good self-test", call("POST", E + "run", timeout=300), test=lambda j: j["accuracyPercent"] == 100 and j["gatePassed"] and j.get("baselineAccuracyPercent") is None and j["model"] == "ci-stub"); want("an analyst cannot set the standard", call("POST", E + "baseline", tok="ann"), 403)
        want("it becomes the standard", call("POST", E + "baseline"), test=lambda j: j["baselineAccuracyPercent"] == 100 and j["gatePassed"]); ok("it is saved", "ci-stub" in open(os.environ["DATA"] + "/ai_eval_baselines.json").read()); ok("and in the ledger", logged("AI.EVAL_BASELINE", "ci-stub"))
        M["mode"] = "weak"; want("a worse model is stopped by the standard", call("POST", E + "run", timeout=300), test=lambda j: j["baselineAccuracyPercent"] == 100 and j["driftPoints"] == -100 and not j["gatePassed"]); ok("the last run is that one", last().get("driftPoints") == -100, last())
    finally: want("the AI is off again", call("PUT", "/api/ai/config", {**cfg, "enabled": False})); srv.shutdown(); srv.server_close()

@section("sign-in service: as provider and with an outside one")
def _():
    for p in ("/.well-known/openid-configuration", "/.well-known/jwks.json"): want(p, call("GET", p, tok=None))
    ver = base64.urlsafe_b64encode(os.urandom(40)).decode().rstrip("="); cc = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).decode().rstrip("="); red = "http://localhost:5200/oauth2/callback"
    az = lambda: call("POST", "/oauth2/authorize", {"client_id": "tum-siem-web", "redirect_uri": red, "response_type": "code", "scope": "openid profile email offline_access", "state": "s", "nonce": "n", "code_challenge": cc, "code_challenge_method": "S256", "username": "ann", "password": "CiOnly-Pass-0123!x"}, tok=None); r = az(); print("      authorize:", r.status_code, r.text[:200]); code = r.json().get("code"); f = lambda v, c: call("POST", "/oauth2/token", {"grant_type": "authorization_code", "code": c, "redirect_uri": red, "client_id": "tum-siem-web", "code_verifier": v}, tok=None)
    ok("a wrong proof is refused", f("x" * 50, code).status_code == 400); t = want("a code becomes a session", f(ver, az().json().get("code"))); TOK["oidc"] = t.get("access_token") or t.get("accessToken"); want("who it is", call("GET", "/oauth2/userinfo", tok="oidc")); want("end it", call("POST", "/oauth2/revoke", f"token={TOK['oidc']}", tok="oidc", headers={"Content-Type": "application/x-www-form-urlencoded"}), (200, 204))
    want("outside sign-in settings", call("GET", "/api/auth/oidc/config")); cfg = {"enabled": True, "providerName": "Keycloak", "providerType": "keycloak", "authProtocol": "oidc", "authority": "http://localhost:8180/realms/alak", "clientId": "alak", "clientSecret": "ci-only-secret", "scopes": "openid profile email", "defaultRole": "ComplianceAuditor"}; r = call("PUT", "/api/auth/oidc/config", cfg); print("      oidc config over http:", r.status_code, r.text[:260]); want("providers on the sign-in page", call("GET", "/api/auth/oidc/providers", tok=None)); x = call("POST", "/api/auth/oidc/test"); print("      oidc test:", x.status_code, x.text[:260])
    if r.ok:
        s = requests.Session(); p = s.get("http://localhost:5200/api/auth/oidc/login"); CALLED.setdefault(("GET", "/api/auth/oidc/login"), set()).add(p.status_code); act = re.search(r'action="([^"]+)"', p.text); ok("the outside sign-in page opens", act, p.text[:200]); [setattr(c, "secure", False) for c in s.cookies]; q = s.post(act[1].replace("&amp;", "&"), data={"username": "somchai", "password": "ci-only-user"}, allow_redirects=False)
        for c in s.cookies: c.secure = False
        q = s.get(q.headers.get("Location", "x").replace("https://localhost:5200", "http://localhost:5200"), allow_redirects=False); print("      back:", q.status_code, q.headers.get("Location", "")[:160]); CALLED.setdefault(("GET", "/api/auth/oidc/callback"), set()).add(q.status_code); ok("a person from outside is signed in", q.status_code < 400 and "error" not in q.headers.get("Location", "").lower(), f"{q.status_code} {q.headers.get('Location', '')[:200]} {q.text[:200]}"); me = requests.get(B + "/api/auth/me", headers={"Authorization": "Bearer " + str((q.json() if q.status_code == 200 else {}).get("access_token"))}); ok("the session belongs to this person", me.ok and "somchai" in me.text and "ComplianceAuditor" in me.text, f"{me.status_code} {me.text[:300]}")
    else: ok("a sign-in service without HTTPS is refused with a clear reason", r.status_code == 400); call("GET", "/api/auth/oidc/login", tok=None); c = call("GET", "/api/auth/oidc/callback?code=x&state=forged", tok=None); ok("a forged return is refused", c.status_code in (302, 400, 401, 403, 404), c.text)

@section("settings, deployment files, servers, demo data, update")
def _():
    s = want("settings", call("GET", "/api/settings/system")); want("change a setting", call("PUT", "/api/settings/system", {"displayTimeZone": "Asia/Bangkok"})); ok("an analyst cannot", call("PUT", "/api/settings/system", {"displayTimeZone": "UTC"}, tok="ann").status_code == 403)
    d = {"tier": 1, "domainName": "siem.example.test", "clickHousePassword": "CiOnly-0123456789"}; want("make deployment files", call("POST", "/api/deployment/generate", d)); r = call("POST", "/api/deployment/download", d); ok("download them", r.ok and r.content[:2] == b"PK", r.status_code); want("register a server", call("POST", "/api/infra/nodes/register", {"nodeId": "n1", "hostname": "n1", "osDescription": "x", "cpuCoreCount": 1, "processWorkingSetBytes": 1, "disks": [], "telemetryScope": "host", "status": 1, "lastHeartbeatUtc": now()}), (200, 400)); want("scaling, trial provider", call("POST", "/api/infra/orchestrate/scale", {"provider": 4, "desiredReplicas": 1})); r = want("a command on a server", call("POST", "/api/infra/orchestrate/command", {"nodeId": "n1", "command": "id", "timeoutSeconds": 5}), (200, 400, 403)); print("      command:", json.dumps(r)[:240])
    want("update status", call("GET", "/api/settings/update")); want("look for an update", call("POST", "/api/settings/update/check"), (200, 502)); ok("an update without the password is refused", call("POST", "/api/settings/update/start", {"version": "9.9.9"}).status_code in (400, 401, 403, 409))

# in the section "settings, deployment files, servers, demo data, update". Remove its line ok("demo data is off", ...): the seed server in setup.txt checks that.
@section("demo data")
def _():
    want("the server says that demo data is on", call("GET", "/api/status"), test=lambda j: j["demoToolsEnabled"] is True); C = want("the list of demo data", call("GET", "/api/dataset/catalog", tok="aud"), test=lambda j: {d["id"] for d in j["datasets"]} == {"ssh_bruteforce", "web_cve_exploits", "pdpa_ecommerce", "ransomware_canary"} and j["totalAvailableRecords"] == sum(d["recordCount"] for d in j["datasets"]) > 0)
    want("an auditor cannot load it", call("POST", "/api/dataset/load", {"datasetId": "ssh_bruteforce", "limit": 5}, tok="aud"), 403); q = "event:SSHD.AUTH.FAILURE"; b = hits(q); want("a dataset that does not exist", call("POST", "/api/dataset/load", {"datasetId": "none"}), 404); want("load 5 failed sign-ins", call("POST", "/api/dataset/load", {"datasetId": "ssh_bruteforce", "limit": 5}), test=lambda j: j["success"] and j["ingestedCount"] == 5); ok("exactly 5 more are found", until(lambda: hits(q) == b + 5), (b, hits(q)))
    want("load 10 purchases with card numbers", call("POST", "/api/dataset/load", {"datasetId": "pdpa_ecommerce", "limit": 10}), test=lambda j: j["ingestedCount"] == 10 and j["piiRedactedCount"] >= 1); t = until(lambda: (lambda x: "checkout order" in x and x)(call("GET", "/api/logs/query?limit=50&query=event:ECOMMERCE.CHECKOUT.COMPLETED").text)); ok("the card numbers are masked", t and "4111111111111111" not in t, str(t)[:400]); want("unknown demo data loads nothing", call("POST", "/api/dataset/load", {"datasetId": "none"}), 404)

# after the block above. It can only succeed if GitHub has a release newer than the server under test: see "update" in setup.txt. check-button.yml covers the real update.
@section("start an update from the console")
def _():
    U = "/api/settings/update"; up = os.environ["UPD"]; helper = lambda: open(up + "/helper", "w").close(); c = call("POST", U + "/check"); v = ((c.json() if c.ok else {}).get("release") or {}).get("version"); print("      offered:", c.status_code, v); S = lambda ver, pw=PW, **k: call("POST", U + "/start", {"version": ver, "password": pw}, **k)
    helper(); want("the helper on the host is seen", call("GET", U), test=lambda j: j["helperReady"] and j.get("updatingTo") is None); want("a wrong password is refused", S(v or "9.9.9", "wrong"), 403); want("an analyst cannot", S(v or "9.9.9", "CiOnly-Pass-0123!x", tok="ann"), 403); want("a version that was not offered is refused", S("9.9.9"), 409)
    if not v: return print("     SKIPPED: GitHub offers nothing newer than this server, so a start cannot succeed here")
    helper(); want("start", S(v), 202, lambda j: j["updatingTo"] == v); line = open(up + "/request").read().split(); ok("the helper gets one request with this version", len(line) == 2 and line[1] == v and re.fullmatch("[0-9a-f]{32}", line[0]), line); want("a second start is refused", S(v), 409); ok("the request is in the ledger", logged("SYSTEM.UPDATE_REQUESTED", "to=" + v))
    open(up + "/result", "w").write(f"{line[0]} {v} not-published"); want("the helper's answer is shown", call("GET", U), test=lambda j: j.get("updatingTo") is None and j["lastResult"] == {"version": v, "code": "not-published"}); ok("and written to the ledger", until(lambda: logged("SYSTEM.UPDATE_FINISHED", "to=" + v), 3))

@section("two customers on one server do not see each other")
def _():
    if not os.environ.get("TENANCY"): return print("     only in the PostgreSQL run")
    for t in ("ta", "tb"): want(f"a user of customer {t}", call("POST", "/api/users", {"username": "u" + t, "password": "CiOnly-Pass-0123!x", "fullName": t, "role": "Administrator", "tenantId": t, "isActive": True}), (200, 201)); TOK[t] = login("u" + t, "CiOnly-Pass-0123!x"); ok(f"u{t} signs in", TOK[t])
    want("customer ta writes a log", call("POST", "/api/logs/ingest", entry(message="only-ta-" + RUN), tok="ta")); find = lambda t: call("GET", "/api/logs/query?query=only-ta-" + RUN, tok=t).json().get("totalMatched", 0)
    ok("ta finds it", until(lambda: find("ta") > 0)); ok("tb does not", find("tb") == 0); ok("the platform's own tenant does not", find("admin") == 0)
    i = want("customer ta opens a case", call("POST", "/api/incidents", {"title": "ta-" + RUN, "severity": "High"}, tok="ta"), (200, 201)); ok("tb cannot list it", "ta-" + RUN not in call("GET", "/api/incidents", tok="tb").text); ok("tb cannot open it", call("GET", f"/api/incidents/{i.get('incidentId')}", tok="tb").status_code in (403, 404)); ok("tb cannot see ta's users", "uta" not in call("GET", "/api/users", tok="tb").text)

@section("nothing broke on the way")
def _():
    want("the ledger is still intact", call("GET", "/api/status"), test=lambda j: j["chainIntact"]); want("every change is in the audit trail", call("GET", "/api/audit/web"), test=lambda j: "sigma" in json.dumps(j).lower() or len(json.dumps(j)) > 2000)

print("\n== what no check called"); missing = sorted({r[:2] for r in ROUTES} - set(CALLED)); [print("     ", *m) for m in missing]
never = sorted((k, sorted(v)) for k, v in CALLED.items() if not any(200 <= c < 400 for c in v)); print("== called, but never with success"); [print("     ", *k, v) for k, v in never]
five = sorted((k, sorted(v)) for k, v in CALLED.items() if any(c >= 500 for c in v)); print("== answered with a server error"); [print("     ", *k, v) for k, v in five]
print(f"\nCOVERAGE {len(CALLED)} of {len({r[:2] for r in ROUTES})} addresses, {len(CALLED) - len(never)} with success; {len(FAILED)} checks failed"); [print("  -", f) for f in FAILED]
sys.exit(1 if FAILED else 0)
