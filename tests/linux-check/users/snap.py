"""Throwaway. snap.py save <controllers folder> <file>: every GET endpoint without parameters, as admin.
snap.py seed: settings a user would have. snap.py compare <before> <after>: nothing may fail or disappear."""
import datetime, glob, json, os, re, sys, urllib.error, urllib.request
B = "http://127.0.0.1:5200"
def call(m, p, body=None, token=None):
    r = urllib.request.Request(B + p, method=m, data=body.encode() if isinstance(body, str) else None if body is None else json.dumps(body).encode(), headers={"Content-Type": "text/plain" if isinstance(body, str) else "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(r, timeout=60) as a: s, t = a.status, a.read()
    except urllib.error.HTTPError as e: s, t = e.code, e.read()
    except Exception as e: s, t = 0, str(e).encode()
    try: return s, json.loads(t or b"null")
    except ValueError: return s, t.decode(errors="replace")[:300]
def login(): return call("POST", "/api/auth/login", {"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]})[1]["token"]
def routes(folder):
    out = set()
    for f in glob.glob(folder + "/*.cs"):
        s = open(f, encoding="utf-8-sig").read(); c = re.search(r"class (\w+)Controller", s); r = re.search(r'\[Route\("([^"]+)"', s)
        if not c: continue
        base = (r.group(1) if r else "").replace("[controller]", c.group(1).lower())
        for p in re.findall(r'\[HttpGet(?:\("([^"]*)"[^\]]*)?\)?\]', s):
            p = p if p.startswith("/") else "/" + base + ("/" + p if p else "")
            if "{" not in p and not re.search(r"oauth2|oidc|stream|install\.|export|download|live", p): out.add(p)
    return sorted(out)
def ids(x, key=""):
    if isinstance(x, dict): return set().union(*[ids(v, k) for k, v in x.items()] or [set()])
    if isinstance(x, list): return set().union(*[ids(v, key) for v in x] or [set()])
    return {f"{key}={x}"} if isinstance(x, (str, int)) and re.fullmatch(r"(id|name|title|username|fullName|\w*Id|email|endpointUrl|reason)", key) else set()
CONFIG = r"/api/(users|users/groups|alerts/channels|alerts/suppressions|alerts/deduplication/policy|incidents|agents|agent-groups|canaries|sigma/rules|decoders/packs|reports/center.*|telemetry/keys|settings.*|soar/playbooks|compliance/policy|integrations/connectors|governor.*|dashboard/presets|incidents/sla-config|sigma/engine/config)$"
if sys.argv[1] == "seed":
    t = login()
    for m, p, b in [("POST", "/api/users/groups", {"groupId": "night-shift", "id": "night-shift", "name": "Night shift", "description": "x"}),
                    ("POST", "/api/agent-groups", {"groupId": "branch", "name": "branch", "description": "Branch offices"}),
                    ("POST", "/api/agents/enroll", {"hostname": "old-host", "osPlatform": "linux"}),
                    ("POST", "/api/alerts/suppressions", {"name": "scanner", "reason": "Own scanner", "sourceIpCidr": "8.8.9.9/32", "expiresAtUtc": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=90)).isoformat()}),
                    ("POST", "/api/canaries", {"name": "backup key", "type": "Url", "description": "x"}),
                    ("POST", "/api/telemetry/keys", {"name": "firewall"}),
                    ("POST", "/api/reports/center/templates", {"name": "Weekly", "title": "Weekly", "description": "x", "sections": ["summary"]}),
                    ("POST", "/api/sigma/rules", "title: My own rule\nid: 0a1b2c3d-1111-4222-8333-444455556666\nstatus: test\nlevel: high\nlogsource:\n  category: authentication\ndetection:\n  selection:\n    UserId: ghost\n  condition: selection\n")]:
        s, r = call(m, p, b, t); print("seed", s, p, "" if s < 300 else json.dumps(r)[:260])
        if s >= 300 and s not in (404, 405): sys.exit("the test could not add its own data: " + p)   # an old version may lack the page
    for p in ("/api/alerts/deduplication/policy", "/api/compliance/policy", "/api/settings/system", "/api/incidents/sla-config"):
        s, r = call("GET", p, token=t)
        if s == 200 and isinstance(r, dict):
            n = next((k for k, v in r.items() if isinstance(v, int) and not isinstance(v, bool) and v > 1), None)
            if n: r[n] += 1
            s2, r2 = call("PUT", p, r, t); print("seed", s2, "PUT", p, n, "" if s2 < 300 else json.dumps(r2)[:260])
elif sys.argv[1] == "save":
    t = login(); d = {}
    for p in routes(sys.argv[2]): s, r = call("GET", p, token=t); d[p] = [s, r]
    json.dump(d, open(sys.argv[3], "w")); print(len(d), "endpoints,", sum(1 for s, _ in d.values() if s == 200), "answer 200")
else:
    a, b = (json.load(open(f)) for f in sys.argv[2:4]); bad = 0
    for p, (s, r) in a.items():
        s2, r2 = b.get(p, [None, None])
        if s == 200 and s2 != 200: bad += 1; print("FAIL", p, "was 200, now", s2, json.dumps(r2)[:200]); continue
        if s != 200 or not re.match(CONFIG, p): continue
        lost = ids(r) - ids(r2)
        if p == "/api/sigma/rules":
            # UserId=... in this answer is a condition inside a rule (the product's text), not the user's data. Compare ids and titles.
            lost = {x for x in lost if not x.startswith("UserId=")}
            own = "My own rule"
            if own not in json.dumps(r): print("the user's own rule was not there before the upgrade"); bad += 1
            else: print("the user's own rule is", "there" if own in json.dumps(r2) else "GONE"); bad += own not in json.dumps(r2)
        if lost: bad += 1; print("LOST", p, sorted(lost)[:12])
        if isinstance(r, dict) and isinstance(r2, dict):
            for k, v in r.items():
                if isinstance(v, (int, str, bool)) and r2.get(k) != v and not re.search(r"(?i)utc|time|count|total|version|uptime", k): print("diff", p, k, repr(v)[:60], "->", repr(r2.get(k))[:60])
    print("compared", len(a), "endpoints, problems:", bad); sys.exit(bad > 0)
