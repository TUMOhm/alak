"""Real attack traffic fired at the running ALAK server's OWN http surface (not injected logs).
Phase 1: attack a freshly installed server (no decoy set). Phase 2: an admin sets a decoy, then attack again.
Shows what ALAK notices when someone probes ALAK itself."""
import collections, os, time, requests
B = "http://127.0.0.1:5200"
ADMIN = requests.Session()
ADMIN.headers["Authorization"] = "Bearer " + ADMIN.post(B + "/api/auth/login", json={"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]}).json()["token"]
def titles(): return collections.Counter({(g["title"], g.get("sourceIp")): g.get("alertCount") or g.get("count") or 1 for g in ADMIN.get(B + "/api/alerts/groups?limit=500").json()["groups"]})
before = titles()
def shot(what, n):
    time.sleep(1.2); now = titles(); new = [t for t in now if now[t] > before.get(t, 0)]
    for t in now: before[t] = now[t]
    print(f"  {'ALERT' if new else 'quiet'} | {what} | {n} requests | {[t[0] + ' <' + str(t[1]) + '>' for t in new]}")
    return bool(new)

A = requests.Session()  # the attacker: no credentials
PROBE = ["/", "/health", "/swagger/index.html", "/api/auth/login", "/api/alerts", "/api/logs/query",
         "/.env", "/.git/config", "/.git/HEAD", "/admin", "/api/v1/internal/export", "/actuator/env",
         "/wp-login.php", "/phpmyadmin", "/server-status", "/api/decoders/ingest", "/backup.zip"]
print("== PHASE 1: attack a freshly installed server (no decoy configured)")
for p in PROBE:
    try: A.get(B + p, timeout=5)
    except Exception: pass
shot("map the console, 17 real+guessed paths", len(PROBE))
trav = ["/api/../../../../etc/passwd", "/..%2f..%2f..%2fetc%2fpasswd", "/static/..%5c..%5cweb.config"]
for p in trav:
    try: A.get(B + p, timeout=5)
    except Exception: pass
shot("path traversal to read files off the box", len(trav))
sqli = ["/api/logs/query?q=' OR '1'='1", "/api/logs/query?q=1;DROP TABLE users--", "/api/alerts?id=1 UNION SELECT password FROM users"]
for p in sqli:
    try: A.get(B + p, timeout=5)
    except Exception: pass
shot("SQL injection in the query string", len(sqli))
import collections as _c
codes = _c.Counter()
for _ in range(130):
    try: codes[A.post(B + "/api/auth/login", json={"username": "admin", "password": "wrong" + str(_)}, timeout=5).status_code] += 1
    except Exception: codes["err"] += 1
print(f"  login status codes: {dict(codes)}")
shot("brute force the admin login, 130 tries in a minute", 130)
A.headers["Authorization"] = "Bearer tum_sk_live_deadbeefdeadbeefdeadbeefdeadbeef01"
try: A.get(B + "/api/alerts", timeout=5)
except Exception: pass
A.headers.pop("Authorization", None)
shot("present a stolen-looking API key", 1)

print("== PHASE 1b: a signed-in operator uses the console (must stay quiet)")
for p in ["/", "/api/alerts", "/api/alerts/groups?limit=50", "/api/identity/risk", "/api/logs/query?q=error OR failed", "/api/logs/query?q=admin"]:
    try: ADMIN.get(B + p, timeout=5)
    except Exception: pass
shot("signed-in operator browses and searches 6 pages", 6)
print("== PHASE 2: the admin sets a decoy, the same attacker comes back")
def mint(kind):
    r = ADMIN.post(B + "/api/canaries", json={"kind": kind, "label": "decoy " + kind})
    try: j = r.json()
    except Exception: j = {}
    v = j.get("value") or j.get("Value")
    if not v: print(f"  (mint {kind} failed: HTTP {r.status_code} {str(j)[:200] or r.text[:200]})")
    return v
route = mint("decoy-route"); key = mint("api-key")
before = titles()
try:
    if route: A.get(B + route, timeout=5)
except Exception: pass
shot(f"attacker opens the decoy page the admin planted", 1)
if key: A.headers["Authorization"] = "Bearer " + key
try: A.get(B + "/api/alerts", timeout=5)
except Exception: pass
A.headers.pop("Authorization", None)
shot("attacker uses the planted fake key", 1)
