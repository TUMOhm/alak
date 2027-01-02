"""Weak signs of one person on several devices must become one alert with the way in order; the same signs of several people, or one sign many times, must not."""
import collections, datetime, gzip, itertools, os, random, re, sys, time, requests
B = "http://127.0.0.1:5200"; S = requests.Session(); R = random.Random(7); N = itertools.count(1)
S.headers["Authorization"] = "Bearer " + S.post(B + "/api/auth/login", json={"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]}).json()["token"]
P = sys.argv[1]; bad = 0
def iso(s): return s.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
def dress(line, user, at, own):  # the recorded line, of another person, on another device, now
    line = re.sub(r"\bsomchai\b", user, line)
    line = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?", iso(at), line)
    line = re.sub(r"(<Computer>)[^<]*", rf"\g<1>pc-{own}.example.com", line)
    def ip(m): a = m[0].split("."); return m[0] if a[0] in ("0", "127", "255") else ".".join(a[:2] + [str(own // 250), str(own % 250 + 1)]) if a[0] in ("10", "172", "192") else f"{a[0]}.{a[1]}.{a[2]}.{own % 250 + 1}"
    return re.sub(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", ip, line)
def send(line):
    r = S.post(B + "/api/decoders/ingest", json={"rawLogs": [line]}, timeout=60); x = r.json()["results"][0] if r.ok else {}; g = x.get("ingestion") or {}
    global last; last = g.get("logId") or x.get("logId"); return x.get("eventName"), g.get("riskScore") or 0, g.get("sigmaMatchesCount") or 0
def paths():
    j = S.get(B + "/api/logs/query?limit=500&query=ATTACK.PATH").json(); rows = next((v for v in j.values() if isinstance(v, list)), []) if isinstance(j, dict) else j
    return {x["logId"]: str(x.get("payloadSanitized") or x) for x in rows if "ATTACK.PATH" in str(x.get("eventName"))}   # the newest 500 events only
def check(ok, name, more=""):
    global bad; bad += not ok; print("PASS" if ok else "FAIL", "|", name, "|", more)
names_user = set(open(os.path.dirname(os.path.abspath(__file__)) + "/path_rules.txt").read().split())
best = {}
for l in gzip.open(P + "/tests/Tum.Log.Tests/Fixtures/RuleSamples/rule-samples.tsv.gz", "rt", encoding="utf-8"):
    if "\t" not in l or l[0] == "#": continue
    rule, line = l.rstrip("\n").split("\t", 1); f = P + "/rules/" + rule
    if rule in best or rule not in names_user or "correlation" in rule or not re.search(r"\bsomchai\b", line) or not re.search(r"\d{4}-\d\d-\d\dT", line) or not os.path.exists(f): continue
    t = open(f, encoding="utf-8").read(); lv = re.search(r"^level:\s*(\w+)", t, re.M)[1]; k = re.search(r"attack\.(t\d+)", t)
    if lv in ("medium", "high") and k: best[rule] = (k[1], line)
now = lambda: datetime.datetime.now(datetime.timezone.utc)
weak = []; one_only = len(sys.argv) > 2
if one_only: best = dict(list(best.items())[:40])
for rule, (k, line) in best.items():
    n = next(N); e, risk, m = send(dress(line, f"probe{n}", now(), n))
    if m and risk < 70: weak.append((k, rule, line))
print(f"     {len(best)} recorded signs of one person, {len(weak)} match a rule without an alert"); kinds = {k: (r, l) for k, r, l in weak}; names = sorted(kinds); print("     kinds", len(names))
if one_only:  # one person, for the look at the console
    for j, k in enumerate(names[:5]): send(dress(kinds[k][1], "somchai", now() - datetime.timedelta(minutes=50 - 9 * j), 900 + j))
    sys.exit()
check(len(names) >= 8, "enough weak signs to draw from", len(names)); time.sleep(3); got = collections.Counter(); seen = set(paths()); all_ = {}; ends = []
for i in range(40):  # people who leave 5 different weak signs on 5 devices
    R.shuffle(names); who = f"walker{i:02}"; start = now() - datetime.timedelta(minutes=50)
    for j, k in enumerate(names[:5]): send(dress(kinds[k][1], who, start + datetime.timedelta(minutes=9 * j), next(N) + 1000))
    ends.append(last); time.sleep(.4); new = {k: v for k, v in paths().items() if k not in seen}; seen |= set(new); all_.update(new); got[len(new)] += 1
check(got[1] >= 32 and not [k for k in got if k > 1], "five weak signs of one person on five devices: one alert", dict(got))
one = next(iter(all_.values()), ""); times = re.findall(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)Z", one, re.M)
check(len(times) >= 3 and times == sorted(times), "the alert shows the way in order of time", "\n" + one)
r0 = time.time(); ways = [S.get(B + f"/api/logs/{x}/trace", timeout=60) for x in ends[:10]]; took = (time.time() - r0) / 10
js = [w.json() if w.ok else {} for w in ways]; lens = [len(j.get("computers") or []) for j in js]; sizes = [len(j.get("steps") or []) for j in js]
check(sum(s >= 3 for s in sizes) >= 8, "tracing back the last event finds the other devices", f"steps {sizes}, computers {lens}, {took:.1f} s each, status {[w.status_code for w in ways][:3]}"); print("    ", str(js[0])[:1500])
check(S.get(B + "/api/logs/no-such-event/trace").status_code == 404, "an unknown event: 404"); check(requests.get(B + f"/api/logs/{ends[0]}/trace").status_code == 401, "nobody traces without signing in")
for i, k in enumerate(names[:25]): send(dress(kinds[k][1], f"other{i:02}", now(), next(N) + 3000))
for k in names[:3]:
    for _ in range(40): send(dress(kinds[k][1], f"again{k}", now(), 4000 + int(k[1:5])))
time.sleep(5); new = [p for k, p in paths().items() if k not in seen]
check(not new, "the signs of different people, and one sign 40 times: no alert", new[:2])
g = S.get(B + "/api/alerts/groups?limit=500").json()["groups"]; check(any("ttack path" in x["title"] for x in g), "the alert is in the list of the console", [x["title"] for x in g if "ttack path" in x["title"]][:3])
sys.exit(bad > 0)
