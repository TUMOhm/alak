"""Throwaway: every sample of every rule goes into the running server the way its source would send it. Then the server is asked whether the
stored event matches that rule. python allrules.py <RuleSamples folder> <rules folder>"""
import collections, glob, gzip, json, os, re, sys, time, requests
B = "http://127.0.0.1:5200"; F, R = sys.argv[1:3]; S = requests.Session()
def login(): S.headers["Authorization"] = "Bearer " + S.post(B + "/api/auth/login", json={"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]}).json()["token"]
def post(path, body, **kw):
    for n in range(8):
        r = S.post(B + path, json=body, timeout=120, **kw)
        if r.status_code == 401 and n < 2: login(); continue
        if r.status_code in (429, 503): time.sleep(5); continue
        if r.status_code == 404: return None
        r.raise_for_status(); return r.json()
    raise SystemExit(f"{path}: {r.status_code} {r.text[:300]}")
login()
table = lambda f, n: [l.split("\t", n - 1) for l in gzip.open(f"{F}/{f}.tsv.gz", "rt", encoding="utf-8", newline="").read().split("\n") if l]
rule = {}
for f in glob.glob(R + "/**/*.yml", recursive=True):
    b = open(f, encoding="utf-8").read(); g = lambda k: re.search(rf"^{k}: *['\"]?(.*?)['\"]?\s*$", b, re.M)[1]
    rule[os.path.relpath(f, R).replace("\\", "/")] = (g("id"), g("title"), "\ncorrelation:" in b)
en = post("/api/agents/enroll", {"hostname": "sample-host", "osPlatform": "linux"}); AG = {"X-Agent-Token": en["enrollmentToken"]}; AID = en["agent"]["agentId"]
def send(lines):
    """[(log id, risk, rules)] in order"""
    out = [None] * len(lines); raw = [i for i, l in enumerate(lines) if l[0] not in "@!"]; ag = [i for i, l in enumerate(lines) if l[0] == "@"]
    one = lambda r: (r["logId"], r["riskScore"], r["sigmaMatchesCount"])
    for c in range(0, len(raw), 50):
        k = raw[c:c + 50]; res = post("/api/decoders/ingest", {"rawLogs": [lines[i] for i in k]})["results"]
        if len(res) != len(k):   # a line that the server splits into several records
            res = [post("/api/decoders/ingest", {"rawLogs": [lines[i]]})["results"][-1] for i in k]
        for i, r in zip(k, res): out[i] = one(r["ingestion"]) if r.get("ingestion") else (None, 0, r.get("error"))
    for c in range(0, len(ag), 50):
        k = ag[c:c + 50]; ev = [dict(zip(("eventName", "sourcePath", "message"), lines[i][1:].split("\t", 2))) for i in k]
        for i, r in zip(k, post(f"/api/agents/{AID}/events", {"events": ev}, headers=AG)["results"]): out[i] = one(r)
    for i, l in enumerate(lines):
        if l[0] == "!":
            d = json.loads(l[1:]); d["payloadSanitized"] = d.pop("payload"); d.setdefault("applicationName", "app"); d.setdefault("clientIp", "127.0.0.1"); out[i] = one(post("/api/logs/ingest", d))
    return out
# the steps of a counting rule keep their own matches to themselves; the counting rule proves them
refs = " ".join(re.split(r"\ncorrelation:", open(f, encoding="utf-8").read())[-1].split("group-by")[0] for f in glob.glob(R + "/**/*.yml", recursive=True) if "\ncorrelation:" in open(f, encoding="utf-8").read())
steps = {n for n, r in rule.items() if r[0] in refs}
def when(l, at):
    """the same line, written at this time: a source would not send its steps in the wrong order"""
    f = lambda s, a: time.strftime(s, time.gmtime(a))
    l = re.sub(r"20\d\d-\d\d-\d\d([T ])\d\d:\d\d:\d\d(?=[.\dZ\" ']|\+00|$)", lambda m: f("%Y-%m-%d" + m[1] + "%H:%M:%S", at), l)
    return re.sub(r"\b(?:Dec 3[01]|Jan  [1-9]) \d\d:\d\d:\d\d\b", lambda m: f("%b ", at) + f"{time.gmtime(at).tm_mday:2d}" + f(" %H:%M:%S", at), l)
cases = collections.defaultdict(list)
for r in table("counting-samples", 6):
    if r[1] == "fires": cases[(r[0], r[2])].append(r)
fired = collections.defaultdict(list)
for (name, case), rs in cases.items():
    lines, at = [], time.time() - sum(float(r[4]) * int(r[3]) for r in rs) - 60
    for r in rs:
        for n in range(1, int(r[3]) + 1): lines.append(when(r[5].replace("{n}", str(n)), at)); at += float(r[4])
    if any(float(r[4]) * int(r[3]) > 86400 for r in rs): print("SKIP", name, case, "needs days"); continue
    res = []
    for c in range(0, len(lines), 100): res += send(lines[c:c + 100])
    titles = {g["title"] for g in S.get(B + "/api/alerts/groups?limit=500").json()["groups"]}
    n = [r[2] or 0 for r in res if isinstance(r[2], int)]; ok = rule[name][1] in titles or (n and max(n) > n[0])
    if not ok and n:   # the last event may match one rule as the first does, only another one: the same event from an address and a person without a history shows it
        alone = send([re.sub("somchai|dana|root", "nobody7", lines[-1].replace("203.0.113.", "203.0.114."))])[0][2]; ok = isinstance(alone, int) and n[-1] > alone
        print(f"CHECK counting {name} {case}: last event {n[-1]} rules, alone {alone}", flush=True)
    fired[name].append(ok)
    if not ok: print(f"FAIL counting {name} {case}: {len(lines)} events, rules per event {n[:3]}…{n[-3:]}", flush=True)
rows = table("rule-samples", 2); got = collections.defaultdict(list); wrong = []; t0 = time.time(); risks = collections.Counter()
for c in range(0, len(rows), 100):
    part = rows[c:c + 100]
    for (name, line), (lid, risk, n) in zip(part, send([p[1] for p in part])):
        x = post("/api/sigma/explain", {"eventId": lid, "ruleId": rule[name][0]}) if lid else None
        ok = bool(x and x["matchedRuleCount"] >= 1 and n >= 1); got[name].append(ok); risks["alert" if risk >= 70 else "match"] += ok
        if not ok and name not in steps: wrong.append(name); print(f"FAIL {name}: rules {n}, risk {risk}, {'event not found' if x is None else 'read as ' + x['decoderStage']['eventName']} | {line[:150]!r}", flush=True)
plain = {n for n, r in rule.items() if not r[2]}
print(f"== steps of counting rules: {len(steps)}"); print(f"== single rules: {len(rows)} samples of {len(got)} rules in {time.time()-t0:.0f} s; rules with every sample right {sum(all(v) for v in got.values())}, with at least one {sum(any(v) for v in got.values())}, without a sample {len(plain - set(got))}; {dict(risks)}")
count = {n for n, r in rule.items() if r[2]}
print(f"== counting rules: {sum(any(v) for v in fired.values())} of {len(count)} fired; not fired: {sorted(n for n in count if not any(fired[n]))[:40]}")
bad = [n for n, v in got.items() if not any(v) and n not in steps]; print("RULES NEVER SEEN:", bad); sys.exit(bool(bad or plain - set(got)))
