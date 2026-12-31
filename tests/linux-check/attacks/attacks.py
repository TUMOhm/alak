"""Sends logs line by line through the running server and prints what it did with them.
usage: attacks.py evtx <folder of .evtx.xml> | lines <name> <file> [address] | web | quiet <name> <file>"""
import collections, glob, json, os, re, sys, requests
B = "http://127.0.0.1:5200"; H = {"Authorization": "Bearer " + requests.post(B + "/api/auth/login", json={"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]}).json()["token"]}
S = requests.Session(); S.headers.update(H)
def send(lines):
    out = []
    for i in range(0, len(lines), 100):
        r = S.post(B + "/api/decoders/ingest", json={"rawLogs": lines[i:i + 100]}, timeout=120)
        if r.status_code != 200: print("     refused", r.status_code, r.text[:200]); out += [("REFUSED", 0, 0, [])] * len(lines[i:i + 100]); continue
        for x in r.json()["results"]: g = x.get("ingestion") or {}; out.append((x.get("eventName"), g.get("riskScore") or 0, g.get("sigmaMatchesCount") or 0, x))
    return out
def verdict(res): return "ALERT" if any(r[1] >= 70 for r in res) else "match" if any(r[2] for r in res) else "score" if any(r[1] for r in res) else "miss "
def titles(): return collections.Counter(g["title"] for g in S.get(B + "/api/alerts/groups?limit=500").json()["groups"])
mode = sys.argv[1]
if mode == "rules":
    j = S.get(B + "/api/sigma/rules").json(); print("     active rules", j["activeRuleCount"]); r = S.get(B + "/api/sigma/external/report").json(); print("     outside rules:", {k: v for k, v in r.items() if isinstance(v, int)}); sys.exit()
if mode == "evtx":
    tally = collections.defaultdict(collections.Counter)
    for f in sorted(glob.glob(sys.argv[2] + "/**/*.xml", recursive=True)):
        ev = re.findall(r"<Event[ >].*?</Event>", open(f, encoding="utf-8", errors="replace").read(), re.S)[:400]
        if not ev: continue
        res = send(ev); v = verdict(res); folder = os.path.relpath(f, sys.argv[2]).split(os.sep)[0]; tally[folder][v] += 1
        ids = collections.Counter(re.search(r"<EventID[^>]*>(\d+)", e)[1] for e in ev if re.search(r"<EventID[^>]*>(\d+)", e))
        print(f"{v} | {folder} | {os.path.basename(f)[:90]} | {len(ev)} events | ids {dict(ids.most_common(5))}")
    for k, c in tally.items(): print("TALLY", k, dict(c))
    print("TALLY all", dict(sum(tally.values(), collections.Counter())))
elif mode in ("lines", "quiet"):
    ls = [l.rstrip("\n") for l in open(sys.argv[3], encoding="utf-8", errors="replace") if l.strip()]
    if sys.argv[3].endswith(".xml"): ls = re.findall(r"<Event[ >].*?</Event>", "\n".join(ls), re.S)
    if len(sys.argv) > 4: ls = [l.replace("127.0.0.1", sys.argv[4]) for l in ls]
    ls = ls[:20000]; before = titles(); res = send(ls)
    print(f"{verdict(res)} | {sys.argv[2]} | {len(ls)} lines, {sum(r[1] >= 70 for r in res)} reach the alert score, {sum(r[2] > 0 for r in res)} match a rule | decoded as {dict(collections.Counter(r[0] for r in res).most_common(4))}")
    for t in titles() - before: print("     new alert:", t)
    if mode == "quiet":
        risky = collections.defaultdict(list)
        for l, r in zip(ls, res):
            if r[1] >= 40: risky[(r[0], r[1], r[2])].append((l, r[3]))
        print("     entries with a risk of 40 or more:", {f"{k[0]} risk {k[1]} rules {k[2]}": len(v) for k, v in risky.items()})
        for k, v in sorted(risky.items(), key=lambda x: -len(x[1]))[:4]: print("     EXAMPLE", k, json.dumps(v[0][1].get("ingestion"), ensure_ascii=False)[:900], "|", re.sub(r"\s+", " ", v[0][0])[:700])
        r = S.get(B + "/api/identity/risk"); print("     IDENTITIES", r.status_code, r.text[:3000])
        for l, r in [(l, r) for l, r in zip(ls, res) if r[1] >= 70][:12]: print("     FALSE ALARM", r[0], r[1], re.sub(r"\s+", " ", l)[:420])
elif mode == "samples":  # every sample line of every decoder pack
    for f in sorted(glob.glob(sys.argv[2] + "/*.samples.txt")):
        ls = [l.rstrip("\n") for l in open(f, encoding="utf-8", errors="replace") if l.strip() and l[0] != "#"]; before = titles(); res = send(ls)
        print(f"SAMPLES | {os.path.basename(f)[:-12]} | {len(ls)} lines | highest {max([r[1] for r in res] or [0])}, {sum(r[1] >= 40 for r in res)} at 40 or more, {sum(r[1] >= 70 for r in res)} at 70 or more | {dict(collections.Counter(r[0] for r in res).most_common(3))} | new alerts: {sorted(set(titles() - before))}")
elif mode == "severity":  # what the ledger itself says, by source of the event
    c = collections.Counter(); threats = collections.Counter()
    for f in glob.glob(sys.argv[2] + "/**/tumlog_*.jsonl", recursive=True):
        for l in open(f, encoding="utf-8", errors="replace"):
            try: e = {k.lower(): v for k, v in json.loads(l).items()}
            except ValueError: c["not JSON"] += 1; continue
            e = {k.lower(): v for k, v in e["entry"].items()} if isinstance(e.get("entry"), dict) else e
            win = str(e.get("payloadsanitized", "")).startswith(("WindowsEvent", "<Event")); c[("Windows" if win else "other", str(e.get("severity")))] += 1
            for t in e.get("securitythreats") or []: t = {k.lower(): v for k, v in t.items()}; threats[("Windows" if win else "other", e.get("eventname"), t.get("matchedpattern"), str(t.get("suspicioussnippet"))[:60])] += 1
    print("     SEVERITY in the ledger:", dict(c))
    for k, v in threats.most_common(15): print("     THREAT", v, k)
else:
    n = iter(range(10, 250)); log = lambda uri, ua="Mozilla/5.0", code=200: f'198.51.100.{next(n)} - - [31/Dec/2026:10:00:00 +0700] "GET {uri} HTTP/1.1" {code} 512 "-" "{ua}"'
    bad = [l.rstrip("\n").split("\t") for l in open(os.path.dirname(__file__) + "/web_attacks.tsv", encoding="utf-8") if l.strip() and l[0] != "#"]
    c = collections.Counter()
    for name, uri, *ua in bad: r = send([log(uri, *ua)]); v = verdict(r); c[v] += 1; print(f"{v} | {name} | {r[0][0]} {r[0][1]} | {uri[:90]} {ua or ''}")
    print("TALLY web payloads", dict(c))
