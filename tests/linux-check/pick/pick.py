"""From hits.tsv: does each outside rule fire on its own published sample, which are noisy on everyday logs, and which quiet ones add detection."""
import collections, os, re, sys
D = sys.argv[1]; info = {}; files = {}; cur = None
for l in open(D + "/hits.tsv", encoding="utf-8"):
    p = l.rstrip("\n").split("\t")
    if p[0] == "F": cur = files.setdefault(p[1], {})
    else: cur[p[1]] = int(p[2]); info[p[1]] = p[3].split("|")
kind = lambda k: {f: h for f, h in files.items() if f.startswith(k + "/")}
quiet, rec, reg = kind("quiet"), kind("recordings"), kind("regression")
noisy = collections.Counter()
for h in quiet.values(): noisy.update(h)
own = {os.path.basename(f)[:36]: h for f, h in reg.items()}
good = {r for r, h in own.items() if r in h}
print(f"OWN SAMPLE: {len(good)} of {len(own)} rules fire on the sample published with them")
bad = [r for r in own if r not in good]; print("  silent on their own sample, by folder:", dict(collections.Counter(next((re.sub(r'^regression/', '', os.path.dirname(os.path.dirname(f))) for f in reg if r in f), '?') for r in bad).most_common(25)))
out = {r for r in info if info[r][2] != "built-in"}
print(f"NOISY: {len([r for r in noisy if r in out])} outside rules and {len([r for r in noisy if r not in out])} built-in rules fire on everyday logs; worst:")
for r, c in noisy.most_common(25): print("  ", c, info[r])
bi = {f for f, h in rec.items() if any(info[r][2] == "built-in" and info[r][0] in ("High", "Critical", "Medium") for r in h)}
print(f"RECORDINGS: {len(rec)}; the built-in rules see {len(bi)}")
strong = [r for r in out if info[r][0] in ("High", "Critical") and r not in noisy]
cover = {r: {f for f, h in rec.items() if r in h} for r in strong}
allc = set().union(*cover.values()) if cover else set(); print(f"QUIET AND STRONG outside rules (high or critical, silent on everyday logs): {len(strong)}, of which {sum(1 for r in strong if cover[r])} fire on a recording; with them {len(allc | bi)} of {len(rec)} recordings are seen")
seen = set(bi); i = 0
print("PICK, in order of what each adds:")
while True:
    r = max(cover, key=lambda r: (len(cover[r] - seen), r in good), default=None)
    if r is None or not cover[r] - seen: break
    seen |= cover[r]; i += 1; print(f"  {i:3} {len(seen):4} seen | {info[r][0]} | {info[r][1]} | {info[r][2]} | own sample {'yes' if r in good else 'no' if r in own else '-'}")
print("STILL UNSEEN:"); [print("  ", f[len('recordings/'):]) for f in sorted(rec) if f not in seen]
web = kind("web"); wb = {f for f, h in web.items() if any(info[r][2] == "built-in" for r in h)}; wo = {f for f, h in web.items() if any(r in strong or (r in out and r not in noisy and info[r][0] == "Medium") for r in h)}
print(f"WEB: {len(web)} payloads; built-in rules see {len(wb)}, quiet outside rules {len(wo)}, together {len(wb | wo)}; unseen:", sorted(f[4:-4] for f in web if f not in wb | wo))
json_out = open(D + "/strong.txt", "w", encoding="utf-8"); [json_out.write(f"{r}\t{len(cover[r])}\t{r in good}\t{'|'.join(info[r])}\n") for r in strong]
