"""Rewrites 'this field OR that field' selections (a list of maps), which the product's parser drops, into one selector each. For measuring only."""
import fnmatch, glob, re, sys, yaml
n = done = 0
q = lambda v: "null" if v is None else "'" + str(v).replace("'", "''") + "'" if not isinstance(v, (bool, int, float)) else str(v).lower()
def emit(m):
    out = ""
    for f, v in m.items():
        out += f"        {f}:" + (" " + q(v) + "\n" if not isinstance(v, list) else "\n" + "".join(f"            - {q(x)}\n" for x in v))
    return out
for path in glob.glob(sys.argv[1] + "/**/*.yml", recursive=True):
    try: d = yaml.safe_load(open(path, encoding="utf-8"))
    except yaml.YAMLError: continue
    det = d.get("detection") if isinstance(d, dict) else None
    if not isinstance(det, dict) or not isinstance(det.get("condition"), str): continue
    n += 1; sel = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
    if not any(isinstance(v, list) and any(isinstance(x, dict) for x in v) for v in sel.values()): continue
    parts, text = {}, ""
    for i, (k, v) in enumerate(sel.items()):
        if isinstance(v, dict): v = [v]
        if not all(isinstance(x, dict) for x in v): parts[k] = [f"kw{i}"]; text += f"    kw{i}:\n" + "".join(f"        - {q(x)}\n" for x in v); continue
        parts[k] = []
        for j, m in enumerate(v): parts[k].append(f"s{i}x{j}"); text += f"    s{i}x{j}:\n" + emit(m)
    one = lambda k: parts[k][0] if len(parts[k]) == 1 else "(" + " or ".join(parts[k]) + ")"
    def many(m):
        ks = [k for k in parts if m[2] == "them" and not k.startswith("_") or fnmatch.fnmatchcase(k, m[2])]
        return "(" + (" and " if m[1] == "all" else " or ").join(one(k) for k in ks) + ")"
    cond = re.sub(r"\b(1|all) of ([\w*]+)", many, det["condition"])
    cond = re.sub(r"\b[\w]+\b", lambda m: one(m[0]) if m[0] in parts else m[0], cond)
    ls = d.get("logsource") or {}
    open(path, "w", encoding="utf-8", newline="\n").write(f"title: {q(d['title'])}\nid: {d['id']}\nstatus: test\nlevel: {d.get('level', 'medium')}\nlogsource:\n" + "".join(f"    {k}: {v}\n" for k, v in ls.items() if k in ("product", "service", "category")) + f"detection:\n{text}    condition: {cond}\n")
    done += 1
print(f"rules read {n}, of which {done} use the 'or' list the parser drops")
