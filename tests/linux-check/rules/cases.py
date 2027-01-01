"""Writes one case per value of every condition of every rule (it must match), and one per part taken away or per exception (it must not).
New rule? Nothing to do, unless it has a regular expression: then add a sample to RE. usage: cases.py <rules folder> <out.json>"""
import glob, itertools, json, os, re, sys, yaml
RE = {"ai_agent_credential_exfiltration.selection_dotenv": ["GET /prod.env x", "cat .envrc", "GET /.env.local x"], "ai_agent_credential_exfiltration.filter_dotenv_plain": ["import.meta.env used here"],
 "ai_agent_unauthorized_tool_abuse.selection_delete_system": ["rm -rf /", "rm -rf /etc", "rm -rf /srv/a /var/log/audit", 'rm -rf "/usr"', "rm -rf /home/*"],
 "event_log_clearing.selection_quoted": ['"C:\\Windows\\System32\\wevtutil.exe" cl Security', 'wevtutil.exe clear-log System '],
 "vssadmin_shadow_copy_deletion.selection_quoted": ['"C:\\Windows\\System32\\vssadmin.exe" delete shadows /all', '"C:\\Windows\\System32\\wbem\\WMIC.exe" shadowcopy delete', '"wbadmin.exe" delete catalog', '"C:\\Windows\\System32\\bcdedit.exe" /set {default} recoveryenabled No'],
 "php_error_in_upload_dir.selection": ["PHP Fatal error: x in /var/www/html/uploads/a.php:3", "PHP Warning: x in C:\\web\\media\\a.phtml on line 3"],
 "php_webroot_webshell_drop.selection": ["/var/www/html/uploads/a.php", "/srv/www/x/media/2026/a.phtml", "C:\\inetpub\\wwwroot\\files\\a.php5", "/var/www/html/cache/a.php.jpg"]}
RE |= {"web_cloud_metadata_request.sel_request": [m + " /a" for m in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")],
 "web_proc_shell_spawn.filter_ci": ["jenkins", "C:\\ci\\gitlab-runner", "runner", "buildkite-agent"],
 "file_renamed_with_extra_ending.sel_extra": ["rename from '/srv/share/plan.docx' to '/srv/share/plan.docx.qzxw'"],
 "file_renamed_with_extra_ending.sel_known": ["rename from '/srv/share/plan.docx' to '/srv/share/other.%s'" % x for x in ("locked", "encrypted", "crypted", "crypt", "ransom")],
 "file_renamed_with_extra_ending.filter_rotation": ["rename from '/var/log/app.log' to '/var/log/app.log.%s'" % x for x in ("1", "old", "bak", "gz", "bz2", "xz", "zst", "tmp", "part")]}
RE |= {"psexec_service_on_host.selection_pipes": ["PipeName=\\mysvc-WKST01-4242-stdin Image=System", "PipeName=\\PSEXESVC-WKST01-4242-stderr"],
 "registry_run_key_suspicious_target.selection_target": ["TargetObject=HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\a Details=" + x for x in ("rundll32.exe C:\\x\\a.dll,Start", "C:\\Windows\\System32\\mshta.exe http://x", "powershell -enc AAAA", "C:\\Users\\Public\\a.exe", "C:\\Windows\\Temp\\a.exe")],
 "registry_run_key_suspicious_target.selection_wmi": ["Image=C:\\Windows\\system32\\wbem\\wmiprvse.exe TargetObject=HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\a"],
 "registry_run_key_suspicious_target.filter_installer": ['TargetObject=HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\wextract_cleanup0 Details=rundll32.exe C:\\Windows\\system32\\advpack.dll,DelNodeRunDLL32 "C:\\Users\\a\\AppData\\Local\\Temp\\IXP000.TMP\\"'],
 "security_product_alert.sangfor": ["SQL Injection"], "security_product_alert.huawei": ["HTTP.SQL.Injection"]}
FIELDS = {"Severity", "EventName", "PayloadSanitized", "RequestPath", "UserId", "ClientIp", "ApplicationName"}
def dnf(cond):
    """'a or (b and not c)' -> [[('a',True)], [('b',True),('c',False)]]"""
    tok = re.findall(r"\(|\)|[\w*]+", cond); pos = 0
    def peek(): return tok[pos] if pos < len(tok) else None
    def take(): nonlocal pos; pos += 1; return tok[pos - 1]
    def disj():
        r = conj()
        while peek() == "or": take(); r = r + conj()
        return r
    def conj():
        r = atom()
        while peek() == "and": take(); s = atom(); r = [a + b for a in r for b in s]
        return r
    def atom():
        t = take()
        if t == "(": r = disj(); take(); return r
        if t == "not": n = take(); assert n != "(", cond; return [[(n, False)]]
        return [[(t, True)]]
    return disj()
def options(slug, name, sel):
    """for each field of one selection: every (field, sample) that satisfies it"""
    out = []
    for key, v in sel.items():
        f, *mods = key.split("|"); vals = [str(x) for x in (v if isinstance(v, list) else [v])]
        if "re" in mods: vals = RE.get(f"{slug}.{name}") or sys.exit(f"no sample for the regular expression in {slug}.{name}: add one to RE")
        elif "cidr" in mods: vals = [x.split("/")[0].replace("127.0.0.0", "127.0.0.9") for x in vals]
        elif "endswith" in mods: vals = ["C:\\x" + x if x.startswith("\\") else "/usr" + x if x.startswith("/") else "x" + x for x in vals]
        elif "startswith" in mods: vals = [x + "x" for x in vals]
        elif "all" in mods: vals = [" ".join(vals)]
        elif "contains" in mods and f != "PayloadSanitized": vals = ["203.0.113.7" if x == "." else "2001:db8::7" if x == ":" else x + "/x" for x in vals]
        out.append([(f, x) for x in vals])
    return out
def event(pairs):
    e = {"EventName": "TEST.EVENT", "attrs": {}}; text = []
    for f, v in pairs:
        if f == "PayloadSanitized": text.append(v)
        elif f in FIELDS: e[f] = v
        else: e["attrs"][f] = v
    e["PayloadSanitized"] = "line: " + " ".join(text) + " ."; return e
cases = []; total = 0
for path in sorted(glob.glob(sys.argv[1] + "/**/*.yml", recursive=True)):
    r = yaml.safe_load(open(path, encoding="utf-8")); slug = os.path.basename(path)[:-4]
    if "correlation" in r: continue
    d = {k: v for k, v in r["detection"].items() if k != "condition"}; total += 1; add = lambda what, exp, pairs: cases.append({"rule": r["id"], "slug": slug, "what": what, "expect": exp, "event": event(pairs)})
    terms = dnf(r["detection"]["condition"])
    for term in terms:
        pos = [n for n, y in term if y]; opts = [o for n in pos for o in options(slug, n, d[n])]; first = [o[0] for o in opts]
        for i, o in enumerate(opts):
            for v in o: add(f"{'+'.join(pos)}: {v[0]}={v[1][:70]}", True, first[:i] + [v] + first[i + 1:])
        for n, y in term:   # an exception, alone against this term: it must win
            if not y and len(terms) == 1 or not y and slug in ("ad_kerberoasting_service_ticket", "mimikatz_lsass_read"):
                for v in itertools.chain(*options(slug, n, d[n])): add(f"exception {n}: {v[0]}={v[1][:70]}", False, [p for p in first if p[0] != v[0]] + [v])
        if len(opts) > 1:   # every part is needed
            for i in range(len(opts)): add(f"{'+'.join(pos)} without {opts[i][0][0]}", None if len(terms) > 1 else False, first[:i] + first[i + 1:])
    add("an ordinary line", False, [("PayloadSanitized", "user somchai opened page 2 of the shop")])
cases = [c for c in cases if c["expect"] is not None]
json.dump(cases, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False)
print(f"{total} rules, {len(cases)} cases: {sum(c['expect'] for c in cases)} must match, {sum(not c['expect'] for c in cases)} must not")
