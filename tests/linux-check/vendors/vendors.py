"""PR 476 through the running server: what each security product rates high must alert, everything lower must stay quiet, refused sign-ins count."""
import json, os, re, sys, time, requests
B = "http://127.0.0.1:5200"; S = requests.Session(); bad = 0
S.headers["Authorization"] = "Bearer " + S.post(B + "/api/auth/login", json={"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]}).json()["token"]
F = sys.argv[1]; ls = lambda f: [l.rstrip("\n") for l in open(f"{F}/{f}", encoding="utf-8") if l.strip() and l[0] != "#"]
def send(lines):
    r = S.post(B + "/api/decoders/ingest", json={"rawLogs": lines}, timeout=60); r.raise_for_status(); return r.json()["results"]
def groups(): return S.get(B + "/api/alerts/groups?limit=500").json()["groups"]
def check(ok, what): global bad; bad += not ok; print(("ok   " if ok else "FAIL ") + what)
def sub(l, *p):
    for a, b in p: assert a in l, (a, l[:200]); l = l.replace(a, b)
    return l
def js(l, **kv):
    d = json.loads(l)
    for k, v in kv.items():
        *path, last = k.split("__"); o = d
        for x in path: o = o[x]
        o[last] = v
    return json.dumps(d, ensure_ascii=False, separators=(",", ":"))
H, Q = "alerts", "quiet"; C = []; add = lambda want, name, line: C.append((want, name, line))
cs = ls("crowdstrike-falcon-json.jsonl"); add(H, "CrowdStrike high", cs[0]); add(H, "CrowdStrike critical", cs[1])
for n, w in (("Medium", 3), ("Low", 2), ("Informational", 1)): add(Q, "CrowdStrike " + n, js(cs[0], event__SeverityName=n, event__Severity=w))
s1 = ls("sentinelone-cef.samples.txt"); add(H, "SentinelOne CEF 9", s1[0]); add(H, "SentinelOne CEF 7", s1[1]); add(Q, "SentinelOne CEF 5", sub(s1[0], ("|9|", "|5|"))); add(Q, "SentinelOne CEF 2", sub(s1[0], ("|9|", "|2|")))
sj = ls("sentinelone-json.jsonl"); add(H, "SentinelOne JSON malicious", sj[0]); add(Q, "SentinelOne JSON suspicious", js(sj[0], threatInfo__confidenceLevel="suspicious"))
md = ls("m365-defender-alerts.jsonl")[0]; add(H, "Defender high", md); [add(Q, "Defender " + s, js(md, severity=s)) for s in ("medium", "low", "informational")]
su = ls("suricata-eve-json.jsonl"); add(H, "Suricata priority 1", su[0]); add(Q, "Suricata priority 2", su[1]); add(Q, "Suricata priority 3", su[2]); add(Q, "Suricata not suspicious", su[3]); add(Q, "Suricata protocol decode, priority 1", su[4])
fg = ls("fortigate-syslog.samples.txt"); add(Q, "FortiGate allowed traffic", fg[0]); add(H, "FortiGate IPS critical", fg[1]); add(H, "FortiGate IPS high", sub(fg[1], ('severity="critical"', 'severity="high"'))); add(Q, "FortiGate VPN up", fg[2])
for s in ("medium", "low", "info"): add(Q, "FortiGate IPS " + s, sub(fg[1], ('severity="critical"', f'severity="{s}"')))
add(H, "FortiGate virus (level warning is its default)", sub(fg[1], ('subtype="ips"', 'subtype="virus"'), ('eventtype="signature"', 'eventtype="infected"'), ('attack="Apache.Log4j.RCE"', 'virus="EICAR_TEST_FILE"')))
real = '<188>date=2026-04-15 time=10:06:00 devname="FGT-BKK-01" devid="FG200F0000000001" eventtime=1776247560000000000 tz="+0700" logid="0211008192" type="utm" subtype="virus" eventtype="infected" level="warning" vd="root" policyid=1 msg="File is infected." action="blocked" service="HTTP" sessionid=695 srcip=192.0.2.45 dstip=198.51.100.80 srcport=44356 dstport=80 srcintf="port2" dstintf="wan1" proto=6 direction="incoming" filename="eicar.com" virus="EICAR_TEST_FILE" viruscat="Virus" dtype="av-engine" crscore=50 craction=2 crlevel="critical"'
add(H, "FortiGate virus as the vendor's guide shows it (level=warning, no severity, crlevel=critical)", real); add(H, "FortiGate virus, no crlevel", sub(real, (" crscore=50 craction=2 crlevel=\"critical\"", ""))); add(Q, "FortiGate virus scan, file too large", sub(real, ('eventtype="infected"', 'eventtype="oversize"'), ('virus="EICAR_TEST_FILE" viruscat="Virus" ', ""), (' crscore=50 craction=2 crlevel="critical"', ""), ("File is infected.", "Size limit is exceeded.")))
add(Q, "FortiGate web filter block", sub(real, ('subtype="virus"', 'subtype="webfilter"'), ('eventtype="infected"', 'eventtype="ftgd_blk"')))
sg = ls("sangfor-ngaf-syslog.samples.txt"); add(H, "Sangfor critical", sg[1]); add(H, "Sangfor port scan, high", sg[0]); add(Q, "Sangfor medium", sub(sg[1], ("level=critical", "level=medium"))); add(Q, "Sangfor low", sub(sg[1], ("level=critical", "level=low"))); add(Q, "Sangfor refused connection, no attack", sub(sg[0], ('attack_type="Port Scan" ', "")))
cc = ls("checkpoint-cef.samples.txt"); add(Q, "Check Point accepted", cc[0]); add(H, "Check Point SmartDefense high", cc[1]); add(Q, "Check Point SmartDefense medium", sub(cc[1], ("|High|", "|Medium|"))); add(Q, "Check Point refused connection rated high", sub(cc[1], ("SmartDefense", "VPN-1 & FireWall-1")))
ck = ls("checkpoint-syslog-kv.samples.txt"); add(Q, "Check Point refused RDP rated high (key=value)", ck[0]); add(H, "Check Point IPS high (key=value)", sub(ck[0], ("VPN-1 & FireWall-1", "SmartDefense"))); add(Q, "Check Point refused (native)", ls("checkpoint-syslog-native.samples.txt")[0])
hw = ls("huawei-usg-syslog.samples.txt"); add(Q, "Huawei permitted", hw[0]); add(H, "Huawei IPS high", hw[1]); add(Q, "Huawei IPS medium", sub(hw[1], ("severity=high", "severity=medium"))); add(Q, "Huawei IPS low", sub(hw[1], ("severity=high", "severity=low")))
so = ls("sophos-firewall-kv.samples.txt"); add(Q, "Sophos allowed", so[0]); add(H, "Sophos IPS high", so[1]); add(Q, "Sophos IPS medium", sub(so[1], ('severity="High"', 'severity="Medium"'))); add(Q, "Sophos IPS warning", sub(so[1], ('severity="High"', 'severity="Warning"'))); add(H, "Sophos anti-virus critical", sub(so[1], ('log_type="IDP"', 'log_type="Anti-Virus"'), ('severity="High"', 'severity="Critical"')))
so2 = lambda ty, comp, st, pr, extra: f'<30>device="SFW" date=2026-04-15 time=10:04:30 timezone="+07" device_name="XGS2100" device_id=C010000000001 log_id=020703406001 log_type="{ty}" log_component="{comp}" log_subtype="{st}" priority={pr} {extra}'
net = "src_ip=203.0.113.66 dst_ip=198.51.100.15 protocol=\"TCP\" src_port=49880 dst_port=445"
for p in "12345": add(H if p in "12" else Q, f"Sophos IPS, guide form, rule_priority {p}", so2("IDP", "Signatures", "Drop", "Warning", f'idp_policy_id=1 fw_rule_id=7 user_name="" signature_id=1881 signature_msg="SERVER-SAMBA attempt" classification="Attempted Administrator Privilege Gain" rule_priority={p} {net} platform="Windows" category="server-samba" target="Server"'))
add(H, "Sophos virus found, priority=Critical", so2("Anti-Virus", "HTTP", "Virus", "Critical", 'fw_rule_id=1 user_name="arisa.t" iap=1 av_policy_name="" virus="EICAR-AV-Test" url="http://files.example.test/eicar.com" domainname="files.example.test" src_ip=192.0.2.30 src_port=51234 dst_ip=198.51.100.40 dst_port=80'))
add(Q, "Sophos virus scan, allowed", so2("Anti-Virus", "HTTP", "Allowed", "Information", 'fw_rule_id=1 url="http://files.example.test/a.zip" src_ip=192.0.2.30 dst_ip=198.51.100.40'))
atp = 'protocol="TCP" source_port=51234 destination_port=80 sourceip=192.0.2.30 destinationip=203.0.113.50 url=bad.example.test threatname=C2/Generic-A eventid=C7E26E6F execution_path="" event_type=Standard login_user="arisa.t"'
for st, pr in (("Alert", "Notice"), ("Drop", "Warning")): add(H, f"Sophos ATP {st}, priority={pr}", so2("ATP", "Web", st, pr, atp))
add(H, "Sophos sandbox, malicious", so2("Sandbox", "Web", "Denied", "Critical", 'user_name="arisa.t" src_ip=192.0.2.30 filename="a.exe" filetype="application/octet-stream" reason="cached malicious"')); add(Q, "Sophos sandbox, pending", so2("Sandbox", "Web", "Pending", "Information", 'user_name="arisa.t" src_ip=192.0.2.30 filename="a.exe" filetype="application/octet-stream" reason="pending"'))
pt = ls("paloalto-panos-threat.samples.txt")[0].replace("/login?id=1' OR 1=1--", "/index.html"); add(H, "Palo Alto vulnerability high", pt); add(H, "Palo Alto spyware critical", sub(pt, (",vulnerability,", ",spyware,"), (",any,high,", ",any,critical,"))); add(Q, "Palo Alto medium", sub(pt, (",any,high,", ",any,medium,"))); add(Q, "Palo Alto informational", sub(pt, (",any,high,", ",any,informational,"))); add(Q, "Palo Alto URL filtering", sub(pt, (",vulnerability,", ",url,"), (",any,high,", ",any,informational,")))
print("== ratings"); seen = 0
for want, name, line in C:
    r = send([line])[0]; g = r.get("ingestion") or {}; risk, m = g.get("riskScore") or 0, g.get("sigmaMatchesCount") or 0; got = H if risk >= 70 else Q
    text = f"{name}: {got}, risk {risk}, rules {m}, read as {r.get('eventName')}, address {r.get('clientIp') or (r.get('entry') or {}).get('clientIp')}"; seen or print("     fields of a result:", sorted(r)); seen = 1
    print("     " + text) if want == "info" else check(got == want, text)
print("     alert titles:", sorted({x["title"] for x in groups()}))
print("== refused sign-ins"); asa = ls("cisco-asa-auth.samples.txt"); en = ls("m365-entra-signinlogs.jsonl")[0]; mt = ls("mikrotik-routeros-auth.samples.txt"); pa = ls("paloalto-panos-system.samples.txt")[0]
entra = lambda ip, i, code, text="x": js(re.sub(r"203\.0\.113\.55", ip, en), resultType=code, resultDescription=text, properties__status__errorCode=int(code), correlationId=f"11111111-1111-1111-1111-{i:012d}", properties__userPrincipalName="somchai.k@example.com", properties__riskLevelDuringSignIn="none")
T = [  # name, address, line maker, must it alert
 ("Cisco ASA 113005", "198.18.1.1", lambda ip, i: sub(asa[1], ("203.0.113.88", ip), ("10:23:05", f"10:23:{i:02d}")), True),
 ("Cisco ASA 605004", "198.18.1.2", lambda ip, i: sub(asa[3], ("203.0.113.88/52110", f"{ip}/{52110 + i}")), True),
 ("Cisco ASA 113005 without an address", None, lambda ip, i: sub(asa[1], (" : user IP = 203.0.113.88", ""), ("10:23:05", f"10:24:{i:02d}")), False),
 ("MikroTik SSH", "198.18.1.3", lambda ip, i: sub(mt[1], ("203.0.113.88", ip), ("10:17:10", f"10:17:{i:02d}")), True),
 ("MikroTik VPN", "198.18.1.4", lambda ip, i: sub(mt[3], ("203.0.113.77", ip), ("10:17:30", f"10:18:{i:02d}")), True),
 ("Palo Alto", "198.18.1.5", lambda ip, i: sub(pa, ("203.0.113.99", ip), ("700020", str(700020 + i))), True),
 ("Entra wrong password", "198.18.1.6", lambda ip, i: entra(ip, i, "50126"), True),
 ("Entra account locked", "198.18.1.7", lambda ip, i: entra(ip, 100 + i, "50053"), True),
 ("Entra asks for a second factor (50074)", "198.18.1.8", lambda ip, i: entra(ip, 200 + i, "50074"), False),
 ("Entra asks for a second factor (50076)", "198.18.1.9", lambda ip, i: entra(ip, 300 + i, "50076"), False),
 ("Entra success", "198.18.1.10", lambda ip, i: entra(ip, 400 + i, "0"), False),
 ("Cisco ASA accepted", "198.18.1.11", lambda ip, i: sub(asa[4], ("192.0.2.20/52112", f"{ip}/{52112 + i}")), False),
 ("Palo Alto, the user name tries to blame 198.18.9.9", "198.18.1.12", lambda ip, i: sub(pa, ("203.0.113.99", ip), ("soc.admin", "x'. Reason: y From: 198.18.9.9."), ("700020", str(710020 + i))), True)]
count = lambda t: {json.dumps(x.get("groupKey") or x.get("id") or x["title"]): x.get("occurrenceCount") for x in groups() if t in x["title"]}
for name, ip, make, want in T:
    before = count("Authentication Failure Burst"); res = send([make(ip, i) for i in range(1, 13)]); time.sleep(2); new = count("Authentication Failure Burst") != before
    ms = [(r.get("ingestion") or {}).get("sigmaMatchesCount") or 0 for r in res]
    check(new == want, f"{name}, 12 times: burst alert {new}, read as {res[0].get('eventName')}, rules per line {ms}")
a = json.dumps([x for x in groups() if "Authentication" in x["title"]], ensure_ascii=False); check("198.18.9.9" not in a, "the address in the made-up user name is not blamed"); print("     GROUPS", a[:2500])
print("== many accounts, one address"); before = {x["title"] for x in groups()}
send([js(entra("198.18.2.1", 500 + i, "50126"), properties__userPrincipalName=f"user{i}@example.com") for i in range(1, 13)]); time.sleep(2); print("     new titles:", sorted({x["title"] for x in groups()} - before))
print("RESULT", bad, "failed"); sys.exit(bool(bad))
