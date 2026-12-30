"""Temporary: prints what a real OPNsense sends over syslog."""
import http.cookiejar, os, re, socket, ssl, subprocess, sys, threading, time, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(__file__))
import opnsense as o
got = {5515: [], 5516: []}
def listen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", port))
    while True: got[port].append(s.recv(65535).decode(errors="replace").rstrip("\n\0"))
for p in got: threading.Thread(target=listen, args=(p,), daemon=True).start()
for port, rfc in ((5515, "0"), (5516, "1")):
    print(o.call("syslog/settings/addDestination", {"destination": {"enabled": "1", "transport": "udp4", "program": "", "level": "info,notice,warn,err,crit,alert,emerg", "facility": "",
          "hostname": "10.88.0.1", "certificate": "", "port": str(port), "rfc5424": rfc, "description": "lab"}}))
rule = {"enabled": "1", "quick": "1", "interface": "wan", "direction": "in", "destination_net": "any", "source_net": "any", "log": "1", "action": "pass", "protocol": "TCP", "ipprotocol": "inet", "sequence": "1", "description": "web in", "destination_port": "80"}
print(o.call("firewall/filter/addRule", {"rule": rule}))
print(o.call("firewall/filter/apply", {})); print(o.call("syslog/service/reconfigure", {})); time.sleep(8)
def net(c): subprocess.run(["docker", "compose", "exec", "-T", "internet", "sh", "-c", c], capture_output=True)
net("nc -z -w 2 10.77.0.10 80; nc -z -w 2 8.8.30.2 23; nc -z -w 2 8.8.30.2 3389; echo x | nc -u -w 1 8.8.30.2 161; ping -c 2 -W 1 8.8.30.2; ping -c 1 -W 1 10.77.0.99; ping6 -c 1 -W 1 ff02::1%eth0")
ctx = ssl._create_unverified_context()   # the lab's own machine, no real password
for pw in ("opnsense", "Wrong-Pass-1"):
    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    page = op.open("https://10.88.0.2/", timeout=20).read().decode(errors="replace")
    f = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', page)) | {"usernamefld": "root", "passwordfld": pw, "login": "1"}
    try: print("login", op.open("https://10.88.0.2/", urllib.parse.urlencode(f).encode(), timeout=20).status)
    except Exception as e: print("login", e)
time.sleep(8)
for p, name in ((5515, "BSD"), (5516, "RFC 5424")):
    rows = got[p]; print(f"=== {name}: {len(rows)} lines")
    seen = {}
    for r in rows:
        m = re.search(r"filterlog|audit|configd|lighttpd|sshd|[a-z-]+(?=\[)", r); k = m[0] if m else "?"
        if k == "filterlog":
            c = r.split(","); k = ",".join(c[i] if len(c) > i else "" for i in (6, 7, 8, 16)) + (c[12] if len(c) > 12 and c[8] == "6" else "")
        seen[k] = seen.get(k, 0) + 1
        if seen[k] <= (30 if k == "audit" else 2 if "," in k else 1): print(r)
