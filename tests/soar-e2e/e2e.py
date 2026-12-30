# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Real attacks, real orders, real packets: see README.md. Run after setup.sh; exits 1 if any check fails."""
import concurrent.futures
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

API, SERVER, KEY = "http://127.0.0.1:5200", "10.77.0.10", os.environ["SOAR_KEY"].encode()
RULE = "02b4861b-318c-45f2-aafb-ed5e2796e45f"   # Authentication Failure Burst From One Source: 10 within 5 minutes
N8N = "https://n8n:5678/webhook/tum-opensiem-mikrotik/soar"
BLOCK = [{"action": "block-ip", "target": "client-ip"}]
AUTO = {"mode": "on", "minutes": 1, "minDetections": 1, "windowMinutes": 10, "maxPerHour": 100, "neverBlock": ["8.8.30.80/28"]}
failed, started = [], time.time()


def ok(passed, what, detail=""):
    if not passed:
        failed.append(what)
    print(f"{time.time() - started:5.0f}s {'PASS' if passed else 'FAIL'} {what} {detail}", flush=True)


def until(check, seconds):
    end = time.time() + seconds
    while True:
        value = check()
        if value or time.time() > end:
            return value
        time.sleep(1)


def request(url, method="GET", body=None, headers=None):
    data = body if body is None or isinstance(body, bytes) else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, {"Content-Type": "application/json"} | (headers or {}), method=method), timeout=60) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")[:400]


def login(user, password):
    return {"Authorization": "Bearer " + request(API + "/api/auth/login", "POST", {"username": user, "password": password})[1]["token"]}


def api(method, path, body=None, who=None):
    """As the administrator, who signs in again when the token is no longer good (15 minutes, or a restart)."""
    global admin
    status, answer = request(API + path, method, body, who or admin)
    if status == 401 and who is None:
        admin = login("admin", os.environ["TUM_ADMIN_PASSWORD"])
        status, answer = request(API + path, method, body, admin)
    return status, answer


def compose(*args, **more):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, **more)


def on(machine, command, **more):
    return compose("exec", "-T", machine, "sh", "-c", command, **more)


def reaches(ip, port=22):
    """A new TCP connection from this address, through the firewall, to the protected server."""
    return on("internet", f"for i in 1 2 3; do nc -z -w 2 -s {ip} {SERVER} {port} && exit 0; done; exit 1").returncode == 0


def attack(ip, user="somchai", times=12, gap=0.1):
    """Guesses passwords for real. The server's own sshd writes the log lines that the appliance gets.
    A guess that the block cuts off in the middle would wait a quarter of an hour for an answer, hence the time limit."""
    on("internet", f"for i in $(seq {times}); do timeout 20 sshpass -p wrong-$i ssh -b {ip} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                   f"-o NumberOfPasswordPrompts=1 -o ConnectTimeout=4 {user}@{SERVER} true & sleep {gap}; done; wait")


def run_of(ip, playbook):
    return next((r for r in api("GET", "/api/soar/runs")[1] if r["clientIp"] == ip and r["playbookId"] == playbook), None)


def block_of(ip):
    return next((b for b in api("GET", "/api/soar/blocks")[1] if b["ip"] == ip), None)


def reported(ip, playbook, status):
    run = run_of(ip, playbook)
    return bool(run and run["results"]) and run["results"][0].get("callbackStatus") == status


def released(ip):
    block = block_of(ip)
    return block and block["releasedAtUtc"]


def clickhouse(sql):
    return on("clickhouse", f'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" -q "{sql}"')


def playbook(name, **fields):
    """The only playbook that is switched on."""
    for old in api("GET", "/api/soar/playbooks")[1]:
        if old["enabled"] and old["id"] != name:
            api("PUT", "/api/soar/playbooks/" + old["id"], old | {"enabled": False})
    status, answer = api("PUT", "/api/soar/playbooks/" + name, {"id": name, "name": name, "enabled": True, "trigger": {"ruleIds": [RULE]}, "steps": BLOCK,
                                                             "requiresApproval": True, "slaMinutes": 15, "webhookUrl": N8N} | fields)
    if status != 200:
        ok(False, f"playbook {name} saved", answer)


def approve(run, who=None):
    return api("POST", f"/api/soar/runs/{run['id']}/approve", {"justification": "Decided by the lab test"}, who)


def signed(body, age=0, key=KEY):
    stamp = str(int(time.time()) - age)
    return {"X-Tum-Timestamp": stamp, "X-Tum-Signature": "sha256=" + hmac.new(key, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()}


def to_n8n(headers):
    """What n8n answers to a message that TUM-OpenSIEM did not send."""
    order = b'{"action":"block-ip","target":"8.8.30.77"}'
    extra = "".join(f' -H "{k}: {v}"' for k, v in headers(order).items())
    return on("target", f"curl -s -o /dev/null -w '%{{http_code}}' --cacert /lab/tls/ca.pem -H 'Content-Type: application/json'{extra} -d '{order.decode()}' {N8N}").stdout


admin = login("admin", os.environ["TUM_ADMIN_PASSWORD"])
api("POST", "/api/users", {"username": "reader", "password": os.environ["TUM_ADMIN_PASSWORD"] + "-2", "fullName": "Read Only", "permissions": ["alerts:read"]})

print("== Who may give orders")
ok(until(lambda: to_n8n(lambda b: {}) == "401", 90), "n8n is up and refuses an unsigned order")
ok(to_n8n(lambda b: signed(b, key=b"x" * 32)) == "401", "n8n refuses an order signed with another key")
ok(to_n8n(lambda b: signed(b, age=900)) == "401", "n8n refuses an old order that is sent again")

# The question that the workflow asks, from the same container with the same trust and account.
seen = compose("exec", "-T", "n8n", "node", "-e", """
const auth = 'n8n:' + require('fs').readFileSync('/lab/firewall-password', 'utf8').trim()
require('https').get('https://mikrotik.example.internal/rest/ip/firewall/address-list', { auth, timeout: 9000 }, r => { console.log(r.statusCode); r.resume() })
  .on('timeout', () => { console.log('timeout'); process.exit() }).on('error', e => console.log(e.code, e.message))""").stdout.strip()
ok(seen == "200", "n8n can sign in to the firewall over HTTPS", seen)

print("== Automatic block of a real password attack")
playbook("auto", autoBlock=AUTO)
ok(reaches("8.8.30.11") and reaches("8.8.30.12"), "before: both addresses reach the server through the firewall")
good = "sshpass -p lab-Right-1 ssh -b 8.8.30.12 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null somchai@" + SERVER + " echo signed-in"
line = subprocess.Popen(["docker", "compose", "exec", "-T", "internet", "nc", "-s", "8.8.30.11", SERVER, "7"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
line.stdin.write("before\n")
ok(line.stdout.readline() == "before\n", "the attacker has a connection open")
attack("8.8.30.11")
began = time.time()
ok(until(lambda: reported("8.8.30.11", "auto", "succeeded"), 60), "attack detected, order carried out by the firewall and reported back", json.dumps(run_of("8.8.30.11", "auto") and run_of("8.8.30.11", "auto")["results"]))
if failed:
    sys.exit("The chain does not work, so the other checks would say nothing.")
ok(not reaches("8.8.30.11") and not reaches("8.8.30.11", 7), "BLOCKED: the attacker cannot connect to any port")
line.stdin.write("after\n")
with concurrent.futures.ThreadPoolExecutor() as pool:
    answer = pool.submit(line.stdout.readline)
    try:
        ok(answer.result(5) != "after\n", "BLOCKED: the connection that was open is cut too")
    except TimeoutError:
        ok(True, "BLOCKED: the connection that was open is cut too")
    line.kill()
ok("signed-in" in on("internet", good).stdout, "a customer still signs in with the right password")
ok(until(lambda: released("8.8.30.11"), 130), "the block ends by itself", f"{time.time() - began:.0f} s, {(block_of('8.8.30.11') or {}).get('releasedBy')}")
ok(until(lambda: reaches("8.8.30.11"), 20), "UNBLOCKED: the address connects again")

print("== Somebody lifts the block on the firewall by hand")
attack("8.8.30.22")
ok(until(lambda: reported("8.8.30.22", "auto", "succeeded"), 60) and not reaches("8.8.30.22"), "blocked")
print("      removed on the firewall:", compose("exec", "-T", "n8n", "node", "-e", """
const auth = 'n8n:' + require('fs').readFileSync('/lab/firewall-password', 'utf8').trim(), url = 'https://mikrotik.example.internal/rest/ip/firewall/address-list'
const ask = (method, path) => new Promise((done, bad) => require('https').request(url + path, { auth, method, timeout: 9000 }, r => { let b = ''; r.on('data', d => b += d).on('end', () => done([r.statusCode, b])) }).on('error', bad).end())
ask('GET', '?address=8.8.30.22').then(([, b]) => ask('DELETE', '/' + JSON.parse(b)[0]['.id'])).then(([status]) => console.log(status))""").stdout.strip())
ok(until(lambda: reaches("8.8.30.22"), 20), "the address connects again")
ok(until(lambda: next((r for r in (run_of("8.8.30.22", "auto") or {}).get("results", []) if r["action"] == "unblock-ip" and r.get("callbackStatus") == "succeeded"), None), 150),
   "the unblock at the end is still reported as done", json.dumps((run_of("8.8.30.22", "auto") or {}).get("results")))

print("== What must not be blocked")
attack("8.8.30.81")
ok(until(lambda: (run_of("8.8.30.81", "auto") or {}).get("autoDecision") == "held", 60), "an attack from the never-block list waits for a person", (run_of("8.8.30.81", "auto") or {}).get("autoReason"))
ok(reaches("8.8.30.81"), "and is not blocked")
for n in range(12):
    api("POST", "/api/logs/ingest", {"logId": f"private-{n}", "eventName": "AUTH.FAILED", "clientIp": "10.77.0.10", "userId": "somchai", "requestPath": "/login", "payloadSanitized": "invalid_credentials user=somchai"})
ok(until(lambda: (run_of("10.77.0.10", "auto") or {}).get("autoDecision") == "held", 30), "the company's own private address is never blocked automatically", (run_of("10.77.0.10", "auto") or {}).get("autoReason"))

print("== Twenty attackers at once")
crowd = [f"8.8.30.{n}" for n in range(30, 50)]
with concurrent.futures.ThreadPoolExecutor(20) as pool:
    # 240 sign-ins within two seconds are too many for a machine with two processors: most guesses never reach sshd.
    list(pool.map(lambda ip: attack(ip, gap=3), crowd))
    ok(until(lambda: all(reported(ip, "auto", "succeeded") for ip in crowd), 90), "all twenty are blocked", f"{sum(reported(ip, 'auto', 'succeeded') for ip in crowd)}/20")
    counts = lambda text: {ip: int(n) for n, ip in (line.split() for line in text.splitlines())}
    written = counts(on("target", "grep -h 'Failed password' /var/log/auth.log | grep -oE '8[.]8[.]30[.][0-9]+' | sort | uniq -c").stdout)
    stored = counts(clickhouse("SELECT count(), client_ip FROM tum_siem.tum_security_logs WHERE client_ip LIKE '8.8.30.%' AND event_name = 'AUTH.FAILED' GROUP BY 2").stdout)
    print("      failures written by sshd / stored / blocked:", ", ".join(f"{ip} {written.get(ip, 0)}/{stored.get(ip, 0)}/{'yes' if run_of(ip, 'auto') else 'no'}" for ip in crowd))
    still = [ip for ip, through in zip(crowd, pool.map(reaches, crowd)) if through and not released(ip)]
    ok(not still, "none of them connects while blocked", still)
    ok(reaches("8.8.30.12"), "the customer does")
    ok(until(lambda: all(released(ip) for ip in crowd), 200), "all twenty blocks end")
    time.sleep(3)
    ok(all(pool.map(reaches, crowd)), "all twenty connect again")

print("== The appliance restarts while an address is blocked")
attack("8.8.30.13")
ok(until(lambda: reported("8.8.30.13", "auto", "succeeded"), 60) and not reaches("8.8.30.13"), "blocked")
compose("restart", "tum-siem-appliance")
ok(until(lambda: compose("ps", "--format", "{{.Health}}", "tum-siem-appliance").stdout.strip() == "healthy", 120), "restarted")
ok(until(lambda: released("8.8.30.13"), 150) and until(lambda: reaches("8.8.30.13"), 20), "the block still ends after the restart")

print("== n8n is down")
compose("stop", "n8n")
attack("8.8.30.14")
ok(until(lambda: (run_of("8.8.30.14", "auto") or {}).get("status") == "failed", 60), "the run is shown as failed, not as done", json.dumps((run_of("8.8.30.14", "auto") or {}).get("results")))
ok(reaches("8.8.30.14"), "the address is indeed not blocked")
compose("start", "n8n")
ok(until(lambda: to_n8n(lambda b: {}) == "401", 90), "n8n is back")
attack("8.8.30.15")
ok(until(lambda: reported("8.8.30.15", "auto", "succeeded"), 60) and not reaches("8.8.30.15"), "the next attacker is blocked again",
   json.dumps({"run": (run_of("8.8.30.15", "auto") or {}).get("results"), "block": block_of("8.8.30.15")}))

print("== The firewall is gone")
subprocess.run(["sudo", "ip", "link", "set", "tap0", "down"], check=True)
attack("8.8.30.16")
ok(until(lambda: reported("8.8.30.16", "auto", "failed"), 90), "n8n reports that the firewall did not answer")
ok((run_of("8.8.30.16", "auto") or {}).get("status") == "failed", "the run is shown as failed")
subprocess.run(["sudo", "ip", "link", "set", "tap0", "up"], check=True)
ok(until(lambda: released("8.8.30.15"), 420) and until(lambda: reaches("8.8.30.15"), 120), "the block whose end fell in the outage is lifted later")

print("== Limit per hour")
playbook("auto", autoBlock=AUTO | {"maxPerHour": 1})
attack("8.8.30.17")
ok(until(lambda: (run_of("8.8.30.17", "auto") or {}).get("autoDecision") == "held", 60) and reaches("8.8.30.17"), "above the limit a person decides", (run_of("8.8.30.17", "auto") or {}).get("autoReason"))

print("== Trial mode")
playbook("trial", autoBlock=AUTO | {"mode": "trial"})
attack("8.8.30.18")
ok(until(lambda: (run_of("8.8.30.18", "trial") or {}).get("autoDecision") == "would-block", 60) and reaches("8.8.30.18"), "the attack is noted, nothing is blocked")

print("== A person decides")
playbook("manual")
attack("8.8.30.19")
attack("8.8.30.20")
ok(until(lambda: run_of("8.8.30.19", "manual") and run_of("8.8.30.20", "manual"), 60) and reaches("8.8.30.19"), "nothing is blocked before the decision")
run = run_of("8.8.30.19", "manual")
reader = login("reader", os.environ["TUM_ADMIN_PASSWORD"] + "-2")
ok(approve(run, reader)[0] == 403 and reaches("8.8.30.19"), "a user who may only read cannot approve")
ok(request(f"{API}/api/soar/runs/{run['id']}/approve", "POST", {"justification": "Decided by nobody"})[0] == 401, "nor can somebody who is not signed in")
ok(api("POST", f"/api/soar/runs/{run_of('8.8.30.20', 'manual')['id']}/reject", {"justification": "Decided by the lab test"})[0] == 200 and reaches("8.8.30.20"), "a rejected order is not carried out")
ok(approve(run)[0] == 200 and until(lambda: reported("8.8.30.19", "manual", "succeeded"), 30) and not reaches("8.8.30.19"), "BLOCKED after approval")
ok(approve(run)[0] == 409, "the same order cannot be approved twice")
report = json.dumps({"deliveryId": run["id"] + ".0", "status": "failed", "detail": "forged"}).encode()
ok(request(f"{API}/api/soar/runs/{run['id']}/callback", "POST", report, signed(report, key=b"x" * 32))[0] == 401, "a forged report from \"the firewall\" is refused")
time.sleep(90)
ok(not reaches("8.8.30.19"), "a block that a person approved has no end")
ok(api("POST", f"/api/soar/blocks/{run['id']}/release", who=reader)[0] == 403, "a user who may only read cannot lift it")
ok(api("POST", f"/api/soar/blocks/{run['id']}/release")[0] == 200 and until(lambda: reaches("8.8.30.19"), 20), "UNBLOCKED by hand")

print("== Throwing a user out")
playbook("revoke", steps=[{"action": "revoke-sessions", "target": "user"}], webhookUrl="https://actions:8443/")
session = subprocess.Popen(["docker", "compose", "exec", "-T", "internet", "sh", "-c", good.replace("Right-1", "Right-2").replace("somchai@", "somying@").replace("echo signed-in", "sleep 600")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ok(until(lambda: on("target", "pgrep -u somying").returncode == 0, 20), "somying is signed in on the server")
attack("8.8.30.21", user="somying")
ok(until(lambda: run_of("8.8.30.21", "revoke"), 60) and session.poll() is None, "waits for approval; somying is still signed in")
ok(approve(run_of("8.8.30.21", "revoke"))[0] == 200 and until(lambda: session.poll() is not None, 20), "THROWN OUT after approval")
ok(until(lambda: on("target", "pgrep -u somying").returncode != 0, 10), "no session is left", on("target", "ps -o pid,stat,args -u somying").stdout)
ok(until(lambda: reported("8.8.30.21", "revoke", "succeeded"), 20), "and that is reported back", json.dumps((run_of("8.8.30.21", "revoke") or {}).get("results")))

print("== The record")
_, ledger = api("POST", "/api/compliance/worm/verify")
ok(ledger["chainIntact"], "the ledger is intact", f"{ledger['checkedEntries']} entries")
query = "SELECT event_name, count() FROM tum_siem.tum_security_logs WHERE event_name LIKE 'SOAR.%' GROUP BY 1 ORDER BY 1"
ok(until(lambda: int(clickhouse("SELECT count() FROM tum_siem.tum_security_logs").stdout or 0) >= ledger["checkedEntries"], 60), "every entry is in ClickHouse too")
print(clickhouse(query).stdout or clickhouse("DESCRIBE tum_siem.tum_security_logs").stdout)

print(f"\n{len(failed)} NOT PASSED: " + "; ".join(failed) if failed else "\nALL PASSED")
sys.exit(bool(failed))
