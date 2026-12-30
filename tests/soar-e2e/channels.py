# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Where alerts and isolate-host arrive: see README.md. Sets the lab up itself (no firewall, no root) and exits 1 if any
check fails. Every alert comes from wrong passwords on a real sshd, read by the real agent. Run from the repository root with
LAB_DIR, SOAR_KEY, CLICKHOUSE_PASSWORD, TUM_ADMIN_PASSWORD and
COMPOSE_FILE=docker-compose.yml:docker-compose.ci.yml:tests/soar-e2e/docker-compose.soar-e2e.yml:tests/soar-e2e/docker-compose.channels.yml
TUM_IMAGE: the appliance image is already there, do not build it."""
import email
import email.policy
import json
import os
import pathlib
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

API, CHAT, KEY = "http://127.0.0.1:5200", "https://127.0.0.1:8065", os.environ["SOAR_KEY"]
LAB, HOST = pathlib.Path(os.environ["LAB_DIR"]), "10.99.0.10"
RULE = "02b4861b-318c-45f2-aafb-ed5e2796e45f"   # Authentication Failure Burst From One Source: 10 within 5 minutes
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
    data = None if body is None else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, {"Content-Type": "application/json"} | (headers or {}), method=method),
                                    timeout=60, context=lab_ca if url.startswith("https") else None) as r:
            return r.status, json.loads(r.read() or b"null"), r.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")[:400], error.headers
    except OSError as error:
        return 0, str(error), {}


def sh(*args, **more):
    return subprocess.run(args, check=True, capture_output=True, text=True, **more).stdout


def compose(*args, **more):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, **more)


def must(*args):
    result = compose(*args)
    if result.returncode:
        sys.exit(f"docker compose {' '.join(args)[:200]}\n{result.stdout[-2000:]}\n{result.stderr[-4000:]}")


def on(machine, command):
    return compose("exec", "-T", machine, "sh", "-c", command)


def api(method, path, body=None):
    return request(API + path, method, body, admin)[:2]


# ---- The lab

def certificates():
    tls = LAB / "tls"
    tls.mkdir(parents=True, exist_ok=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Lab CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", LAB / "ca.key", "-out", tls / "ca.pem")
    for name in ("n8n", "mail", "chat", "cloud", "edr"):
        (LAB / "san").write_text(f"subjectAltName=DNS:{name},IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid")
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}", "-keyout", tls / f"{name}.key", "-out", LAB / "csr")
        sh("openssl", "x509", "-req", "-in", LAB / "csr", "-CA", tls / "ca.pem", "-CAkey", LAB / "ca.key", "-CAcreateserial", "-days", "2",
           "-extfile", LAB / "san", "-out", tls / f"{name}.pem")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=cloud", "-addext", "subjectAltName=DNS:cloud",
       "-keyout", tls / "selfsigned.key", "-out", tls / "selfsigned.pem")
    sh("chmod", "-R", "a+rX", LAB)   # the containers run as other users


def chat_room(name):
    """A channel in Mattermost and the incoming webhook for it."""
    room = request(CHAT + "/api/v4/channels", "POST", {"team_id": team, "name": name, "display_name": name, "type": "O"}, chat)[1]["id"]
    return room, "https://chat:8065/hooks/" + request(CHAT + "/api/v4/hooks/incoming", "POST", {"channel_id": room}, chat)[1]["id"]


def chat_text(room):
    answer = request(CHAT + f"/api/v4/channels/{room}/posts", headers=chat)[1]
    return [post["message"] for post in answer["posts"].values()] if isinstance(answer, dict) else []


def start_n8n(room_url):
    """The package's own trigger node checks the signature; the workflow passes the alert on to a chat room."""
    flow = {"id": "labflow000000002", "name": "Alerts to chat", "active": False, "settings": {}, "nodes": [
        {"id": "n0", "name": "Alert", "type": "n8n-nodes-tum-opensiem.tumOpenSiemTrigger", "typeVersion": 1, "position": [0, 0],
         "webhookId": "lab-alerts", "parameters": {"toleranceSeconds": 300}, "credentials": {"tumOpenSiemApi": {"id": "labcred000000003", "name": "Lab"}}},
        {"id": "n1", "name": "Tell", "type": "n8n-nodes-base.httpRequest", "typeVersion": 4.2, "position": [200, 0], "parameters": {
            "method": "POST", "url": room_url, "sendBody": True, "specifyBody": "json", "options": {},
            "jsonBody": "={{ JSON.stringify({ text: ['from n8n', $json.alertId, $json.clientIp, $json.severityBand, $json.matchedRules.join()].join(' ') }) }}"}}],
        "connections": {"Alert": {"main": [[{"node": "Tell", "type": "main", "index": 0}]]}}}
    (LAB / "flow.json").write_text(json.dumps([flow]))
    (LAB / "credentials.json").write_text(json.dumps([{"id": "labcred000000003", "name": "Lab", "type": "tumOpenSiemApi",
                                                       "data": {"baseUrl": "http://tum-siem-appliance:5200", "signingKey": KEY}}]))
    must("run", "--rm", "-T", "--no-deps", "--entrypoint", "sh", "n8n", "-ec",
         "mkdir -p ~/.n8n/nodes && cd ~/.n8n/nodes && npm install --install-links --no-audit --no-fund /pkg && n8n import:credentials --input=/lab/credentials.json"
         " && n8n import:workflow --input=/lab/flow.json && n8n publish:workflow --id=labflow000000002")
    must("up", "-d", "--no-build", "n8n")


# ---- What the checks need

def attack(ip):
    on("visitor", f"for i in $(seq 12); do sshpass -p wrong-$i ssh -b {ip} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                  f"-o NumberOfPasswordPrompts=1 -o ConnectTimeout=4 somchai@{HOST} true & sleep 0.1; done; wait")


def seen():
    out = on("cloud", "python3 -c \"import ssl,urllib.request as u; print(u.urlopen('https://127.0.0.1:8443/seen',context=ssl._create_unverified_context()).read().decode())\"").stdout
    return json.loads(out or "[]")


def got(path, alert):
    """The requests that this alert caused at one path of the stand-in."""
    return [s for s in seen() if s["path"] == path and s["headers"].get("idempotency-key", "").startswith(alert + ".")]


def alert_from(ip, seconds=60):
    """The burst alert about this address, as the plain webhook channel received it."""
    return until(lambda: next((s["body"] for s in seen() if s["path"] == "/all" and s["body"]["clientIp"] == ip and RULE in s["body"]["matchedRules"]), None), seconds)


def channel(name, **fields):
    status, answer = api("POST", "/api/alerts/channels", {"name": name, "type": "webhook", "minRiskScore": 0} | fields)
    if status != 201:
        sys.exit(f"channel {name}: {status} {answer}")
    return answer["id"]


def delivery(name, alert, seconds=60):
    return until(lambda: next((d for d in api("GET", "/api/alerts/deliveries?limit=1000")[1]["deliveries"] if d["channelName"] == name and d["alertId"] == alert), None), seconds) or {}


def outcome(d):
    return {k: d.get(k) for k in ("succeeded", "attemptCount", "statusCode", "errorDetail")}


def mailbox():
    """The messages as a mail program gets them: signed in, over IMAPS."""
    script = ("import imaplib,ssl,json;m=imaplib.IMAP4_SSL('mail',993,ssl_context=ssl.create_default_context(cafile='/lab/tls/ca.pem'));"
              "m.login('soc','lab-Mail-1');m.select('INBOX');"
              "print(json.dumps([m.fetch(n,'(RFC822)')[1][0][1].decode('utf-8','replace') for n in m.search(None,'ALL')[1][0].split()]))")
    out = on("mail", f'python3 -c "{script}"').stdout
    return [email.message_from_string(raw, policy=email.policy.default) for raw in json.loads(out or "[]")]


def playbook(name, **fields):
    status, answer = api("PUT", "/api/soar/playbooks/" + name, {"id": name, "name": name, "enabled": True, "trigger": {"ruleIds": [RULE]},
                                                             "requiresApproval": True, "slaMinutes": 15} | fields)
    if status != 200:
        sys.exit(f"playbook {name}: {status} {answer}")


def run_of(ip, name):
    return next((r for r in api("GET", "/api/soar/runs")[1] if r["clientIp"] == ip and r["playbookId"] == name), None)


certificates()
lab_ca = ssl.create_default_context(cafile=LAB / "tls" / "ca.pem")
machines = ["mail", "cloud", "workstation", "visitor"]
must("build", "-q", *machines, *([] if os.environ.get("TUM_IMAGE") else ["tum-siem-appliance"]))
must("up", "-d", "--no-build", "chat", *machines)
must("up", "-d", "--no-build", "--wait", "--wait-timeout", "300", "tum-siem-appliance")

if not until(lambda: request(CHAT + "/api/v4/system/ping")[0] == 200, 180):
    sys.exit("Mattermost did not start\n" + compose("logs", "--tail", "40", "chat").stdout)
person = {"email": "soc@example.test", "username": "soc", "password": "lab-Chat-Passw0rd"}
request(CHAT + "/api/v4/users", "POST", person)
chat = {"Authorization": "Bearer " + request(CHAT + "/api/v4/users/login", "POST", {"login_id": "soc", "password": person["password"]})[2]["Token"]}
team = request(CHAT + "/api/v4/teams", "POST", {"name": "soc", "display_name": "SOC", "type": "O"}, chat)[1]["id"]
slack_room, slack_url = chat_room("alerts")
n8n_room, n8n_target = chat_room("from-n8n")
start_n8n(n8n_target)
N8N = "https://n8n:5678/webhook/lab-alerts/soar"
to_n8n = lambda: on("cloud", f"python3 -c \"import ssl,urllib.request as u,urllib.error as e\ntry: print(u.urlopen(u.Request('{N8N}',b'{{}}',{{'Content-Type':'application/json'}}),context=ssl.create_default_context(cafile='/lab/tls/ca.pem')).status)\nexcept e.HTTPError as x: print(x.code)\"").stdout.strip()

admin = {"Authorization": "Bearer " + request(API + "/api/auth/login", "POST", {"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]})[1]["token"]}
enrolled = api("POST", "/api/agents/enroll", {"hostname": "pc07"})[1]
must("exec", "-d", "-e", "TUM_SERVER_URL=http://tum-siem-appliance:5200", "-e", "TUM_ALLOW_INSECURE_TRANSPORT=true", "-e", "TUM_AGENT_ID=" + enrolled["agent"]["agentId"],
     "-e", "TUM_AGENT_TOKEN=" + enrolled["enrollmentToken"], "-e", "TUM_LOG_FILES=/var/log/auth.log", "-e", "TUM_FIM_PATHS=/etc/ssh", "-e", "TUM_HEARTBEAT_INTERVAL_SEC=5",
     "workstation", "sh", "-c", "exec /agent/Tum.Siem.Agent > /tmp/agent.log 2>&1")


def heartbeat():
    """The appliance's own view of when the agent last called."""
    answer = api("GET", "/api/agents")[1]
    agents = answer if isinstance(answer, list) else answer.get("agents", [])
    return next((a.get("lastHeartbeatUtc") for a in agents if a["agentId"] == enrolled["agent"]["agentId"]), None)


print("== Before")
ok(until(heartbeat, 60), "the agent on the workstation reports to the appliance", on("workstation", "tail -3 /tmp/agent.log").stdout.strip()[-300:])
ok(until(lambda: to_n8n() == "401", 90), "n8n is up and refuses an unsigned alert")

print("== One attack, every kind of receiver")
smtp = {"type": "email", "smtpHost": "mail", "smtpPort": 587, "smtpUseTls": True, "smtpUsername": "soc", "smtpPassword": "lab-Mail-1",
        "smtpFromAddress": "siem@mail.example.test", "smtpToAddresses": ["soc@mail.example.test"]}
channel("all", endpointUrl="https://cloud:8443/all")
channel("n8n", endpointUrl=N8N, signingSecret=KEY)
channel("signed", endpointUrl="https://cloud:8443/signed", signingSecret=KEY)
channel("mail", **smtp)
channel("chat", type="slack", endpointUrl=slack_url)
channel("discord", type="discord", endpointUrl="https://cloud:8443/discord")
channel("teams", type="teams", endpointUrl="https://cloud:8443/teams")
troubled = [channel("flaky", endpointUrl="https://cloud:8443/flaky"),
            channel("down", endpointUrl="https://cloud:9/down"),
            channel("selfsigned", endpointUrl="https://cloud:8444/selfsigned"),
            channel("wrongname", endpointUrl="https://wrongname:8443/wrongname"),
            channel("wrong-password", **smtp | {"smtpPassword": "lab-Mail-2"}),
            channel("only-low", endpointUrl="https://cloud:8443/only-low", severityFilter=["Low"]),
            channel("only-high", endpointUrl="https://cloud:8443/only-high", severityFilter=["High", "Critical"]),
            channel("other-rule", endpointUrl="https://cloud:8443/other-rule", ruleTagFilter=["T1486"]),
            channel("this-rule", endpointUrl="https://cloud:8443/this-rule", ruleTagFilter=[RULE])]
attack("10.99.0.21")
alert = alert_from("10.99.0.21")
ok(alert, "the attack became an alert and reached a plain webhook", json.dumps(alert))
if not alert:
    print(on("workstation", "tail -5 /var/log/auth.log; tail -20 /tmp/agent.log").stdout)
    sys.exit("Nothing else can be checked without an alert.")
key = alert["alertId"]
ok(until(lambda: any(key in text and "10.99.0.21" in text and RULE in text for text in chat_text(n8n_room)), 30), "n8n: signature accepted, the workflow ran and posted the alert")
signed = until(lambda: got("/signed", key), 20)
ok(signed and signed[0]["signed"] and abs(int(signed[0]["headers"]["x-tum-timestamp"]) - signed[0]["at"]) < 60, "signed webhook: the signature fits the exact body and the time stamp is current")
letter = until(lambda: next((m for m in mailbox() if key in m.get_content()), None), 30)
ok(letter and "[TUM-OpenSIEM]" in letter["Subject"] and "10.99.0.21" in letter.get_content(), "mail: read back over IMAPS", letter and letter["Subject"])
ok(letter and "ESMTPSA" in str(letter["Received"]), "mail: came in encrypted and signed in", letter and " ".join(str(letter["Received"]).split()))
ok(until(lambda: any("10.99.0.21" in text and alert["title"] in text for text in chat_text(slack_room)), 20), "Slack format: the message stands in the chat room", chat_text(slack_room)[:1])
for name in ("discord", "teams"):
    answers = until(lambda: got("/" + name, key), 20)
    ok(answers and answers[0]["code"] < 300, f"{name}: the message follows the vendor's documentation", answers and json.dumps(answers[0]["body"]))
for name in ("all", "n8n", "mail", "chat", "discord", "teams"):
    d = delivery(name, key)
    ok(d.get("succeeded") and d["attemptCount"] == 1, f"{name}: recorded as delivered at the first try", outcome(d))

print("== Receivers with problems")
d = delivery("flaky", key)
tries = got("/flaky", key)
ok(d.get("succeeded") and d["attemptCount"] == 3 and [t["code"] for t in tries] == [500, 500, 200], "answers 500 twice: delivered at the third try", outcome(d))
ok(len({t["headers"]["idempotency-key"] for t in tries}) == 1, "each try carries the same Idempotency-Key")
for name, why in (("down", "nothing listens"), ("selfsigned", "a certificate from nobody we trust"), ("wrongname", "a certificate for another name"), ("wrong-password", "the mail server refuses the password")):
    d = delivery(name, key, 90)
    ok(d and not d["succeeded"] and not [s for s in seen() if s["path"] == "/" + name], f"{why}: not sent, and recorded as failed", outcome(d))

ok(sum(key in m.get_content() for m in mailbox()) == 1, "the refused sign-in put no second message in the mailbox")

print("== Filters")
ok(got("/only-high", key) and got("/this-rule", key), "severity and rule filters let the matching alert through", alert["severityBand"])
ok(not got("/only-low", key) and not got("/other-rule", key), "and hold back the others")
for old in troubled:
    api("DELETE", "/api/alerts/channels/" + old)
score = alert["riskScore"]
limits = [channel("at-risk", endpointUrl="https://cloud:8443/at-risk", minRiskScore=max(0, int(score) - 5)), channel("above-risk", endpointUrl="https://cloud:8443/above-risk", minRiskScore=100)]
attack("10.99.0.22")
second = alert_from("10.99.0.22")
ok(second and until(lambda: got("/at-risk", second["alertId"]), 20), "minimum risk: an alert above the limit is sent", second and second["riskScore"])
if second and second["riskScore"] < 100:
    ok(not got("/above-risk", second["alertId"]), "minimum risk: an alert below it is not")
else:
    print("      SKIPPED: an alert below the limit, because this one has the highest score")
for old in limits:
    api("DELETE", "/api/alerts/channels/" + old)

print("== The chat server is away for a while")
compose("stop", "chat")
attack("10.99.0.23")
third = alert_from("10.99.0.23")
d = delivery("chat", third["alertId"], 90) if third else {}
ok(d and not d["succeeded"], "the alert is recorded as not delivered", outcome(d))
ok(third and delivery("mail", third["alertId"]).get("succeeded"), "the other channels got it")
compose("start", "chat")
until(lambda: request(CHAT + "/api/v4/system/ping")[0] == 200, 120)
attack("10.99.0.24")
ok(until(lambda: any("10.99.0.24" in text for text in chat_text(slack_room)), 60), "the next alert arrives again")
print("      the alert from the outage came later:", any("10.99.0.23" in text for text in chat_text(slack_room)))

print("== A playbook that notifies")
playbook("notify", steps=[{"action": "notify", "target": "client-ip"}], requiresApproval=False)
attack("10.99.0.25")
ok(until(lambda: any("SOAR notify" in text and "10.99.0.25" in text for text in chat_text(slack_room)), 60), "its message stands in the chat room")
ok(until(lambda: (run_of("10.99.0.25", "notify") or {}).get("status") == "completed", 10), "the run is shown as completed")
playbook("notify", steps=[{"action": "notify", "target": "client-ip"}], enabled=False)

print("== A receiver that never answers")
playbook("isolate", steps=[{"action": "isolate-host", "target": "host"}], webhookUrl="https://edr:8443/edr")
hang = channel("hang", endpointUrl="https://cloud:8443/hang")
attack("10.99.0.26")
arrived = alert_from("10.99.0.26")
began = time.time()
run = until(lambda: run_of("10.99.0.26", "isolate"), 90)
ok(run and time.time() - began < 10, "does not hold up the playbook for the same alert", f"the run came {time.time() - began:.0f} s after the alert")
api("DELETE", "/api/alerts/channels/" + hang)

print("== Cutting a machine off")
ssh_open = lambda: on("visitor", f"nc -z -w 3 {HOST} 22").returncode == 0
out_open = lambda: on("workstation", "nc -z -w 3 cloud 8443").returncode == 0
ok(ssh_open() and out_open(), "before: the workstation can be reached and reaches others")
ok(run and run["host"] == "pc07" and run["status"] == "awaiting-approval", "the order names the enrolled machine and waits for a person", run and {k: run[k] for k in ("host", "status")})
session = subprocess.Popen(["docker", "compose", "exec", "-T", "visitor", "sh", "-c", f"sshpass -p lab-Right-1 ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                            f"-o ServerAliveInterval=2 -o ServerAliveCountMax=3 somchai@{HOST} sleep 600"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ok(until(lambda: on("workstation", "pgrep -u somchai sleep").returncode == 0, 20) and session.poll() is None, "somebody is signed in on it")
if run:
    status, answer = api("POST", f"/api/soar/runs/{run['id']}/approve", {"justification": "Approved by the lab test"})
    ok(status == 200, "approved", "" if status == 200 else answer)
    ok(until(lambda: any(r.get("callbackStatus") == "succeeded" for r in run_of("10.99.0.26", "isolate")["results"]), 30), "carried out and reported back")
    ok(not ssh_open(), "CUT OFF: nobody reaches the workstation")
    ok(not out_open(), "CUT OFF: it reaches nobody")
    ok(until(lambda: session.poll() is not None, 30), "CUT OFF: the open session is dead")
    last = heartbeat()
    ok(until(lambda: heartbeat() != last, 40), "its agent still reports to the appliance")
    # TUM-OpenSIEM has no order that ends an isolation; a person does that in the endpoint protection.
    on("workstation", "nft delete table inet edr")
    ok(until(ssh_open, 20) and out_open(), "RELEASED in the endpoint protection: reachable again")
session.kill()
playbook("isolate", steps=[{"action": "isolate-host", "target": "host"}], webhookUrl="https://edr:8443/edr", enabled=False)

print("== Debian 12's own log format")
on("workstation", "rm /etc/rsyslog.d/old-format.conf; pkill rsyslogd; sleep 2; rsyslogd")
attack("10.99.0.27")
ok(alert_from("10.99.0.27", 45), "an attack is still seen when rsyslog writes its default time stamp", on("workstation", "grep 'Failed password' /var/log/auth.log | tail -1").stdout.strip())

print("== The record")
_, ledger = api("POST", "/api/compliance/worm/verify")
ok(ledger["chainIntact"], "the ledger is intact", f"{ledger['checkedEntries']} entries")
clickhouse = lambda sql: on("clickhouse", f'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" -q "{sql}"').stdout.strip()
query = "SELECT count() FROM tum_siem.tum_security_logs WHERE event_name = 'NOTIFICATION_DELIVERY' AND payload_sanitized LIKE '%alert={} ok={}%'"
ok(until(lambda: int(clickhouse(query.format(key, "True")) or 0) == 10, 60), "each delivery of the first alert is in the ledger", clickhouse(query.format(key, "True")))
ok(until(lambda: int(clickhouse(query.format(key, "False")) or 0) == 4, 30), "and each failure", clickhouse(query.format(key, "False")))

print(f"\n{len(failed)} NOT PASSED: " + "; ".join(failed) if failed else "\nALL PASSED")
sys.exit(bool(failed))
