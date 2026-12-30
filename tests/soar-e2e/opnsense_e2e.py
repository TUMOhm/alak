# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""The shipped OPNsense example against a real OPNsense. Run after setup-opnsense.sh; exits 1 if any check fails.

Covers what differs from the MikroTik run of e2e.py: the other firewall's alias, rule, open connections and errors."""
import json
import os
import pathlib
import select
import subprocess
import sys

import opnsense

# ponytail: borrows the part of e2e.py before its first check; a module of its own when e2e.py has settled.
shared, mark, _ = pathlib.Path(__file__).with_name("e2e.py").read_text().partition('\nprint("== ')
assert mark, "e2e.py no longer has the line that separates its helpers from its checks"
exec(compile(shared, "e2e.py", "exec"))
N8N = "https://n8n:5678/webhook/tum-opensiem-opnsense/soar"   # the helpers read it from here


def hold(ip):
    """A connection that stays open, to the server's echo service."""
    return subprocess.Popen(["docker", "compose", "exec", "-T", "internet", "nc", "-s", ip, SERVER, "7"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)


def echoes(line, word):
    try:
        line.stdin.write(word + "\n")
    except OSError:
        return False
    return bool(select.select([line.stdout], [], [], 10)[0]) and line.stdout.readline() == word + "\n"


def result(ip, name):
    return json.dumps((run_of(ip, name) or {}).get("results"))


print("== The way to the firewall")
ok(until(lambda: to_n8n(lambda b: {}) == "401", 90), "n8n is up and refuses an unsigned order")
for path, wanted in ("firewall/alias_util/list/tum_blocked", "200"), ("auth/user/search", "403"):
    seen = compose("exec", "-T", "n8n", "node", "-e", """
const { key, secret } = JSON.parse(require('fs').readFileSync('/lab/firewall-account.json', 'utf8'))
require('https').get('https://opnsense.example.internal/api/' + process.argv[1], { auth: key + ':' + secret, timeout: 9000 }, r => { console.log(r.statusCode); r.resume() })
  .on('timeout', () => { console.log('timeout'); process.exit() }).on('error', e => console.log(e.code, e.message))""", path).stdout.strip()
    ok(seen == wanted, f"n8n's account over HTTPS: {path} answers {wanted}", seen)

print("== Automatic block of a real password attack")
# .9 is the beginning of .90 as text: closing the connections of one must leave the other alone.
on("internet", "ip addr add 8.8.30.9/24 dev eth0")
playbook("auto", autoBlock=AUTO)
ok(reaches("8.8.30.9") and reaches("8.8.30.90"), "before: both addresses reach the server through the firewall")
attacker, customer = hold("8.8.30.9"), hold("8.8.30.90")
ok(echoes(attacker, "before") and echoes(customer, "before"), "both have a connection open")
attack("8.8.30.9")
began = time.time()
ok(until(lambda: reported("8.8.30.9", "auto", "succeeded"), 60), "attack detected, order carried out by the firewall and reported back", result("8.8.30.9", "auto"))
if failed:
    sys.exit("The chain does not work, so the other checks would say nothing.")
ok(opnsense.blocked() == ["8.8.30.9"], "the firewall lists the attacker and nobody else", opnsense.blocked())
ok(not echoes(attacker, "after"), "BLOCKED: the connection that was open is cut")
ok(echoes(customer, "after"), "the other address keeps its open connection")
ok(not reaches("8.8.30.9") and not reaches("8.8.30.9", 7), "BLOCKED: the attacker cannot connect to any port")
ok(reaches("8.8.30.90"), "the other address still connects")
ok(until(lambda: released("8.8.30.9"), 130), "the block ends by itself", f"{time.time() - began:.0f} s, {(block_of('8.8.30.9') or {}).get('releasedBy')}")
ok(until(lambda: reaches("8.8.30.9"), 30) and opnsense.blocked() == [], "UNBLOCKED: the address connects again", opnsense.blocked())
for line in attacker, customer:
    line.kill()

print("== The firewall does not answer")
subprocess.run(["sudo", "ip", "link", "set", "tap0", "down"], check=True)
attack("8.8.30.16")
ok(until(lambda: reported("8.8.30.16", "auto", "failed"), 90) and run_of("8.8.30.16", "auto")["status"] == "failed", "n8n reports it and the run is shown as failed", result("8.8.30.16", "auto"))
ok(reaches("8.8.30.16"), "the address is indeed not blocked")
subprocess.run(["sudo", "ip", "link", "set", "tap0", "up"], check=True)
ok(until(lambda: isinstance(opnsense.blocked(), list), 60), "the firewall answers again")
attack("8.8.30.15")
ok(until(lambda: reported("8.8.30.15", "auto", "succeeded"), 60) and not reaches("8.8.30.15"), "the next attacker is blocked again", result("8.8.30.15", "auto"))
ok(until(lambda: released("8.8.30.15"), 130) and until(lambda: reaches("8.8.30.15"), 30), "and let go again")

print("== A person decides")
playbook("manual")
attack("8.8.30.19")
ok(until(lambda: run_of("8.8.30.19", "manual"), 60) and reaches("8.8.30.19"), "nothing is blocked before the decision")
run = run_of("8.8.30.19", "manual")
ok(approve(run)[0] == 200 and until(lambda: reported("8.8.30.19", "manual", "succeeded"), 30) and not reaches("8.8.30.19"), "BLOCKED after approval", result("8.8.30.19", "manual"))
# An administrator who saves any alias or rule makes the firewall load its settings again.
reload = lambda: opnsense.call("firewall/alias/reconfigure", {})[1] == {"status": "ok"}
ok(reload() and not reaches("8.8.30.19") and opnsense.blocked() == ["8.8.30.19"], "still blocked after the firewall loads its settings again", opnsense.blocked())
ok(api("POST", f"/api/soar/blocks/{run['id']}/release")[0] == 200 and until(lambda: reaches("8.8.30.19"), 30), "UNBLOCKED by hand")
ok(reload() and reaches("8.8.30.19") and opnsense.blocked() == [], "still free after the firewall loads its settings again", opnsense.blocked())

print("== Only the firewall's web server still works")
playbook("auto", autoBlock=AUTO)
attack("8.8.30.18")
ok(until(lambda: reported("8.8.30.18", "auto", "succeeded"), 60) and not reaches("8.8.30.18"), "blocked", result("8.8.30.18", "auto"))
opnsense.shell("service configd stop")
ok(opnsense.call("firewall/alias_util/delete/tum_blocked", {"address": "8.8.30.200"})[1] == {"status": "done"}, "the firewall says \"done\" although nothing behind its web server runs")
ok(until(lambda: next((r for r in (run_of("8.8.30.18", "auto") or {}).get("results", []) if r["action"] == "unblock-ip" and r.get("callbackStatus") == "failed"), None), 180),
   "the unblock is reported as failed", result("8.8.30.18", "auto"))
ok(not reaches("8.8.30.18") and not released("8.8.30.18"), "the address is still blocked, on the firewall and in the list")
attack("8.8.30.14")
ok(until(lambda: reported("8.8.30.14", "auto", "failed"), 90), "a new block is reported as failed", result("8.8.30.14", "auto"))
opnsense.shell("service configd start")
ok(until(lambda: released("8.8.30.18") and reaches("8.8.30.18"), 420), "once the firewall works again the block is lifted", result("8.8.30.18", "auto"))
playbook("manual")

print("== The firewall answers, but refuses")
ids = json.load(open(opnsense.LAB + "/firewall-ids.json"))
gone = [opnsense.call(path, {}) for path in (f"firewall/filter/delRule/{ids['rule']}", "firewall/filter/apply", f"firewall/alias/delItem/{ids['alias']}", "firewall/alias/reconfigure")]
ok(all(status == 200 for status, _ in gone) and gone[2][1].get("result") == "deleted", "somebody deletes the alias on the firewall", gone)
playbook("auto", autoBlock=AUTO)
attack("8.8.30.17")
ok(until(lambda: reported("8.8.30.17", "auto", "failed"), 60) and run_of("8.8.30.17", "auto")["status"] == "failed", "the run is shown as failed, although the firewall answered HTTP 200", result("8.8.30.17", "auto"))
ok(reaches("8.8.30.17"), "the address is indeed not blocked")

print(f"\n{len(failed)} NOT PASSED: " + "; ".join(failed) if failed else "\nALL PASSED")
sys.exit(bool(failed))
