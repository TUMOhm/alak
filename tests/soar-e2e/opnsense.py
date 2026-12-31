# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""OPNsense in a virtual machine, wired to the lab's three Docker networks. opnsense.py <image>

Leaves in LAB_DIR: tls/firewall.pem (the certificate that n8n has to trust), firewall-account.json (n8n's API key) and
firewall-admin.json (an administrator's key, for the test itself)."""
import base64
import json
import os
import re
import socket
import subprocess
import sys
import time

HOST, LAB = "opnsense.example.internal", os.environ["LAB_DIR"]
CERT, ACCOUNT, ADMIN = LAB + "/tls/firewall.pem", LAB + "/firewall-account.json", LAB + "/firewall-admin.json"


def call(path, body=None, who=ADMIN):
    """The firewall's API over HTTPS, with its own certificate and nothing else trusted. Returns (status, answer)."""
    account = json.load(open(who))
    # The key goes in through standard input, not on the command line.
    done = subprocess.run(["curl", "-sS", "--max-time", "60", "--cacert", CERT, "--resolve", f"{HOST}:443:10.88.0.2", "-K", "-", "-w", "\n%{http_code}",
                           *([] if body is None else ["--json", json.dumps(body)]), f"https://{HOST}/api/{path}"],
                          input=f'user = "{account["key"]}:{account["secret"]}"\n', capture_output=True, text=True)
    text, _, status = done.stdout.rpartition("\n")
    try:
        return int(status or 0), json.loads(text)
    except ValueError:
        return int(status or 0), (text or done.stderr)[:400]


def blocked():
    """The addresses that the packet filter holds in the alias now."""
    status, answer = call("firewall/alias_util/list/tum_blocked")
    return sorted(row["ip"] for row in answer["rows"]) if status == 200 else answer


def shell(command, seconds=60):
    """Runs a command as root on the machine's console."""
    console = socket.create_connection(("127.0.0.1", 5281), 5)
    console.settimeout(1)
    text, end = "", time.time() + seconds
    # The first empty line shows where the console is: at the sign-in, in the menu or in a shell.
    for answer, wanted in (("", r"login: |Enter an option: |# "), *((step, None) for step in ("root", "opnsense", "8")), (command + '; echo DO""NE', r"DONE\r?\n")):
        if wanted is None:
            prompt = {"root": "login: ", "opnsense": "Password:", "8": "Enter an option: "}[answer]
            if not text.endswith(prompt):
                continue
            wanted = {"root": "Password:", "opnsense": "Enter an option: ", "8": "# "}[answer]
        text = ""
        console.sendall(answer.encode() + b"\r")
        while not re.search(wanted if wanted[0] == "D" else f"(?:{wanted})$", text):
            if time.time() > end:
                sys.exit(f"The firewall's console did not show {wanted!r}:\n{text[-600:]}")
            try:
                text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text + console.recv(4096).decode(errors="replace"))
            except TimeoutError:
                pass
    console.close()
    return text


# Interfaces and name; without a certificate for the new name the web server makes one at the next start.
SETUP = f"""<?php
set_include_path(get_include_path() . ':/usr/local/etc/inc:/usr/local/opnsense/mvc'); require_once('util.inc'); require_once('config.inc');
$config['interfaces']['lan'] = ['if' => 'em0', 'enable' => '1', 'descr' => 'LAN', 'ipaddr' => '10.88.0.2', 'subnet' => '24'];
$config['interfaces']['wan'] = ['if' => 'em1', 'enable' => '1', 'descr' => 'WAN', 'ipaddr' => '8.8.30.2', 'subnet' => '24'];
$config['interfaces']['opt1'] = ['if' => 'em2', 'enable' => '1', 'descr' => 'SRV', 'ipaddr' => '10.77.0.2', 'subnet' => '24'];
[$config['system']['hostname'], $config['system']['domain']] = explode('.', '{HOST}', 2);
unset($config['system']['webgui']['ssl-certref']);
write_config('lab');
"""
KEY = """<?php
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$users = new OPNsense\\Auth\\User(); $key = null;
foreach ($users->user->iterateItems() as $user) { if ((string)$user->name == 'root') { $key = $user->apikeys->add(); } }
$users->serializeToConfig(false, true); OPNsense\\Core\\Config::getInstance()->save();
echo 'KEY' . '=' . json_encode($key) . "=END\\n";
"""


def save(path, account, mode):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as out:
        json.dump({"key": account["key"], "secret": account["secret"]}, out)


def main():
    args = ["sudo", "qemu-system-x86_64", "-accel", "kvm", "-accel", "tcg", "-m", "2048", "-smp", "2", "-display", "none", "-daemonize",
            "-drive", f"file={sys.argv[1]},format=raw,if=ide", "-serial", "tcp:127.0.0.1:5281,server=on,wait=off"]
    for n, bridge in enumerate(("lab-mgmt", "lab-wan", "lab-lan")):
        tap = f"tap{n}"
        for command in (f"ip tuntap add {tap} mode tap", f"ip link set {tap} master {bridge} up"):
            subprocess.run(["sudo", *command.split()], check=True)
        args += ["-netdev", f"tap,id=n{n},ifname={tap},script=no,downscript=no", "-device", f"e1000,netdev=n{n},mac=52:54:00:77:00:0{n + 1}"]
    subprocess.run(args, check=True)

    for attempt in range(40):
        try:
            console = socket.create_connection(("127.0.0.1", 5281), 5)
            break
        except OSError:
            time.sleep(0.5)
    else:
        sys.exit("The firewall has no console")
    console.settimeout(1)
    text = ""

    def expect(pattern, seconds=60):
        nonlocal text
        end = time.time() + seconds
        while time.time() < end:
            if found := re.search(pattern, text, re.S):
                before, text = text[:found.end()], text[found.end():]
                return before
            try:
                text += console.recv(4096).decode(errors="replace")
            except TimeoutError:
                pass
        # Never the whole screen: it can hold the key.
        sys.exit(f"The firewall's console did not show {pattern!r}:\n{re.sub('KEY=.*', 'KEY=***', text, flags=re.S)[-1500:]}")

    def run(command, seconds=60):
        nonlocal text
        text = ""
        console.sendall(command.encode() + b'; echo DO""NE\r')
        return expect(r"DONE\r?\n", seconds)

    def php(name, source):
        data = base64.b64encode(source.encode()).decode()
        run(f"rm -f /tmp/{name}.b")
        for start in range(0, len(data), 180):   # the console takes no long lines
            run(f"echo {data[start:start + 180]} >> /tmp/{name}.b")
        run(f"b64decode -r /tmp/{name}.b > /tmp/{name}.php")
        return run(f"php /tmp/{name}.php", 120)

    expect("login: ", 600)
    console.sendall(b"root\r")
    expect("Password:")
    console.sendall(b"opnsense\r")   # the image's published first password; nothing outside the lab reaches the machine
    expect("Enter an option: ", 120)
    console.sendall(b"8\r")
    expect("# ")
    print("Setup:", " ".join(php("setup", SETUP).split())[-200:], flush=True)
    key = re.search(r"KEY=(\{.*?\})=END", php("key", KEY), re.S)
    if not key:
        sys.exit("The firewall made no API key")
    save(ADMIN, json.loads(re.sub(r"[\r\n]", "", key[1])), 0o600)
    console.sendall(b"shutdown -r now\r")   # so that it runs on saved settings only

    def give_up(why):
        console.sendall(b"\r")
        print(why)
        expect("login: ", 120)
        console.sendall(b"root\r")
        expect("Password:")
        console.sendall(b"opnsense\r")
        expect("Enter an option: ", 120)
        console.sendall(b"8\r")
        expect("# ")
        for command in ("ifconfig | grep -E '^[a-z]|inet '", "sockstat -4l | grep -E ':(80|443) '", "pfctl -sr | tail -30", "pfctl -t tum_blocked -T show",
                        "sysctl net.inet.ip.forwarding", "netstat -rn4", "arp -an", "pfctl -ss | grep -v 10.88 | tail -20", "pfctl -si | head -30",
                        "grep -n -e tum_blocked -e 10.77.0.10 /tmp/rules.debug", "pfctl -nf /tmp/rules.debug | tail", "ls -l /tmp/rules*",
                        "tail -5 /var/log/configd/latest.log", "tail -5 /var/log/system/latest.log"):
            print(run(command)[-2500:])
        sys.exit("The firewall does not answer as it should")

    end = time.time() + 600
    while time.time() < end:
        shown = subprocess.run(["timeout", "10", "openssl", "s_client", "-connect", "10.88.0.2:443", "-servername", HOST], input="", capture_output=True, text=True).stdout
        pem = re.search("-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", shown, re.S)
        if pem:
            open(CERT, "w").write(pem[0] + "\n")
            status, answer = call("firewall/alias/get")
            if status == 200:
                break
        time.sleep(3)
    else:
        give_up("No answer over HTTPS")

    def must(path, body, field, good):
        status, answer = call(path, body)
        if status != 200 or str(answer.get(field)).strip().lower() != good:
            give_up(f"{path}: {status} {answer}")
        print(path, "->", good, flush=True)
        return answer

    # What the package's README asks for: the alias, and a block rule on WAN above the pass rules.
    alias = must("firewall/alias/addItem", {"alias": {"enabled": "1", "name": "tum_blocked", "type": "host", "content": "", "description": "blocked by TUM-OpenSIEM"}}, "result", "saved")
    must("firewall/alias/reconfigure", {}, "status", "ok")
    rule = {"enabled": "1", "quick": "1", "interface": "wan", "direction": "in", "ipprotocol": "inet", "destination_net": "any"}
    block = must("firewall/filter/addRule", {"rule": rule | {"sequence": "1", "action": "block", "protocol": "any", "source_net": "tum_blocked"}}, "result", "saved")
    must("firewall/filter/addRule", {"rule": rule | {"sequence": "2", "action": "pass", "protocol": "TCP", "source_net": "any", "destination_net": "10.77.0.10"}}, "result", "saved")
    must("firewall/filter/apply", {}, "status", "ok")
    # An account of its own for n8n, with only the rights for the calls in the example.
    must("auth/user/add", {"user": {"name": "n8n", "scrambled_password": "1", "priv": "page-diagnostics-tables,page-diagnostics-showstates"}}, "result", "saved")
    save(ACCOUNT, must("auth/user/add_api_key/n8n", {}, "result", "ok"), 0o644)
    json.dump({"alias": alias["uuid"], "rule": block["uuid"]}, open(LAB + "/firewall-ids.json", "w"))
    for _ in range(20):
        status, answer = call("firewall/alias_util/list/tum_blocked", who=ACCOUNT)
        if status == 200:
            break
        time.sleep(2)
    else:
        give_up(f"n8n's account cannot read the alias: {status} {answer}")
    print("Firewall:", status, answer, flush=True)
    # The web server answers before the machine has finished starting, and the end of the start loads the rules of before.
    probe = ["docker", "compose", "exec", "-T", "internet", "sh", "-c", "for i in 1 2 3 4; do nc -z -w 2 10.77.0.10 22 && exit 0; done; exit 1"]
    for _ in range(12):
        if subprocess.run(probe).returncode == 0:
            return print("The server can be reached through the firewall")
        time.sleep(10)
        must("firewall/alias/reconfigure", {}, "status", "ok")
        must("firewall/filter/apply", {}, "status", "ok")
    give_up("The server cannot be reached through the firewall")


if __name__ == "__main__":
    main()
