# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""MikroTik CHR in a virtual machine, wired to the lab's three Docker networks. firewall.py <image> <password file> <certificate out>"""
import re
import socket
import subprocess
import sys
import time

IMAGE, PASSWORD, CERT = sys.argv[1], open(sys.argv[2]).read().strip(), sys.argv[3]
args = ["sudo", "qemu-system-x86_64", "-accel", "kvm", "-accel", "tcg", "-m", "384", "-smp", "2", "-display", "none", "-daemonize",
        "-drive", f"file={IMAGE},format=raw,if=ide", "-serial", "tcp:127.0.0.1:5281,server=on,wait=off"]
for n, bridge in enumerate(("lab-mgmt", "lab-wan", "lab-lan")):
    tap = f"tap{n}"
    for command in (f"ip tuntap add {tap} mode tap", f"ip link set {tap} master {bridge} up"):
        subprocess.run(["sudo", *command.split()], check=True)
    args += ["-netdev", f"tap,id=n{n},ifname={tap},script=no,downscript=no", "-device", f"virtio-net-pci,netdev=n{n},mac=52:54:00:77:00:0{n + 1}"]
subprocess.run(args, check=True)

for _ in range(40):
    try:
        console = socket.create_connection(("127.0.0.1", 5281), 5)
        break
    except OSError:
        time.sleep(0.5)
console.settimeout(1)
text = ""


def expect(pattern, seconds=120):
    global text
    end = time.time() + seconds
    while time.time() < end:
        found = re.search(pattern, text)
        if found:
            text = text[found.end():]
            return found[0]
        try:
            text += console.recv(4096).decode(errors="replace")
        except TimeoutError:
            pass
    sys.exit(f"The firewall's console did not show {pattern!r}:\n{text[-1500:]}")


def send(line):
    console.sendall(line.encode() + b"\r")


PROMPT = r"\] > "
expect("Login: ")
send("admin+ct200w")   # no colours, no terminal detection, wide
expect("Password: ")
send("")
while not re.search(PROMPT, shown := expect(rf"\[Y/n\]|new password> ?|{PROMPT}", 60)):
    send("n" if "Y/n" in shown else PASSWORD)


def run(command, seconds=30):
    global text
    text = ""
    send(command)
    expect(r"\n")
    before = text
    expect(PROMPT, seconds)
    return before


HOST = "mikrotik.example.internal"
for command in (
        "/ip dhcp-client remove [find]",
        "/ip address add address=10.88.0.2/24 interface=ether1",
        "/ip address add address=8.8.30.2/24 interface=ether2",
        "/ip address add address=10.77.0.2/24 interface=ether3",
        "/ip firewall filter add chain=forward action=accept connection-state=established,related",
        "/ip firewall filter add chain=input action=accept connection-state=established,related",
        # The two commands from the package's README, which must come to stand above the rules that are there.
        "/ip firewall filter add chain=forward action=drop src-address-list=tum-blocked place-before=[:pick [find chain=forward dynamic=no] 0]",
        "/ip firewall filter add chain=input action=drop src-address-list=tum-blocked place-before=[:pick [find chain=input dynamic=no] 0]",
        "/ip firewall filter print terse",
        "/user group add name=n8n policy=read,write,rest-api,api",
        f"/user add name=n8n group=n8n password={PASSWORD}",
        f"/certificate add name=web common-name={HOST} subject-alt-name=DNS:{HOST} key-usage=digital-signature,key-cert-sign,crl-sign,tls-server",
        "/certificate sign web"):
    print(command.replace(PASSWORD, "***"), "->", " ".join(run(command, 90).split())[-300:], flush=True)

for _ in range(30):   # signing goes on after the prompt is back, and the service takes only a signed certificate
    run("/ip service set www-ssl certificate=web disabled=no")
    shown = subprocess.run(["openssl", "s_client", "-connect", "10.88.0.2:443", "-servername", HOST], input="", capture_output=True, text=True).stdout
    pem = re.search("-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", shown, re.S)
    if pem:
        open(CERT, "w").write(pem[0] + "\n")
        break
    time.sleep(2)
answer = subprocess.run(["curl", "-sS", "--max-time", "10", "--cacert", CERT, "--resolve", f"{HOST}:443:10.88.0.2", "-u", f"n8n:{PASSWORD}", "-w", " %{http_code}",
                         f"https://{HOST}/rest/ip/firewall/address-list"], capture_output=True, text=True)
print("Firewall:", answer.stdout, answer.stderr)
if not answer.stdout.endswith(" 200"):
    for command in ("/ip service print detail", "/certificate print detail", "/user print detail", "/log print"):
        print(run(command)[-2500:])
    sys.exit("The firewall does not answer as it should")
