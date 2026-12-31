# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Starts VyOS from its live image and prepares it as the package's README says. vyos.py <iso> <api key>"""
import re
import socket
import subprocess
import sys
import time

ISO, KEY = sys.argv[1:3]
subprocess.run(["sudo", "qemu-system-x86_64", "-accel", "kvm", "-accel", "tcg", "-cpu", "max", "-m", "3072", "-smp", "2", "-display", "none", "-daemonize", "-cdrom", ISO, "-boot", "d",
                "-netdev", "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:5421-:443", "-device", "virtio-net-pci,netdev=n0", "-serial", "tcp:127.0.0.1:5422,server=on,wait=off"], check=True)
time.sleep(1)
console = socket.create_connection(("127.0.0.1", 5422), 5)
console.settimeout(1)
text = ""


def expect(pattern, seconds=120, nudge=False):
    global text
    end = time.time() + seconds
    while time.time() < end:
        found = re.search(pattern, text)
        if found:
            text = text[found.end():]
            return
        try:
            text += console.recv(4096).decode(errors="replace")
        except TimeoutError:
            if nudge:
                console.sendall(b"\r")
    sys.exit(f"The console did not show {pattern!r}:\n{text[-2500:]}")


def run(command, prompt=r"[#$] (?:\x1b\[[?0-9;]*[a-zA-Z])*$", seconds=120):
    global text
    text = ""
    console.sendall(command.encode() + b"\r")
    time.sleep(0.5)
    expect(prompt, seconds)


expect(r"login: ", 600, nudge=True)
run("vyos", r"Password: ")
run("vyos")
run("configure")
for line in ("set interfaces ethernet eth0 address dhcp", "set firewall group address-group TUM-BLOCKED address 192.0.2.1",
             "set firewall ipv4 forward filter rule 1 action drop", "set firewall ipv4 forward filter rule 1 source group address-group TUM-BLOCKED",
             f"set service https api keys id n8n key {KEY}", "set service https api rest"):
    run(line)
    print(line.replace(KEY, "***"), flush=True)
run("commit", seconds=300)
print(text.replace(KEY, "***")[-500:])
run("save")
for _ in range(60):
    if subprocess.run(["curl", "-ksS", "-m", "5", "-o", "/dev/null", "https://127.0.0.1:5421/"], capture_output=True).returncode == 0:
        break
    time.sleep(2)
