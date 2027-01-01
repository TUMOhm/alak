#!/usr/bin/env bash
# What /proc answers while "adduser" for an account that exists opens /etc/shadow.
set -uo pipefail
. /etc/os-release; echo "$PRETTY_NAME $(uname -r)"
sudo adduser --system --group --no-create-home zzdemo >/dev/null 2>&1
grep -nE '\$0|exec|already exists' /usr/sbin/adduser | head -30
cat >/tmp/w.py <<'P'
import ctypes, os, struct, collections, subprocess, threading, time
c = ctypes.CDLL(None, use_errno=True)
fd = c.fanotify_init(0, os.O_RDONLY | os.O_CLOEXEC)
assert c.fanotify_mark(fd, 1, ctypes.c_uint64(0x20), -100, b"/etc/shadow") == 0, ctypes.get_errno()
def cmd(p):
    try: return open(f"/proc/{p}/cmdline", "rb").read()
    except OSError as e: return f"<{e.errno}>".encode()
def exe(p):
    try: return os.readlink(f"/proc/{p}/exe")
    except OSError as e: return f"<{e.errno}>"
def stat(p):
    try: return open(f"/proc/{p}/stat").read().split(")")[1].split()[0]
    except OSError as e: return f"<{e.errno}>"
seen = collections.Counter()
def watch():
    while True:
        b = os.read(fd, 4096); o = 0
        while o < len(b):
            n, _, _, _, mask, f, pid = struct.unpack_from("IBBHQii", b, o); o += n
            r = (cmd(pid), exe(pid), stat(pid), cmd(pid)[:60], exe(pid))
            os.close(f)
            if pid != os.getpid(): seen[r] += 1
threading.Thread(target=watch, daemon=True).start()
time.sleep(.5)
for how in (["/usr/sbin/adduser", "--system", "zzdemo"], ["/usr/sbin/addgroup", "--system", "zzdemo"], ["/usr/sbin/deluser", "zznobody"], ["/usr/sbin/delgroup", "zznobody"], ["/usr/sbin/deluser", "--system", "zzdemo"]):
    for _ in range(10): subprocess.run(how, capture_output=True)
    time.sleep(1); print("===", how)
    for r, n in seen.most_common(): print(n, r)
    seen.clear()
P
sudo python3 /tmp/w.py
