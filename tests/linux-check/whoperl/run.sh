#!/usr/bin/env bash
# Which perl opens /etc/shadow during "apt-get install", with its whole command and those of its parents.
set -uo pipefail
. /etc/os-release; echo "$PRETTY_NAME man-db $(dpkg-query -W -f '${Version}' man-db)"
echo "--- man-db.postinst"; grep -nE -B3 -A4 'getpwnam|bin/mandb' /var/lib/dpkg/info/man-db.postinst | cat -A | cut -c1-220
echo "--- man-db auto-update: $(echo get man-db/auto-update | sudo debconf-communicate 2>&1)"
sudo apt-get update -q >/dev/null; sudo apt-get install -yq strace >/dev/null 2>&1
for round in 1 2; do
  sudo apt-get remove -yq sl >/dev/null 2>&1
  sudo strace -f -tt -s 400 -e trace=execve,openat,clone,clone3,vfork,fork -o "/tmp/t$round" apt-get install -yq sl >/tmp/out 2>&1
  echo "=== round $round"
  sudo python3 - "/tmp/t$round" <<'P'
import re, sys
parent, command, history = {}, {}, {}
for line in open(sys.argv[1], errors='replace'):
    m = re.match(r'(\d+)\s+(\S+) (.*)', line)
    if not m: continue
    pid, at, rest = m.groups()
    if m2 := re.search(r'(?:clone3?|v?fork)(?:\(| resumed).*= (\d+)$', rest): parent[m2[1]] = pid
    if rest.startswith('execve('): history.setdefault(pid, []).append(at + ' ' + rest[:500])
    if '"/etc/shadow"' in rest:
        print('OPEN', at, 'pid', pid, rest[:120]); p = pid
        while p:
            for h in history.get(p, ['(no exec)']): print('   ', p, h)
            p = parent.get(p)
P
done
