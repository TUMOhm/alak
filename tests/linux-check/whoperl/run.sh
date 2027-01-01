#!/usr/bin/env bash
# Which perl opens /etc/shadow during "apt-get install", with its whole command and those of its parents.
set -uo pipefail
. /etc/os-release; echo "$PRETTY_NAME man-db $(dpkg-query -W -f '${Version}' man-db)"
echo "--- man-db.postinst"; grep -nE -B3 -A4 'getpwnam|bin/mandb' /var/lib/dpkg/info/man-db.postinst | cat -A | cut -c1-220
echo "--- man-db auto-update: $(echo get man-db/auto-update | sudo debconf-communicate 2>&1)"
sudo apt-get update -q >/dev/null; sudo apt-get install -yq strace >/dev/null 2>&1
sudo apt-get install -yq figlet cron nginx php-fpm >/dev/null 2>&1
echo "auto-update file: $(ls /var/lib/man-db/auto-update 2>&1)"
for round in 1 2; do
  sudo strace -f -tt -s 400 -e trace=execve,openat,clone,clone3,vfork,fork,exit_group -o "/tmp/t$round" sh -c 'apt-get install -y -qq --reinstall figlet; perl /usr/sbin/adduser --system --group --no-create-home zzdemo' >/tmp/out 2>&1
  echo "=== round $round"
  sudo python3 - "/tmp/t$round" <<'P'
import re, sys
parent, command, history, opened = {}, {}, {}, set()
for line in open(sys.argv[1], errors='replace'):
    m = re.match(r'(\d+)\s+(\S+) (.*)', line)
    if not m: continue
    pid, at, rest = m.groups()
    if m2 := re.search(r'(?:clone3?|v?fork)(?:\(| resumed).*= (\d+)$', rest): parent[m2[1]] = pid
    if rest.startswith('execve('): history.setdefault(pid, []).append(at + ' ' + rest[:500])
    if rest.startswith('exit_group') and pid in opened: print('EXIT', at, 'pid', pid)
    if '"/etc/shadow"' in rest:
        opened.add(pid)
        print('OPEN', at, 'pid', pid, rest[:120]); p = pid
        while p:
            for h in history.get(p, ['(no exec)']): print('   ', p, h)
            p = parent.get(p)
P
done
