#!/usr/bin/env bash
# lab.sh dir : variants of the script, with and without kernel headers. throwaway
set -u; cd "$1"
apt-get update -qq; dpkg -l linux-libc-dev | tail -1; apt-get install -y -qq bpftrace >/dev/null 2>&1; dpkg -l linux-libc-dev | tail -1; apt-cache depends bpftrace | tail -n +2 | tr "\n" " "; echo
uname -r; bpftrace --version; bpftrace --info 2>&1 | grep btf; ls -d /usr/include/linux/types.h /lib/modules/$(uname -r)/build
export BPFTRACE_PERF_RB_PAGES=1024 BPFTRACE_MAX_STRLEN=200 BPFTRACE_STRLEN=200 BPFTRACE_MAX_MAP_KEYS=65536 BPFTRACE_MAP_KEYS_MAX=65536
run() {
  echo "=== $1"; : >/tmp/out.txt
  bpftrace $I -B line -f json -e "$2" 1 >/tmp/out.txt 2>/tmp/err.txt &
  for _ in $(seq 24); do grep -q ready /tmp/out.txt && break; kill -0 $! 2>/dev/null || break; sleep 0.5; done
  /bin/echo one two "three	four" $'nl\nx' '\x41' $'th\xe0\xb8\xaa' >/dev/null; /bin/echo $(seq 90) >/dev/null; sh -c 'id >/dev/null; true'; curl -s -m 2 http://1.1.1.1 >/dev/null
  sleep 1; pkill -KILL -x bpftrace; wait 2>/dev/null
  echo "out lines: $(wc -l </tmp/out.txt)"; sed '1,/ready/d' /tmp/out.txt | head -${SHOW:-6} | cut -c1-200; head -c 1500 /tmp/err.txt; echo
}
both() { for v in body v3; do python3 btf.py $v.bt >/tmp/$v.bt; run "$v $1" "$(cat /tmp/$v.bt)"; done
  I="-I $PWD/stub"; for v in body v3; do run "$v + own types.h $1" "$(cat /tmp/$v.bt)"; done; I=""; }
I=""
both "as it is"
if [ -d /lib/modules/$(uname -r)/build ]; then
  mv /lib/modules/$(uname -r)/build /lib/modules/$(uname -r)/build.x; mv /usr/src /usr/src.x; both "without kernel headers"
fi
if [ -e /usr/include/linux/types.h ]; then mv /usr/include/linux /usr/include/linux.x; both "without any headers"; fi
echo LABDONE
