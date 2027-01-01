#!/usr/bin/env bash
set -u
sudo apt-get update -qq; sudo apt-get install -y -qq --no-install-recommends bpftrace >/dev/null 2>&1
uname -r; bpftrace --version
export BPFTRACE_PERF_RB_PAGES=1024 BPFTRACE_MAX_STRLEN=200 BPFTRACE_STRLEN=200 BPFTRACE_MAX_MAP_KEYS=65536 BPFTRACE_MAP_KEYS_MAX=65536
run() {
  echo "=== $1"; : >out.txt
  sudo -E timeout 20 bpftrace -B line -f json -e "$2" 1 >out.txt 2>err.txt &
  for _ in $(seq 30); do grep -q ready out.txt 2>/dev/null && break; sleep 0.5; done
  /bin/echo one two "three	four" $'nl\nx' >/dev/null; /bin/echo $(seq 90) >/dev/null; sh -c 'id >/dev/null; true'; curl -s -m 2 http://1.1.1.1 >/dev/null
  sleep 1; sudo pkill -x bpftrace; wait
  echo "out lines: $(wc -l <out.txt)"; head -30 out.txt | cut -c1-700; head -c 2500 err.txt; echo
}
for v in body v1 v2; do python3 tests/sensor-check/btf.py tests/sensor-check/$v.bt >/tmp/$v.bt; run $v-with-headers "$(cat /tmp/$v.bt)"; done
sudo mv /lib/modules/$(uname -r)/build /lib/modules/$(uname -r)/build.x; sudo mv /usr/src /usr/src.x
for v in v1 v2; do run $v-no-headers "$(cat /tmp/$v.bt)"; done
echo BTF; run btf-v2-no-headers "$(cat /tmp/v2.bt)"
true
