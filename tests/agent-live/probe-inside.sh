#!/bin/sh
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

# The part of probe.py that runs in the container: the distribution's bpftrace with the agent's script, one program with
# known arguments, one with long ones, and one connection over IPv4 and IPv6. What happened is left in /t.
#   probe-inside.sh <address> <port>
set -u
export DEBIAN_FRONTEND=noninteractive
{ apt-get update -qq && apt-get install -y -qq --no-install-recommends bpftrace; } >/t/apt 2>&1 || { tail -n 20 /t/apt; exit 3; }
mountpoint -q /sys/kernel/tracing || mount -t tracefs nodev /sys/kernel/tracing
mountpoint -q /sys/kernel/debug || mount -t debugfs nodev /sys/kernel/debug
bpftrace --version >/t/version

# Which form of the file name does this version read?
for form in 'str(args->filename)' 'str(kptr(args->filename))' 'str(args.filename)' 'str(args.filename, 200)' 'args.filename'; do
  timeout 8 bpftrace -e "tracepoint:sched:sched_process_exec { printf(\"GOT %s\\n\", $form); }" >/t/form 2>&1 & f=$!
  sleep 5; /bin/echo x >/dev/null; wait $f
  echo "FORM $form: $(grep -v Attach /t/form | sort | uniq -c | head -n 3 | tr '\n' ';')"
done

# Stands in for the agent, whose own programs the script leaves out.
sh -c 'while [ ! -e /t/go ]; do sleep 0.2; done; /bin/echo marker-own; while :; do sleep 1; done' >/dev/null & agent=$!

# The same options and limits as KernelProbeHost.
BPFTRACE_PERF_RB_PAGES=1024 BPFTRACE_MAX_MAP_KEYS=65536 BPFTRACE_MAP_KEYS_MAX=65536 BPFTRACE_MAX_STRLEN="$(cat /t/strlen)" BPFTRACE_STRLEN="$(cat /t/strlen)" \
  bpftrace -B line -f json -e "$(cat /t/script.bt)" "$agent" >/t/raw 2>/t/err & bpf=$!
n=0
until grep -q ready /t/raw; do
  n=$((n + 1))
  if [ "$n" -gt 120 ] || ! kill -0 "$bpf" 2>/dev/null; then kill "$agent" "$bpf" 2>/dev/null; exit 4; fi
  sleep 0.5
done

touch /t/go
sh -c 'echo $$ >/t/parent; /bin/echo marker-short "two words" >/dev/null & echo $! >/t/short; wait'
sh -c '/bin/echo marker-long "$(head -c 600 /dev/zero | tr "\0" x)" >/dev/null & echo $! >/t/long; wait'
bash -c 'echo $$ >/t/connect4; exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" || echo "IPv4 connection failed"
bash -c 'echo $$ >/t/connect6; exec 3<>"/dev/tcp/::1/$0"' "$2" || echo "IPv6 connection failed"
sleep 3
kill "$bpf" "$agent"
wait "$bpf"
exit 0
