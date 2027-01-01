#!/usr/bin/env bash
# what does this bpftrace accept? throwaway
set -u
sudo apt-get update -qq; sudo apt-get install -y -qq --no-install-recommends bpftrace >/dev/null 2>&1
uname -r; bpftrace --version; ls -l /sys/kernel/btf/vmlinux; ls -d /lib/modules/$(uname -r)/build /usr/src/* 2>/dev/null
sudo bpftrace --info 2>&1 | tail -n +1 | head -60
export BPFTRACE_PERF_RB_PAGES=1024 BPFTRACE_MAX_STRLEN=200 BPFTRACE_STRLEN=200 BPFTRACE_MAX_MAP_KEYS=65536 BPFTRACE_MAP_KEYS_MAX=65536
run() { # name, flags, script
  echo "=== $1 [$2]"
  sudo -E timeout 12 bpftrace -B line $2 -f json -e "$3" 1 >out.txt 2>err.txt &
  for _ in $(seq 16); do grep -q ready out.txt 2>/dev/null && break; sleep 0.5; done
  /bin/echo one two "three four" >/dev/null; sh -c 'id >/dev/null; true'; curl -s -m 2 http://1.1.1.1 >/dev/null; curl -s -m2 -6 http://ip6-localhost:1 >/dev/null
  sleep 1; sudo pkill -x bpftrace; wait
  echo "out lines: $(wc -l <out.txt)"; grep -v ready out.txt | head -6 | cut -c1-300; head -c 1200 err.txt; echo
}
B='BEGIN { printf("ready\n"); } '
for f in "" "--btf"; do
run full "$f" "$(cat tests/sensor-check/full.bt)"
run fork "$f" "$B"'tracepoint:task:task_newtask /(args->clone_flags & 0x10000) == 0 && pid != $1/ { printf("F\t%llu\t%d\t%d\n", nsecs, pid, args->pid); }'
run exec-parent "$f" "$B"'tracepoint:sched:sched_process_exec { $t = (struct task_struct *)curtask; $p = $t->real_parent; printf("E\t%llu\t%d\t%d\t%d\t%r\t%s\n", nsecs, pid, $p->tgid, uid, buf($p->comm, 16), str(args->filename)); }'
run exec-name "$f" "$B"'tracepoint:sched:sched_process_exec { $t = (struct task_struct *)curtask; printf("X\t%d\t%llu\t%s\n", pid, $t->mm->arg_end - $t->mm->arg_start, str($t->mm->exe_file->f_path.dentry->d_name.name, 32)); }'
run exec-args "$f" "$B"'tracepoint:sched:sched_process_exec { $t = (struct task_struct *)curtask; printf("A\t%d\t%r\n", pid, buf(uptr($t->mm->arg_start), $t->mm->arg_end - $t->mm->arg_start)); }'
run sock-syn "$f" "$B"'tracepoint:sock:inet_sock_set_state /args->protocol == 6 && args->newstate == 2 && pid != $1/ { @caller[args->skaddr] = pid; }'
run sock "$f" "$B"'tracepoint:sock:inet_sock_set_state /args->protocol == 6 && args->newstate == 2 && pid != $1/ { @caller[args->skaddr] = pid; } tracepoint:sock:inet_sock_set_state /args->protocol == 6 && args->oldstate == 2 && @caller[args->skaddr]/ { if (args->newstate == 1) { if (args->family == 2) { printf("C\t%llu\t%d\t%d\t%s\n", nsecs, @caller[args->skaddr], args->dport, ntop(args->daddr)); } else { printf("C\t%llu\t%d\t%d\t%s\n", nsecs, @caller[args->skaddr], args->dport, ntop(args->daddr_v6)); } } delete(@caller[args->skaddr]); }'
done
run kprobe-task "" "$B"'kprobe:begin_new_exec { $t = (struct task_struct *)curtask; printf("%d\n", $t->real_parent->tgid); }'
run kfunc "" "$B"'kfunc:begin_new_exec { printf("%s\n", str(args->bprm->filename)); }'
true
