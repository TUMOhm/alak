# Throwaway: hours of ordinary administrator and developer work on one machine with the kernel sensor on. Every new alert is
# printed with the step that ran and the events behind it. DAY_SECONDS sets the length.
import math, os, random, re, subprocess, time, pwd, pathlib, shutil, collections
import scenario as s
SECS = int(os.environ.get("DAY_SECONDS", "600")); U = s.USER; W = s.WORK; random.seed(os.environ.get("DAY_SEED", "1"))
HOME = f"/home/{U}"; KEY = f"{HOME}/.ssh/id_ed25519"
LOG = open(W / "log" / "day.log", "ab")
def step_file(c):
    f = W / "step.sh"; f.write_text(c + "\n"); f.chmod(0o644); return str(f)
def sh(c, user=None, t=900):
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": pwd.getpwnam(user or "root").pw_dir, "DEBIAN_FRONTEND": "noninteractive"}
    LOG.write(f"\n## {c[:200]}\n".encode()); LOG.flush()
    return subprocess.run((["runuser", "-u", user, "--"] if user else []) + ["bash", step_file(c)], cwd=HOME if user else "/", env=env, stdin=subprocess.DEVNULL, stdout=LOG, stderr=subprocess.STDOUT, timeout=t).returncode
SSH = "-p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
def cron_ssh():
    done = pathlib.Path("/tmp/cron-ssh"); done.unlink(missing_ok=True); f = pathlib.Path("/etc/cron.d/day-ssh")
    f.write_text(f"* * * * * {U} ssh {SSH} -i {KEY} {U}@127.0.0.1 id >{done} 2>&1\n")
    try:
        if not s.wait_for(done.exists, 130, 1): raise RuntimeError("cron did not run the job")
        time.sleep(3)
    finally: f.unlink(missing_ok=True)
# name: (command or function, account, how often: 1 = every round, 6 = about every sixth)
STEPS = {
 "apt update": ("apt-get update -qq", None, 4), "install and remove a package": ("apt-get install -yqq %s && apt-get remove -yqq --purge %s" % (("figlet",) * 2), None, 4),
 "package with a service account": ("apt-get install -yqq --no-install-recommends dnsmasq-base redis-server; apt-get purge -yqq redis-server dnsmasq-base", None, 12),
 "daily cron folder": ("run-parts /etc/cron.daily", None, 12), "weekly cron folder": ("run-parts /etc/cron.weekly", None, 30),
 "daily timers": ("for u in apt-daily logrotate man-db dpkg-db-backup e2scrub_all fstrim motd-news sysstat-collect update-notifier-download systemd-tmpfiles-clean; do timeout 600 systemctl start $u.service; done; true", None, 12),
 "unattended upgrade, dry run": ("timeout 800 unattended-upgrade --dry-run; true", None, 25),
 "accounts": ("useradd -m tmpbob && echo 'tmpbob:Made-Up-1' | chpasswd && usermod -aG sudo tmpbob && chage -l tmpbob && chage -M 90 tmpbob && passwd -S tmpbob && passwd -l tmpbob && gpasswd -d tmpbob sudo; userdel -r tmpbob", None, 3),
 "account checks": ("pwck -r; grpck -r; getent passwd >/dev/null", None, 6),
 # Prints the password hash, as an intruder would: the alert is right, so it is shown apart and not as ordinary work.
 "KNOWN print of a password hash": ("getent shadow root >/dev/null", None, 6),
 "su and sudo": (f"su - {U} -c id; sudo -u {U} ls /; sudo -l >/dev/null", None, 1), "sudo by the owner": ("sudo -n ls /root; sudo -n systemctl status cron --no-pager", s.OWNER, 1),
 "ssh with a key": (f"ssh {SSH} -i {KEY} {U}@127.0.0.1 'uptime; df -h'", U, 1), "ssh with the default key": (f"ssh {SSH} {U}@127.0.0.1 id", U, 1),
 "scp and sftp": (f"scp -P 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i {KEY} /etc/hostname {U}@127.0.0.1:/tmp/h1 && echo 'ls' | sftp -P 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i {KEY} {U}@127.0.0.1", U, 2),
 "rsync over ssh": (f"rsync -a -e 'ssh {SSH} -i {KEY}' {HOME}/proj/ {U}@127.0.0.1:/tmp/rs/", U, 2),
 "ssh agent and a new key": ("rm -f /tmp/k1*; ssh-keygen -q -t ed25519 -N '' -f /tmp/k1 && eval $(ssh-agent) && ssh-add ~/.ssh/id_ed25519 && ssh-add -l; ssh-keygen -lf ~/.ssh/id_ed25519; kill $SSH_AGENT_PID", U, 5),
 "git work": ("rm -rf g && git init -q g && cd g && git config user.email a@example.com && git config user.name a && for i in 1 2 3; do date >f$i; git add . ; git commit -qm c$i; done; git log --oneline; git gc -q; cd ..; git clone -q g g2; rm -rf g g2", U, 2),
 "git clone from GitHub": ("rm -rf hw && git clone -q --depth 1 https://github.com/octocat/Hello-World hw; rm -rf hw", U, 8),
 "npm install": ("mkdir -p proj/n && cd proj/n && npm init -y >/dev/null && npm install --no-audit --no-fund is-odd express && node -e \"require('express')\" && rm -rf node_modules", U, 6),
 "python environment": ("rm -rf v && python3 -m venv v && v/bin/pip -q install requests && v/bin/python -c 'import requests'; rm -rf v", U, 6),
 "app with a settings file": ("cd proj && printf 'DB_PASSWORD=made-up\\nPORT=1\\n' >.env && set -a && . ./.env && set +a && echo 'console.log(process.env.PORT)' >app.js && node --env-file=.env app.js", U, 3),
 "docker run with settings": (f"docker run --rm --env-file {HOME}/proj/app.env alpine true", None, 3), "docker build": (f"cd {W}/dk && docker build -q -t demo . && docker run --rm demo; docker image prune -f", None, 8),
 "backup of homes and the web folder": (f"tar czf /var/tmp/b.tgz --exclude=.ssh --exclude=.aws /home /var/www; rm -f /var/tmp/b.tgz", None, 6),
 "logs and status": ("journalctl -n 200 --no-pager >/dev/null; systemctl list-units --no-pager >/dev/null; ss -tlnp; ps aux | head; df -h; free -m; last | head; who", None, 1),
 "search and disk use": ("find /usr -name '*.conf' | wc -l; du -sh /var/log; grep -rl listen /etc/nginx | wc -l", None, 3), "restart a service": ("systemctl restart cron; systemctl reload ssh || true", None, 5),
 "web downloads": ("curl -fsS https://example.com -o /dev/null; wget -qO- https://example.com | wc -c", U, 2), "certificate": ("openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/t.key -out /tmp/t.crt -days 1 -subj /CN=x; openssl x509 -in /tmp/t.crt -noout -text >/dev/null; rm -f /tmp/t.*", None, 6),
 "snap and cloud-init": ("snap list; timeout 60 snap refresh --list; cloud-init status; true", None, 12), "php mail": (lambda: s.request("mail.php"), None, 1),
 "cron job that uses ssh with a key": (cron_ssh, None, 8),
 "KNOWN security audit (lynis) by its daily service": ("systemctl start lynis.service; true", None, 60),
 "KNOWN security audit (lynis)": ("timeout 600 lynis audit system --quick --quiet --no-colors; true", None, 60),
 # Named in the rule as known false alarms: shown apart.
 "KNOWN backup of /etc": ("tar czf /var/tmp/e.tgz /etc; rm -f /var/tmp/e.tgz", None, 40), "KNOWN backup with rsync of /etc": ("rsync -a /etc/ /var/tmp/etc/; rm -rf /var/tmp/etc", None, 40),
}
if os.environ.get("DAY_ONLY"): STEPS = {k: v for k, v in STEPS.items() if re.search(os.environ["DAY_ONLY"], k)}
def entropy(t):
    n = collections.Counter(t); return -sum(v / len(t) * math.log2(v / len(t)) for v in n.values())
def prepare():
    sh("apt-get install -yqq --no-install-recommends rsync lynis wget python3-venv sysstat; command -v npm || apt-get install -yqq npm; docker pull -q alpine; systemctl disable --now lynis.timer; true")
    shutil.copy(W / "keys/user", KEY); shutil.chown(KEY, U); os.chmod(KEY, 0o600)
    pathlib.Path(f"{HOME}/proj").mkdir(exist_ok=True); pathlib.Path(f"{HOME}/proj/app.env").write_text("DB_PASSWORD=made-up\n"); sh(f"chown -R {U}: {HOME}/proj")
    (W / "dk").mkdir(exist_ok=True); (W / "dk/Dockerfile").write_text("FROM alpine\nRUN adduser -D app && echo ok >/ok\nCMD [\"cat\",\"/ok\"]\n")
def part_day():
    mark0 = s.ledger.mark(); prepare(); time.sleep(20); s.measured("CPU and memory, idle 120 s", s.agent.usage(120))
    start = time.monotonic(); nxt = start; n = 0; ran = collections.Counter(); bad = collections.Counter(); hits = collections.defaultdict(list); rows = []
    order = list(STEPS.items())
    before = s.alerts.counts()
    while time.monotonic() - start < SECS or n == 0:
        n += 1; random.shuffle(order)
        for name, (cmd, user, every) in order:
            if n > 1 and random.random() > 1 / every: continue
            if time.monotonic() - start > SECS and n > 1: break
            mark = s.ledger.mark(); ran[name] += 1
            try:
                if (cmd() and 0) if callable(cmd) else sh(cmd, user): bad[name] += 1
            except Exception as e: bad[name] += 1; s.say(f"step {name}: {type(e).__name__} {str(e)[:200]}")
            time.sleep(45 if name.startswith("KNOWN") else random.uniform(6, 10)); new = s.alerts.since(before); before = s.alerts.counts()
            # GitHub's own service on its computers runs from /tmp/provjobd<number>, which it deletes: the alert is right, and no part of ordinary work.
            gone = {re.sub(r"\d+", "N", x.f.get("exe", "")) for x in s.ledger.update()[mark0:] if x.name == "NET.CONNECT" and "exe_deleted=true" in x.text}
            if gone == {"/tmp/provjobdN"}: new = [x for x in new if "File Was Deleted" not in str(x)]
            if new:
                # What is known is the alert about the password files only; anything else during these steps counts.
                for x in new: hits[name if name.startswith("KNOWN") and "File With Passwords" in str(x) else name.replace("KNOWN ", "")].append(x)
                for x in [x for x in s.ledger.update()[mark:] if x.name.startswith("JOURNALD") and re.search(r"/etc/(passwd|shadow)|bits/char|\S{40,}", x.text)][:25]: s.say(f"    JOURNAL {x.name} {x.text[:300]}")
                if sum(map(len, hits.values())) <= 30:
                    s.say(f"[{int(time.monotonic() - start)} s] ALERT during '{name}': {s.describe(new)}")
                    for e in [x for x in s.ledger.update()[mark:] if x.name != "AGENT.KERNEL_EVENTS_LOST" and not x.name.startswith("JOURNALD")][:400]:
                        if re.search(r"shadow|id_(rsa|ed)|\.env|passwd|rm -rf", e.text) or e.severity not in ("Information", ""): s.say(f"    {e.time} {e.name} {e.text[:300]}")
            if time.monotonic() > nxt:
                nxt += max(300, SECS / 24); u = s.agent.usage(30); rows.append(u); s.say(f"[{int(time.monotonic() - start)} s] round {n}: {u}; lost {s.ledger.lost(mark0)}")
    hours = (time.monotonic() - start) / 3600
    s.say(f"steps run: {sum(ran.values())} {dict(ran)}"); s.say(f"steps that ended with an error: {dict(bad)}")
    known = {k: v for k, v in hits.items() if k.startswith("KNOWN")}; other = {k: v for k, v in hits.items() if k not in known}
    s.check(f"{hours:.2f} h of ordinary work raise no alert", not other, "; ".join(f"{k} ({ran[k] or ran['KNOWN ' + k]} runs): {s.describe(v)}" for k, v in other.items()) or f"{sum(ran.values())} steps, {n} rounds")
    s.measured("known false alarms (backup of /etc, lynis)", "; ".join(f"{k} ({ran[k]} runs): {s.describe(v)}" for k, v in known.items()) or "no alert")
    ev = s.ledger.update()[mark0:]; c = collections.Counter(e.name for e in ev); s.measured("events", dict(c.most_common(14))); s.measured("lost events", s.ledger.lost(mark0))
    opens = collections.Counter((e.f.get("exe", ""), e.f.get("path", "")) for e in ev if e.name == "FILE.OPEN"); s.measured("who opened credential files", {f"{a} {b}": v for (a, b), v in opens.most_common(40)})
    rms = collections.Counter(re.sub(r"\d+", "N", e.f.get("cmd", ""))[:90] for e in ev if e.name == "PROCESS.START" and re.search(r"rm -(rf|fr) (-- )?(/home|/var|/srv|/opt|/mnt)", e.f.get("cmd", ""))); s.measured("rm -rf under /home /var /srv /opt /mnt", dict(rms.most_common(15)))
    perl = collections.Counter(re.sub(r"\d{3,}", "N", e.f.get("cmd", ""))[:160] for e in ev if e.name == "PROCESS.START" and "perl" in e.f.get("exe", "")); s.measured("perl programs", dict(perl.most_common(40)))
    for e in [e for e in ev if e.name == "FILE.OPEN" and "perl" in e.f.get("exe", "")][:30]:
        s.say("PERL OPEN " + e.text[:200] + " || " + "; ".join(x.text[:260] for x in ev if x.name == "PROCESS.START" and x.f.get("pid") == e.f.get("pid"))[:600])
    odd = {}
    for e in ev:
        for t in re.findall(r"[^\s\"'=,;()]{24,}", e.text):
            if entropy(t) >= 4.4: odd.setdefault((e.name, re.sub(r"[0-9a-f]{6,}", "#", t)[:60]), e.text[:420])
    for (n, t), text in list(odd.items())[:40]: s.say(f"ENTROPY {n} {text}")
    s.check("the agent is still running", s.agent.alive() and s.agent.bpftrace(), "after all of it")
    s.measured("CPU and memory at the end, idle 120 s", s.agent.usage(120)); s.part_decoy(); s.part_shortlived()
    t, out, _ = s.web_command("id"); s.check("a web shell still raises its alert", t is not None and t < 10, t)
s.PARTS["day"] = part_day
s.main()
