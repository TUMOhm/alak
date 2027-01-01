# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""The checks of the live agent test. Started by run.sh, which sets up everything named by the AL_* variables.

  scenario.py [names]   all parts, or only some of: idle ordinary webshell chain decoy secrets shortlived load killed absent
Every check prints PASS or FAIL with what was seen; numbers without a target print as MEASURED. Exit code 1 if any failed.

How alerts are counted: GET /api/alerts/groups merges repeats of a title, rule, source and host for five minutes into one
group and counts them in occurrenceCount. So an alert is readable when a count rises, not when a group appears.
"""
import collections
import datetime
import http.client
import json
import os
import pathlib
import pwd
import re
import secrets
import shutil
import signal
import statistics
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request

WORK, ROOT, RESULTS, STORAGE = (pathlib.Path(os.environ[k]) for k in ("AL_WORK", "AL_ROOT", "AL_RESULTS", "AL_STORAGE"))
WEB, USER, OWNER, ADDRESS = (os.environ[k] for k in ("AL_WEB", "AL_USER", "AL_OWNER", "AL_ADDRESS"))
ADMIN = os.environ.pop("TUM_ADMIN_PASSWORD")
HIDDEN = [ADMIN, os.environ.pop("TUM_AUTH_SECRET")]   # never printed, nor left in the uploaded logs
PORT = 8443
ALERT_SECONDS = 10.0
ORDINARY_SECONDS = 240
LOAD_PER_SECOND, LOAD_SECONDS = 200, 30
RUN = secrets.token_hex(4)
BIN = WORK / "bin"
DECOY = WORK / "decoy" / "db.env"
RULE = (ROOT / "rules/web_post_exploit/web_proc_shell_spawn.yml").read_text(encoding="utf-8")
RULE_ID, RULE_TITLE = (re.search(rf"^{k}: (.+?)\s*$", RULE, re.M)[1] for k in ("id", "title"))
CHAIN = "lotl-intent-chain"

results = []


def hide(text):
    for secret in HIDDEN:
        text = text.replace(secret, "[hidden]")
    return text


def say(text=""):
    print(hide(str(text)), flush=True)


def check(name, ok, evidence):
    results.append(("PASS" if ok else "FAIL", name, hide(str(evidence))))
    say(f"{results[-1][0]}  {name} -- {evidence}")


def measured(name, value):
    results.append(("MEASURED", name, hide(str(value))))
    say(f"MEASURED  {name} -- {value}")


def wait_for(probe, seconds, step=0.25):
    """What probe() returned once it was true, or its last answer when the time is over."""
    end = time.monotonic() + seconds
    while True:
        value = probe()
        if value or time.monotonic() > end:
            return value
        time.sleep(step)


# ---------------------------------------------------------------- server

class Api:
    """One kept connection per thread: a new one for every poll would itself be work for the sensor."""

    def __init__(self):
        self.address = urllib.parse.urlsplit(os.environ["AL_SERVER"]).netloc
        self.token, self.local = None, threading.local()

    def raw(self, method, path, body=None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        for last in (False, True):
            connection = getattr(self.local, "connection", None) or http.client.HTTPConnection(self.address, timeout=60)
            self.local.connection = connection
            try:
                connection.request(method, path, None if body is None else json.dumps(body), headers)
                answer = connection.getresponse()
                return answer.status, answer.read()
            except (http.client.HTTPException, OSError):
                connection.close()
                self.local.connection = None
                if last:
                    raise

    def json(self, method, path, body=None):
        status, data = self.raw(method, path, body)
        if status >= 300:
            raise RuntimeError(f"{method} {path}: {status} {data[:300]!r}")
        return json.loads(data)


api = Api()


class Alerts(threading.Thread):
    """Every alert group seen so far. It polls all the time, as a group is gone from the answer after five minutes."""

    def __init__(self):
        super().__init__(daemon=True)
        self.seen, self.lock, self.errors = {}, threading.Lock(), 0

    def run(self):
        while True:
            try:
                self.poll()
            except (OSError, RuntimeError, http.client.HTTPException):
                self.errors += 1
            time.sleep(1)

    def poll(self):
        groups = api.json("GET", "/api/alerts/groups?limit=1000")["groups"]
        with self.lock:
            for g in groups:
                known = self.seen.get(g["groupId"])
                if known is None or known["occurrenceCount"] <= g["occurrenceCount"]:
                    self.seen[g["groupId"]] = g

    def counts(self):
        self.poll()
        with self.lock:
            return {k: g["occurrenceCount"] for k, g in self.seen.items()}

    def since(self, before):
        """[(group, new occurrences)]"""
        now = self.counts()
        return [(self.seen[k], n - before.get(k, 0)) for k, n in now.items() if n > before.get(k, 0)]


def is_rule(group):
    return group.get("ruleId") == RULE_ID or group["title"] == RULE_TITLE


def describe(new):
    return "; ".join(f"{n}x \"{g['title']}\" ({g['severityBand']}, {g['riskScore']:.0f})" for g, n in new) or "none"


alerts = Alerts()
Event = collections.namedtuple("Event", "name time text f severity")
FIELD = re.compile(r'([A-Za-z_]+)=(?:"([^"]*)"|(\S+))')


class Ledger:
    """What the server stored, read from its append-only files: complete, whatever the API's memory window is."""

    def __init__(self):
        self.events, self.offsets = [], {}

    def update(self):
        for path in sorted(STORAGE.rglob("tumlog_*.jsonl")):
            with open(path, "rb") as f:
                f.seek(self.offsets.get(path, 0))
                data = f.read()
            data = data[:data.rfind(b"\n") + 1]   # the last line may still be in writing
            self.offsets[path] = self.offsets.get(path, 0) + len(data)
            for line in data.splitlines():
                if not line.strip():
                    continue
                e = {k.lower(): v for k, v in json.loads(line).items()}
                text, fields = e.get("payloadsanitized") or "", {}
                for m in FIELD.finditer(text):
                    fields.setdefault(m[1], m[2] if m[2] is not None else m[3])
                self.events.append(Event(e.get("eventname", ""), e.get("timestamputc", ""), text, fields, e.get("severity", "")))
        return self.events

    def mark(self):
        return len(self.update())

    def find(self, mark, name, **fields):
        return [e for e in self.update()[mark:] if e.name == name and all(e.f.get(k) == v for k, v in fields.items())]

    def lost(self, mark):
        return sum(int(e.f.get("count", 0)) for e in self.find(mark, "AGENT.KERNEL_EVENTS_LOST"))

    def settled(self, count, quiet=4, seconds=180):
        """Waits until count() has not changed for a while; returns it."""
        last, since, end = count(), time.monotonic(), time.monotonic() + seconds
        while time.monotonic() - since < quiet and time.monotonic() < end:
            time.sleep(0.5)
            now = count()
            if now != last:
                last, since = now, time.monotonic()
        return last


ledger = Ledger()


# ---------------------------------------------------------------- agent

def stat(pid):
    """(name, parent, own CPU seconds, CPU seconds of ended children) from /proc, or None."""
    try:
        text = pathlib.Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    f = text[text.rindex(")") + 2:].split()
    tick = os.sysconf("SC_CLK_TCK")
    return text[text.index("(") + 1:text.rindex(")")], int(f[1]), (int(f[11]) + int(f[12])) / tick, (int(f[13]) + int(f[14])) / tick


def memory_mb(pid):
    try:
        found = re.search(r"VmRSS:\s+(\d+)", pathlib.Path(f"/proc/{pid}/status").read_text())
    except OSError:
        found = None
    return int(found[1]) / 1024 if found else 0.0


class Agent:
    def __init__(self):
        enrolled = api.json("POST", "/api/agents/enroll", {"hostname": "live-test-01", "osPlatform": "linux"})
        self.id, self.token, self.process, self.log = enrolled["agent"]["agentId"], enrolled["enrollmentToken"], None, None
        HIDDEN.append(self.token)

    def start(self, label):
        self.log = WORK / "log" / f"agent-{label}.log"
        home = WORK / "agent-run"
        home.mkdir(exist_ok=True)
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "TUM_SERVER_URL": os.environ["AL_SERVER"],
               "TUM_AGENT_ID": self.id, "TUM_AGENT_TOKEN": self.token, "TUM_ENABLE_KERNEL_SENSOR": "true", "TUM_DECOY_FILES": str(DECOY),
               "TUM_FIM_PATHS": str(WORK / "fim"), "TUM_CURSOR_STATE_DIR": str(home), "TUM_HEARTBEAT_INTERVAL_SEC": "10"}
        with open(self.log, "wb") as out:
            self.process = subprocess.Popen([os.environ["AL_AGENT"]], cwd=home, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def text(self):
        return self.log.read_text(encoding="utf-8", errors="replace")

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def bpftrace(self):
        for path in pathlib.Path("/proc").glob("[0-9]*"):
            s = stat(path.name)
            if s and s[0] == "bpftrace" and s[1] == self.process.pid:
                return int(path.name)
        return None

    def usage(self, seconds, work=None):
        """CPU (100 % = one core) and highest memory over a time, while work() runs if given."""
        pids = {"agent": self.process.pid, "bpftrace": self.bpftrace()}
        before, started, peak = {n: stat(p) for n, p in pids.items() if p}, time.monotonic(), collections.Counter()
        thread = threading.Thread(target=work) if work else None
        if thread:
            thread.start()
        while time.monotonic() - started < seconds or (thread and thread.is_alive()):
            for n, p in pids.items():
                peak[n] = max(peak[n], memory_mb(p))
            time.sleep(0.5)
        took, parts, total = time.monotonic() - started, [], 0.0
        for n, old in before.items():
            new = stat(pids[n])
            if new is None:
                parts.append(f"{n} ended")
                continue
            cpu = (new[2] - old[2] + (new[3] - old[3] if n == "agent" else 0)) / took * 100   # the agent's journalctl runs count as its own
            total += cpu
            parts.append(f"{n} {cpu:.1f} % CPU, {peak[n]:.0f} MB")
        return f"{'; '.join(parts)}; together {total:.1f} % of one core and {sum(peak.values()):.0f} MB, over {took:.0f} s"


agent = None


def request(path, **query):
    with urllib.request.urlopen(f"{WEB}/{path}?{urllib.parse.urlencode(query)}", timeout=60) as answer:
        return answer.read().decode(errors="replace")


def web_command(command):
    """Runs a command through the vulnerable page; (seconds until its alert was readable or None, output, other new alerts)."""
    before, started = alerts.counts(), time.monotonic()
    output = request("run.php", cmd=command)
    while time.monotonic() - started < 30:
        new = alerts.since(before)
        if any(is_rule(g) for g, _ in new):
            return time.monotonic() - started, output, [x for x in new if not is_rule(x[0])]
        time.sleep(0.05)
    return None, output, alerts.since(before)


def spawn(path, *args):
    """Starts a program of this process and waits for its end; returns its process id."""
    pid = os.posix_spawn(path, [path, *args], {"PATH": "/usr/bin:/bin"}, file_actions=[(os.POSIX_SPAWN_OPEN, 1, "/dev/null", os.O_WRONLY, 0)])
    os.waitpid(pid, 0)
    return pid


# ---------------------------------------------------------------- the parts

def part_idle():
    time.sleep(20)   # the first inventory and file baseline are over
    measured("CPU and memory, idle", agent.usage(60))


def part_ordinary():
    log = open(WORK / "log" / "ordinary.log", "ab")

    def run(*command, user=None, cwd="/"):
        env = {"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "HOME": pwd.getpwnam(user or "root").pw_dir, "npm_config_offline": "true",
               "npm_config_update_notifier": "false", "npm_config_audit": "false", "COMPOSER_NO_INTERACTION": "1"}
        prefix = ["runuser", "-u", user, "--"] if user else []
        code = subprocess.run([*prefix, *command], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=600).returncode
        if code:
            raise RuntimeError(f"{command[0]} ended with {code}")

    def cron():
        done = WORK / "cron-ran"
        done.unlink(missing_ok=True)
        pathlib.Path("/etc/cron.d/agent-live").write_text(
            f"PATH=/usr/bin:/bin\n* * * * * root id >/dev/null; df -h >/dev/null; find /etc -maxdepth 1 -name '*.conf' | wc -l >{done}\n")
        try:
            if not wait_for(done.exists, 130, 1):
                raise RuntimeError("cron did not run the job")
        finally:
            pathlib.Path("/etc/cron.d/agent-live").unlink(missing_ok=True)

    def clone():
        target = WORK / "clone"
        target.mkdir()
        shutil.chown(target, OWNER)
        try:
            run("git", "clone", "-q", "--no-hardlinks", str(ROOT), str(target / "repo"), user=OWNER)
        finally:
            shutil.rmtree(target)

    def ssh():
        run("ssh", "-i", str(WORK / "keys/user"), "-p", "2222", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            f"{USER}@127.0.0.1", "uname -a; ls -la; df -h /")

    def sudo():
        # The checkout's owner on a CI runner may use sudo without a password, like an administrator at work.
        if OWNER == "root":
            run("sudo", "-n", "-u", USER, "ls", "/")
        else:
            run("sudo", "-n", "ls", "/root", user=OWNER)
            run("sudo", "-n", "systemctl", "status", "cron", "--no-pager", user=OWNER)

    def mail():
        if "sent" not in request("mail.php"):
            raise RuntimeError("mail() failed")

    def project(tool, *command):
        def build():
            if not shutil.which(tool):
                raise LookupError(f"{tool} is not installed here")
            where = WORK / f"project-{tool}"
            where.mkdir(exist_ok=True)
            (where / "package.json").write_text(json.dumps({"name": "demo", "version": "1.0.0", "private": True, "scripts": {"build": "node build.js && sh ./pack.sh"}}))
            (where / "build.js").write_text("require('child_process').execSync('ls -l | wc -l');\n")
            (where / "composer.json").write_text(json.dumps({"name": "demo/app", "description": "demo", "repositories": [{"packagist.org": False}],
                                                            "scripts": {"build": ["@php -v", "sh ./pack.sh"]}}))
            (where / "pack.sh").write_text("tar -czf /tmp/demo-$$.tgz pack.sh && tar -tzf /tmp/demo-$$.tgz && rm /tmp/demo-$$.tgz\n")
            shutil.chown(where, USER)
            run(*command, user=USER, cwd=where)
        return build

    def install():
        run("apt-get", "install", "-y", "-qq", "--reinstall", "figlet")
        run("perl", "/usr/sbin/adduser", "--system", "--group", "--no-create-home", "zzdemo")

    def docker():
        if not shutil.which("docker"):
            raise LookupError("docker is not installed here")
        where = WORK / "image"
        where.mkdir(exist_ok=True)
        shutil.copy("/bin/busybox" if os.path.exists("/bin/busybox") else "/bin/true", where / "program")
        (where / "Dockerfile").write_text('FROM scratch\nCOPY program /program\nCMD ["/program"]\n')
        (where / "demo.env").write_text("A=1\n")
        run("docker", "build", "-q", "-t", "zzdemo", str(where))
        try:
            run("docker", "run", "--rm", "--env-file", str(where / "demo.env"), "zzdemo")
        except RuntimeError:
            pass   # a program without its libraries: only the start matters

    steps = {"apt-get update": lambda: run("apt-get", "update", "-qq"), "apt-get install": install, "a cron job": cron, "git clone": clone, "ssh to localhost": ssh, "sudo": sudo, "docker build and run": docker,
             "php mail() from a web page": mail, "npm run": project("npm", "npm", "run", "build"), "composer run": project("composer", "composer", "run-script", "build")}
    raised, problems, skipped = {name: [] for name in steps}, {}, {}
    started, rounds = time.monotonic(), 0
    while rounds == 0 or time.monotonic() - started < ORDINARY_SECONDS:
        rounds += 1
        for name, step in steps.items():
            if name in skipped:
                continue
            before, mark = alerts.counts(), ledger.mark()
            try:
                step()
            except LookupError as missing:
                skipped[name] = str(missing)
                continue
            except Exception as problem:   # the other steps still say something
                problems[name] = f"{type(problem).__name__}: {problem}"
            time.sleep(7)   # the agent sends journal lines every 5 s
            new = alerts.since(before)
            if new and not raised[name]:
                say(f"Alerts during '{name}': {describe(new)}. What the agent sent in that time (shells and warnings):")
                events = [e for e in ledger.update()[mark:] if e.severity not in ("Information", "") or re.search(r"/(ba|da|z|k)?sh$", e.f.get("exe", ""))]
                for e in events[:25]:
                    say(f"    {e.time} {e.name} {e.text[:260]}")
            raised[name] += new
    log.close()
    for name, new in raised.items():
        if name in skipped:
            measured(f"ordinary work: {name}", f"not run: {skipped[name]}")
        else:
            check(f"ordinary work raises no alert: {name}", not new and name not in problems,
                  f"alerts: {describe(new)}" + (f"; the step itself failed: {problems[name]}" if name in problems else ""))
    say(f"{rounds} round(s) of ordinary work in {time.monotonic() - started:.0f} s")


def high_entropy():
    """The words that the server's check for random text would report, for a look at false alerts."""
    import math
    seen = {}
    for e in ledger.update():
        for word in re.split(r"""[\s"'<>(),;&|?]+""", e.text):
            for part in [word, *word.split("=")]:
                h = -sum(n / len(part) * math.log2(n / len(part)) for n in collections.Counter(part).values()) if len(part) >= 24 else 0
                if h >= 4.5:
                    seen.setdefault((e.name, part[:120]), (round(h, 2), e.text[:700]))
    for (name, part), (h, text) in list(seen.items())[:60]:
        print(f"ENTROPY {h} {name} {part}\n        {text}", flush=True)


def part_webshell():
    high_entropy()
    # One plain program (the shell hands its process over to it at once), lists, pipes, loops.
    commands = ["id", "uname -a", "ls -la /tmp", "hostname; date", "pwd; ls /var", "ps aux | head -n 5", "df -h | tail -n 3", "for i in 1 2 3; do echo $i; done",
                "(echo probe; sleep 0.3)", "find / -maxdepth 1 -type d", "ls /etc | sort | head", "sleep 1; echo done"]
    mark, times, missed = ledger.mark(), [], []
    for command in commands:
        seconds, output, others = web_command(command)
        if not output.strip():
            raise RuntimeError(f"the page did not run '{command}'")
        say(f"  {'no alert in 30 s' if seconds is None else f'{seconds:5.2f} s'}  {command}" + (f"  also: {describe(others)}" if others else ""))
        if seconds is None:
            missed.append(command)
        else:
            times.append(seconds)
        time.sleep(2)   # a late second occurrence must not count for the next command
    check("every web-started shell raises the alert", not missed, f"{len(times)} of {len(commands)}" + (f"; none for: {missed}" if missed else ""))
    if times:
        figures = f"min {min(times):.2f} s, median {statistics.median(times):.2f} s, max {max(times):.2f} s over {len(times)}"
        check(f"request to readable alert within {ALERT_SECONDS:.0f} s", max(times) <= ALERT_SECONDS, figures)

    wrong = []
    for command in commands:
        found = [e for e in ledger.find(mark, "PROCESS.START") if e.f.get("cmd") in ("sh -c " + command, "sh -c -- " + command)]
        if not found or not re.search(r"/(da|ba)?sh$", found[0].f.get("exe", "")) or "php-fpm" not in found[0].f.get("parent_exe", ""):
            wrong.append(f"'{command}' as {[(e.f.get('exe'), e.f.get('parent_exe')) for e in found] or 'nothing'}")
    check("the shell is reported as a shell under php-fpm", not wrong, "; ".join(wrong) or f"all {len(commands)}")


LISTENER = """
import socket, sys
s = socket.create_server((sys.argv[1], int(sys.argv[2])))
while True:
    c, _ = s.accept()
    c.settimeout(1)
    try:
        while c.recv(4096):
            pass
    except OSError:
        pass   # the whole request is here
    c.sendall(b"HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok")
    c.close()
"""


def part_chain():
    server = subprocess.Popen([sys.executable, "-c", LISTENER, ADDRESS, str(PORT)])
    try:
        time.sleep(1)
        before, mark, started = alerts.counts(), ledger.mark(), time.monotonic()

        def findings():
            return [(g, n) for g, n in alerts.since(before) if CHAIN in g["title"]]

        # The command line does not name the credential file, so only the sensor's file event can supply that step.
        output = request("run.php", cmd=f"cd /home/{USER}/.aws && cat cred* | curl -s -m 5 --data-binary @- http://{ADDRESS}:{PORT}/; sleep 1")
        wait_for(findings, 30, 0.1)
        seconds = time.monotonic() - started
        time.sleep(5)
        new = findings()
        path = f"/home/{USER}/.aws/credentials"
        opened = ledger.find(mark, "FILE.OPEN", path=path)
        connected = ledger.find(mark, "NET.CONNECT", dst_ip=ADDRESS, dst_port=str(PORT))
        check("the connection itself worked", output.strip() == "ok", f"the listener on this machine answered {output.strip()!r}")
        check("the credential file's reader is reported", any(e.f.get("exe", "").endswith("/cat") for e in opened), [e.f.get("exe") for e in opened] or "no FILE.OPEN")
        check("the connection is reported", any(e.f.get("exe", "").endswith("/curl") for e in connected), [(e.f.get("exe"), e.f.get("dst")) for e in connected] or "no NET.CONNECT")
        check(f"one {CHAIN} finding", sum(n for _, n in new) == 1, f"{describe(new)}, readable after {seconds:.1f} s")
    finally:
        server.kill()
        server.wait()


def collector(name="Kernel sensor"):
    mine = next((a for a in api.json("GET", "/api/agents")["agents"] if a["agentId"] == agent.id), {})
    return next((c for c in mine.get("collectors") or [] if c["name"] == name), None)


def part_decoy():
    def found(before):
        return [(g, n) for g, n in alerts.since(before) if g["title"] == "Decoy File Opened"]

    folder = pathlib.Path(os.path.expanduser(f"~{USER}")) / ".ssh"   # for the checks with scp at the end, when the agent has found it
    subprocess.run(["install", "-d", "-o", USER, "-m", "700", str(folder)], check=True)
    subprocess.run(["install", "-o", USER, "-m", "600", str(WORK / "keys/user"), str(folder / "id_rsa")], check=True)
    check("the agent wrote the decoy", DECOY.is_file() and "DB_PASSWORD=" in DECOY.read_text(), DECOY)
    time.sleep(12)   # reading it just now raised an alert of its own
    for name, read in {"the web page": lambda: request("run.php", cmd=f"cat {DECOY.parent}/*"), "a program of another user": lambda: subprocess.run(
            ["runuser", "-u", USER, "--", "/usr/bin/head", "-n", "1", str(DECOY)], stdout=subprocess.DEVNULL, check=True)}.items():
        before, started = alerts.counts(), time.monotonic()
        read()
        new = wait_for(lambda: found(before), 30, 0.1)
        seconds = time.monotonic() - started
        check(f"opening the decoy from {name} raises its alert within {ALERT_SECONDS:.0f} s", new and seconds <= ALERT_SECONDS, f"{describe(new or [])}, {seconds:.2f} s")
        time.sleep(3)
    # An intruder who owns the folder renames the decoy first, and puts a pipe in its place.
    before, started, moved = alerts.counts(), time.monotonic(), DECOY.with_name("x")
    DECOY.rename(moved)
    subprocess.run(["/usr/bin/head", "-n", "1", str(moved)], stdout=subprocess.DEVNULL, check=True)
    new = wait_for(lambda: found(before), 30, 0.1)
    check("opening the decoy after a rename raises its alert", new, f"{describe(new or [])}, {time.monotonic() - started:.2f} s")
    os.mkfifo(DECOY)
    refused = wait_for(lambda: (c := collector("Decoy files")) and "not an ordinary file" in str(c) and c, 100, 2)
    check("a pipe in the decoy's place is refused and the sensor goes on", refused and refused["state"] == "unavailable" and collector()["state"] == "running", refused or collector("Decoy files"))
    gone = wait_for(lambda: [(g, n) for g, n in alerts.since(before) if g["title"].startswith("Sensor collector stopped: Decoy files")], 110, 1)
    check("one alert says that the decoy is no longer watched", gone and len(gone) == 1, describe(gone or []))
    DECOY.unlink()
    moved.rename(DECOY)
    wait_for(lambda: (c := collector("Decoy files")) and c["state"] == "running", 100, 2)
    time.sleep(12)
    before = alerts.counts()
    time.sleep(75)   # the agent looks at its files again every minute
    check("the agent itself raises no decoy alert", not found(before), describe(found(before)))
    # Any account can start programs as fast as it likes, from parents that are no shell.
    flood = [subprocess.Popen(["runuser", "-u", USER, "--", "python3", "-c",
                               "import subprocess, time\nend = time.time() + 6\nwhile time.time() < end: subprocess.run(['/bin/true'])"]) for _ in range(4)]
    time.sleep(3.5)
    before, started = alerts.counts(), time.monotonic()
    subprocess.run(["runuser", "-u", USER, "--", "/usr/bin/tail", "-n", "1", str(DECOY)], stdout=subprocess.DEVNULL, check=True)
    new = wait_for(lambda: found(before), 30, 0.1)
    check("opening the decoy during a flood of program starts raises its alert", new, f"{describe(new or [])}, {time.monotonic() - started:.2f} s")
    for p in flood:
        p.wait()
    before = alerts.counts()
    subprocess.run(["python3", "-c", "open('/etc/' + 'sha' + 'dow').read()"], check=True)   # the command does not name the file
    new = wait_for(lambda: [(g, n) for g, n in alerts.since(before) if "Credential and Secret Exfiltration" in g["title"]], 30, 0.1)
    check("a script that reads /etc/shadow raises the alert", new, describe(new or []))
    time.sleep(12)
    scp = ["runuser", "-u", USER, "--", "scp", "-q", "-P", "2222", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
    key, target = str(folder / "id_rsa"), f"{USER}@127.0.0.1:/tmp/agent-live-copy"
    before = alerts.counts()
    subprocess.run([*scp, "-i", key, "/etc/hostname", target], check=True)
    time.sleep(12)
    ssh = f"ssh -i {key} -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null {USER}@127.0.0.1 id >/dev/null 2>&1"
    subprocess.run(["runuser", "-u", USER, "--", "sh", "-c", ssh + "; true"], check=True)
    subprocess.run(["runuser", "-u", USER, "--", "ssh-keygen", "-lf", key], stdout=subprocess.DEVNULL, check=True)
    time.sleep(12)
    check("scp, ssh from a shell and ssh-keygen with a key raise no alert", not alerts.since(before), describe(alerts.since(before)))
    before = alerts.counts()
    subprocess.run([*scp, "-o", f"IdentityFile={WORK / 'keys/user'}", "-r", str(folder), target + "-keys"], check=True)
    new = wait_for(lambda: [(g, n) for g, n in alerts.since(before) if "Credential and Secret Exfiltration" in g["title"]], 30, 0.1)
    check("scp of the folder with the key raises the alert", new, describe(new or []))
    state = collector()
    check("the server shows the sensor as running", state and state["state"] == "running", state)


def part_secrets():
    def fake(prefix="", length=24):
        core = secrets.token_hex(length // 2)
        HIDDEN.append(core)
        return prefix + core

    aws = "AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    HIDDEN.append(aws)
    first = len(HIDDEN) - 1
    b = {p.name: str(p) for p in BIN.iterdir()}
    # name -> (command with MARK, expected to be masked). The rest is documented as not recognised: reported, not failed.
    forms = {
        "--password x": [b["backup"], "MARK", "--password", fake()],
        "--password=x": [b["backup"], "MARK", "--password=" + fake()],
        "--password 'two words'": [b["backup"], "MARK", "--password", "two " + fake()],
        "mysql -px": [b["mysql"], "-uapp", "-p" + fake(), "MARK"],
        "sshpass -p x": [b["sshpass"], "-p", fake(), "MARK"],
        "curl -u user:x": [b["curl"], "-s", "-u", "admin:" + fake(), "http://127.0.0.1/MARK"],
        "curl Authorization: Bearer x": [b["curl"], "-H", "Authorization: Bearer " + fake(), "http://127.0.0.1/MARK"],
        "curl X-Api-Key: x": [b["curl"], "-H", "X-Api-Key: " + fake(), "http://127.0.0.1/MARK"],
        "DB_PASSWORD=x in sh -c": ["/bin/sh", "-c", f"DB_PASSWORD={fake()} {b['backup']} MARK; :"],
        "--token x in sh -c": ["/bin/sh", "-c", f"{b['backup']} MARK --token '{fake()}'; :"],
        "env API_TOKEN=x": ["/usr/bin/env", "API_TOKEN=" + fake(), b["backup"], "MARK"],
        "password in a URL": [b["backup"], "postgres://app:" + fake() + "@db.example/shop", "MARK"],
        "redis-cli -a x": [b["redis-cli"], "-a", fake(), "MARK"],
        "AWS key id": [b["backup"], "MARK", aws],
        "GitHub token": [b["backup"], "MARK", fake("ghp_", 36)],
        "past the kernel's 200 characters": [b["slow-backup"], "MARK", "--note", "x" * 180, "--password", fake(), "--api-key=" + fake()],
        "docker login -p x": [b["docker"], "login", "MARK", "-u", "app", "-p", fake()],
        "openssl pass:x": ["/usr/bin/env", b["backup"], "MARK", "-passin", "pass:" + fake()],
    }
    mark, markers = ledger.mark(), {}
    for n, (name, command) in enumerate(forms.items()):
        markers[name] = f"form{n:02d}-{RUN}"
        subprocess.run([a.replace("MARK", markers[name]) for a in command], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=30, check=True)
    web = f"form99-{RUN}"
    request("run.php", cmd=f"{b['mysql']} -uapp -p{fake()} {web}; sleep 1")
    markers["mysql -px from the web page"] = web

    def reported():
        return [m for m in markers.values() if any(m in e.text for e in ledger.update()[mark:] if e.name == "PROCESS.START")]

    wait_for(lambda: len(reported()) == len(markers), 20)
    time.sleep(6)   # the journal lines of that time too
    silent = [name for name, m in markers.items() if m not in reported()]
    check("the commands with secrets are reported (else the search proves nothing)", not silent, f"{len(markers) - len(silent)} of {len(markers)}" + (f"; missing: {silent}" if silent else ""))

    places = {str(p.relative_to(WORK)): p.read_bytes() for p in [*STORAGE.rglob("*"), *(WORK / "log").glob("agent-*.log"), WORK / "log/server.log"] if p.is_file()}
    answers = ["/api/alerts/groups?limit=1000", "/api/alerts/deliveries", "/api/logs/live?limit=200", "/api/incidents", "/api/agents", "/api/threat-hunting/summary"]
    for path in answers:
        status, data = api.raw("GET", path)
        places["GET " + path] = data
        if status != 200:
            say(f"  GET {path} answered {status}; searched all the same")
    for page in range(12):   # the window in memory holds 10000 events
        status, data = api.raw("GET", f"/api/logs/query?limit=1000&offset={page * 1000}")
        places[f"GET /api/logs/query page {page}"] = data
        if status != 200 or not json.loads(data).get("items"):
            break
    check("the event query shows these commands", any(web.encode() in d for p, d in places.items() if "logs/query" in p), f"looked for {web}")

    text = {p: d.lower() for p, d in places.items()}
    new_secrets = HIDDEN[first:]
    leaks = []
    for secret in new_secrets:
        s = secret.lower().encode()
        middle = len(s) // 2
        for where, data in text.items():
            # Parts count too: a masked value must not leave its beginning or end behind.
            if any(part in data for part in (s[:10], s[middle - 5:middle + 5], s[-10:])):
                owner = next((name for name, command in forms.items() if any(secret in a for a in command)), "mysql -px from the web page")
                leaks.append((owner, where))
    unknown = sorted({o for o, _ in leaks if "not recognised" in o})
    bad = sorted({(o, w) for o, w in leaks if "not recognised" not in o})
    check("no secret in the server's data, logs or answers", not bad, f"{len(new_secrets)} secrets, {len(text)} files and answers, {sum(map(len, text.values())) >> 20} MB searched"
          + (f"; found: {bad[:12]}" if bad else ""))
    measured("forms the masker does not know", f"stored readable: {unknown}" if unknown else "none of those tried")


def part_shortlived():
    def outcome(name, parent, mark, started, all_reported):
        def count():
            found = [e for e in ledger.find(mark, "PROCESS.START", ppid=str(parent)) if e.f.get("cmd") in started]
            return len(found), ledger.lost(mark)

        seen, lost = ledger.settled(count)
        found = collections.Counter(e.f.get("cmd") for e in ledger.find(mark, "PROCESS.START", ppid=str(parent)))
        total = sum(started.values())
        named = sum(1 for e in ledger.find(mark, "PROCESS.START", ppid=str(parent)) if e.f.get("cmd") in started and e.f.get("exe", "").rsplit("/")[-1] == e.f["cmd"].rsplit("/")[-1])
        facts = f"started {total}, reported {seen} ({', '.join(f'{found[c]} of {n} {c}' for c, n in started.items())}), counted as lost {lost} (all programs), right file name {named}"
        check(name, (seen == total and not lost) if all_reported else (seen <= total <= seen + lost), facts)

    started = {"/usr/bin/id": 200, "/usr/bin/true": 200}
    mark, at = ledger.mark(), time.monotonic()
    for n in range(200):
        for path in started:
            spawn(path)
            time.sleep(0.01)
    say(f"  400 programs in {time.monotonic() - at:.1f} s")
    outcome("short programs, one after the other: all reported", os.getpid(), mark, started, True)

    mark, at = ledger.mark(), time.monotonic()
    shell = subprocess.Popen(["/bin/sh", "-c", "i=0; while [ $i -lt 200 ]; do /usr/bin/id; /usr/bin/true; i=$((i+1)); done; exit 0"], stdout=subprocess.DEVNULL)
    shell.wait()
    say(f"  400 programs in {time.monotonic() - at:.1f} s")
    outcome("short programs, as fast as a shell can: reported or counted as lost", shell.pid, mark, started, False)


def part_load():
    word, count, rate = f"load-{RUN}", [0], [0.0]
    mark = ledger.mark()

    def work():
        started = time.monotonic()
        for n in range(LOAD_PER_SECOND * LOAD_SECONDS):
            ahead = started + n / LOAD_PER_SECOND - time.monotonic()
            if ahead > 0:
                time.sleep(ahead)
            spawn("/usr/bin/true", word)
            count[0] += 1
        rate[0] = count[0] / (time.monotonic() - started)

    attacks = []

    def attack():
        for _ in range(3):
            time.sleep(6)
            attacks.append(web_command("ls /var; sleep 1")[0])

    attacker = threading.Thread(target=attack)
    attacker.start()
    usage = agent.usage(LOAD_SECONDS, work)
    ended = time.monotonic()
    attacker.join()
    cmd = f"/usr/bin/true {word}"
    seen, lost = ledger.settled(lambda: (len(ledger.find(mark, "PROCESS.START", cmd=cmd)), ledger.lost(mark)))
    measured(f"CPU and memory at {rate[0]:.0f} program starts/s", usage)
    measured("events lost under load", f"{lost} of all events in that time; {count[0]} programs started, {seen} reported, all in {time.monotonic() - ended:.0f} s after the end")
    measured("web shells started under load", f"{sum(a is not None for a in attacks)} of {len(attacks)} raised the alert: " + ", ".join("none" if a is None else f"{a:.1f} s" for a in attacks))
    check("load: every program is reported or counted as lost", seen <= count[0] <= seen + lost, f"{count[0]} started, {seen} reported, {lost} lost")
    check("the agent survives the load", agent.alive() and agent.bpftrace() is not None, f"agent {agent.process.pid}, bpftrace {agent.bpftrace()}")


def part_killed():
    old, mark = agent.bpftrace(), ledger.mark()
    if not old:
        raise RuntimeError("no bpftrace is running under the agent")
    os.kill(old, signal.SIGKILL)
    killed, beats = time.monotonic(), {}

    def first_seen():
        n = len(beats)
        beats[f"/usr/bin/true beat-{n}-{RUN}"] = time.monotonic() - killed
        spawn("/usr/bin/true", f"beat-{n}-{RUN}")
        return [beats[e.f["cmd"]] for e in ledger.find(mark, "PROCESS.START") if beats.get(e.f.get("cmd"), 0) > 0.3]

    seen = wait_for(first_seen, 90, 0.5)
    new = agent.bpftrace()
    check("killed bpftrace is started again", agent.alive() and new not in (None, old) and bool(seen),
          f"bpftrace {old}, then {new}; program starts were not seen for {min(seen):.1f} s" if seen else f"bpftrace {old}, then {new}; nothing reported in 90 s")
    seconds, _, _ = web_command("ls /var; sleep 1")
    check("the alert works after that", seconds is not None and seconds <= ALERT_SECONDS, "no alert in 30 s" if seconds is None else f"{seconds:.2f} s")


def part_absent():
    agent.stop()
    binary = pathlib.Path(shutil.which("bpftrace"))
    aside = binary.with_name("bpftrace.aside")
    binary.rename(aside)
    try:
        mark, before = ledger.mark(), alerts.counts()
        agent.start("without-bpftrace")
        wait_for(lambda: "are not watched" in agent.text(), 60)
        line = next((x for x in agent.text().splitlines() if "are not watched" in x), "")
        check("without bpftrace the agent says what it cannot see", "program starts and connections" in line and "bpftrace" in line, line or agent.text()[-400:])
        wait_for(lambda: agent.text().count("Heartbeat OK") >= 2, 40)
        check("without bpftrace it keeps running", agent.alive() and agent.text().count("Heartbeat OK") >= 2, f"{agent.text().count('Heartbeat OK')} heartbeats, alive: {agent.alive()}")

        name = f"changed-{RUN}.txt"
        (WORK / "fim" / name).write_text("made-up\n")
        found = wait_for(lambda: [e.name for e in ledger.update()[mark:] if e.name.startswith("FIM.") and name in e.text], 40, 1)
        check("without bpftrace file changes are reported", found, found or "nothing")
        word = f"journal-{RUN}"
        subprocess.run(["logger", "-t", "agent-live", word], check=True)
        found = wait_for(lambda: [e.name for e in ledger.update()[mark:] if word in e.text and e.name != "PROCESS.START"], 40, 1)
        check("without bpftrace the journal is reported", found, found or "nothing")
        path = f"/home/{USER}/.aws/credentials"
        spawn("/usr/bin/cat", path)
        found = wait_for(lambda: ledger.find(mark, "FILE.OPEN", path=path), 20, 1)
        check("without bpftrace credential files are still watched", found, found[0].text[:200] if found else "nothing")
        state = collector()
        check("the server shows the sensor as not working", state and state["state"] == "unavailable" and "bpftrace" in (state["reason"] or ""), state)
        stopped = wait_for(lambda: [(g, n) for g, n in alerts.since(before) if g["title"].startswith("Sensor collector stopped: Kernel sensor")], 110, 1)
        check("one alert says that the sensor stopped", stopped and sum(n for _, n in stopped) == 1, describe(stopped or []))
    finally:
        aside.rename(binary)


PARTS = {k: globals()["part_" + k] for k in ("idle", "ordinary", "webshell", "chain", "decoy", "secrets", "shortlived", "load", "killed", "absent")}


def save():
    """Logs and results for the upload, without the passwords and tokens of this run."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    for path in (WORK / "log").glob("*.log"):
        (RESULTS / path.name).write_text(hide(path.read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
    table = "\n".join(f"| {r} | {n} | {e.replace('|', '/').replace(chr(10), ' ')} |" for r, n, e in results)
    (RESULTS / "results.md").write_text("| Result | Check | Seen |\n| --- | --- | --- |\n" + table + "\n", encoding="utf-8")


def main():
    global agent
    chosen = sys.argv[1:] or list(PARTS)
    if set(chosen) - set(PARTS):
        sys.exit(__doc__)
    began = datetime.datetime.now()
    try:
        api.token = api.json("POST", "/api/auth/login", {"username": "admin", "password": ADMIN})["token"]
        HIDDEN.append(api.token)
        alerts.start()
        agent = Agent()
        agent.start("main")
        attached = wait_for(lambda: "watching program starts" in agent.text() or "are not watched" in agent.text(), 60)
        check("the sensor attaches", attached and agent.bpftrace() is not None, next((x for x in agent.text().splitlines() if "Kernel sensor" in x), agent.text()[-500:]))
        for name in chosen:
            say(f"\n=== {name}")
            try:
                PARTS[name]()
            except Exception as problem:   # the other parts still say something
                say(traceback.format_exc())
                check(f"part '{name}' ran to its end", False, f"{type(problem).__name__}: {problem}")
        say(f"\n=== all alerts of this run\n{describe([(g, g['occurrenceCount']) for g in alerts.seen.values()])}")
        if alerts.errors:
            say(f"{alerts.errors} polls of the alerts failed")
    except Exception as problem:
        say(traceback.format_exc())
        check("the test ran to its end", False, f"{type(problem).__name__}: {problem}")
    finally:
        if agent:
            agent.stop()
        save()
    say(f"\n=== results ({(datetime.datetime.now() - began).seconds // 60} min)")
    for result, name, evidence in results:
        say(f"{result:8}  {name} -- {evidence}")
    failed = sum(r == "FAIL" for r, _, _ in results)
    say(f"\n{failed} of {sum(r != 'MEASURED' for r, _, _ in results)} checks failed.")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
