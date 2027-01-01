# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Runs the kernel sensor's bpftrace script, taken from KernelSensor.cs, under the bpftrace of a distribution.

  sudo probe.py <image>    e.g. debian:12; a privileged container, so only on a throwaway machine
  probe.py --print         show the script that would run
"""
import json
import pathlib
import re
import socket
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
ADDRESS, PORT = "203.0.113.10", 18443   # TEST-NET-3, put on lo


def script():
    """The raw string literal as C# reads it: without the indentation of its closing quotes."""
    source = (ROOT / "Tum.Siem.Agent/Services/KernelSensor.cs").read_text(encoding="utf-8").replace("\r\n", "\n")
    found = re.search(r'const string Script = """\n(.*?)\n([ \t]*)""";', source, re.S)
    if not found:
        sys.exit("KernelSensor.cs has no 'const string Script' as a raw string literal")
    return "\n".join(line.removeprefix(found[2]) for line in found[1].split("\n"))


def max_strlen():
    source = (ROOT / "Tum.Log/Infrastructure/Ebpf/KernelProbeHost.cs").read_text(encoding="utf-8")
    return re.search(r"const int MaxStrLen = (\d+);", source)[1]


def unescape(text):
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)


def listen():
    for family, address in ((socket.AF_INET, ADDRESS), (socket.AF_INET6, "::1")):
        s = socket.socket(family, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((address, PORT))
        s.listen(8)   # the kernel completes the connection; nothing has to be read
        yield s


def main(image):
    failed = []

    def check(name, ok, evidence):
        print(f"{'PASS' if ok else 'FAIL'}  {image}: {name} -- {evidence}", flush=True)
        if not ok:
            failed.append(name)

    with tempfile.TemporaryDirectory(prefix="agent-probe.") as tmp:
        t = pathlib.Path(tmp)
        (t / "script.bt").write_text(script(), encoding="utf-8")
        (t / "strlen").write_text(max_strlen())
        subprocess.run(["ip", "address", "replace", ADDRESS + "/32", "dev", "lo"], check=True)
        sockets = list(listen())
        # The host's process ids, so that the numbers the script prints can be compared with what the shell says.
        run = subprocess.run(
            ["docker", "run", "--rm", "--privileged", "--pid=host", "--network=host", "--ulimit", "memlock=-1", "-v", "/sys:/sys",
             "-v", f"{t}:/t", "-v", f"{pathlib.Path(__file__).with_name('probe-inside.sh')}:/probe-inside.sh:ro",
             image, "sh", "/probe-inside.sh", ADDRESS, str(PORT)], timeout=900, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for s in sockets:
            s.close()

        def left(name):
            return (t / name).read_text(encoding="utf-8", errors="replace") if (t / name).exists() else ""

        print(f"kernel {subprocess.check_output(['uname', '-r'], text=True).strip()}, {left('version').strip() or 'no bpftrace'}")
        print(run.stdout, end="")
        if left("err").strip():
            print("bpftrace said:\n" + left("err").strip())

        lines, lost = [], 0
        for raw in left("raw").splitlines():
            try:
                event = json.loads(raw)
            except ValueError:
                print("not JSON:", raw[:300])
                continue
            if event.get("type") == "printf":
                lines.append(event["data"])
            elif event.get("type") == "lost_events":
                lost += event["data"]["events"]

        ours = {left(n).strip() for n in ("short", "long", "connect4", "connect6")} - {""}
        print(f"{len(lines)} lines, {lost} lost; raw lines of our programs:")
        for line in lines:
            f = line.rstrip("\n").split("\t")
            if len(f) > 2 and f[{"A": 1, "X": 1, "F": 3}.get(f[0], 2)] in ours:
                print("  " + repr(line))

        check("the probes attach", "ready\n" in lines, f"exit {run.returncode}")

        def start(pid):
            """The E and A line of a process, as fields."""
            e = [x.rstrip("\n").split("\t", 6) for x in lines if x.startswith("E\t")]
            a = [x.rstrip("\n").split("\t", 2) for x in lines if x.startswith("A\t")]
            return next((x for x in e if x[2] == pid), None), next((unescape(x[2]) for x in a if x[1] == pid), None)

        pid, parent = left("short").strip(), left("parent").strip()
        e, a = start(pid)
        check("E: pid, parent, user, parent name, file",
              e is not None and bool(pid) and (e[3], e[4], unescape(e[5]).split("\0")[0]) == (parent, "0", "sh")
              # bpftrace 0.23.2 reads this kernel string as empty; the agent then takes the path from the arguments.
              and e[6] in ("/bin/echo", *([""] if "0.23." in left("version") else [])),
              f"started pid {pid} under {parent}, got {e}")
        check("A: arguments", a is not None and a.rstrip("\0") == "/bin/echo\0marker-short\0two words", f"got {a!r}")
        x = next((l.rstrip("\n").split("\t", 3) for l in lines if l.startswith("X\t" + pid + "\t")), None)
        check("X: length of the arguments, name of the program file", x is not None and x[2:] == [str(len("/bin/echo marker-short two words ")), x[3]] and x[3] in ("echo", "coreutils"), f"got {x}")
        made = [l.rstrip("\n").split("\t") for l in lines if l.startswith("F\t")]
        check("F: who made the process", any(f[2:] == [parent, pid] for f in made), f"{len(made)} F lines, wanted {parent} made {pid}")
        _, a = start(left("long").strip())
        check("A: the start of long arguments", a is not None and len(a) >= 150 and a.startswith("/bin/echo\0marker-long\0xxx"),
              "nothing" if a is None else f"{len(a)} bytes")
        connects = [x.rstrip("\n").split("\t", 4) for x in lines if x.startswith("C\t")]
        for name, address in (("connect4", ADDRESS), ("connect6", "::1")):
            pid = left(name).strip()
            found = [c for c in connects if c[2] == pid]
            check(f"C: {address}", bool(pid) and [c[3:] for c in found] == [[str(PORT), address]], f"pid {pid}, got {found}")
        check("the agent's own programs are left out", "ready\n" in lines and not any("marker-own" in x for x in lines), "no marker-own line expected")

    sys.exit(f"{image}: {len(failed)} failed: {'; '.join(failed)}" if failed else 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["--print"]:
        print(script())
    elif len(sys.argv) == 2:
        main(sys.argv[1])
    else:
        sys.exit(__doc__)
