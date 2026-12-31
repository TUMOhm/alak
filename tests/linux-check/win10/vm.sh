#!/usr/bin/env bash
# Throwaway: installs Microsoft's Windows 10 Enterprise evaluation in a virtual machine and runs the agent test in it.
set -euo pipefail
HERE="$GITHUB_WORKSPACE/tests/linux-check/win10"; V="$RUNNER_TEMP/vm"; mkdir -p "$V/iso" "$V/in" "$V/p"; cd "$V"
sudo rm -rf /usr/local/lib/android /opt/ghc /usr/share/swift; sudo chmod 666 /dev/kvm; df -h / | tail -1
(sudo apt-get update -q && sudo apt-get install -qy qemu-system-x86 qemu-utils genisoimage) >/dev/null 2>&1 & APT=$!
curl -fsSL --retry 3 -o win10.iso 'https://go.microsoft.com/fwlink/p/?LinkID=2208844&clcid=0x409&culture=en-us&country=US' & ISO=$!
gh run download 52867085634 -R "$GITHUB_REPOSITORY" -n tum-opensiem-release-assets -D p/assets
gh run download 52867085634 -R "$GITHUB_REPOSITORY" -n tum-opensiem-windows-msi -D p/msi
find p/assets -type f ! -name 'tum-siem-agent-*-win-x64.exe' ! -name agent-manifest.json -delete
dotnet publish "$GITHUB_WORKSPACE/product/Tum.Siem.Server" -c Release -r win-x64 --self-contained -o p/server -v q; cp -r "$GITHUB_WORKSPACE/product/rules" p/server/
wait $APT; wait $ISO; ls -l win10.iso
tar -C p -cf in/payload.tar .; cp "$HERE/autounattend.xml" "$HERE/reboot.ps1" in/; sed 's/$/\r/' "$HERE/alak.cmd" >in/alak.cmd
{ echo '$ProgressPreference = "SilentlyContinue"; $PSDefaultParameterValues["Invoke-WebRequest:UseBasicParsing"] = $true'; sed "s|Start-Process dotnet -ArgumentList 'Tum.Siem.Server.dll'|Start-Process \"\$env:SERVER\\\\Tum.Siem.Server.exe\"|" "$HERE/../win/agent.ps1"; } >in/agent.ps1
grep -c 'Tum.Siem.Server.exe' in/agent.ps1
genisoimage -quiet -J -r -V ALAK -o in.iso in; qemu-img create -q -f qcow2 disk.qcow2 40G
cat >recv.py <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        d = self.rfile.read(int(self.headers["Content-Length"])); open("got-" + self.path.strip("/").replace("/", "_"), "wb").write(d); self.send_response(201); self.end_headers()
http.server.ThreadingHTTPServer(("0.0.0.0", 8099), H).serve_forever()
PY
python3 recv.py >/dev/null 2>&1 &
# The first try hung at 93 % of the file copy with 4 processors and few Hyper-V settings, so try other machines side by side.
case "$1" in
  one) CPU=host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time SMP=1 ;;
  plain) CPU=host SMP=2 ;;
  hyperv) CPU=host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_reset,hv_frequencies SMP=4 ;;
esac
lscpu | grep 'Model name'; sudo -E qemu-system-x86_64 -enable-kvm -cpu "$CPU" -smp "$SMP" -m 9G -machine q35 -boot order=cd \
  -drive file=disk.qcow2,if=none,id=d0,cache=unsafe -device ide-hd,drive=d0,bus=ide.0,bootindex=1 \
  -drive file=win10.iso,if=none,id=c0,media=cdrom,readonly=on -device ide-cd,drive=c0,bus=ide.1,bootindex=2 \
  -drive file=in.iso,if=none,id=c1,media=cdrom,readonly=on -device ide-cd,drive=c1,bus=ide.2 \
  -netdev user,id=n0 -device e1000e,netdev=n0 -vga std -display none -monitor unix:mon.sock,server,nowait -daemonize
S=$(date +%s)
for i in $(seq 170); do
  sleep 20; [[ -f got-after.log ]] && break
  if (( i % 6 == 0 )); then echo "$(( ($(date +%s) - S) / 60 )) min: $(ls got-* 2>/dev/null | tr '\n' ' ') disk $(du -h disk.qcow2 | cut -f1)"; echo "screendump $V/shot.ppm" | sudo python3 -c 'import socket,sys;s=socket.socket(socket.AF_UNIX);s.connect("mon.sock");s.sendall(sys.stdin.buffer.read());s.settimeout(3);s.recv(999)' || true; fi
  if (( i % 6 == 0 )) && [[ ! -f got-started ]]; then
    D="$(du -k disk.qcow2 | cut -f1)"; if [[ "$D" == "${LASTD:-}" ]]; then STILL=$((${STILL:-0} + 1)); else STILL=0; fi; LASTD="$D"
    if (( STILL >= 5 )); then echo "FAIL Windows setup stands still for 10 minutes"; echo 'info status' | sudo python3 -c 'import socket,sys,time;s=socket.socket(socket.AF_UNIX);s.connect("mon.sock");s.sendall(sys.stdin.buffer.read());time.sleep(1);print(s.recv(4000).decode())'; exit 3; fi
  fi
done
for f in agent before after; do echo "=== $f"; tr -d '\r' <"got-$f.log" || true; done
grep -q 'ALL OK: Windows agent' got-agent.log; grep -q '^ok   the agent starts by itself' got-after.log; echo "ALL OK: Windows 10"
