source "$H/vm.sh"; V=2027.01.01-0016-rolling
fetch https://github.com/vyos/vyos-nightly-build/releases/download/$V/vyos-$V-generic-amd64.iso vyos.iso 0ef6b2c677238e5b5951b0a6f5e7801fe2b86bd939f39b81e79c6ca55ad7b2f9
openssl pkcs8 -topk8 -nocrypt -in fw.key -out fw8.key; b() { grep -v -- ----- "$1" | tr -d '\n'; }
cat >vyos.cfg <<C
set interfaces ethernet eth0 address 192.168.1.1/24
set interfaces ethernet eth0 address fd00:1::1/64
set interfaces ethernet eth1 address 8.8.45.1/24
set interfaces ethernet eth1 address 2001:db8:45::1/64
set pki certificate fw certificate '$(b fw.crt)'
set pki certificate fw private key '$(b fw8.key)'
set service https certificates certificate fw
set service https api rest
set service https api keys id n8n key CiOnly-vyos-1
set firewall group address-group TUM-BLOCKED address 192.0.2.1
set firewall ipv4 forward filter default-action accept
set firewall ipv4 forward filter rule 10 action drop
set firewall ipv4 forward filter rule 10 source group address-group TUM-BLOCKED
set firewall ipv4 forward filter rule 20 action accept
set firewall ipv4 forward filter rule 20 state established
C
MEM=3072 vm br-lan br-wan -cdrom vyos.iso -boot d
python3 - <<'PY'
import pexpect, pexpect.fdpexpect, socket, time
s = socket.socket(socket.AF_UNIX); s.connect("serial.sock"); c = pexpect.fdpexpect.fdspawn(s.fileno(), timeout=300, encoding="utf8", codec_errors="ignore")
c.expect("login:"); time.sleep(5); c.send("vyos\r"); c.expect("assword:"); c.send("vyos\r"); c.expect(r"\$ $", timeout=60)
c.send("sudo ip addr add 192.168.1.1/24 dev eth0; sudo ip link set eth0 up\r"); c.expect(r"\$ $"); time.sleep(3)
c.send("curl -s http://192.168.1.254:8000/vyos.cfg -o /tmp/c; wc -l /tmp/c; sudo ip addr del 192.168.1.1/24 dev eth0\r"); c.expect(r"\d+ /tmp/c"); c.expect(r"\$ $")
c.send("show version | head -3 | cat\r"); c.expect(r"\$ $"); print(c.before)
c.send("configure\r"); c.expect("# $"); c.send("source /tmp/c\r"); c.expect("# $", timeout=180); print(c.before[-1500:])
c.send("commit\r"); c.expect("edit", timeout=240); c.expect("# $"); print(c.before[-1500:]); c.send("save\r"); c.expect("# $"); print(c.before[-500:])
PY
for _ in $(seq 60); do curl -sk -m 5 -X POST https://192.168.1.1/retrieve -F data='{"op":"exists","path":["firewall","group","address-group","TUM-BLOCKED"]}' -F key=CiOnly-vyos-1 && break; sleep 2; done; echo
jq -n '[{type:"httpCustomAuth",data:{json:"{\"body\":{\"key\":\"CiOnly-vyos-1\"}}"}}]' >cred.json
VERSION="VyOS $V"
