source "$H/vm.sh"
fetch https://download.mikrotik.com/routeros/7.25.3/chr-7.25.3.img.zip chr.zip ef2a64816834a4b178a7e21e2976377b3dd5c79dff4cba9d2e3deb3b0518b1d5; unzip -q chr.zip
MEM=512 vm br-lan br-wan -drive file=chr-7.25.3.img,format=raw,if=virtio
python3 - <<'PY'
import pexpect, pexpect.fdpexpect, socket, time
s = socket.socket(socket.AF_UNIX); s.connect("serial.sock"); c = pexpect.fdpexpect.fdspawn(s.fileno(), timeout=180, encoding="utf8", codec_errors="ignore")
c.expect("Login:"); time.sleep(3); c.send("admin+ct200w\r"); c.expect("assword:"); c.send("\r")
while True:
    i = c.expect([r"\[Y/n\]", "new password>", "repeat new password>", r"\] > "], timeout=60)
    if i == 3: break
    c.send(["n", "CiOnly-router-1\r", "CiOnly-router-1\r"][i])
c.send("/ip address add address=192.168.1.1/24 interface=ether1\r"); time.sleep(3)
PY
ros() { sshpass -p CiOnly-router-1 ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR admin@192.168.1.1 "$1"; }
for _ in $(seq 30); do ros ':put ok' 2>/dev/null && break; sleep 2; done
# One file, one sign-in: RouterOS refuses many sign-ins in a row.
{ cat <<'C'
/ip address add address=8.8.45.1/24 interface=ether2
/ipv6 address add address=fd00:1::1/64 interface=ether1 advertise=no
/ipv6 address add address=2001:db8:45::1/64 interface=ether2 advertise=no
/tool fetch url=http://192.168.1.254:8000/fw.crt
/certificate import file-name=fw.crt passphrase=""
/tool fetch url=http://192.168.1.254:8000/fw.key
/certificate import file-name=fw.key passphrase=""
/ip service set www-ssl certificate=[/certificate find common-name=mikrotik.example.internal] disabled=no
/user group add name=n8n policy=read,write,api,rest-api
/user group add name=g1 policy=read,write,rest-api
/user group add name=g2 policy=write,rest-api,api
/user group add name=g3 policy=read,rest-api,api
/user add name=g1 group=g1 password=CiOnly-n8n-1
/user add name=g2 group=g2 password=CiOnly-n8n-1
/user add name=g3 group=g3 password=CiOnly-n8n-1
/user add name=n8n group=n8n password=CiOnly-n8n-1
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=accept
/ip firewall filter add chain=input action=accept
C
sed -n 's/^ *\(\/ip firewall filter add .*place-before.*\)$/\1/p' "$PKG/README.md"; } >setup.rsc   # the last two are the commands of the package README
[ "$(grep -c place-before setup.rsc)" = 2 ]
ros '/tool fetch url=http://192.168.1.254:8000/setup.rsc; /import setup.rsc; /ip firewall filter print; :put ("version=" . [/system resource get version])' | tee ros.out
for u in n8n g1 g2 g3; do echo "rights of $u: read $(curl -sk -u $u:CiOnly-n8n-1 https://192.168.1.1/rest/ip/firewall/address-list | cut -c1-90) | write $(curl -sk -u $u:CiOnly-n8n-1 -X PUT -H 'Content-Type: application/json' -d "{\"list\":\"probe-$u\",\"address\":\"192.0.2.9\"}" https://192.168.1.1/rest/ip/firewall/address-list | cut -c1-90)"; done
jq -n '[{type:"httpBasicAuth",data:{user:"n8n",password:"CiOnly-n8n-1"}}]' >cred.json
VERSION="MikroTik RouterOS $(tr -d '\r' <ros.out | sed -n 's/^version=//p') (CHR)"
