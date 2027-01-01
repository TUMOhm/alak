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
ros '/ip address add address=8.8.45.1/24 interface=ether2'; ros '/ipv6 address add address=fd00:1::1/64 interface=ether1 advertise=no'; ros '/ipv6 address add address=2001:db8:45::1/64 interface=ether2 advertise=no'
for f in fw.crt fw.key; do ros "/tool fetch url=http://192.168.1.254:8000/$f"; ros "/certificate import file-name=$f passphrase=\"\""; done
ros '/ip service set www-ssl certificate=[/certificate find common-name=mikrotik.example.internal] disabled=no'
ros '/user group add name=n8n policy=read,write,rest-api'; ros '/user add name=n8n group=n8n password=CiOnly-n8n-1'
# What a router usually has, then the commands of the package README:
ros '/ip firewall filter add chain=forward action=accept connection-state=established,related'; ros '/ip firewall filter add chain=forward action=accept'; ros '/ip firewall filter add chain=input action=accept'
sed -n 's/^ *\(\/ip firewall filter add .*place-before.*\)$/\1/p' "$PKG/README.md" >rules; wc -l rules; while read -r r; do ros "$r"; done <rules
ros '/ip firewall filter print'
jq -n '[{type:"httpBasicAuth",data:{user:"n8n",password:"CiOnly-n8n-1"}}]' >cred.json
VERSION="MikroTik RouterOS $(ros ':put [/system resource get version]' | tr -d '\r') (CHR)"
