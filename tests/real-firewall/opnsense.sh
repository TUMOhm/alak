source "$H/vm.sh"; export IPV6=1
fetch https://pkg.opnsense.org/releases/26.7/OPNsense-26.7-nano-amd64.img.bz2 o.img.bz2 28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d
bunzip2 o.img.bz2; truncate -s +2G o.img
MEM=3072 vm br-lan br-wan -drive file=o.img,format=raw,if=virtio
cat >console.py <<'PY'
import pexpect, pexpect.fdpexpect, socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect("serial.sock"); c = pexpect.fdpexpect.fdspawn(s.fileno(), timeout=600, encoding="utf8", codec_errors="ignore")
if sys.argv[1] == "first":
    c.expect("login:"); time.sleep(3); c.send("root\r"); c.expect("assword:"); c.send("opnsense\r"); c.expect("Enter an option:"); c.send("8\r"); c.expect("# $")
    c.send("curl -s -T /conf/config.xml http://192.168.1.254:8000/config.xml; echo do''ne\r"); c.expect("done", timeout=60); c.expect("# $")
else:
    c.send("curl -s -o /conf/config.xml http://192.168.1.254:8000/new.xml; rm -f /tmp/config.cache; echo do''ne; reboot\r"); c.expect("done", timeout=60); c.expect("login:"); time.sleep(5)
PY
python3 console.py first; ls -la put-config.xml
RK=ciRootKey0123456789 RS=ciRootSecret0123456789; NK=ciN8nKey0123456789 NS=ciN8nSecret0123456789
RK=$RK RH=$(openssl passwd -6 $RS) NK=$NK NH=$(openssl passwd -6 $NS) python3 - <<'PY'
import base64, os, xml.etree.ElementTree as X
t = X.parse("put-config.xml"); r = t.getroot(); E = os.environ; b = lambda f: base64.b64encode(open(f, "rb").read()).decode()
def put(p, k, v):
    e = p.find(k); e = X.SubElement(p, k) if e is None else e
    if v is None: p.remove(e)
    else: e.text = v
print([(i.tag, [(x.tag, x.text) for x in i]) for i in r.find("interfaces")])
lan, wan = r.find("interfaces/lan"), r.find("interfaces/wan")
for k, v in dict(ipaddr="192.168.1.1", subnet="24", ipaddrv6="fd00:1::1", subnetv6="64").items(): put(lan, k, v)
put(lan, "track6-interface", None); put(lan, "track6-prefix-id", None)
for k, v in dict(enable="1", ipaddr="8.8.45.1", subnet="24", ipaddrv6="2001:db8:45::1", subnetv6="64", blockpriv=None, blockbogons=None).items(): put(wan, k, v)
c = X.SubElement(r, "cert"); [put(c, k, v) for k, v in dict(refid="ci0000000001", descr="ci", crt=b("fw.crt"), prv=b("fw.key")).items()]; c.set("uuid", "00000000-0000-4000-8000-000000000001")
s = r.find("system"); put(s.find("webgui"), "ssl-certref", "ci0000000001"); put(s.find("webgui"), "protocol", "https")
u = s.find("user"); put(u, "apikeys", f"{E['RK']}|{E['RH']}")
n = X.SubElement(s, "user"); n.set("uuid", "00000000-0000-4000-8000-000000000002")
# the two rights that the package README names
[put(n, k, v) for k, v in dict(uid="2001", name="n8n", disabled="0", scope="user", password="*", apikeys=f"{E['NK']}|{E['NH']}", priv="page-diagnostics-tables,page-diagnostics-showstates", descr="n8n").items()]
t.write("new.xml")
PY
python3 console.py second
api() { curl -fsS --cacert ca.crt --resolve opnsense.example.internal:443:192.168.1.1 -u "$RK:$RS" -H 'Content-Type: application/json' "https://opnsense.example.internal/api/$1" "${@:2}"; echo; }
for _ in $(seq 60); do api core/firmware/info >info.json 2>/dev/null && break; sleep 3; done
api firewall/alias/addItem -d '{"alias":{"enabled":"1","name":"tum_blocked","type":"host","content":"","description":"blocked by ALAK"}}'; api firewall/alias/reconfigure -d '{}'
rule() { api firewall/filter/addRule -d "{\"rule\":{\"enabled\":\"1\",\"sequence\":\"$1\",\"action\":\"$2\",\"quick\":\"1\",\"interface\":\"wan\",\"direction\":\"in\",\"ipprotocol\":\"inet46\",\"protocol\":\"any\",\"source_net\":\"$3\",\"destination_net\":\"any\",\"description\":\"ci\"}}"; }
rule 1 block tum_blocked; rule 10 pass any; api firewall/filter/apply -d '{}'
jq -n --arg u $NK --arg p $NS '[{type:"httpBasicAuth",data:{user:$u,password:$p}}]' >cred.json
VERSION="OPNsense $(jq -r '.product_version // .product.product_version // .product_id' info.json)"; jq -c "del(.package,.plugin,.changelog)" info.json | cut -c1-600
