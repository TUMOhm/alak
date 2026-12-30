#!/usr/bin/env bash
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
#
# Runs real servers, makes them log sign-ins, attacks and ordinary use, and prints what they wrote. The samples in
# tests/Tum.Log.Tests/Fixtures/DecoderPacks/ that are marked "captured" come from here.
# Only for a throwaway Ubuntu machine with Docker: it installs packages, stops services and changes the network.
# Usage: capture.sh [product ...]      All names, passwords and addresses are made up.
set -uo pipefail
[[ "${CI:-}" == true ]] || { echo "Run this on a throwaway CI machine only." >&2; exit 1; }

OUT=$(mktemp -d)
SRV=192.0.2.1
CLI=192.0.2.50
GOOD=Right-Pass-1
BAD=Wrong-Pass-1
export DEBIAN_FRONTEND=noninteractive

inst() { sudo -E apt-get install -yq --no-install-recommends "$@" > "$OUT/apt.log" 2>&1 || tail -5 "$OUT/apt.log"; }
client() { sudo ip netns exec client "$@"; }
get() { client curl -s -o /dev/null -m 10 "$@"; }
off() { sudo systemctl disable --now "$@" > /dev/null 2>&1; }
# What arrived over syslog since the last call, and only from the named programs.
mark() { MARK=$(wc -l < "$OUT/syslog"); }
arrived() { sleep 2; tail -n +"$((MARK + 1))" "$OUT/syslog" | grep -aE "$1" | head -"${2:-60}"; }
begin() { echo; echo "=== $1"; mark; }

setup() {
  sudo hostname lab-host; echo "127.0.1.1 lab-host" | sudo tee -a /etc/hosts > /dev/null
  sudo apt-get update -q > /dev/null
  inst rsyslog curl openssl python3 iproute2
  sudo ip netns add client
  sudo ip link add vsrv type veth peer name vcli netns client
  sudo ip addr add $SRV/24 dev vsrv; sudo ip link set vsrv up
  sudo ip -n client addr add $CLI/24 dev vcli; sudo ip -n client link set vcli up; sudo ip -n client link set lo up
  sudo iptables -I INPUT -i vsrv -j ACCEPT
  : > "$OUT/syslog"
  python3 -u - "$OUT/syslog" <<'P' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 5514))
with open(sys.argv[1], "ab", buffering=0) as f:
    while True: f.write(s.recv(65535).rstrip(b"\n\0") + b"\n")
P
  # The format that rsyslog sends to a SIEM by default.
  echo '*.* action(type="omfwd" target="127.0.0.1" port="5514" protocol="udp" template="RSYSLOG_TraditionalForwardFormat")' |
    sudo tee /etc/rsyslog.d/01-forward.conf > /dev/null
  sudo systemctl restart rsyslog
  sudo systemctl stop apparmor; sudo aa-teardown > /dev/null 2>&1
  mkdir "$OUT/ca"; openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Lab CA" -keyout "$OUT/ca/ca.key" -out "$OUT/ca/ca.pem" 2> /dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=vpn.example" -keyout "$OUT/ca/srv.key" -out "$OUT/ca/srv.csr" 2> /dev/null
  openssl x509 -req -in "$OUT/ca/srv.csr" -CA "$OUT/ca/ca.pem" -CAkey "$OUT/ca/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:vpn.example\nextendedKeyUsage=serverAuth') -out "$OUT/ca/srv.pem" 2> /dev/null
}

attack_web() { # base URL
  get "$1/"
  get "$1/?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
  get "$1/?q=%3Cscript%3Ealert(1)%3C/script%3E"
  get --path-as-is "$1/?file=../../../../etc/passwd"
  get -A "sqlmap/1.8" "$1/login.php"
  get -X POST -d "cmd=;cat /etc/passwd" "$1/form"
}

apache() {
  inst apache2 libapache2-mod-security2 modsecurity-crs apache2-utils
  sudo systemctl stop nginx apache2 2> /dev/null
  sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
  sudo sed -i 's/^SecRuleEngine .*/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf
  echo "Listen 8081" | sudo tee /etc/apache2/ports.conf > /dev/null
  sudo mkdir -p /var/www/html/private /var/www/html/closed; sudo htpasswd -bc /etc/apache2/lab.pw somchai $GOOD 2> /dev/null
  sudo tee /etc/apache2/sites-available/000-default.conf > /dev/null <<'C'
<VirtualHost *:8081>
  ServerName www.example.com
  DocumentRoot /var/www/html
  ErrorLog ${APACHE_LOG_DIR}/error.log
  <Location /private>
    AuthType Basic
    AuthName lab
    AuthUserFile /etc/apache2/lab.pw
    Require valid-user
  </Location>
  <Location /closed>
    Require all denied
  </Location>
</VirtualHost>
C
  sudo truncate -s0 /var/log/apache2/error.log; sudo systemctl start apache2
  local u=http://$SRV:8081
  begin "apache error log (file), basic auth and access rules"
  get -u somchai:$BAD $u/private/; get -u nobody1:$BAD $u/private/; get -u somchai:$GOOD $u/private/; get $u/closed/; get $u/%2e%2e%2f%2e%2e/
  sudo cat /var/log/apache2/error.log; sudo truncate -s0 /var/log/apache2/error.log
  begin "modsecurity v2 in the apache error log (file)"
  attack_web $u; sudo cat /var/log/apache2/error.log; sudo truncate -s0 /var/log/apache2/error.log
  begin "modsecurity v2 and apache errors over syslog"
  sudo sed -i 's|ErrorLog .*|ErrorLog syslog:local1|' /etc/apache2/sites-available/000-default.conf; sudo systemctl restart apache2
  attack_web $u; get -u somchai:$BAD $u/private/; get $u/closed/
  arrived 'apache2\[.*(denied|AH0|UNION)' 24
}

modsec3() {
  begin "modsecurity v3 in the nginx error log (owasp/modsecurity-crs:nginx-alpine)"
  sudo docker run -d --name ms3 --network host -e PORT=8082 -e SSL_PORT=8446 -e BACKEND=http://127.0.0.1:8081 owasp/modsecurity-crs:nginx-alpine > /dev/null 2>&1
  sleep 15; attack_web http://$SRV:8082; sleep 2
  sudo docker logs ms3 2>&1 | grep -aE 'ModSecurity|"transaction"' | grep -v 'ModSecurity-nginx' | cut -c1-5000 | head -14
  sudo docker rm -f ms3 > /dev/null
}

coraza() {
  begin "coraza (ghcr.io/coreruleset/coraza-crs:caddy-alpine)"
  sudo docker run -d --name crz --network host -e PORT=8083 -e BACKEND=http://127.0.0.1:8081 ghcr.io/coreruleset/coraza-crs:caddy-alpine 2>&1 | tail -1
  sleep 12; attack_web http://$SRV:8083; attack_web http://$SRV:8080; sleep 2
  sudo docker logs crz 2>&1 | cut -c1-5000 | tail -25
  sudo docker rm -f crz > /dev/null
}

bunkerweb() {
  begin "bunkerweb (bunkerity/bunkerweb-all-in-one)"
  sudo docker run -d --security-opt apparmor=unconfined --name bw --network host -e SERVER_NAME=www.example.com -e HTTP_PORT=8084 -e HTTPS_PORT=8447 -e SERVE_FILES=yes \
    -e USE_BLACKLIST=no -e USE_DNSBL=no -e USE_UI=no -e DISABLE_DEFAULT_SERVER=no -e WHITELIST_COUNTRY= \
    -e BAD_BEHAVIOR_THRESHOLD=4 -e USE_LIMIT_REQ=yes -e LIMIT_REQ_RATE=2r/s bunkerity/bunkerweb-all-in-one:latest 2>&1 | tail -1
  for _ in $(seq 40); do sleep 5; [[ $(client curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Host: www.example.com' http://$SRV:8084/) == [24]* ]] && break; done
  for _ in 1 2; do
    for q in "" "?id=1%27%20UNION%20SELECT%20a%20FROM%20b--" "?q=%3Cscript%3Ealert(1)%3C/script%3E" "nope" "wp-login.php"; do
      get -A Mozilla/5.0 -H 'Host: www.example.com' "http://$SRV:8084/$q"; done; get -A "sqlmap/1.8" -H 'Host: www.example.com' "http://$SRV:8084/"
  done
  sleep 3; sudo docker logs bw 2>&1 | grep -a "$CLI" | cut -c1-4000 | tail -40; echo '--- its last lines'; sudo docker ps -a --format '{{.Names}} {{.Status}}'; sudo docker logs bw 2>&1 | tail -25 | cut -c1-400
  sudo docker rm -f bw > /dev/null
}

bind() {
  inst bind9 dnsutils
  sudo tee /etc/bind/named.conf.options > /dev/null <<C
options { directory "/var/cache/bind"; listen-on { $SRV; }; listen-on-v6 { none; }; recursion yes; allow-recursion { 192.0.2.50; }; allow-transfer { none; }; dnssec-validation no; };
C
  sudo tee /etc/bind/named.conf.local > /dev/null <<'C'
zone "lab.example" { type primary; file "/etc/bind/db.lab"; };
logging { channel s { syslog daemon; severity info; print-category yes; print-severity yes; }; category queries { s; }; category security { s; }; category query-errors { s; }; };
C
  printf '$TTL 60\n@ IN SOA ns admin 1 60 60 60 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.10\n' | sudo tee /etc/bind/db.lab > /dev/null
  sudo systemctl restart named || sudo journalctl -u named -n 10 --no-pager
  ask() {
    client dig +tries=1 +time=2 @$SRV www.lab.example > /dev/null; client dig +tries=1 +time=2 @$SRV nope.lab.example AAAA > /dev/null
    client dig +tries=1 +time=2 @$SRV lab.example AXFR > /dev/null; client dig +tcp +tries=1 +time=2 @$SRV lab.example TXT > /dev/null
    dig +tries=1 +time=2 @$SRV www.example.com > /dev/null
  }
  begin "bind9 over syslog, with category and severity"; ask; arrived 'named' 14
  sudo sed -i 's/print-category yes; print-severity yes;//' /etc/bind/named.conf.local; sudo systemctl restart named
  begin "bind9 over syslog, plain"; ask; arrived 'named.*(client|denied)' 14
  off named
}

lease() { client timeout 20 dhclient -1 -v -sf /bin/true -lf "$OUT/lease" -pf "$OUT/dhc.pid" vcli > /dev/null 2>&1; }
release() { client timeout 10 dhclient -r -sf /bin/true -lf "$OUT/lease" -pf "$OUT/dhc.pid" vcli > /dev/null 2>&1; }

dnsmasq() {
  inst dnsmasq-base isc-dhcp-client dnsutils
  begin "dnsmasq over syslog, DNS and DHCP"
  sudo dnsmasq --conf-file=/dev/null --port=5354 --interface=vsrv --bind-interfaces --log-queries --log-dhcp --no-resolv \
    --address=/blocked.example/0.0.0.0 --address=/www.lab.example/192.0.2.10 --dhcp-range=192.0.2.100,192.0.2.150,1h --dhcp-authoritative --pid-file="$OUT/dm.pid"
  for n in www.lab.example blocked.example nope.example; do client dig +tries=1 +time=2 -p 5354 @$SRV $n > /dev/null; done
  lease; release; arrived 'dnsmasq.*(query|config|reply|cached|DHCP[A-Z]+\()' 45
  sudo kill "$(sudo cat "$OUT/dm.pid")"
}

pihole() {
  begin "pi-hole v6 (pihole/pihole)"
  sudo docker run -d --name ph --network host -e FTLCONF_dns_port=5355 -e FTLCONF_dns_listeningMode=ALL -e FTLCONF_webserver_port=8085 \
    -e FTLCONF_dns_upstreams=9.9.9.9 -e FTLCONF_ntp_ipv4_active=false -e FTLCONF_ntp_ipv6_active=false -e FTLCONF_ntp_sync_active=false pihole/pihole:latest > /dev/null 2>&1
  sleep 40; sudo docker exec ph pihole deny ads.example > /dev/null 2>&1; sleep 3
  for n in ads.example www.example.com www.example.com nope.invalid; do client dig +tries=1 +time=3 -p 5355 @$SRV $n > /dev/null; done
  sleep 2; sudo docker exec ph sh -c 'tail -25 /var/log/pihole/pihole.log'
  sudo docker rm -f ph > /dev/null
}

iscdhcp() {
  inst isc-dhcp-server isc-dhcp-client
  printf 'default-lease-time 600;\nauthoritative;\nsubnet 192.0.2.0 netmask 255.255.255.0 { range 192.0.2.100 192.0.2.101; }\n' | sudo tee /etc/dhcp/dhcpd.conf > /dev/null
  echo 'INTERFACESv4="vsrv"' | sudo tee /etc/default/isc-dhcp-server > /dev/null
  begin "isc dhcpd over syslog"; sudo systemctl restart isc-dhcp-server
  rm -f "$OUT/lease"; lease; release; arrived 'dhcpd' 20; off isc-dhcp-server
}

kea() {
  inst kea-dhcp4-server isc-dhcp-client
  sudo tee /etc/kea/kea-dhcp4.conf > /dev/null <<'C'
{ "Dhcp4": { "interfaces-config": { "interfaces": [ "vsrv" ] }, "lease-database": { "type": "memfile", "persist": false }, "valid-lifetime": 600,
  "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "pools": [ { "pool": "192.0.2.100 - 192.0.2.101" } ] } ],
  "loggers": [ { "name": "kea-dhcp4", "severity": "INFO", "output_options": [ { "output": "syslog" } ] } ] } }
C
  begin "kea dhcp4 over syslog"; sudo systemctl restart kea-dhcp4-server
  sleep 2; rm -f "$OUT/lease"; lease; release; arrived 'kea.*(LEASE|DHCP4_(PACKET|QUERY|RELEASE|INIT))' 25; off kea-dhcp4-server
}

haproxy() {
  inst haproxy
  sudo tee /etc/haproxy/haproxy.cfg > /dev/null <<C
global
  log /dev/log local0
defaults
  log global
  timeout connect 2s
  timeout client 5s
  timeout server 5s
userlist staff
  user somchai insecure-password $GOOD
frontend web
  mode http
  option httplog
  bind $SRV:8086
  http-request deny if { path_beg /admin }
  http-request auth realm lab if { path_beg /private } !{ http_auth(staff) }
  default_backend app
backend app
  mode http
  server app1 127.0.0.1:8099
frontend raw
  mode tcp
  option tcplog
  bind $SRV:8087
  default_backend rawapp
backend rawapp
  mode tcp
  server raw1 127.0.0.1:8099
frontend plain
  mode http
  bind $SRV:8088
  default_backend dead
backend dead
  mode http
  server dead1 127.0.0.1:1 check
frontend tls
  mode http
  option httpslog
  bind $SRV:8448 ssl crt /etc/haproxy/lab.pem
  default_backend app
C
  sudo sh -c "cat '$OUT/ca/srv.pem' '$OUT/ca/srv.key' > /etc/haproxy/lab.pem"
  (cd "$(mktemp -d)" && python3 -m http.server 8099 --bind 127.0.0.1 > /dev/null 2>&1 &)
  sleep 1; begin "haproxy over syslog"; sudo systemctl restart haproxy || sudo journalctl -u haproxy -n 5 --no-pager
  get http://$SRV:8086/; get "http://$SRV:8086/?id=1%27%20UNION%20SELECT%201--"; get http://$SRV:8086/admin; get -u somchai:$BAD http://$SRV:8086/private
  get http://$SRV:8087/; get http://$SRV:8088/; get -k https://$SRV:8448/x; get http://$SRV:8448/
  arrived 'haproxy' 30; off haproxy
}

squid() {
  inst squid apache2-utils
  sudo htpasswd -bc /etc/squid/pw somchai $GOOD 2> /dev/null
  sudo tee /etc/squid/squid.conf > /dev/null <<C
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/pw
acl staff proxy_auth REQUIRED
acl bad dstdomain .blocked.example
acl SSL_ports port 443
acl CONNECT method CONNECT
http_access deny bad
http_access deny CONNECT !SSL_ports
http_access allow staff
http_access deny all
http_port $SRV:3128
access_log daemon:/var/log/squid/access.log squid
access_log syslog:local2.info squid
C
  begin "squid native access log: file, then syslog"; sudo systemctl restart squid; sleep 3
  local p=http://$SRV:3128
  get -x $p -U somchai:$GOOD http://$SRV:8081/; get -x $p -U somchai:$BAD http://$SRV:8081/; get -x $p http://$SRV:8081/
  get -x $p http://www.blocked.example/malware.exe; get -x $p -U somchai:$GOOD https://www.example.com/; get -x $p -U somchai:$GOOD -p telnet://$SRV:22
  sleep 1; sudo cat /var/log/squid/access.log; echo "--- syslog"; arrived 'squid.*TCP_' 12; off squid
}

openvpn() {
  inst openvpn
  cat > "$OUT/check.sh" <<C
#!/bin/sh
[ "\$(tail -1 "\$1")" = "$GOOD" ]
C
  chmod 755 "$OUT" "$OUT/check.sh" "$OUT/ca"; chmod 644 "$OUT/ca/"*
  begin "openvpn server over syslog"
  sudo openvpn --daemon ovpn-server --writepid "$OUT/ov.pid" --dev tun7 --server 10.99.0.0 255.255.255.0 --local $SRV --port 1194 --proto udp \
    --ca "$OUT/ca/ca.pem" --cert "$OUT/ca/srv.pem" --key "$OUT/ca/srv.key" --dh none --verify-client-cert none --username-as-common-name \
    --script-security 2 --auth-user-pass-verify "$OUT/check.sh" via-file --tmp-dir /tmp --keepalive 1 4 --verb 3
  sleep 1
  for p in $GOOD $BAD; do
    printf 'somchai\n%s\n' "$p" > "$OUT/up"
    client timeout 8 openvpn --client --dev tun8 --remote $SRV 1194 udp --ca "$OUT/ca/ca.pem" --auth-user-pass "$OUT/up" --auth-retry none --nobind --explicit-exit-notify 1 > /dev/null 2>&1
  done
  client openssl s_client -dtls -connect $SRV:1194 < /dev/null > /dev/null 2>&1 & sleep 3
  arrived 'ovpn' 60; sudo kill "$(sudo cat "$OUT/ov.pid")"
}

strongswan() {
  inst strongswan strongswan-starter libcharon-extra-plugins libcharon-extauth-plugins libstrongswan-extra-plugins libstrongswan-standard-plugins
  sudo ipsec stop > /dev/null 2>&1; sudo cp "$OUT/ca/srv.pem" /etc/ipsec.d/certs/; sudo cp "$OUT/ca/srv.key" /etc/ipsec.d/private/; sudo cp "$OUT/ca/ca.pem" /etc/ipsec.d/cacerts/
  sudo tee /etc/ipsec.conf > /dev/null <<C
conn site
  keyexchange=ikev2
  left=$SRV
  leftid=gw.example
  right=$CLI
  rightid=branch.example
  authby=secret
  auto=add
conn users
  keyexchange=ikev2
  left=$SRV
  leftid=vpn.example
  leftcert=srv.pem
  leftauth=pubkey
  leftsubnet=10.98.0.0/24
  right=%any
  rightid=%any
  rightauth=eap-mschapv2
  rightsourceip=10.97.0.0/24
  eap_identity=%identity
  auto=add
C
  printf 'gw.example branch.example : PSK "%s"\n: RSA srv.key\nsomchai : EAP "%s"\n' $GOOD $GOOD | sudo tee /etc/ipsec.secrets > /dev/null
  begin "strongswan charon over syslog"; sudo ipsec start > /dev/null 2>&1; sleep 4
  for p in $GOOD $BAD; do
    cat > "$OUT/cli.conf" <<C
conn site
  keyexchange=ikev2
  left=$CLI
  leftid=branch.example
  right=$SRV
  rightid=gw.example
  authby=secret
  auto=add
conn users
  keyexchange=ikev2
  left=$CLI
  leftid=somchai
  leftauth=eap-mschapv2
  eap_identity=somchai
  leftsourceip=%config
  right=$SRV
  rightid=vpn.example
  rightauth=pubkey
  rightsubnet=10.98.0.0/24
  auto=add
C
    printf 'gw.example branch.example : PSK "%s"\nsomchai : EAP "%s"\n' "$p" "$p" > "$OUT/cli.secrets"
    # A second charon with its own /run and settings; it writes to a file, so that only the gateway's lines reach syslog.
    client unshare -m sh -c "mount -t tmpfs none /run; mount --bind '$OUT/cli.conf' /etc/ipsec.conf; mount --bind '$OUT/cli.secrets' /etc/ipsec.secrets; mount --bind /dev/null /dev/log 2>/dev/null
      ipsec start > /dev/null 2>&1; sleep 3; for c in site users; do timeout 8 ipsec up \$c; timeout 5 ipsec down \$c; done; ipsec stop" > "$OUT/sw.log" 2>&1
  done
  arrived 'charon.*(IKE_SA|authentication of|identity|virtual IP|MAC mismatched|failed|AUTH_FAILED|no .*found|received packet)' 170; sudo ipsec stop > /dev/null 2>&1
}

mail() {
  echo "postfix postfix/main_mailer_type select Internet Site" | sudo debconf-set-selections; echo "postfix postfix/mailname string mail.lab.example" | sudo debconf-set-selections
  inst postfix dovecot-imapd dovecot-core
  sudo useradd -m somchai; echo "somchai:$GOOD" | sudo chpasswd
  sudo postconf -e "inet_interfaces=$SRV" "mydestination=lab.example" "smtpd_sasl_type=dovecot" "smtpd_sasl_path=private/auth" "smtpd_sasl_auth_enable=yes" \
    "smtpd_tls_auth_only=no" "mynetworks=127.0.0.0/8" "smtpd_relay_restrictions=permit_sasl_authenticated,reject_unauth_destination" "home_mailbox=Maildir/"
  sudo tee /etc/dovecot/dovecot.conf > /dev/null <<C
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
protocols = imap
listen = $SRV
ssl = no
auth_allow_cleartext = yes
auth_mechanisms = plain login
mail_driver = maildir
mail_path = ~/Maildir
passdb pam {
}
userdb passwd {
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0666
  }
}
C
  sudo systemctl restart dovecot postfix || sudo journalctl -u dovecot -n 8 --no-pager; sleep 3; begin "postfix and dovecot over syslog"
  client python3 - $SRV $GOOD $BAD <<'P'
import imaplib, smtplib, sys
srv, good, bad = sys.argv[1:]
def smtp(user, pw, to):
    try:
        with smtplib.SMTP(srv, 25, "laptop.example", timeout=10) as s:
            if user: s.login(user, pw)
            s.sendmail("alice@example.net", [to], "Subject: hello\n\nhi")
    except Exception as e: print("client:", e)
smtp(None, None, "somchai@lab.example"); smtp(None, None, "x@other.example"); smtp(None, None, "nobody1@lab.example")
smtp("somchai", good, "somchai@lab.example"); smtp("somchai", bad, "somchai@lab.example"); smtp("nobody1", bad, "x@lab.example")
for u, p in (("somchai", good), ("somchai", bad), ("nobody1", bad)):
    try:
        c = imaplib.IMAP4(srv); c.login(u, p); c.select(); c.logout()
    except Exception as e: print("client:", e)
P
  sleep 4; arrived 'postfix|dovecot' 70; off postfix dovecot
}

databases() {
  inst mariadb-client postgresql-client
  local e=(-e MARIADB_ROOT_PASSWORD=$GOOD -e MYSQL_ROOT_PASSWORD=$GOOD -e POSTGRES_PASSWORD=$GOOD)
  sudo docker run -d --security-opt apparmor=unconfined --name maria --network host "${e[@]}" mariadb:11.4 --port=3307 --log-error=/var/lib/mysql/server.log > /dev/null 2>&1
  sudo docker run -d --security-opt apparmor=unconfined --name my --network host "${e[@]}" mysql:8.4 --port=3308 --mysqlx=0 --log-error-verbosity=3 --log-error=/var/lib/mysql/server.log > /dev/null 2>&1
  sudo docker run -d --security-opt apparmor=unconfined --name pg --network host "${e[@]}" postgres:17 -c port=5433 -c log_connections=on -c log_disconnections=on -c logging_collector=on -c log_directory=/var/lib/postgresql/data/log -c log_filename=server.log > /dev/null 2>&1
  sudo docker run -d --name ms --network host -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=$GOOD mcr.microsoft.com/mssql/server:2022-latest > /dev/null 2>&1
  sleep 75; sudo docker ps -a --format '{{.Names}} {{.Status}}'; for c in maria my pg; do sudo docker logs $c 2>&1 | tail -4; done
  for port in 3307 3308; do for a in "root $GOOD" "root $BAD" "nobody1 $BAD"; do set -- $a
    client mariadb --skip-ssl -h $SRV -P $port -u "$1" -p"$2" -e 'select 1' > /dev/null 2>&1; done; done
  for a in "postgres $GOOD" "postgres $BAD" "nobody1 $BAD"; do set -- $a
    client env PGPASSWORD="$2" psql -h $SRV -p 5433 -U "$1" -c 'select 1' > /dev/null 2>&1; done
  client env PGPASSWORD=$GOOD psql -h $SRV -p 5433 -U postgres -d payroll -c 'select 1' > /dev/null 2>&1
  for a in "sa $GOOD" "sa $BAD" "nobody1 $BAD"; do set -- $a
    sudo docker exec ms /opt/mssql-tools18/bin/sqlcmd -C -S $SRV -U "$1" -P "$2" -Q 'select 1' > /dev/null 2>&1; done
  sleep 2
  begin "mariadb 11.4 error log"; sudo docker exec maria cat /var/lib/mysql/server.log | grep -aE 'denied|Warning|Aborted' | tail -8
  begin "mysql 8.4 error log"; sudo docker exec my cat /var/lib/mysql/server.log | grep -aE 'denied|Aborted' | tail -8
  begin "postgresql 17 log"; sudo docker exec pg cat /var/lib/postgresql/data/log/server.log | grep -aE 'FATAL|DETAIL|connection|LOG' | tail -22
  begin "sql server 2022 error log"; sudo docker exec ms sh -c "tr -d '\0' < /var/opt/mssql/log/errorlog" | tr -d '\r' | grep -aE 'Login|Logon|Error: 18' | tail -10
  sudo docker rm -f maria my pg ms > /dev/null
}

accesspoint() {
  inst dropbear-bin sshpass openssh-client
  sudo useradd -m admin1 2> /dev/null; echo "admin1:$GOOD" | sudo chpasswd
  begin "dropbear (ssh of many routers and access points) over syslog"
  sudo mkdir -p /etc/dropbear; sudo dropbear -R -p $SRV:2222 -P "$OUT/db.pid"
  for a in "admin1 $GOOD" "admin1 $BAD" "nobody1 $BAD"; do set -- $a
    client sshpass -p "$2" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 -p 2222 "$1@$SRV" true > /dev/null 2>&1; done
  arrived 'dropbear' 20; sudo kill "$(sudo cat "$OUT/db.pid")"

  begin "hostapd (WPA2 access point) over syslog"
  inst hostapd wpasupplicant iw
  sudo modprobe mac80211_hwsim radios=2 || { echo "no simulated radio on this kernel"; return; }
  sleep 2; local w; w=($(ls /sys/class/net | grep -E '^wlan'))
  printf 'interface=%s\ndriver=nl80211\nssid=lab-wifi\nhw_mode=g\nchannel=1\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=%s\nlogger_syslog=-1\nlogger_syslog_level=2\n' "${w[0]}" $GOOD > "$OUT/ap.conf"
  sudo hostapd -B "$OUT/ap.conf" > /dev/null; sleep 2
  for p in $GOOD $BAD; do
    printf 'network={\n ssid="lab-wifi"\n psk="%s"\n}\n' "$p" > "$OUT/sta.conf"
    sudo timeout 12 wpa_supplicant -i "${w[1]}" -c "$OUT/sta.conf" > /dev/null 2>&1
  done
  arrived 'hostapd' 30; sudo pkill hostapd
}

setup
for p in "${@:-apache modsec3 coraza bunkerweb bind dnsmasq pihole iscdhcp kea haproxy squid openvpn strongswan mail databases accesspoint}"; do
  for f in $p; do echo "::group::$f"; "$f"; echo "::endgroup::"; done
done
