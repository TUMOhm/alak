mkdir -p hap/maps hap/tls; : >hap/maps/tum-blocked.map; cp fw.crt fw.key hap/tls/
cat >hap/haproxy.cfg <<'C'
global
  master-worker
  stats socket /var/run/haproxy.sock mode 600 level admin
defaults
  mode http
  timeout connect 5s
  timeout client 30s
  timeout server 30s
frontend shop
  bind :80
  http-request deny if { src,map_str(/usr/local/etc/haproxy/maps/tum-blocked.map) -m found }
  default_backend web
backend web
  server www 192.168.1.10:80
C
cat >hap/dataplaneapi.yml <<'C'
config_version: 2
name: ci
dataplaneapi:
  scheme: [https]
  tls:
    tls_host: 192.168.1.1
    tls_port: 5555
    tls_certificate: /usr/local/etc/haproxy/tls/fw.crt
    tls_key: /usr/local/etc/haproxy/tls/fw.key
  user:
    - name: n8n
      password: CiOnly-dpapi-1
      insecure: true
  resources:
    maps_dir: /usr/local/etc/haproxy/maps
haproxy:
  config_file: /usr/local/etc/haproxy/haproxy.cfg
  haproxy_bin: /usr/local/sbin/haproxy
  reload:
    reload_delay: 5
    reload_cmd: kill -SIGUSR2 1
    restart_cmd: kill -SIGUSR2 1
log_targets:
  - log_to: stdout
    log_level: info
C
chmod -R a+rwX hap
source "$H/box.sh" -u 0 -v "$W/hap:/usr/local/etc/haproxy" haproxytech/haproxy-debian:3.2.31@sha256:94d5375da2bd66de9be8b9998f2af496526b4e0f9cf187d4212c47c2b2bc6a2a
sleep 2; docker exec fw dataplaneapi -f /usr/local/etc/haproxy/dataplaneapi.yml >fw.log 2>&1 &
sleep 5; cat fw.log; docker logs fw 2>&1 | tail -5
jq -n '[{type:"httpBasicAuth",data:{user:"n8n",password:"CiOnly-dpapi-1"}}]' >cred.json
VERSION="$(docker exec fw haproxy -v | sed -n 1p), $(docker exec fw dataplaneapi --version 2>&1 | sed -n 1p)"
