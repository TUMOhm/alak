source "$H/fwns.sh"; FWIP=127.0.0.1
docker run -d --name cs --network host -v cs-data:/var/lib/crowdsec/data -v "$W:/c:ro" -e DISABLE_ONLINE_API=true -e DISABLE_AGENT=true -e USE_TLS=true -e LAPI_CERT_FILE=/c/fw.crt -e LAPI_KEY_FILE=/c/fw.key -e LOCAL_API_URL=https://crowdsec.example.internal:8080 --add-host crowdsec.example.internal:127.0.0.1 crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42 >/dev/null
for _ in $(seq 60); do curl -s --cacert ca.crt --resolve crowdsec.example.internal:8080:127.0.0.1 -f -o /dev/null https://crowdsec.example.internal:8080/health && break; sleep 1; done
sleep 5; docker logs cs 2>&1 | tail -25; docker exec cs cscli machines add n8n --password CiOnly-machine-1 -f /dev/null; K=$(docker exec cs cscli bouncers add fw -o raw | head -1)
fetch https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/v0.0.38/crowdsec-firewall-bouncer-linux-amd64.tgz b.tgz 3cb7ca302438ede690849218d585dee6cbba7915982f79f3dd45024a9eced31e
mkdir b; tar xzf b.tgz -C b; BIN=$(find b -type f -name crowdsec-firewall-bouncer)
sed -e 's/^mode:.*/mode: nftables/' -e 's#^api_url:.*#api_url: https://crowdsec.example.internal:8080/#' -e "s#^api_key:.*#api_key: $K#" -e 's#^log_mode:.*#log_mode: stdout#' -e "s%^# ca_cert_path:.*%ca_cert_path: $W/ca.crt%" "$(find b -name crowdsec-firewall-bouncer.yaml)" >bouncer.yaml
echo "192.168.1.254 crowdsec.example.internal" | sudo tee -a /etc/hosts >/dev/null
at fw "$W/$BIN" -c "$W/bouncer.yaml" >fw.log 2>&1 &
jq -n '[{type:"httpCustomAuth",data:{json:"{\"body\":{\"machine_id\":\"n8n\",\"password\":\"CiOnly-machine-1\"}}"}}]' >cred.json
VERSION="CrowdSec 1.8.3, firewall bouncer 0.0.38 (nftables)"; sleep 12; cat fw.log
