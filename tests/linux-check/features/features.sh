#!/usr/bin/env bash
# Throwaway: the real server with ClickHouse and real counterparts (mail, sign-in service, AI), then every feature over its API.
set -euo pipefail
H="$GITHUB_WORKSPACE/tests/linux-check/features"; W="$RUNNER_TEMP/f"; mkdir -p "$W/upd"; cd "$W"; KEY=ci-only-webhook-signing-key-0123456789abcdef
STORE=${STORE:-clickhouse}
[[ $STORE == duckdb ]] || docker run -d --name ch --network host -e CLICKHOUSE_DB=tum_siem -e CLICKHOUSE_USER=tum_admin -e CLICKHOUSE_PASSWORD=ci-only -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 -v "$PRODUCT/deploy/helm/tum-opensiem/files/clickhouse-initdb:/docker-entrypoint-initdb.d:ro" clickhouse/clickhouse-server:24.3-alpine >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout mail.key -out mail.crt 2>/dev/null; chmod 644 mail.key; sudo cp mail.crt /usr/local/share/ca-certificates/ci-mail.crt; sudo update-ca-certificates >/dev/null 2>&1
docker run -d --name mail --network host -v "$W/mail.crt:/c.crt:ro" -v "$W/mail.key:/c.key:ro" -e MP_SMTP_TLS_CERT=/c.crt -e MP_SMTP_TLS_KEY=/c.key axllent/mailpit >/dev/null
docker run -d --name kc --network host -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=ci-only -v "$H/realm.json:/opt/keycloak/data/import/realm.json:ro" quay.io/keycloak/keycloak:26.0 start-dev --import-realm --http-port=8180 >/dev/null
docker run -d --name ai --network host ollama/ollama >/dev/null; (for _ in $(seq 30); do docker exec ai ollama list >/dev/null 2>&1 && break; sleep 1; done; docker exec ai ollama pull qwen2.5:1.5b >/dev/null 2>&1) & PULL=$!
pip install -q --break-system-packages requests >/dev/null 2>&1 || true; sudo apt-get install -y -qq snmp >/dev/null 2>&1 || true
[[ $STORE == duckdb ]] || for _ in $(seq 60); do curl -fsS http://127.0.0.1:8123/ping >/dev/null 2>&1 && break; sleep 1; done
python3 "$H/receiver.py" & for _ in $(seq 90); do curl -fsS http://localhost:8180/realms/alak >/dev/null 2>&1 && break; sleep 1; done; wait $PULL 2>/dev/null || true
export UPD="$W/upd" Siem__EnableDemoTools=true ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://127.0.0.1:5200 Siem__PublicBaseUrl=https://localhost:5200 Siem__CorsOrigins__0=http://localhost:5200 Siem__Residency__RollupSalt=ci-only-rollup-salt-0123456789 Siem__StorageDirectory="$W/data" Siem__UpdateDirectory="$W/upd" \
 Siem__Syslog__UdpPort=5514 Siem__Syslog__TcpPort=5514 Siem__NetFlow__UdpPort=2055 Siem__SnmpTrap__UdpPort=1162 Siem__SnmpTrap__AllowedCommunities__0=public \
 Siem__Storage__ClickHouse__Endpoint=http://127.0.0.1:8123 Siem__Storage__ClickHouse__Database=tum_siem Siem__Storage__ClickHouse__Username=tum_admin Siem__Storage__ClickHouse__Password=ci-only Siem__Storage__ClickHouse__AllowInsecureTransport=true \
 Siem__SoarWebhookSigningKey=$KEY Notification__AllowedHosts__0=127.0.0.1 Notification__AllowedHosts__1=localhost Siem__CloudConnectorAllowedHosts__0=127.0.0.1 Siem__CloudConnectorAllowedHosts__1=localhost TUM_AI_ALLOWED_PRIVATE_HOSTS=127.0.0.1,localhost \
 Siem__WormArchive__Enabled=true Siem__WormArchive__ArchiveDirectory="$W/archive" Siem__WormArchive__DrDrillRootDirectory="$W/drill" TUM_RECEIPT_HMAC_KEY=ci-only-receipt-key-0123456789abcdef Status__RateLimitPerMinute=5000 Auth__RateLimitPerMinute=5000 Ai__RateLimitPerMinute=100 \
 Siem__Ioc__Enabled=true Siem__Ioc__Feeds__0__Name=test Siem__Ioc__Feeds__0__Url=http://127.0.0.1:9099/misp.json Siem__Ioc__Feeds__0__Enabled=true Siem__Ioc__Feeds__0__Format=MispJson
if [[ $STORE == duckdb ]]; then unset ${!Siem__Storage__ClickHouse__*}; export Siem__Storage__DuckDb__DatabasePath="$W/logs.duckdb"; fi
if [[ $STORE == postgres ]]; then
  docker run -d --name pg --network host -e POSTGRES_USER=tum -e POSTGRES_PASSWORD=ci-only -e POSTGRES_DB=tum postgres:16-alpine >/dev/null; for _ in $(seq 60); do docker exec pg psql -U tum -h 127.0.0.1 -c 'select 1' tum >/dev/null 2>&1 && break; sleep 1; done
  export ConnectionStrings__AppDatabase="Host=127.0.0.1;Port=5432;Username=tum;Password=ci-only;Database=tum" Siem__Tenancy__Enabled=true TENANCY=1
fi
SEEDED=0
( unset ${!Siem__Storage__ClickHouse__*} ConnectionStrings__AppDatabase Siem__Tenancy__Enabled Siem__EnableDemoTools
  export Siem__StorageDirectory="$W/seed" Siem__Storage__DuckDb__DatabasePath="$W/seed.duckdb" Siem__WormArchive__Enabled=false
  cd "$SERVER"; exec dotnet Tum.Siem.Server.dll ) >"$W/seed.log" 2>&1 & SEED=$!
for _ in $(seq 60); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && break; sleep 1; done
python3 - <<'PY' || SEEDED=1
import os, requests
B = "http://127.0.0.1:5200"; t = requests.post(B + "/api/auth/login", json={"username": "admin", "password": os.environ["TUM_ADMIN_PASSWORD"]}).json()["token"]; h = {"Authorization": "Bearer " + t}
r = requests.post(B + "/api/logs/ingest/batch", headers=h, json=[{"eventName": "SEED", "severity": "Information", "payloadSanitized": f"seed-{i}"} for i in range(30)]); r.raise_for_status()
off = [requests.get(B + "/api/dataset/catalog", headers=h).status_code, requests.post(B + "/api/dataset/load", headers=h, json={"datasetId": "ssh_bruteforce"}).status_code]
print(("ok   " if off == [404, 404] else "FAIL ") + "demo data is off by default", off); raise SystemExit(off != [404, 404])
PY
kill $SEED; wait $SEED 2>/dev/null || true
mkdir -p "$W/data"; cat $(ls "$W"/seed/tumlog_*.jsonl | sort) >"$W/data/tumlog_$(date -u -d yesterday +%Y%m%d).jsonl"
cd "$SERVER"; dotnet Tum.Siem.Server.dll >"$W/server.log" 2>&1 &
export SERVER_PID=$!
for _ in $(seq 60); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && break; sleep 1; done
R=0; SIGNING_KEY=$KEY DATA="$W/data" python3 "$H/features.py" || R=$?
echo "--- server log: errors"; grep -E 'fail:|crit:|Unhandled|Exception' -A2 "$W/server.log" | head -60 || true; exit $((R | SEEDED))
