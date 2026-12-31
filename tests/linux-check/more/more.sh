#!/usr/bin/env bash
# Throwaway: parts of the release that no other check uses. Runs in the product checkout.
set -euo pipefail
MODE="$1"; HERE="$GITHUB_WORKSPACE/tests/linux-check"; FAILED=0; export CLICKHOUSE_PASSWORD=ci-only-clickhouse-password
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; FAILED=1; }; expect() { local w="$1"; shift; if "$@"; then ok "$w"; else bad "$w"; fi; }
token() { curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" http://127.0.0.1:5200/api/auth/login | jq -r .token; }
matches() { for _ in $(seq 15); do n="$(curl -fsS -G -H "Authorization: Bearer $T" --data-urlencode "query=$1" http://127.0.0.1:5200/api/logs/query | jq .totalMatched)"; [[ "$n" -gt 0 ]] && return 0; sleep 1; done; return 1; }
assets() { gh run download 52867085634 -R "$GITHUB_REPOSITORY" -n tum-opensiem-release-assets -D "$RUNNER_TEMP/assets"; A="$(dirname "$(find "$RUNNER_TEMP/assets" -name agent-manifest.json | head -1)")"; }
case "$MODE" in
distros)
  assets; mkdir -p "$RUNNER_TEMP/s"; tar -xzf "$A"/tum-opensiem-server-*-linux-x64.tar.gz -C "$RUNNER_TEMP/s"; cp "$A/tum-siem-agent-2.1.2-linux-x64" "$RUNNER_TEMP/s/agent"; chmod -R a+rX "$RUNNER_TEMP/s"; chmod a+x "$RUNNER_TEMP/s/agent" "$RUNNER_TEMP/s/Tum.Siem.Server"
  docker run --rm fedora:latest sh -c 'cat /etc/fedora-release; dnf install -y -q openssl-libs >/dev/null 2>&1; rpm -qa | grep -i openssl; ls -l /usr/lib64/libssl*; dnf list --available "openssl*" 2>/dev/null | grep -iE "x86_64|noarch"; dnf install -y -q aspnetcore-runtime-8.0 2>&1 | tail -3; rpm -qa | grep -iE "aspnet|openssl"; ls -l /usr/lib64/libssl*' || true
  for b in fedora:latest fedora:42; do
    # These bare images have no OpenSSL library, which the server needs (.NET packages of a distribution bring it along).
    i="with-openssl-${b//:/-}"; printf 'FROM %s\nRUN if command -v dnf; then dnf install -y -q openssl-libs; else apt-get update -q && apt-get install -y -q openssl ca-certificates; fi\n' "$b" | docker build -q -t "$i" - >/dev/null
    docker rm -f srv >/dev/null 2>&1 || true
    docker run -d --name srv -p 5200:5200 -v "$RUNNER_TEMP/s:/s:ro" -w /s -e ASPNETCORE_ENVIRONMENT=Production -e ASPNETCORE_URLS=http://+:5200 -e Siem__StorageDirectory=/data -e TUM_ADMIN_PASSWORD -v /usr/share/dotnet:/usr/share/dotnet:ro -e DOTNET_ROOT=/usr/share/dotnet -e DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 "$i" ./Tum.Siem.Server >/dev/null
    H=no; for _ in $(seq 40); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && { H=yes; break; }; [[ "$(docker inspect -f '{{.State.Running}}' srv)" == true ]] || break; sleep 1; done
    expect "$i: the server archive runs" test $H = yes; [[ $H == yes ]] || { docker inspect -f "{{json .State}}" srv | cut -c1-300; docker logs srv 2>&1 | tail -14 | cut -c1-300; } || true
    if docker run --rm -v "$RUNNER_TEMP/s:/s:ro" "$i" /s/agent --posture-once >a.txt 2>&1; then ok "$i: the agent runs"; else bad "$i: the agent runs"; head -4 a.txt | cut -c1-300; fi
  done ;;
tls)
  export COMPOSE_FILE="docker-compose.yml:docker-compose.syslog-tls.yml:$RUNNER_TEMP/pw.yml"; printf 'services:\n  tum-siem-appliance:\n    image: tum-opensiem:new\n    environment:\n      - TUM_ADMIN_PASSWORD=%s\n' "$TUM_ADMIN_PASSWORD" >"$RUNNER_TEMP/pw.yml"
  docker build -q -t tum-opensiem:new . >/dev/null; mkdir -p certs/syslog; cd certs/syslog
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=test-ca -keyout ca.key -out ca.crt 2>/dev/null
  for n in tls client; do openssl req -newkey rsa:2048 -nodes -subj /CN=$n.test -keyout $n.key -out $n.csr 2>/dev/null; openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -out $n.crt -extfile <(echo "extendedKeyUsage=$([[ $n == tls ]] && echo serverAuth || echo clientAuth)") 2>/dev/null; done
  mv ca.key ..; chmod 644 ./*; cd ../..
  docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -2; T="$(token)"
  send() { local m="<134>1 $(date -u +%FT%TZ) fw01 app - - - $1"; { printf '%s %s' "${#m}" "$m"; sleep 2; } | timeout 10 openssl s_client -quiet -connect 127.0.0.1:6514 -CAfile certs/syslog/ca.crt "${@:2}" >s.txt 2>&1 || true; }
  send tlsgood -cert certs/syslog/client.crt -key certs/syslog/client.key; expect "syslog over TLS with a client certificate arrives" matches tlsgood
  send tlsnocert; if matches tlsnocert; then bad "a sender without a certificate is refused"; else ok "a sender without a certificate is refused"; fi
  if timeout 3 bash -c 'echo x >/dev/tcp/127.0.0.1/514' 2>/dev/null; then bad "plain syslog is closed"; else ok "plain syslog is closed"; fi ;;
speed)
  export COMPOSE_FILE="docker-compose.yml:docker-compose.ci.yml:$RUNNER_TEMP/new.yml"; printf 'services:\n  tum-siem-appliance:\n    image: tum-opensiem:new\n' >"$RUNNER_TEMP/new.yml"
  docker build -q -t tum-opensiem:new . >/dev/null; docker compose up -d --no-build --wait --wait-timeout 300 2>&1 | tail -1
  python3 "$HERE/load/load.py" 8000 250 8 | tail -1; sleep 60; T="$(token)"
  python3 - "$HERE/users/snap.py" "$T" <<'PY'
import sys, time, urllib.parse, urllib.request
src = open(sys.argv[1]).read().split('if sys.argv[1] == "seed"')[0]; sys.argv = ["x"]; ns = {}; exec(src, ns)
import subprocess; T = subprocess.os.environ.get("T", ""); T = T or ns["login"]()
q = ["/api/logs/query?query=" + urllib.parse.quote(x) for x in ("*", "event:AUTH.FAILED", "nosuchword-xyz", "8.8.8.8")]
res = []
for p in ns["routes"]("Tum.Siem.Server/Controllers") + q:
    t = []
    for _ in range(3):
        s = time.time(); c, _r = ns["call"]("GET", p, token=T); t.append(time.time() - s)
    res.append((max(t), min(t), c, p))
res.sort(reverse=True)
for m, n, c, p in res[:14]: print(f"     slowest {m:6.2f} s, fastest {n:6.2f} s, HTTP {c}  {p}")
slow = [p for m, n, c, p in res if n > 5 or c in (0, 500, 503, 504)]
print("FAIL over 5 s or failing with 2 million logs: " + " ".join(slow) if slow else "ok   every page's data answers within 5 s with 2 million logs"); sys.exit(bool(slow))
PY
  ;;
library)
  assets; mkdir -p "$RUNNER_TEMP/app" "$RUNNER_TEMP/feed"; cp "$(find "$RUNNER_TEMP/assets" -name 'Tum.Log.*.nupkg' | head -1)" "$RUNNER_TEMP/feed/"; cd "$RUNNER_TEMP/app"
  dotnet new web -f net8.0 -n demo -o . >/dev/null; dotnet nuget add source "$RUNNER_TEMP/feed" -n local >/dev/null; dotnet add package Tum.Log >/dev/null
  U="$(grep -rhoE '^using [A-Za-z.]+;' "$OLDPWD/Tum.Log/README.md" "$OLDPWD/Tum.Log/docs/05_USER_MANUAL_AND_INTEGRATION_GUIDE.md" | sort -u || true)"; NS="$(grep -hoE '^namespace [A-Za-z.]+' "$OLDPWD"/Tum.Log/Application/DependencyInjection.cs | sed 's/namespace /using /;s/$/;/')"
  M="$(grep -rlE 'enum ThreatDefenseMode' "$OLDPWD/Tum.Log" --include=*.cs | xargs grep -hoE '^namespace [A-Za-z.]+' | sed 's/namespace /using /;s/$/;/')"
  { printf '%s\n%s\n%s\n' "$U" "$NS" "$M" | sort -u; cat <<'CS'
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddTumLog(options => { options.ApplicationName = "EnterpriseApp"; options.WormRetentionDays = 90; options.DefenseMode = ThreatDefenseMode.AuditOnly; });
var app = builder.Build(); app.MapGet("/", () => "Hello"); app.Run();
CS
  } >Program.cs; cat Program.cs
  expect "a new project builds with the package" dotnet build -v q -nologo; dotnet run --no-build --urls http://127.0.0.1:5300 >app.log 2>&1 &
  sleep 8; for n in 1 2 3; do curl -fsS "http://127.0.0.1:5300/?n=$n" >/dev/null || true; done; expect "the app answers" curl -fsS http://127.0.0.1:5300/; echo; sleep 3

esac
[[ $FAILED == 0 ]]; echo "ALL OK: $MODE"
