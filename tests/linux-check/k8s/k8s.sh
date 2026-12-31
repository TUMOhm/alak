#!/usr/bin/env bash
# Throwaway: the release chart in a real cluster (kind, three nodes). $1: fresh | upgrade (from the published 2.1.1).
set -euo pipefail
MODE="$1" R=tum-opensiem CHART="${CHART:-$(ls "${ASSETS:-}"/tum-opensiem-2.1.2.tgz)}" FAILED=0
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1"; FAILED=1; }; expect() { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
trap 'kubectl get pods,pvc,svc,ingress,netpol -o wide; kubectl get events --sort-by=.lastTimestamp | tail -25; kubectl logs "deploy/$R" --tail=40 || true' EXIT
printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes: [{role: control-plane}, {role: worker}, {role: worker}]\n' | kind create cluster --config - --wait 120s
kubectl version; docker build -q -t ghcr.io/tumohm/tum-opensiem:2.1.2 .; kind load docker-image ghcr.io/tumohm/tum-opensiem:2.1.2
if [[ $MODE == upgrade ]]; then
  curl -fsSLO https://github.com/TUMOhm/alak/releases/download/v2.1.1/tum-opensiem-2.1.1.tgz
  helm install "$R" tum-opensiem-2.1.1.tgz --wait --timeout 8m >/dev/null
else helm version --short; helm install "$R" "$CHART" $([[ $MODE == syslog ]] && echo --set syslog.plaintextEnabled=true) --wait --timeout 8m >/dev/null; fi
ok "helm install with the default values ($MODE)"
TUM_ADMIN_PASSWORD="$(kubectl get secret "$R-secrets" -o jsonpath='{.data.admin-password}' | base64 -d)"; echo "::add-mask::$TUM_ADMIN_PASSWORD"; export TUM_ADMIN_PASSWORD
PF=0; forward() { [[ $PF == 0 ]] || kill "$PF" 2>/dev/null || true; kubectl rollout status "deploy/$R" --timeout=300s >/dev/null; kubectl port-forward "svc/$R" 5200:5200 >/dev/null 2>&1 & PF=$!; for _ in $(seq 30); do curl -fsS http://127.0.0.1:5200/health >/dev/null 2>&1 && return; sleep 1; done; bad "the console answers"; }
image() { kubectl get "deploy/$R" -o jsonpath='{.spec.template.spec.containers[0].image}'; }
rows() { kubectl exec "deploy/$R-clickhouse" -- sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" -q "SELECT uniqExact(log_id) FROM tum_siem.tum_security_logs"'; }
data() { python3 tests/upgrade/upgrade_data.py check "$LOGS" >/dev/null; }
rows_kept() { local n; for _ in $(seq 20); do n="$(rows 2>/dev/null || echo 0)"; [[ "$n" -ge 40 ]] && { echo "     ClickHouse rows: $n"; return 0; }; sleep 3; done; echo "     ClickHouse rows: $n"; return 1; }
pod() { kubectl run "$1" --image=busybox:1.36 --restart=Never --rm -i --quiet --labels="$2" --command -- "${@:3}"; }
seen() { for _ in $(seq 15); do curl -fsS -G -H "Authorization: Bearer $T" --data-urlencode "query=$1" http://127.0.0.1:5200/api/logs/query >q.json; grep -q AUTH.FAILED q.json && return 0; sleep 2; done; head -c 700 q.json; echo; return 1; }
syslog() {
  echo "     service ports: $(kubectl get svc "$R" -o jsonpath='{range .spec.ports[*]}{.name}:{.port}/{.protocol}->{.targetPort} {end}')"
  echo "     container ports: $(kubectl get "deploy/$R" -o jsonpath='{range .spec.template.spec.containers[0].ports[*]}{.name}:{.containerPort}/{.protocol} {end}')"
  kubectl logs "deploy/$R" | grep -i "syslog.*bound" || echo "     no syslog listener in the log"
  T="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$TUM_ADMIN_PASSWORD\"}" http://127.0.0.1:5200/api/auth/login | jq -r .token)"
  local ip; ip="$(kubectl get svc "$R" -o jsonpath='{.spec.clusterIP}')"
  for proto in udp tcp; do
    local line="<86>$(date -u '+%b %e %H:%M:%S') web01 sshd[99]: Failed password for invalid user k8s$proto from 8.8.41.7 port 4242 ssh2" flag=""; [[ $proto == udp ]] && flag=-u
    pod "sender-$proto" app=other sh -c "echo '$line' | nc $flag -w 3 $ip 514; echo sender: \$?" || true
    expect "syslog over $proto, $1" seen "k8s$proto"
  done
}
forward; LOGS="$(python3 tests/upgrade/upgrade_data.py create)"; ok "sign in, logs, user, case, channel ($LOGS ledger entries)"
expect "the logs are in ClickHouse" rows_kept
if [[ $MODE == syslog ]]; then syslog 'on from the first install'
elif [[ $MODE == big ]]; then
  python3 "$GITHUB_WORKSPACE/tests/linux-check/load/load.py" 5000 400 8 | tail -1
  L="$(kubectl exec "deploy/$R" -- sh -c 'cat /app/tum_logs/tumlog_*.jsonl | wc -l')"; expect "a large ledger ($L entries)" test "$L" -ge 1000000
  S=$(date +%s); kubectl delete pod -l app.kubernetes.io/component=siem --wait >/dev/null; expect "the pod gets ready again" kubectl rollout status "deploy/$R" --timeout=1000s
  echo "     ready $(($(date +%s) - S)) s after the delete; $(kubectl get pods -l app.kubernetes.io/component=siem -o jsonpath='{range .items[*]}{.metadata.name} restarts={.status.containerStatuses[0].restartCount} last={.status.containerStatuses[0].lastState}{end}')"
  kubectl get events --field-selector reason=Unhealthy | tail -4; forward; expect "the data is there" data
elif [[ $MODE == upgrade ]]; then
  helm upgrade "$R" "$CHART" --wait --timeout 8m >/dev/null; forward
  expect "2.1.2 runs" test "$(image)" = ghcr.io/tumohm/tum-opensiem:2.1.2
  expect "data and passwords are kept" data; expect "ClickHouse keeps its rows" rows_kept
  helm rollback "$R" 1 --wait --timeout 8m >/dev/null; forward
  expect "rollback: 2.1.1 runs" test "$(image)" = ghcr.io/tumohm/tum-opensiem:2.1.1; expect "rollback: data is kept" data
  helm upgrade "$R" "$CHART" --wait --timeout 8m >/dev/null; forward; expect "2.1.2 again: data is kept" data
else
  expect "ClickHouse answers a pod with the SIEM's labels" pod probe-siem "app.kubernetes.io/name=$R,app.kubernetes.io/instance=$R,app.kubernetes.io/component=siem" wget -T 5 -qO- "http://$R-clickhouse:8123/ping"
  if pod probe-other app=other wget -T 5 -qO- "http://$R-clickhouse:8123/ping" 2>/dev/null; then bad "ClickHouse is closed to other pods"; else ok "ClickHouse is closed to other pods"; fi
  expect "not root" test "$(kubectl exec "deploy/$R" -- id -u)" = 1000
  if kubectl exec "deploy/$R" -- touch /app/x 2>/dev/null; then bad "read-only file system"; else ok "read-only file system"; fi
  kubectl delete pod -l app.kubernetes.io/component=siem --wait >/dev/null; forward; expect "the SIEM pod was deleted: data is kept" data
  kubectl delete pod -l app.kubernetes.io/component=clickhouse --wait >/dev/null; kubectl rollout status "deploy/$R-clickhouse" --timeout=300s >/dev/null
  expect "the ClickHouse pod was deleted: rows are kept" rows_kept
  kubectl apply -f https://kind.sigs.k8s.io/examples/ingress/deploy-ingress-nginx.yaml >/dev/null
  kubectl label node --all ingress-ready=true --overwrite >/dev/null
  kubectl wait -n ingress-nginx --for=condition=ready pod -l app.kubernetes.io/component=controller --timeout=180s >/dev/null
  kubectl port-forward -n ingress-nginx svc/ingress-nginx-controller 8080:80 >/dev/null 2>&1 & sleep 12
  via() { curl -fsS -H 'Host: siem.tum-enterprise.internal' http://127.0.0.1:8080/ | grep -q '<div id="root">'; }; expect "the console through the ingress" via
  helm upgrade "$R" "$CHART" --set syslog.plaintextEnabled=true --wait --timeout 8m >/dev/null; forward; expect "a setting changed with helm upgrade: data is kept" data
  syslog 'after helm upgrade'
fi
RS="$(kubectl get pods -l "app.kubernetes.io/instance=$R" -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}')"; echo "container restarts: $RS"
expect "no container crashed" test -z "$(tr -d '0 ' <<<"$RS")"
helm uninstall "$R" --wait >/dev/null; ok "helm uninstall"
[[ $FAILED == 0 ]]; echo "ALL OK: kubernetes $MODE"
