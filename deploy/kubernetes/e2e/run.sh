#!/usr/bin/env bash
# End-to-end test of the container image and the Helm chart on a kind cluster:
#   1. install a backend (headless Service) and the chart with a configuration proxying to it (`resolve`)
#   2. requests through the Service, /readyz and /metrics on the admin port
#   3. hot reload: a new ConfigMap is served without restarting the pod (same pod, restartCount 0)
#   4. an invalid ConfigMap is rejected (the previous configuration keeps serving), then a valid one is applied
#
# Needs docker, kind, kubectl, helm, curl. Run from anywhere in the repository:
#   deploy/kubernetes/e2e/run.sh                       # builds the image from Dockerfile when it is missing
#   IMAGE=hitechcloud-edge:dev deploy/kubernetes/e2e/run.sh
# Environment: IMAGE (default hitechcloud-edge:e2e), CLUSTER (hitechcloud-edge-e2e), NAMESPACE (edge-e2e),
#   KIND_NODE_IMAGE (kind default), KEEP_CLUSTER=1 (keep a cluster this script created), RELOAD_TIMEOUT (240 s).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
IMAGE=${IMAGE:-hitechcloud-edge:e2e}
CLUSTER=${CLUSTER:-hitechcloud-edge-e2e}
NAMESPACE=${NAMESPACE:-edge-e2e}
RELEASE=edge
FULLNAME=$RELEASE-hitechcloud-edge
RELOAD_TIMEOUT=${RELOAD_TIMEOUT:-240}
HTTP_PORT=${HTTP_PORT:-18080}
ADMIN_PORT=${ADMIN_PORT:-19180}
WORK=$(mktemp -d)
CREATED_CLUSTER=0
PF_PIDS=()

log() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

cleanup() {
  local status=$?
  for p in "${PF_PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  if [ "$status" -ne 0 ]; then
    echo "---- diagnostics (exit $status)" >&2
    kubectl -n "$NAMESPACE" get all,configmap,endpointslices -o wide >&2 || true
    kubectl -n "$NAMESPACE" describe pods >&2 || true
    kubectl -n "$NAMESPACE" logs -l app.kubernetes.io/instance=$RELEASE --all-containers --tail=200 --prefix >&2 || true
    for f in "$WORK"/pf-*.log; do [ -f "$f" ] && { echo "-- $f" >&2; cat "$f" >&2; }; done
  fi
  if [ "$CREATED_CLUSTER" = 1 ] && [ "${KEEP_CLUSTER:-0}" != 1 ]; then
    kind delete cluster --name "$CLUSTER" || true
  fi
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

for t in docker kind kubectl helm curl; do
  command -v "$t" >/dev/null || fail "$t is required"
done

log "image $IMAGE"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -t "$IMAGE" "$ROOT"
fi

log "kind cluster $CLUSTER"
if ! kind get clusters 2>/dev/null | grep -x "$CLUSTER" >/dev/null; then
  kind create cluster --name "$CLUSTER" --wait 180s ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"}
  CREATED_CLUSTER=1
fi
kubectl config use-context "kind-$CLUSTER" >/dev/null
kind load docker-image "$IMAGE" --name "$CLUSTER"
kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -

log "backend (headless Service)"
kubectl -n "$NAMESPACE" apply -f "$ROOT/deploy/kubernetes/examples/headless-backend/backend.yaml"
kubectl -n "$NAMESPACE" rollout status deploy/demo-backend --timeout=180s

# edge configuration: version marker on /e2e, everything else proxied to the backend
write_config() { # $1 = marker
  cat >"$WORK/edge.conf" <<EOF
log_timezone utc;
events {}
http {
    log_format json escape=json '{"time":"\$time_iso8601","remote_addr":"\$remote_addr","request":"\$edge_request_masked","status":\$status,"upstream_addr":"\$upstream_addr"}';
    access_log /dev/stdout json;
    resolver_interval 2s;
    upstream backend {
        server demo-backend.$NAMESPACE.svc.cluster.local:8080 resolve;
    }
    server {
        listen 8080 default_server;
        server_name _;
        location = /e2e {
            return 200 "$1\n";
        }
        location / {
            proxy_pass http://backend;
            proxy_set_header Host \$host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        }
    }
}
EOF
}

helm_install() { # extra helm args...
  helm upgrade --install "$RELEASE" "$ROOT/charts/hitechcloud-edge" -n "$NAMESPACE" \
    --set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy=Never \
    --set service.type=ClusterIP --set replicaCount=1 --set podDisruptionBudget.enabled=false \
    --set watchInterval=1 --set-file config="$WORK/edge.conf" "$@"
}

log "install chart"
write_config v1
helm_install --wait --timeout 5m
kubectl -n "$NAMESPACE" rollout status "deploy/$FULLNAME" --timeout=180s
POD=$(kubectl -n "$NAMESPACE" get pod -l app.kubernetes.io/instance=$RELEASE -o jsonpath='{.items[0].metadata.name}')
echo "pod $POD"

# kubectl port-forward may exit after a connection error: restart it when needed
declare -A PF_PID=()
port_forward() { # name target local:remote
  if [ -n "${PF_PID[$1]:-}" ] && kill -0 "${PF_PID[$1]}" 2>/dev/null; then return 0; fi
  kubectl -n "$NAMESPACE" port-forward "$2" "$3" >>"$WORK/pf-$1.log" 2>&1 &
  PF_PID[$1]=$!
  PF_PIDS+=($!)
  sleep 2
}
port_forwards() {
  port_forward http "svc/$FULLNAME" "$HTTP_PORT:80"
  port_forward admin "svc/$FULLNAME-metrics" "$ADMIN_PORT:9180"
}
port_forwards

get() {
  port_forwards
  curl -fsS --max-time 5 "$@"
}
code() {
  port_forwards
  curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$1"
}
wait_for() { # seconds url expected-body
  local deadline=$((SECONDS + $1)) body=""
  while [ "$SECONDS" -lt "$deadline" ]; do
    body=$(get "$2" 2>/dev/null || true)
    [ "$body" = "$3" ] && return 0
    sleep 2
  done
  echo "last body of $2: '$body'" >&2
  return 1
}

log "requests"
wait_for 60 "http://127.0.0.1:$HTTP_PORT/e2e" v1 || fail "/e2e did not answer v1"
host=$(get "http://127.0.0.1:$HTTP_PORT/hostname") || fail "proxy to the backend failed"
case "$host" in demo-backend-*) echo "proxied to $host" ;; *) fail "unexpected backend answer '$host'" ;; esac
[ "$(code "http://127.0.0.1:$ADMIN_PORT/readyz")" = 200 ] || fail "/readyz is not 200"
[ "$(code "http://127.0.0.1:$ADMIN_PORT/healthz")" = 200 ] || fail "/healthz is not 200"
get "http://127.0.0.1:$ADMIN_PORT/metrics" | grep '^hitechcloud_edge_' >/dev/null || fail "/metrics has no hitechcloud_edge_ metric"
deadline=$((SECONDS + 20))
until kubectl -n "$NAMESPACE" logs "$POD" -c edge --tail=100 | grep '"request":"GET /e2e' >/dev/null; do
  [ "$SECONDS" -lt "$deadline" ] || fail "no JSON access log line on stdout"
  sleep 2
done

restarts() { kubectl -n "$NAMESPACE" get pod "$POD" -o jsonpath='{.status.containerStatuses[?(@.name=="edge")].restartCount}'; }
assert_same_pod() {
  local pods
  pods=$(kubectl -n "$NAMESPACE" get pod -l app.kubernetes.io/instance=$RELEASE -o jsonpath='{.items[*].metadata.name}')
  [ "$pods" = "$POD" ] || fail "pods changed: '$pods' (expected $POD)"
  [ "$(restarts)" = 0 ] || fail "container restarted ($(restarts))"
}

log "hot reload: ConfigMap v2 without pod restart"
write_config v2
helm_install
wait_for "$RELOAD_TIMEOUT" "http://127.0.0.1:$HTTP_PORT/e2e" v2 || fail "v2 was not served after ${RELOAD_TIMEOUT}s"
assert_same_pod
echo "v2 served by $POD, restartCount 0"

log "invalid configuration is rejected"
SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf 'events {}\nhttp {\n    server {\n        listen 8080;\n        location / { return 200 "broken" }\n' >"$WORK/edge.conf"
helm_install
deadline=$((SECONDS + RELOAD_TIMEOUT))
until kubectl -n "$NAMESPACE" logs "$POD" -c edge --since-time="$SINCE" 2>/dev/null | grep -iE 'emerg|error|invalid' >/dev/null; do
  [ "$SECONDS" -lt "$deadline" ] || fail "no error logged for the invalid configuration after ${RELOAD_TIMEOUT}s"
  sleep 2
done
kubectl -n "$NAMESPACE" logs "$POD" -c edge --since-time="$SINCE" | grep -iE 'emerg|error|invalid' | head -5 || true
sleep 3
[ "$(get "http://127.0.0.1:$HTTP_PORT/e2e")" = v2 ] || fail "the previous configuration is no longer served"
assert_same_pod

log "valid configuration after the rejected one"
write_config v3
helm_install
wait_for "$RELOAD_TIMEOUT" "http://127.0.0.1:$HTTP_PORT/e2e" v3 || fail "v3 was not served after ${RELOAD_TIMEOUT}s"
assert_same_pod
get "http://127.0.0.1:$HTTP_PORT/hostname" | grep '^demo-backend-' >/dev/null || fail "proxy broken after reloads"

log "PASS"
