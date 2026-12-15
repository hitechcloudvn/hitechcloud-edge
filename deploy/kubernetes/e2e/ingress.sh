#!/usr/bin/env bash
# End-to-end test of the Ingress controller sidecar (hitechcloud-edge-ingress) on an existing kind cluster:
#   1. install the chart with ingressController.enabled=true and a demo backend (two http-echo Deployments)
#   2. an Ingress for demo.example.com is served through the edge Service (200 + backend body)
#   3. the Ingress is changed (new backend for /, new Exact path): served within CHANGE_TIMEOUT seconds, same pod,
#      no container restart
#   4. a hostile path (config injection attempt) is ignored and the existing routes keep working
#
# Needs kubectl, helm, curl and a running kind cluster whose nodes already have the image (kind load docker-image).
# Run from anywhere in the repository:
#   deploy/kubernetes/e2e/ingress.sh
#   IMAGE=hitechcloud-edge:dev KUBE_CONTEXT=kind-dev deploy/kubernetes/e2e/ingress.sh
# Environment (defaults):
#   IMAGE           hitechcloud-edge:e2e        edge image, also running the controller (same image)
#   KUBE_CONTEXT    kind-hitechcloud-edge-e2e   kubectl/helm context
#   NAMESPACE       edge-ingress-e2e            namespace of the release and the demo backend (deleted at the end)
#   CHART           <repo>/charts/hitechcloud-edge
#   ECHO_IMAGE      hashicorp/http-echo:1.0     demo backend (listens on 5678, answers -text)
#   HOST            demo.example.com            Ingress host (sent as Host header, no DNS needed)
#   LOCAL_PORT      18081                       local end of the port-forward to the edge Service
#   READY_TIMEOUT   180                         seconds for the first successful request
#   CHANGE_TIMEOUT  20                          seconds for an Ingress change to be served
#   KEEP_NAMESPACE  0                           1 = keep the namespace for debugging
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
IMAGE=${IMAGE:-hitechcloud-edge:e2e}
KUBE_CONTEXT=${KUBE_CONTEXT:-kind-hitechcloud-edge-e2e}
NAMESPACE=${NAMESPACE:-edge-ingress-e2e}
CHART=${CHART:-$ROOT/charts/hitechcloud-edge}
ECHO_IMAGE=${ECHO_IMAGE:-hashicorp/http-echo:1.0}
HOST=${HOST:-demo.example.com}
LOCAL_PORT=${LOCAL_PORT:-18081}
READY_TIMEOUT=${READY_TIMEOUT:-180}
CHANGE_TIMEOUT=${CHANGE_TIMEOUT:-20}
RELEASE=edge-ing
FULLNAME=$RELEASE-hitechcloud-edge
CLASS=hitechcloud-edge
WORK=$(mktemp -d)
PF_PID=""

log() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}
k() { kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" "$@"; }

cleanup() {
  local status=$?
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
  if [ "$status" -ne 0 ]; then
    echo "---- diagnostics (exit $status)" >&2
    k get all,ingress -o wide >&2 || true
    k describe pods -l app.kubernetes.io/instance=$RELEASE >&2 || true
    k logs -l app.kubernetes.io/instance=$RELEASE --all-containers --tail=200 --prefix >&2 || true
    k exec deploy/$FULLNAME -c ingress-controller -- cat /etc/hitechcloud-edge/generated/ingress.conf >&2 || true
    [ -f "$WORK/pf.log" ] && cat "$WORK/pf.log" >&2
  fi
  if [ "${KEEP_NAMESPACE:-0}" != 1 ]; then
    helm --kube-context "$KUBE_CONTEXT" -n "$NAMESPACE" uninstall "$RELEASE" --wait >/dev/null 2>&1 || true
    kubectl --context "$KUBE_CONTEXT" delete namespace "$NAMESPACE" --wait=false >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

for t in kubectl helm curl; do
  command -v "$t" >/dev/null || fail "$t is required"
done
kubectl --context "$KUBE_CONTEXT" version >/dev/null || fail "cluster context $KUBE_CONTEXT is not reachable"
[ -d "$CHART" ] || fail "chart not found at $CHART"

# get PATH: prints "<status> <body>" of a request to the edge with the Ingress host.
get() {
  local out code body
  out=$(curl -s -m 5 -H "Host: $HOST" -w '\n%{http_code}' "http://127.0.0.1:$LOCAL_PORT$1" 2>/dev/null) || true
  code=${out##*$'\n'}
  body=${out%$'\n'*}
  printf '%s %s' "$code" "$body"
}

# wait_for PATH EXPECTED TIMEOUT: polls until `get PATH` prints EXPECTED.
wait_for() {
  local path=$1 want=$2 timeout=$3 start got=""
  start=$(date +%s)
  while [ $(($(date +%s) - start)) -lt "$timeout" ]; do
    got=$(get "$path")
    if [ "$got" = "$want" ]; then
      echo "ok: $path -> $got ($(($(date +%s) - start)) s)"
      return 0
    fi
    sleep 1
  done
  fail "$path: expected '$want' within $timeout s, last answer '$got'"
}

port_forward() {
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
  k port-forward "svc/$FULLNAME" "$LOCAL_PORT:80" >"$WORK/pf.log" 2>&1 &
  PF_PID=$!
  for _ in $(seq 1 30); do
    curl -s -o /dev/null -m 2 "http://127.0.0.1:$LOCAL_PORT/" && return 0
    sleep 1
  done
  fail "port-forward to svc/$FULLNAME did not come up"
}

pod_state() {
  k get pods -l app.kubernetes.io/instance=$RELEASE \
    -o jsonpath='{range .items[*]}{.metadata.uid}{range .status.containerStatuses[*]} {.name}={.restartCount}{end}{"\n"}{end}'
}

log "namespace $NAMESPACE, image $IMAGE"
kubectl --context "$KUBE_CONTEXT" create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl --context "$KUBE_CONTEXT" apply -f - >/dev/null

log "demo backends ($ECHO_IMAGE)"
for v in v1 v2; do
  cat <<EOF
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo-$v
spec:
  replicas: 1
  selector:
    matchLabels: {app: demo-$v}
  template:
    metadata:
      labels: {app: demo-$v}
    spec:
      containers:
        - name: echo
          image: $ECHO_IMAGE
          args: ["-listen=:5678", "-text=demo-$v"]
          ports: [{name: http, containerPort: 5678}]
          readinessProbe:
            tcpSocket: {port: http}
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata:
  name: demo-$v
spec:
  selector: {app: demo-$v}
  ports: [{name: http, port: 80, targetPort: http}]
EOF
done >"$WORK/backend.yaml"
k apply -f "$WORK/backend.yaml" >/dev/null
k rollout status deploy/demo-v1 deploy/demo-v2 --timeout=180s

log "chart with ingressController.enabled=true"
helm --kube-context "$KUBE_CONTEXT" -n "$NAMESPACE" upgrade --install "$RELEASE" "$CHART" \
  --set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy=Never \
  --set replicaCount=1 --set podDisruptionBudget.enabled=false --set service.type=ClusterIP \
  --set ingressController.enabled=true --set ingressController.watchNamespace="$NAMESPACE" \
  --wait --timeout 180s
k rollout status "deploy/$FULLNAME" --timeout=180s

log "Ingress $HOST -> demo-v1"
cat >"$WORK/ingress.yaml" <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: demo
spec:
  ingressClassName: $CLASS
  rules:
    - host: $HOST
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: {name: demo-v1, port: {name: http}}
EOF
k apply -f "$WORK/ingress.yaml" >/dev/null
port_forward
wait_for / "200 demo-v1" "$READY_TIMEOUT"
before=$(pod_state)
echo "pods: $before"

log "change: / -> demo-v2, Exact /v1 -> demo-v1 (expected within $CHANGE_TIMEOUT s, no restart)"
cat >"$WORK/ingress.yaml" <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: demo
spec:
  ingressClassName: $CLASS
  rules:
    - host: $HOST
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: {name: demo-v2, port: {number: 80}}
          - path: /v1
            pathType: Exact
            backend:
              service: {name: demo-v1, port: {name: http}}
EOF
k apply -f "$WORK/ingress.yaml" >/dev/null
wait_for / "200 demo-v2" "$CHANGE_TIMEOUT"
wait_for /v1 "200 demo-v1" 5
wait_for /v1/x "200 demo-v2" 5
after=$(pod_state)
[ "$before" = "$after" ] || fail "pod restarted or replaced: before '$before', after '$after'"
if grep -q '=[1-9]' <<<"$after"; then fail "container restarted: $after"; fi
echo "same pod, no restart: $after"

log "hostile path is ignored, existing routes keep working"
cat >"$WORK/evil.yaml" <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: evil
spec:
  ingressClassName: $CLASS
  rules:
    - host: $HOST
      http:
        paths:
          - path: "/x; return 200 pwned; #"
            pathType: ImplementationSpecific
            backend:
              service: {name: demo-v1, port: {number: 80}}
EOF
if k apply -f "$WORK/evil.yaml" >/dev/null 2>&1; then
  sleep 5
  wait_for / "200 demo-v2" "$CHANGE_TIMEOUT"
  got=$(get /x)
  case "$got" in *pwned*) fail "injected directive was served: $got" ;; esac
  logs=$(k logs "deploy/$FULLNAME" -c ingress-controller --tail=50)
  grep -q 'unsupported path' <<<"$logs" || fail "no warning logged for the hostile path"
  echo "ok: hostile path rejected (answer for /x: ${got%% *})"
else
  echo "skipped: the API server rejected the hostile path itself"
fi

log "PASS"
