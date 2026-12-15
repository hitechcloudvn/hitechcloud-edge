# Kubernetes

> Tiếng Việt: [../vi/kubernetes.md](../vi/kubernetes.md)

hitechcloud-edge runs in Kubernetes as an ordinary workload: a non-root container behind a Service, its
configuration in a ConfigMap, certificates in Secrets. The `hitechcloud-edge run` entrypoint watches those files and
hot reloads them without restarting the pod, using the same zero-downtime socket hand-over as `systemctl reload` on
a host ([Operations](operations.md#supervisor-run)). Everything described here is available from version 1.4.0.

What ships in the repository:

| Path | Content |
|---|---|
| `Dockerfile` | Image built from source (musl, static, without ModSecurity) — CI and local builds |
| `Dockerfile.release` | Release image (glibc build with ModSecurity), published to `ghcr.io` |
| `packaging/container/` | Configuration files baked into the images |
| `charts/hitechcloud-edge/` | Helm chart |
| `deploy/kubernetes/base/`, `overlays/`, `examples/` | Kustomize base, overlays and a demo |
| `deploy/kubernetes/validate.sh` | `helm lint`/`helm template` and `kustomize build`, validated with kubeconform |
| `deploy/kubernetes/e2e/run.sh` | End-to-end test on kind (also run by `.github/workflows/kubernetes.yml`) |

## Architecture

```
                 Service (LoadBalancer / NodePort / ClusterIP)
                 80 -> 8080   443 -> 8443   (UDP 443 -> 8443 for HTTP/3)
                                   |
   +-------------------------------v---------------------------------------------+
   | Pod                                                                           |
   |  container "edge"  (uid 65532, read-only root file system, no capabilities)  |
   |   PID 1: hitechcloud-edge run -c /etc/hitechcloud-edge/hitechcloud-edge.conf  |
   |     |-- supervises the server process; on a file change: validate, then hand  |
   |     |   the listening sockets to a new server process, old one drains        |
   |     |-- forwards SIGTERM/SIGINT, exits with the server's exit status         |
   |     `-- server: listeners 8080/8443, admin 9180 (/metrics /healthz /readyz)  |
   |                                                                               |
   |  /etc/hitechcloud-edge/hitechcloud-edge.conf  (image: includes conf/...)      |
   |  /etc/hitechcloud-edge/conf/       <- ConfigMap                               |
   |  /etc/hitechcloud-edge/tls/NAME/   <- Secret kubernetes.io/tls (tls.crt/.key) |
   |  /etc/hitechcloud-edge/generated/  <- emptyDir (ingress controller sidecar)   |
   |  /tmp                              <- emptyDir (pid file, upgrade socket)     |
   +-------------------------------------------------------------------------------+
```

The image entry file `/etc/hitechcloud-edge/hitechcloud-edge.conf` only contains
`include /etc/hitechcloud-edge/conf/hitechcloud-edge.conf;`. Because `run` watches the directory of the file given
with `-c` recursively, every mounted volume below `/etc/hitechcloud-edge` (configuration, certificates, generated
files) is covered, and each volume stays a separate mount (no nested mounts inside a read-only ConfigMap volume).
Relative `include` paths resolve against `/etc/hitechcloud-edge`, e.g. `include generated/*.conf;`.

Ports inside the pod are unprivileged: 8080 (HTTP), 8443 (HTTPS, and UDP for HTTP/3), 9180 (admin). The admin port
is published by a separate ClusterIP Service (`<name>-metrics`), never by the public one.

## Images

| Image | Built from | Libc | ModSecurity | Base |
|---|---|---|---|---|
| `ghcr.io/hitechcloudvn/hitechcloud-edge:<version>` | `Dockerfile.release`, release binaries | glibc (≥ 2.28) | yes (v3, static) | `gcr.io/distroless/cc-debian12:nonroot` |
| local / CI (`docker build .`) | `Dockerfile`, from source | musl, fully static | no | `gcr.io/distroless/static-debian12:nonroot` |

- Tags on every release tag `vX.Y.Z`: `X.Y.Z`, `X.Y` and `latest` (pre-releases such as `X.Y.Z-rc.1` get only
  their own tag). Platforms: `linux/amd64`, `linux/arm64`. Pin a digest in production (`image.digest`).
- The release binary links only the C/C++ runtime dynamically (glibc, libstdc++, libgcc_s), which is exactly what
  the distroless `cc` base adds to the `static` one (glibc 2.36, libstdc++ from GCC 12).
- Both images: user `65532:65532`, no shell, `ENTRYPOINT ["/usr/local/bin/hitechcloud-edge", "run"]`, default
  `CMD` `-c /etc/hitechcloud-edge/hitechcloud-edge.conf --metrics 0.0.0.0:9180 --pid /tmp/hitechcloud-edge.pid
  --upgrade-sock /tmp/hitechcloud-edge-upgrade.sock`. The ingress controller binary `hitechcloud-edge-ingress` is in
  the same image when it is built.
- Verify a release image:

```sh
cosign verify ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 \
  --certificate-identity-regexp '^https://github.com/hitechcloudvn/hitechcloud-edge/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 -R hitechcloudvn/hitechcloud-edge
docker buildx imagetools inspect ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 --format '{{ json .SBOM }}'
```

- Without Kubernetes:

```sh
docker run --rm -p 8080:8080 -p 9180:9180 ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1
docker run --rm -p 8080:8080 -v "$PWD/conf:/etc/hitechcloud-edge/conf:ro" ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1
docker run --rm -v "$PWD/conf:/etc/hitechcloud-edge/conf:ro" --entrypoint /usr/local/bin/hitechcloud-edge \
  ghcr.io/hitechcloudvn/hitechcloud-edge:1.4.1 -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf   # check only
```

## Quick start with Helm

```sh
helm install edge oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge --version 1.4.1 \
  --namespace edge --create-namespace
kubectl -n edge get svc edge-hitechcloud-edge -w            # EXTERNAL-IP of the load balancer
curl http://EXTERNAL-IP/                                     # hitechcloud-edge is running
```

The chart is also attached to each GitHub release (`hitechcloud-edge-X.Y.Z.tgz`). Without a cloud load balancer use
`--set service.type=NodePort` or `ClusterIP` + `kubectl port-forward`. Chart reference:
[charts/hitechcloud-edge/README.md](../../charts/hitechcloud-edge/README.md).

Your own configuration, verbatim (`--set-file config=edge.conf` or in a values file):

```yaml
config: |
  log_timezone utc;
  events {}
  http {
      log_format json escape=json '{"time":"$time_iso8601","remote_addr":"$remote_addr","request":"$edge_request_masked","status":$status}';
      access_log /dev/stdout json;
      server {
          listen 8080 default_server;
          server_name www.example.com;
          location / { proxy_pass http://app; }
      }
  }
```

Or keep the generated configuration and extend it with `configSnippets.http`, `configSnippets.server` and
`configSnippets.defaultLocation`.

## Quick start with Kustomize

```sh
kubectl create namespace edge
kubectl -n edge apply -k deploy/kubernetes/base                     # Deployment + HPA, Service LoadBalancer
kubectl -n edge apply -k deploy/kubernetes/overlays/tls             # + HTTPS (Secret hitechcloud-edge-tls)
kubectl -n edge apply -k deploy/kubernetes/overlays/proxy-protocol  # behind a PROXY protocol load balancer
kubectl -n edge apply -k deploy/kubernetes/overlays/daemonset       # one pod per node, externalTrafficPolicy Local
kubectl apply -k deploy/kubernetes/examples/headless-backend        # demo in namespace edge-demo
```

The configuration file lives next to the `kustomization.yaml` (`hitechcloud-edge.conf`) and is turned into the
ConfigMap `hitechcloud-edge` **without** a name hash suffix, so changing it updates the mounted file instead of
rolling the pods. The overlays are independent examples; for a combination (TLS + PROXY protocol) write your own
configuration file in an overlay. The base uses the `lifecycle.preStop.sleep` action (Kubernetes ≥ 1.30); remove it
on older clusters.

## Configuration examples

### TLS certificate from a Secret

```sh
kubectl -n edge create secret tls www-example-com --cert=fullchain.pem --key=privkey.pem
helm upgrade --install edge ... --set tls.enabled=true --set tls.existingSecret=www-example-com
```

The Secret is mounted at `/etc/hitechcloud-edge/tls/default/` (`tls.crt`, `tls.key`); more certificates go to
`tls.extraSecrets` (`/etc/hitechcloud-edge/tls/<name>/`) and are selected by SNI from their `server` blocks:

```
server {
    listen 8443 ssl;
    server_name www.example.org;
    ssl_certificate     /etc/hitechcloud-edge/tls/example-org/tls.crt;
    ssl_certificate_key /etc/hitechcloud-edge/tls/example-org/tls.key;
}
```

Renewals (cert-manager or `kubectl apply`) replace the files in place; `run` hot reloads them like a configuration
change. HTTP/3: `tls.http3: true` adds `listen 8443 quic;` and a UDP port on the Service (the load balancer must
support mixed TCP/UDP Services); advertise it with `add_header Alt-Svc 'h3=":443"; ma=86400' always;`.

### Behind a cloud load balancer with the PROXY protocol

The load balancer prepends a PROXY protocol (v1 or v2) header with the real client address. Enable it on the load
balancer (a provider-specific Service annotation) and on the listeners:

```yaml
proxyProtocol:
  enabled: true
realIP:
  trustedCIDRs: [10.0.0.0/8]          # addresses allowed to send the header (nodes / load balancer)
service:
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-proxy-protocol: "*"   # example: use your provider's annotation
```

Generated configuration:

```
set_real_ip_from 10.0.0.0/8;
real_ip_header proxy_protocol;
server {
    listen 8080 default_server proxy_protocol;
    listen 8443 ssl default_server proxy_protocol;
}
```

`$remote_addr` is then the client address; `$proxy_protocol_addr` and `$proxy_protocol_port` hold the header
values ([Configuration](configuration.md#proxy-protocol)). Versions 1 and 2 are accepted; `LOCAL` headers (health
checks of some load balancers) are accepted without an address. A connection whose header does not arrive within
5 seconds is closed. Every connection to these ports must start with the header: probes use the admin port, but
`kubectl port-forward` and in-cluster clients of port 8080 will fail — add a separate listener without
`proxy_protocol` for them if needed. Alternatives without the PROXY protocol: `service.externalTrafficPolicy:
Local` (the source address is kept, traffic goes only to nodes with a pod), or an L7 load balancer with
`realIP.trustedCIDRs` + `realIP.header: X-Forwarded-For`.

### Upstreams on a headless Service (`resolve`)

```
http {
    resolver_interval 5s;
    upstream app {
        least_conn;
        server app-headless.default.svc.cluster.local:8080 resolve;
        keepalive 32;
    }
    server {
        listen 8080;
        location / {
            proxy_pass http://app;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }
    }
}
```

A headless Service (`clusterIP: None`) answers DNS with one address per ready pod. With `resolve`, the edge
re-resolves the name every `resolver_interval` (http or upstream level) and balances across the pods itself
(`least_conn`, keepalive, passive health checks), instead of sending everything to one ClusterIP connection-level
balancer. Scaling the backend changes the group without a reload. A name that does not resolve at start gives an
empty group (502) until DNS answers. Use the fully qualified name. A complete demo:
`deploy/kubernetes/examples/headless-backend/`. Details: [Configuration](configuration.md#re-resolving-host-names-resolve).

HTTPS backends are verified by default since 1.4.0 (`proxy_ssl_verify on`). Backends with self-signed certificates
(common inside a cluster) need `proxy_ssl_trusted_certificate` with their CA (for example from a mounted Secret) or
`proxy_ssl_verify off;` — see [Configuration](configuration.md#upstream-tls-verification).

### JSON logs

- Access log: one JSON object per request on stdout:
  `log_format json escape=json '{...}'; access_log /dev/stdout json;` (default in the chart, `accessLog: false`
  turns it off).
- Daemon/error log on stderr, `--log-format json` (chart `logFormat: json`, default) or `text`; also the
  `EDGE_LOG_FORMAT` environment variable. One object per line: `{"time","level","target","msg"}`.
  `--log-timezone utc` (chart `logTimezone`). See [Logging](logging.md#daemon--error-log).

Both streams are collected by the container runtime (`kubectl logs`, Fluent Bit, Vector, ...).

### Metrics and ServiceMonitor

The admin listener (`--metrics 0.0.0.0:9180`) serves `/metrics` in the Prometheus text format (names prefixed
`hitechcloud_edge_`, including `hitechcloud_edge_ready`, `hitechcloud_edge_build_info{version}` and
`hitechcloud_edge_upstream_peers{upstream}`), `/healthz` (also `/livez`), `/readyz` and `/status`
([Operations](operations.md#metrics-and-status)). With the Prometheus Operator:

```yaml
metrics:
  serviceMonitor:
    enabled: true
    labels:
      release: prometheus      # match your Prometheus serviceMonitorSelector
```

Without the operator, scrape the `<name>-metrics` Service or add `prometheus.io/*` annotations through
`metrics.service.annotations`. `/status` exposes internal state: keep the admin port away from untrusted networks
(it is not in the public Service; `networkPolicy.adminFrom` restricts it further).

## Probes

| Probe | Endpoint | Meaning |
|---|---|---|
| startup | `/healthz` on admin, every 2 s, up to 60 s | the process is up |
| liveness | `/healthz` | 200 while the process runs |
| readiness | `/readyz`, every 2 s, 1 failure | 200 while serving; 503 during a hand-over; after SIGTERM the listeners stop accepting, so the probe gets 503 or a refused connection |

Health checks never go through the traffic listeners, so they work with the PROXY protocol, TLS-only servers and
any `server_name` layout.

## Graceful shutdown timing

When a pod is deleted (rollout, scale-in, node drain):

```
t = 0                 pod marked Terminating; endpoint removal starts propagating
                      (EndpointSlices -> kube-proxy / cloud load balancer, usually a few seconds)
0 .. P                preStop sleep (P = shutdown.preStopSleepSeconds, default 5; Kubernetes >= 1.30)
P                     SIGTERM -> run forwards it; every listener stops accepting at once
                      (new connections are refused, /readyz stops answering)
P .. P+G              requests in progress continue (G = shutdown.grace, default 10)
P+G .. P+G+D          remaining requests drain (D = shutdown.shutdownTimeout, max, default 30)
terminationGracePeriodSeconds (default 60)  SIGKILL
```

Rule: `terminationGracePeriodSeconds > P + G + D` (the chart refuses to render otherwise); keep a few seconds of
margin. Because the server stops accepting as soon as it receives SIGTERM, **the preStop sleep `P` is what covers
endpoint propagation**: it must be long enough for every load balancer in front to stop sending new connections.
Raise `D` for long uploads or downloads. Long-lived connections (websocket, server-sent events) are cut at
`P + G + D`. On clusters older than 1.30 the `sleep` action does not exist and the image has no shell for an `exec`
sleep, so connections that arrive during propagation are refused: upgrade the cluster or accept a few retries.

## Hot reload

1. You change the ConfigMap (`helm upgrade`, `kubectl apply -k`) or a Secret (certificate renewal).
2. The kubelet updates the volume in place: an atomic symlink swap, usually within a minute (kubelet sync period +
   ConfigMap cache). Updating a pod annotation makes the kubelet sync that pod at once.
3. `hitechcloud-edge run` polls `/etc/hitechcloud-edge` recursively every `--watch-interval` seconds (chart
   `watchInterval`, default 2) and notices the change.
4. It checks the new configuration like `hitechcloud-edge -t`. If it is invalid, the error is logged on stderr and the
   running configuration keeps serving (fix the ConfigMap; nothing restarts).
5. If valid, a new server process starts, receives the listening sockets through the upgrade socket
   (`--upgrade-sock /tmp/...`) and serves new connections; the old process drains for up to
   `--shutdown-timeout` seconds and exits. The pod and its `restartCount` do not change. During the hand-over the
   old process may still accept on the shared socket for a few seconds, so both versions can answer briefly.

Limits:

- `subPath` mounts are never updated by the kubelet (the chart and the Kustomize base do not use them).
- State held in memory starts empty in the new process: `proxy_cache`/`fastcgi_cache` contents, `limit_req` and
  `limit_conn` counters, upstream health state. Open QUIC (HTTP/3) connections are closed; clients reconnect.
- During a drain two server processes run: size the memory limit for both.
- Command-line flags, environment variables, ports in the pod spec and the image need a rollout
  (`helm upgrade` handles it). To roll the pods on every configuration change instead, set
  `configChecksum: true`.
- New listen ports in the configuration also need the matching `containerPorts`/Service ports.
- Files outside `/etc/hitechcloud-edge` (e.g. ModSecurity rules or GeoIP databases mounted elsewhere) are watched
  only when listed with `--watch PATH` (chart `extraArgs`). A change is applied once the file set has been stable
  for one more interval; `SIGHUP` to PID 1 forces a reload.

## Scaling

- Deployment + HPA (autoscaling/v2) on CPU, default target 70 % (`autoscaling.enabled: true` in the chart; always
  in the Kustomize base). Set CPU requests (the HPA computes utilization
  from them) and match `threads` to the CPU limit or request so the worker pool fits the quota.
- Memory is a weak signal for an edge (caches grow to their configured size); prefer CPU and, with a metrics
  adapter, requests per second from `hitechcloud_edge_*` metrics.
- Scale down slowly (`autoscaling.behavior.scaleDown.stabilizationWindowSeconds: 300`) — every removed pod drains its
  connections.
- PodDisruptionBudget `maxUnavailable: 1` by default; with `minAvailable`, keep it below the replica count or node
  drains block.
- DaemonSet mode (`kind: DaemonSet`) runs one pod per selected node; combine with
  `service.externalTrafficPolicy: Local` to keep client addresses and avoid a second hop.

## Security

- Non-root `65532:65532`, `runAsNonRoot`, read-only root file system, `allowPrivilegeEscalation: false`, all
  capabilities dropped, seccomp `RuntimeDefault`. Only `/tmp` (emptyDir) is writable. Ports ≥ 1024, so no
  `NET_BIND_SERVICE`.
- The service account token is not mounted (except with the ingress controller, which needs the API).
- Optional NetworkPolicy: traffic ports open (or `networkPolicy.ingressFrom`), admin port only from the namespace
  (or `networkPolicy.adminFrom`), egress optionally restricted (`networkPolicy.egress`, DNS added).
- The XDP counters need `CAP_BPF`/`CAP_NET_ADMIN` on the host network; they are not used in containers.
- ModSecurity is only in the release image. Mount rule files with `extraVolumes`/`extraVolumeMounts` (e.g. a
  ConfigMap at `/etc/hitechcloud-edge/modsecurity`) and reference them from the configuration; the audit log path is
  set with `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` (`extraEnv`), e.g. `/dev/stderr`.

## Ingress controller (phase 2)

`ingressController.enabled: true` turns the chart into an Ingress controller:

- A sidecar `hitechcloud-edge-ingress` (same image) watches `networking.k8s.io/v1` Ingress objects of the class
  `hitechcloud-edge` (all namespaces, or `ingressController.watchNamespace`), plus the Secrets and Services they
  reference, and writes `/etc/hitechcloud-edge/generated/ingress.conf` and `generated/tls/*.pem` into an emptyDir
  shared with the edge container. The edge configuration includes `generated/*.conf` in its `http` block; `run`
  hot reloads every change.
- The chart creates the IngressClass `hitechcloud-edge` (controller `hitechcloud-edge.io/ingress-controller`,
  optionally the cluster default), a ClusterRole/ClusterRoleBinding (get/list/watch on ingresses, ingressclasses,
  services, secrets, endpointslices; update on ingresses/status) and publishes the address of the main Service in
  the Ingress status (`--publish-service`).

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: www
spec:
  ingressClassName: hitechcloud-edge
  tls:
    - hosts: [www.example.com]
      secretName: www-example-com
  rules:
    - host: www.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: app
                port:
                  number: 8080
```

MVP scope (first version of the sidecar; full reference in [ingress/README.md](../../ingress/README.md)): host and
path rules (`Exact`, `Prefix`), TLS from Secrets, default backend, class filtering, status address, and annotations
with the prefix `hitechcloud-edge.io/`: `ssl-redirect`, `proxy-body-size`, `proxy-connect-timeout`,
`proxy-read-timeout`, `proxy-send-timeout`, `backend-protocol`, `proxy-ssl-verify`, `rewrite-target`,
`whitelist-source-range`, `limit-rps`. Backends are written as `server <svc>.<ns>.svc.<domain>:<port> resolve;`, so
headless Services spread over pod addresses. Everything else stays in the edge configuration (ConfigMap), which can
wrap or complement the generated servers.

> **Note** Unlike the edge itself, the controller does not verify HTTPS backends by default: with
> `backend-protocol: HTTPS` it writes `proxy_ssl_verify off;` unless the Ingress has
> `hitechcloud-edge.io/proxy-ssl-verify: "on"` (verification against the system trust store).

Roadmap (phase 3):

- Gateway API `HTTPRoute` (with `GatewayClass`/`Gateway` listeners) next to Ingress.
- Upstream peers from EndpointSlices (no DNS delay, readiness and terminating state of each endpoint).
- Leader election (a `coordination.k8s.io` Lease) so that only one replica writes status; Kubernetes Events for
  rejected rules.
- Validating admission webhook (reject invalid or conflicting Ingresses up front).

## Testing

```sh
deploy/kubernetes/validate.sh       # helm lint + template, kustomize build, kubeconform (Kubernetes 1.31 schemas)
deploy/kubernetes/e2e/run.sh        # kind: install, proxy through the Service, /readyz, /metrics, hot reload,
                                    # invalid configuration rejected, restartCount stays 0
deploy/kubernetes/e2e/ingress.sh    # kind: the ingress controller sidecar
```

CI (`.github/workflows/kubernetes.yml`) runs both on every pull request, builds the image for amd64 and arm64, and
`.github/workflows/release.yml` publishes the release image, its signature, provenance, SBOM and the chart (see
[CI/CD and releases](ci-release.md)).
