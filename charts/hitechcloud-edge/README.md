# hitechcloud-edge Helm chart

Deploys [hitechcloud-edge](https://github.com/hitechcloudvn/hitechcloud-edge) — a web server and reverse proxy on
Pingora with a classic `http { server { location … } }` configuration — on Kubernetes ≥ 1.25.

- Deployment (default) or DaemonSet, Service (LoadBalancer / NodePort / ClusterIP, optional UDP for HTTP/3).
- Configuration in a ConfigMap, **hot reloaded** without restarting pods (`hitechcloud-edge run` watches the files,
  validates the new configuration and hands the listening sockets over to a new server process).
- TLS from a `kubernetes.io/tls` Secret (existing or created from values); certificate rotation is hot reloaded too.
- PROXY protocol behind a cloud load balancer, trusted real-IP ranges, JSON access log on stdout.
- Admin port 9180: `/metrics` (Prometheus), `/healthz` (liveness), `/readyz` (readiness, 503 while draining),
  `/status`. Optional ServiceMonitor.
- PodDisruptionBudget, HorizontalPodAutoscaler, NetworkPolicy, strict security context (non-root 65532,
  read-only root file system, no capabilities, seccomp RuntimeDefault).
- Optional ingress controller sidecar (`ingressController.enabled`, phase 2).

Full guide: [docs/en/kubernetes.md](../../docs/en/kubernetes.md).

## Install

```sh
# from the GitHub release asset
helm install edge https://github.com/hitechcloudvn/hitechcloud-edge/releases/download/v1.4.0/hitechcloud-edge-1.4.0.tgz \
  --namespace edge --create-namespace
# or from the OCI registry
helm install edge oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge --version 1.4.0 --namespace edge --create-namespace
# or from a checkout
helm install edge charts/hitechcloud-edge --namespace edge --create-namespace
```

## Configuration

The ConfigMap key `hitechcloud-edge.conf` is mounted at `/etc/hitechcloud-edge/conf/hitechcloud-edge.conf`. It is
either generated from values (default) or given verbatim in `config`:

```yaml
config: |
  log_timezone utc;
  events {}
  http {
      log_format json escape=json '{"time":"$time_iso8601","remote_addr":"$remote_addr","request":"$edge_request_masked","status":$status}';
      access_log /dev/stdout json;
      resolver_interval 5s;
      upstream app {
          server app-headless.default.svc.cluster.local:8080 resolve;
      }
      server {
          listen 8080 default_server;
          server_name _;
          location / {
              proxy_pass http://app;
              proxy_set_header Host $host;
              proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          }
      }
  }
```

When `config` is empty, the generated configuration can be extended with `configSnippets.main`, `.http`, `.server`
and `.defaultLocation`. More files go into `extraConfigFiles` (same directory, use `include
/etc/hitechcloud-edge/conf/NAME;`). Certificates are at `/etc/hitechcloud-edge/tls/default/` (`tls.*`) and
`/etc/hitechcloud-edge/tls/<name>/` (`tls.extraSecrets`).

## Main values

| Key | Default | Description |
|---|---|---|
| `kind` | `Deployment` | `Deployment` or `DaemonSet` |
| `replicaCount` | `2` | Deployment replicas (ignored with autoscaling) |
| `image.repository` / `tag` / `digest` | `ghcr.io/hitechcloudvn/hitechcloud-edge` / appVersion / — | Digest wins over tag |
| `config` | `""` | Full configuration text; empty = generated |
| `configSnippets.*` | | Inserted into the generated configuration |
| `extraConfigFiles` | `{}` | More files in the ConfigMap |
| `containerPorts.http` / `https` / `admin` | `8080` / `8443` / `9180` | Ports inside the pod |
| `logFormat` / `logTimezone` | `json` / `utc` | Daemon/error log on stderr |
| `accessLog` | `true` | JSON access log on stdout (generated configuration) |
| `threads` | `0` | Worker threads (`0` = binary default); match the CPU limit |
| `watchInterval` | `2` | Configuration watcher poll interval (s) |
| `shutdown.grace` / `shutdownTimeout` / `preStopSleepSeconds` | `10` / `30` / `5` | Graceful shutdown timing |
| `terminationGracePeriodSeconds` | `60` | Must exceed preStop + grace + shutdownTimeout |
| `tls.enabled` / `existingSecret` / `cert` / `key` | `false` | HTTPS on 8443 |
| `tls.extraSecrets` | `[]` | More certificates (`name`, `secretName`) |
| `tls.http3` | `false` | QUIC listener + UDP Service port |
| `proxyProtocol.enabled` | `false` | PROXY protocol v1/v2 on the listeners |
| `realIP.trustedCIDRs` / `header` | `[]` / `X-Forwarded-For` | Trusted proxies for the client address |
| `service.type` | `LoadBalancer` | `LoadBalancer`, `NodePort`, `ClusterIP` |
| `service.externalTrafficPolicy` | `""` | `Local` keeps the client source address |
| `service.annotations` | `{}` | Cloud load balancer settings |
| `metrics.service.enabled` | `true` | ClusterIP Service `<fullname>-metrics` for the admin port |
| `metrics.serviceMonitor.enabled` | `false` | Prometheus Operator ServiceMonitor |
| `configChecksum` | `false` | Restart pods on configuration change (not needed: hot reload) |
| `podDisruptionBudget.*` | enabled, `maxUnavailable: 1` | |
| `autoscaling.*` | disabled | HPA autoscaling/v2 (CPU 70 %, optional memory) |
| `networkPolicy.*` | disabled | Traffic ports open, admin port from the namespace |
| `ingressController.enabled` | `false` | Ingress controller sidecar + IngressClass + RBAC |

See [values.yaml](values.yaml) for every key; [values.schema.json](values.schema.json) validates them.

## Hot reload versus restart

The kubelet updates ConfigMap and Secret volumes in place (usually within a minute; never for `subPath` mounts,
which this chart does not use). `hitechcloud-edge run` notices the change, checks the new configuration like
`hitechcloud-edge -t` and, if valid, starts a new server process that takes over the listening sockets while the
old one drains. An invalid configuration is logged and ignored; the running one keeps serving. Pods are not
restarted, so `restartCount` stays 0. Set `configChecksum: true` to roll the pods instead.

## Graceful shutdown

On pod deletion Kubernetes starts removing the pod from the Service endpoints and runs the preStop sleep
(`shutdown.preStopSleepSeconds`, Kubernetes ≥ 1.30), then sends SIGTERM. On SIGTERM the server stops accepting
new connections on every listener at once (including the admin port, so `/readyz` fails), lets requests in
progress run for `shutdown.grace` seconds, then drains the rest for up to `shutdown.shutdownTimeout` seconds. The
preStop sleep is therefore what covers endpoint propagation to the load balancers in front.
`terminationGracePeriodSeconds` must be larger than the sum (the chart refuses to render otherwise). Details:
[docs/en/kubernetes.md](../../docs/en/kubernetes.md#graceful-shutdown-timing).

## Ingress controller (phase 2)

`ingressController.enabled: true` adds the `hitechcloud-edge-ingress` sidecar (same image), an IngressClass
`hitechcloud-edge` (controller `hitechcloud-edge.io/ingress-controller`) and a ClusterRole/ClusterRoleBinding
(get/list/watch Ingresses, IngressClasses, Services, Secrets, EndpointSlices; update Ingress status). The sidecar
writes `/etc/hitechcloud-edge/generated/ingress.conf` and `generated/tls/<namespace>_<secret>.crt|.key` into a shared emptyDir; the generated
configuration includes `generated/*.conf` in its `http` block (add `include generated/*.conf;` yourself when you set
`config`).

## Development

```sh
helm lint charts/hitechcloud-edge -f charts/hitechcloud-edge/ci/all-features-values.yaml
deploy/kubernetes/validate.sh          # helm template + kustomize build | kubeconform
deploy/kubernetes/e2e/run.sh           # kind cluster end-to-end test (docker, kind, kubectl, helm)
```
