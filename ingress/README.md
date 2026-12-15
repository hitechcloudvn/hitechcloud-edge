# hitechcloud-edge-ingress

Minimal Kubernetes Ingress controller for hitechcloud-edge (phase 2, MVP).

The controller does not proxy traffic. It watches `networking.k8s.io/v1` Ingress, IngressClass, Service and TLS
Secret objects and renders them into edge configuration:

- `<output-dir>/ingress.conf`: `map`, `limit_req_zone`, `upstream` and `server` blocks;
- `<output-dir>/tls/<namespace>_<secret>.crt|.key`: certificates from the referenced Secrets (keys are mode 0600).

The edge runs in a second container of the same pod (same image, same UID), includes the file inside `http {}` with
`include generated/*.conf;` and hot-reloads it. Files are written atomically (temp file + rename) and only when their
content changes; the output is sorted, so an unchanged cluster state never triggers a reload.

The Helm chart (`charts/hitechcloud-edge`, `--set ingressController.enabled=true`) wires all of this up.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--ingress-class` | `hitechcloud-edge` | Class handled (`spec.ingressClassName` or the legacy `kubernetes.io/ingress.class` annotation). Any IngressClass with `spec.controller: hitechcloud-edge.io/ingress-controller` is handled too. |
| `--watch-ingress-without-class` | off | Also handle Ingresses without a class (also implied when one of our IngressClasses is the cluster default). |
| `--output-dir` | `/etc/hitechcloud-edge/generated` | Shared directory read by the edge. |
| `--namespace` | all | Watch one namespace only. |
| `--resync` | `60` | Full re-render period (seconds). Changes are rendered after a 1 s debounce anyway. |
| `--publish-service NS/NAME` | none | Copy that Service's load-balancer addresses (or `externalIPs`) into `status.loadBalancer` of the handled Ingresses. |
| `--health-addr` | `0.0.0.0:9181` | `/healthz` (alive) and `/readyz` (initial sync written). |
| `--http-port` / `--https-port` | `8080` / `8443` | Ports of the generated `listen` lines. |
| `--cluster-domain` | `cluster.local` | Used for `<svc>.<ns>.svc.<domain>`. |
| `--default-backend NS/NAME:PORT` | none | Backend for requests no rule matches (an Ingress `spec.defaultBackend` takes precedence). Otherwise 404. |
| `--edge-binary PATH` | none | Check each new `ingress.conf` with `<PATH> -t` before writing it; the previous file is kept on failure. |
| `--once` | off | Render once and exit. |
| `--from-file FILE` | none | Render offline from a multi-document YAML of Ingress/IngressClass/Service/Secret objects (no cluster). Add `--print` to write `ingress.conf` to stdout. |
| `--log-format` | `text` | `text` or `json` (stderr). `RUST_LOG` sets the level. |

Example without a cluster:

```sh
hitechcloud-edge-ingress --from-file testdata/basic.yaml --print
```

## Mapping

- One `server` per Ingress host (`*.example.com` wildcards supported); rules without a host go to the default server
  (`server_name _`, `default_server`).
- Hosts listed in `spec.tls` with a valid Secret (`tls.crt` + `tls.key`, PEM) get `listen <https-port> ssl`,
  `http2 on`, `ssl_certificate`, `ssl_certificate_key`. An invalid or missing Secret skips TLS with a warning.
- Paths: `Exact` → `location = /p`; `Prefix` → `location /p/` + `location = /p` (Kubernetes matches whole path
  elements: `/p` matches `/p` and `/p/x`, not `/px`); `ImplementationSpecific` is treated as `Prefix`. An Exact path
  wins over the same path from a Prefix rule. The edge picks exact matches first, then the longest prefix.
- Backends: `upstream <ns>_<svc>_<port> { server <svc>.<ns>.svc.<domain>:<port> resolve; }` (named ports are resolved
  through the Service; the edge re-resolves DNS periodically, so headless Services spread over pod IPs).
  `ExternalName` Services → `server <externalName>:<port> resolve;`. Missing Services/ports → `return 503;`.
- Every proxied location sets `Host $host`, `X-Forwarded-For`, `X-Forwarded-Proto` and the WebSocket upgrade
  headers (`Upgrade`, `Connection` through a `map`).
- Conflicts (same host + path in several Ingresses): the oldest Ingress wins, the others are reported.

## Annotations

Prefix `hitechcloud-edge.io/`. Invalid values are ignored with a warning; unknown names are logged at debug level.

| Annotation | Effect |
|---|---|
| `ssl-redirect` | `true` (default when the host has TLS) / `false`: plain-HTTP requests get `308` to `https://`. |
| `proxy-body-size` | `client_max_body_size` (`10m`, `512k`, `0` = unlimited). |
| `proxy-connect-timeout`, `proxy-read-timeout`, `proxy-send-timeout` | Seconds (1-86400). |
| `backend-protocol` | `HTTP` (default) or `HTTPS` (`proxy_pass https://`; emits `proxy_ssl_verify off` unless `proxy-ssl-verify` is `on`). |
| `proxy-ssl-verify` | `on` verifies the HTTPS backend certificate against the system trust store (default `off`). |
| `rewrite-target` | Replaces the matched path prefix: `/api` + target `/v2` sends `/api/x` as `/v2/x`. Plain paths only (no capture groups). |
| `whitelist-source-range` | Comma-separated CIDRs → `allow …; deny all;`. An invalid list denies everything (fails closed). |
| `limit-rps` | Requests per second per client address (`limit_req_zone` + `limit_req … burst=5×rps nodelay`). |

Annotations apply to the locations of their own Ingress only.

## Safety

Everything written into the configuration is validated, never quoted: hosts must be DNS names, paths may only
contain `[A-Za-z0-9/-._~%!&*+,:=@()]` (no whitespace, quotes, `;`, `{`, `}`, `$`, `#`, `\`, `?`, `..`),
object names are DNS labels/subdomains, numbers are parsed. Offending rules are skipped with a warning; the rest
of the configuration is still rendered.

## Limits

- Client addresses seen by `whitelist-source-range` / `limit-rps` are those of the TCP peer: use
  `externalTrafficPolicy: Local`, the PROXY protocol or the chart's real-IP settings behind a load balancer.
- No regex paths, no per-path annotations, no canary/weights, no custom error pages, no auth annotations.
- `backend-protocol: HTTPS` verifies the backend certificate only with `proxy-ssl-verify: "on"` (system trust store); the SNI sent is the upstream group name.
- No Kubernetes Events yet (warnings go to the log). Status is patched by every replica (only when it differs).
- `resource` backends are not supported (`503`).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

The end-to-end test on a kind cluster is `deploy/kubernetes/e2e/ingress.sh`.

## Roadmap

- Gateway API (`HTTPRoute`, `Gateway` listeners).
- EndpointSlice-based peers (direct pod addresses without DNS, faster convergence).
- Leader election for status updates and Kubernetes Events for rejected rules.
- Validating admission webhook (reject invalid or conflicting Ingresses up front).
