<p align="center"><img src="docs/presentation/images/banner-en.png" alt="hitechcloud-edge: Web server and reverse proxy in Rust with a built-in firewall, HTTP/3 and automatic certificates"></p>

# hitechcloud-edge

**English** · [Tiếng Việt](README.vi.md)

hitechcloud-edge stands at the front of your websites and applications. It serves files, passes requests to your servers, handles HTTPS and filters attacks. It reads configuration made of http, server and location blocks, so the layout is familiar to people who run web servers. It is built on Pingora, is developed by HiTechCloud and runs in production on ports 80 and 443. The licence is Apache-2.0.

**Showcase**: [features, flow, components](docs/presentation/SHOWCASE.md) · **Overview deck**: [PowerPoint](docs/presentation/hitechcloud-edge-en.pptx), [PDF](docs/presentation/hitechcloud-edge-en.pdf)

<p align="center"><img src="docs/presentation/images/features-en.png" alt="What it does: Proxy; Firewall; HTTPS; Cache and limits; More protocols; Operation"></p>

## How it works

<p align="center"><img src="docs/presentation/images/flow-en.png" alt="Connect → Filter → Identify → Answer → Record"></p>

## Highlights

| Area | What you get |
|---|---|
| Configuration | Block/directive syntax with `include`, `server`/`location` matching (exact, prefix, `^~`, regex, named), `rewrite`, `return`, `if`, `set`, `map`, `geo`, `geoip2`, `error_page`, `try_files`, variables |
| Proxying | `proxy_pass` with `upstream` groups (weighted round-robin, `least_conn`, `ip_hash`, `hash` / `hash … consistent`, `random` / `random two`, `least_time`; backup/down, `max_conns`, `slow_start`, passive and active TCP/HTTP health checks, `sticky cookie`, `proxy_next_upstream` retries, periodic DNS re-resolution with `resolve`), keepalive pool, upstream TLS verification, websocket, FastCGI, static files |
| Caching | `proxy_cache` (micro-cache) and `fastcgi_cache` with an in-memory TinyUFO index, stale serving, cache lock, `X-Cache` header; cached gzip variants of static files |
| Rate limiting | `limit_req` (leaky bucket, burst, `nodelay`/`delay`, dry run) and `limit_conn`, keyed by any variable; zones shared across machines through Valkey/Redis |
| Security | ModSecurity v3 (OWASP CRS compatible) through FFI, custom firewall rules in the Cloudflare **wirefilter** language (hot reload), HTTP basic auth, `allow`/`deny`, query-string masking in logs, `header`/`request_header` rules, CORS, `security_headers`, CrowdSec bouncer, JavaScript / proof-of-work bot challenge, JA4 TLS fingerprints |
| Identity | `auth_request`, `forward_auth`, JWT (JWS and JWE, JWKS rotation), **OpenID Connect** login (code + PKCE, encrypted session cookie), Envoy-compatible `ext_authz` (gRPC / HTTP) and `ext_proc` |
| TLS | rustls + aws-lc-rs, **X25519MLKEM768** post-quantum key exchange preferred, AEAD-only cipher suites, TLS 1.2/1.3, certificate per SNI (RSA + ECDSA), mutual TLS, **automatic certificates (ACME)**: HTTP-01, TLS-ALPN-01, DNS-01 wildcards (cPanel, Cloudflare, RFC 2136, exec), ARI renewal, several CAs |
| TCP/UDP, control | `stream { }` layer-4 proxy (TCP, UDP, TLS passthrough by server name with `ssl_preread`, TLS termination, PROXY protocol v1/v2), local **admin API** (drain peers, purge cache, validate/reload, audit log), JSON configuration (`adapt`), event bus (exec/webhook), proxy-wasm filters (feature `wasm`) |
| Protocols | HTTP/1.1, HTTP/2 (adaptive flow-control windows, 103 Early Hints), **HTTP/3** over QUIC |
| Network | Count-only **XDP** (eBPF) packet counters, trusted CDN address lists with real client IP recovery, PROXY protocol v1/v2 |
| Operations | Configuration check (`-t`), hot reload/upgrade without dropping connections, Prometheus metrics, health/readiness endpoints, JSON logs, hardened systemd unit, release packages for Linux/macOS/FreeBSD |
| Kubernetes | Container image (multi-arch, distroless, non-root), Helm chart, Kustomize manifests, a supervisor (`run`) that hot reloads ConfigMaps and Secrets, a minimal Ingress controller |
| Extensibility | Directive registry (typos and unimplemented directives reported by `-t`), statically linked modules through the `edge-api` crate (access and response-header hooks, typed configuration), custom builds with `edge-build` |

## Supported platforms

| Platform | Package | ModSecurity | XDP |
|---|---|---|---|
| Linux x86_64 / aarch64, glibc ≥ 2.28 (Debian 10+, Ubuntu 20.04+, RHEL/AlmaLinux/Rocky 8+, Fedora) | `.deb`, `.rpm`, `.tar.gz` | yes (v3.0.17, statically linked) | yes |
| Linux x86_64 / aarch64, musl (any distribution) | `.tar.gz` (static binary) | no | yes |
| macOS arm64 / x86_64 | `.tar.gz` | no | no |
| FreeBSD x86_64 | `.tar.gz` | no | no |
| Windows | not supported (Pingora is Unix-only) | | |

## Quick install

Download the files for your platform from the
[latest release](https://github.com/hitechcloudvn/hitechcloud-edge/releases/latest), then verify and install:

```sh
sha256sum -c SHA256SUMS --ignore-missing                          # integrity
gh attestation verify <file> -R hitechcloudvn/hitechcloud-edge    # build provenance (GitHub CLI)

sudo apt install ./hitechcloud-edge_<version>-1_amd64.deb         # Debian / Ubuntu
sudo dnf install ./hitechcloud-edge-<version>-1.x86_64.rpm        # RHEL / AlmaLinux / Rocky / Fedora
```

The packages install the binary (`/usr/sbin/hitechcloud-edge`), the reload helper, a systemd unit (neither
enabled nor started), a sample configuration `/etc/hitechcloud-edge/hitechcloud-edge.conf` and the options file
`/etc/hitechcloud-edge/hitechcloud-edge.env`. Tarballs (musl, macOS, FreeBSD) contain the binary and the same
files to copy by hand, see [Installation](docs/en/installation.md).

## Run

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf   # check the configuration
sudo systemctl enable --now hitechcloud-edge                              # start (systemd)
sudo systemctl reload hitechcloud-edge                                    # zero-downtime reload
hitechcloud-edge --version
```

A minimal reverse proxy:

```
events {}
http {
    upstream app { server 192.0.2.10:8080; server 192.0.2.11:8080; }
    server {
        listen 80;
        server_name example.com;
        location / {
            proxy_pass http://app;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }
    }
}
```

More in [Getting started](docs/en/getting-started.md) and [examples/](examples/).

## Kubernetes

Container image `ghcr.io/hitechcloudvn/hitechcloud-edge` (linux/amd64 + arm64, non-root, distroless), Helm chart
`charts/hitechcloud-edge`, Kustomize manifests in `deploy/kubernetes/`; configuration and certificates are hot
reloaded by `hitechcloud-edge run` without restarting pods. Guide: [Kubernetes](docs/en/kubernetes.md).

```sh
helm install edge oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge --version 1.4.1 -n edge --create-namespace
```

## Documentation

The documentation lives in [`docs/`](docs/README.md), in English ([docs/en](docs/en/README.md)) and Vietnamese
([docs/vi](docs/vi/README.md)) with the same structure:

- [Getting started](docs/en/getting-started.md) · [Installation](docs/en/installation.md) · [Configuration](docs/en/configuration.md) · [Directive reference](docs/en/directives.md) · [Variables](docs/en/variables.md)
- [Caching](docs/en/caching.md) · [Rate limiting](docs/en/rate-limiting.md) · [WAF and firewall rules](docs/en/waf.md) · [Logging](docs/en/logging.md)
- [Operations](docs/en/operations.md) · [Kubernetes](docs/en/kubernetes.md) · [Automatic certificates (ACME)](docs/en/acme.md) · [Headers and CORS](docs/en/headers.md) · [Modules and custom builds](docs/en/extensions.md) · [Building from source](docs/en/building.md) · [CI/CD and releases](docs/en/ci-release.md) · [TCP/UDP proxy](docs/en/stream.md) · [Admin API](docs/en/admin-api.md) · [Events](docs/en/events.md) · [WebAssembly](docs/en/wasm.md)
- [Troubleshooting / FAQ](docs/en/troubleshooting.md) · [Migration](docs/en/migration.md) · [Glossary](docs/en/glossary.md)

Release history: [RELEASE_NOTES.md](RELEASE_NOTES.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).
Reporting a vulnerability: [SECURITY.md](SECURITY.md).

## License

hitechcloud-edge is licensed under the [Apache License, Version 2.0](LICENSE): anyone may use, modify and
redistribute it, commercially or not, under the terms of that license. [NOTICE](NOTICE) lists the third-party
components and their licenses; it must accompany redistributions. Third-party code keeps its own license:
`vendor/` contains Pingora 0.9.1 and TinyUFO (Apache-2.0), h2 and wirefilter-engine (MIT) with the patches listed
in `vendor/PATCHES.md`; the Linux release binaries link ModSecurity v3 (Apache-2.0), PCRE2 (BSD-3-Clause) and YAJL
(ISC) statically; the XDP program in `xdp/` is dual-licensed MIT or GPL-2.0 (license section `Dual MIT/GPL`, GPL-compatible for the kernel). Dependency licenses are checked
in CI (`cargo deny check licenses`, see `deny.toml`).

## Project documents

[License](LICENSE) · [Notices](NOTICE) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Support](SUPPORT.md)
