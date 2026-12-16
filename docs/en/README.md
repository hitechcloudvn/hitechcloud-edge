# hitechcloud-edge documentation

> Tiếng Việt: [../vi/README.md](../vi/README.md)

This page explains how the documentation is organised, which page answers which question, and the conventions
used in examples. It describes version **1.7.0**.

## Which page do I need?

| I want to… | Read |
|---|---|
| understand what hitechcloud-edge is and try it in five minutes | [Getting started](getting-started.md) |
| install a release package, verify it, run it under systemd | [Installation](installation.md) |
| learn the configuration language: files, blocks, `include`, servers, locations, upstreams, TLS, HTTP/2, HTTP/3 | [Configuration](configuration.md) |
| look up one directive: where it is allowed, its default, an example | [Directive reference](directives.md) |
| look up a variable (`$host`, `$upstream_cache_status`, `$edge_cdn`…) | [Variables](variables.md) |
| cache responses (micro-cache), understand `X-Cache` | [Caching](caching.md) |
| limit requests or connections per client | [Rate limiting](rate-limiting.md) |
| recognise clients by their TLS fingerprint (JA4, `$ja4`) | [Client fingerprints (JA4)](fingerprints.md) |
| enable ModSecurity or write custom firewall rules | [WAF and firewall rules](waf.md) |
| configure access logs, the daemon log, the log time zone | [Logging](logging.md) |
| check, reload, upgrade or roll back; read metrics and health endpoints | [Operations](operations.md) |
| run in a container or on Kubernetes (image, Helm chart, Kustomize, probes, hot reload, ingress controller) | [Kubernetes](kubernetes.md) |
| add features with modules, build a custom binary (`edge-build`), understand directive warnings | [Modules and custom builds](extensions.md) |
| get and renew certificates automatically (Let's Encrypt, wildcard through DNS) | [Automatic certificates (ACME)](acme.md) |
| set or remove response/request headers, CORS, security headers, `Alt-Svc` | [Headers, CORS and security headers](headers.md) |
| compress responses (gzip, brotli, zstd), serve precompressed files, list directories | [Compression and directory listings](compression.md) |
| protect locations with a sub-request, an external auth service, JWT or an OpenID Connect login | [Authentication](auth.md) |
| block clients banned by CrowdSec, challenge bots (JavaScript / proof of work) | [Bot protection](bot-protection.md) |
| call Envoy-compatible external services (ext_authz over gRPC or HTTP, ext_proc over gRPC) | [External services](external-services.md) |
| trace requests with OpenTelemetry (W3C Trace Context, OTLP export) | [OpenTelemetry](opentelemetry.md) |
| proxy TCP/UDP services (databases, DNS, TLS passthrough by server name, PROXY protocol) | [TCP and UDP proxy](stream.md) |
| split traffic by percentage, run canary releases, mirror requests to a shadow service | [Traffic splitting and mirroring](traffic.md) |
| proxy gRPC services (h2c / TLS upstreams, streaming, gRPC-Web for browsers) | [gRPC](grpc.md) |
| drain peers, purge the cache, validate or reload over a local API; write the configuration as JSON | [Admin API and JSON configuration](admin-api.md) |
| run a program or call a webhook when a certificate is renewed, a peer goes down, a reload fails | [Event bus](events.md) |
| run proxy-wasm filters (WebAssembly) | [WebAssembly filters](wasm.md) |
| build the binary or the packages myself | [Building from source](building.md) |
| understand the CI checks and how a release is published | [CI/CD and releases](ci-release.md) |
| fix an error message or an unexpected behaviour | [Troubleshooting / FAQ](troubleshooting.md) |
| move an existing block/directive configuration to hitechcloud-edge | [Migration](migration.md) |
| know what a term means (and its Vietnamese equivalent) | [Glossary](glossary.md) |
| see which upstream Pingora fixes and security advisories were handled (maintainers) | [Upstream Pingora review](upstream-pingora.md) and the [full review of 15/12/2026](upstream-pingora-review-20261215.md) |

Suggested reading order for a new operator: Getting started → Installation → Configuration → Operations (or
Kubernetes), then the topic pages you need. The [Directive reference](directives.md) is meant to be searched, not read end to end.

## Where the documentation lives

- `README.md` / `README.vi.md` — project overview.
- `docs/en/` and `docs/vi/` — this documentation; every page exists in both languages under the same file name.
  Each page links to its translation in the first lines.
- `examples/` — complete configuration files that pass `hitechcloud-edge -t` (see [examples/README.md](../../examples/README.md)).
- `RELEASE_NOTES.md` / `RELEASE_NOTES.vi.md` — what changed in each version.
- `CONTRIBUTING.md`, `SECURITY.md` (and `.vi.md`) — contributing and reporting vulnerabilities.
- `hitechcloud-edge --help` — the command-line summary; installed packages also ship `README.md` and
  `RELEASE_NOTES.md` under `/usr/share/doc/hitechcloud-edge/`.

The documentation follows the source code of the version it ships with. When a page and the program disagree,
the program wins — please report it (see [CONTRIBUTING.md](../../CONTRIBUTING.md)).

## Conventions

- Commands starting with `sudo` need root; `$` prompts are omitted.
- Configuration snippets are fragments of `/etc/hitechcloud-edge/hitechcloud-edge.conf` unless a file name is
  given. `…` means "other directives omitted".
- Directive syntax uses `<placeholder>` for values, `[optional]` for optional parts and `a | b` for
  alternatives, for example `limit_req zone=<name> [burst=<n>] [nodelay | delay=<n>]`.
- **Context** is where a directive may be written: `main` (top level of the file), `http`, `server`,
  `location`, `if` (an `if` block inside a server or location) and `upstream`.
- Sizes accept `k`, `m`, `g` suffixes (`1m` = 1 MiB). Times accept `ms`, `s` (default), `m`, `h`, `d` (`30s`,
  `5m`). Only a single unit per value is accepted (`1m30s` is not).
- Example names and addresses are reserved for documentation: domains `example.com`, `example.net`; IPv4
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737); IPv6 `2001:db8::/32` (RFC 3849). Replace them
  with your own.
- Paths are the defaults used by the release packages: configuration in `/etc/hitechcloud-edge/`, logs in
  `/var/log/hitechcloud-edge/`, cache in `/var/cache/hitechcloud-edge/`.
- Boxes marked **Note** explain behaviour that differs from what you might expect; **Limitation** marks
  something not implemented in this version.

## Terminology

Both languages use the same technical terms. Directive, variable and option names are never translated. The
[Glossary](glossary.md) lists the terms and their Vietnamese equivalents.
