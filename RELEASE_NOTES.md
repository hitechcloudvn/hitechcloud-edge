> **English** | [Tiếng Việt](RELEASE_NOTES.vi.md)

# hitechcloud-edge v1.3.2

First release with multi-platform packages; it also contains the changes of v1.3.1 (`proxy_cache` micro-cache, not released before).

- **Daemon/error log timestamps in the host's time zone** with an explicit offset: `[2026-12-15T12:01:28.855+07:00 WARN  pingora_proxy] …` (previously always UTC `…Z`, without milliseconds). The default follows the system `TZ`/`/etc/localtime` — no fixed +07:00. Choose with the main-context directive `log_timezone local|utc;` or the option `--log-timezone local|utc` (the option wins over the directive); `-t` rejects other values. The access log (`$time_local`, `$time_iso8601`) is unchanged (local time).
- `hitechcloud-edge --version` / `-v` prints the version; `--help` / `-h` prints the usage (previously `--help` was not recognised).
- **Installation packages** (GitHub Actions, when a `v*` tag is pushed):
  - Linux x86_64 + aarch64, glibc ≥ 2.28 (built on AlmaLinux 8): `.deb` (Debian 10+/Ubuntu 20.04+), `.rpm` (RHEL/AlmaLinux/Rocky 8+, Fedora), `.tar.gz`. ModSecurity v3.0.17 statically linked (PCRE2 + YAJL); the binary needs only glibc and libstdc++.
  - Linux x86_64 + aarch64 musl: fully static binary (`.tar.gz`) without ModSecurity — runs on any Linux distribution.
  - macOS arm64 + x86_64, FreeBSD x86_64 (`.tar.gz`): without ModSecurity and XDP.
  - Windows: not supported (Pingora runs on Unix only).
  - Shipped with a systemd unit, the reload script, a sample configuration, `SHA256SUMS` and build provenance attestations (GitHub artifact attestation).
- Cargo feature `modsecurity` (enabled by default). A build without it rejects `modsecurity on` at the configuration check (the WAF is never dropped silently). `MODSECURITY_STATIC=1` links libmodsecurity statically (see `build.rs`). XDP is built on Linux only; other systems ignore `--xdp` with a warning.
- CI: `cargo fmt --check`, clippy `-D warnings` (with and without ModSecurity), tests, smoke test. Source formatted with rustfmt (`rustfmt.toml`); clippy warnings and dead code cleaned up.

# hitechcloud-edge v1.3.1 (released with v1.3.2)

- **proxy_cache** (micro-cache) for `proxy_pass`: previously only `fastcgi_cache` worked and the `proxy_cache*` directives were ignored. Now `proxy_cache <zone>` in a location enables caching (that location uses the buffered proxy path) with `proxy_cache_key`, `proxy_cache_valid`, `proxy_cache_bypass`, `proxy_no_cache`, `proxy_ignore_headers`, `proxy_cache_methods`, `proxy_cache_lock` + `proxy_cache_lock_timeout`, `proxy_cache_use_stale` (updating / error / timeout / http_5xx). Responses with `Set-Cookie` are never stored; only GET (HEAD shares the GET entry), requests without a body, not when `error_page` changed the status; bodies over 8 MiB are not stored. Header `X-Cache: HIT|MISS|EXPIRED|UPDATING|STALE|BYPASS` (and `$upstream_cache_status`). `updating`: one request refreshes, the others get the old entry (UPDATING) — no background task.

# hitechcloud-edge v1.3.0 (not released)

Pingora 0.9.1 vendored + upstream fixes; details and the issue/discussion review: [docs/en/upstream-pingora.md](docs/en/upstream-pingora.md).

- **Faster HTTP/2 uploads**: configurable receive windows that grow with bandwidth × RTT (measured with PING). Directives (http level): `http2_initial_window_size` (default `1m`), `http2_connection_window_size` (`4m`), `http2_max_window_size` (`16m`), `http2_adaptive_window on|off` (`on`).
- **103 Early Hints / 100 Continue over HTTP/2**: upstream 1xx responses are now forwarded to HTTP/2 clients (previously HTTP/1.1 only). Directive `early_hints <condition>` (`0`/empty = do not forward 1xx) at http/server/location. The buffered proxy path (WAF) skips 1xx instead of treating it as the final response.
- **Upstream header deadline**: `proxy_header_timeout <time>` — total time to wait for the response header after the request was sent (not reset by each packet or 1xx); on expiry 504. `proxy_read_timeout` keeps its meaning (per read, also for bodies/SSE).
- **Upstream TLS**: `proxy_ssl_sigalgs <list>` or `proxy_ssl_conf_command SignatureAlgorithms <list>` (names like `ed25519:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:mldsa65`); the default includes ed25519 and ML-DSA. `proxy_ssl_trusted_public_key <PEM PUBLIC KEY file>` — upstreams using RFC 7250 raw public keys (TLS 1.3), pinned to the exact key. Non-X.509 credentials no longer make the process panic.
- **client_body_timeout / send_timeout** now take effect (previously ignored) for HTTP/1.1 and HTTP/2 (default 60 s): an HTTP/2 stream that goes silent in the middle of an upload no longer hangs forever; a body read timeout answers 408. Websocket requests keep the 60 s tunnel timeout.
- **Cookie**: HTTP/2/HTTP/3 clients send several `cookie` fields — the upstream receives one `Cookie` header joined with `; `.
- The buffered proxy path (WAF/intercept) applies `proxy_read_timeout` / `proxy_send_timeout` (previously no timeout).
- Upstream keepalive pool: a healthy connection is no longer dropped when it is taken at the moment the idle watcher releases it (upstream backport 80b68c3, 56965c3).
- TinyUFO (cache index, gzip variants): fixed weight accounting for concurrent put/evict, stale entries after remove, 4-row sketch.
- No panic when trace-logging non-UTF-8 headers.
- New Pingora APIs for embedders: `SocketDigest::extensions` (per-connection data from PreTlsProcess), `PeerOptions::{sigalgs, server_raw_public_keys, response_header_timeout}`.
- **Dependency security** (Dependabot): dropped the `failure` crate (critical, RUSTSEC-2019-0036/2020-0036) with a vendored `wirefilter-engine` using `thiserror`; `maxminddb` 0.24 → 0.27.
- The configuration check (`-t`) rejects invalid values of the new directives.

# hitechcloud-edge v1.2.1

- **Web dashboard removed** (UI + `/api/certs`, `/api/firewall`) together with its public host; the admin listener serves only `/metrics`, `/status`, `/xdp/top` on 127.0.0.1.

# hitechcloud-edge v1.2.0

- **HTTP/3 (QUIC)** on `listen … quic` sockets (quinn 0.11 + h3 0.0.9, rustls/aws-lc-rs shared with TCP): TLS 1.3 only, ALPN `h3`, X25519MLKEM768 preferred, certificates per SNI as on TCP, no 0-RTT. Every HTTP/3 request goes through the existing engine (phases/rewrite/WAF/firewall/proxy/FastCGI/static/log) as a Pingora downstream session.
- Variables: `$server_protocol` = `HTTP/3.0`, `$http3` = `h3`, `$ssl_protocol`/`$ssl_cipher`/`$ssl_server_name`/`$ssl_curve` filled as on TCP.
- Alt-Svc is **not** added automatically: h3 is advertised only by `add_header Alt-Svc …` in the configuration.
- Hosts that require client certificates (`ssl_verify_client`) are not served over QUIC (clients use TCP).
- Hot upgrade: UDP sockets are handed to the new process through Pingora's fd table (key `quic/<addr>`), the port is never released. Open QUIC connections are closed on reload (clients reconnect); TCP is not affected.
- Metrics: `hitechcloud_edge_http3_{listeners,connections_total,connections_active,handshake_failures_total,retries_total,requests_total,stream_errors_total}`.
- Protection: Retry (address validation) when more than 512 handshakes are in progress; 10 s handshake timeout; idle = `keepalive_timeout`; header = `client_header_timeout`.
- Upstream: an old keepalive connection closed by the upstream is retried on a new connection (idempotent methods), not counted as a peer failure.
- Tools: `examples/h3get.rs` (HTTP/3 client for checks), integration test `tests/http3.rs`.

# hitechcloud-edge v1.1.0

- Own branding throughout: header `Server: hitechcloud-edge`, error pages named hitechcloud-edge, `SERVER_SOFTWARE` for FastCGI through the `$edge_version` variable.
- Own directories: configuration `/etc/hitechcloud-edge/hitechcloud-edge.conf`; relative paths resolved from the configuration file's directory; logs in `/var/log/hitechcloud-edge/`; the daemon's log is `daemon.log`.
- Dashboard: left navigation bar; indexing blocked (`robots.txt`, `X-Robots-Tag`); admin allow-list only.
- Fix: a URI changed by `rewrite` (including server-level `rewrite`) now reaches `internal` locations, as the standard semantics require. This bug made CORS preflight requests of an identity service return 404.
- Fix: `add_header Content-Length` no longer creates a duplicate header (which broke HTTP/2); 1xx/204/304 responses carry no Content-Length.
- Upstream: when every peer is marked failed, one peer is still tried instead of answering 502 at once. A backend that just restarted is served again immediately, without waiting for the next health check.
- Fix: the `recursive_error_pages` flag is taken from the location that ran the first `error_page` (standard behaviour), so a styled 404 page through `error_page 418 = @named` works again.
- Fix: upstream health checks, cache index loading and XDP now start after daemonizing (1.0.0 lost these threads in `-d` mode).

# v1.0.0

First version in production on 80/443: post-quantum TLS X25519MLKEM768, ModSecurity v3, wirefilter firewall, count-only XDP, CDN address lists, cached gzip variants (23.8k rps for static files), WAF keepalive 8k rps, Prometheus, logs with sensitive parameters masked and stored on write-once object storage, hot upgrade without dropping connections.
