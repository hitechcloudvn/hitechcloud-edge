# Upstream Pingora: triage of issues / discussions and patches (v1.3.0, v1.4.0)

> Vietnamese version: [../vi/upstream-pingora.md](../vi/upstream-pingora.md)

Base: Pingora 0.9.1 vendored (`vendor/`, see `vendor/PATCHES.md`). Triage sources (14/12/2026): every open issue
of cloudflare/pingora, issues closed after the 0.9.1 release (03/11/2026), the 50 most recent discussions, and 100
commits on `main` not yet in 0.9.1. Nothing was posted to the upstream repo.

Classified by how edge uses Pingora: HTTP/1.1 + HTTP/2 proxying via `ProxyHttp`, rustls TLS (aws-lc-rs) on both
sides, the connector keepalive pool, hot upgrade via fd hand-over, websocket, timeouts. Edge does **not** use:
pingora-cache / memory-cache / RTCache (own cache), Pingora's load balancer / ketama / health check (own
upstreams), pingora-limits, header-serde, h2 upstream, custom L4, s2n / OpenSSL / BoringSSL.

## v1.4.0 (15/12/2026): security + full review

The latest Pingora release is still **0.9.1** (03/11/2026) — there is no newer release to move to; edge keeps
vendoring 0.9.1 + the patches below. Full review of 615 PRs, 524 issues, 50 discussions and 8 GHSAs (every state):
details in [upstream-pingora-review-20261215.md](upstream-pingora-review-20261215.md); main finding: tag 0.9.1 =
0.9.0 + 9 cherry-picks, so the syncs into `main` from 11/09 to 31/10 are not in 0.9.1.

### Security

`cargo audit` (advisory-db 15/12/2026) on `Cargo.lock`: **0 vulnerabilities**; 4 *unmaintained* warnings (not
vulnerabilities, no direct replacement): chrono 0.4.46 (RUSTSEC-2026-0543), derivative 2.2.0 (RUSTSEC-2024-0388),
rustls-pemfile 2.2.0 (RUSTSEC-2025-0134), unsafe-libyaml 0.2.11 (RUSTSEC-2024-0449). `cargo audit` does not look at
crates vendored through `[patch]` (path), so the advisories of pingora-*, h2, quinn-proto and TinyUFO were checked by
hand against the vendored versions. CI runs `cargo audit` (job `audit`) on every PR.

| Advisory | Crate / severity | Affects edge? | Handling |
|---|---|---|---|
| GHSA-vx4q-2c55-cvmg / CVE-2026-105299 / RUSTSEC-2026-0390 | pingora-proxy < 0.9.0, high: header fields nominated by the client in `Connection` forwarded to HTTP/1 upstreams | Partly: the vendored 0.9.1 is fixed, but edge **builds** the upstream request itself from the client's original headers (`src/proxy/pass.rs`), so Pingora's filter does not apply. Edge already dropped the client's `Connection` header and set its own `Connection` (the main attack scenario cannot happen), but still forwarded the nominated fields | v1.4.0: drop the fields the client nominates in `Connection` (RFC 9110 §7.6.1; except `upgrade`, to keep websocket working as before; at most 32 options). Test `connection_nominated_fields` |
| GHSA-mgg9-6xw2-jfgp / CVE-2026-105298 / RUSTSEC-2026-0388 | pingora-core/proxy < 0.9.0, medium: HTTP/2 `:authority` different from `Host` → cache poisoning / host-based ACL bypass | HTTP/1.1 + HTTP/2: no (vendored is fixed, `validate_request_authority`). **HTTP/3: yes** — the QUIC listener is edge's own code; the virtual host was chosen by `Host` while ModSecurity/upstream saw `:authority` | v1.4.0: the HTTP/3 listener rejects `Host` ≠ `:authority`, several `Host`, userinfo, missing authority (RFC 9114 §4.3.1). Test `ambiguous_authority_rejected` |
| GHSA-7gpj-mj4q-x62x / CVE-2026-105297 / RUSTSEC-2026-0389 | pingora-core < 0.8.1, high: HTTP/2 memory exhaustion (header list / concurrent streams) | No (vendored 0.9.1 has default limits). Edge's HTTP/3 has `max_field_section_size` and 128 bidirectional streams | — |
| GHSA-f93w-pcj3-rggc / CVE-2026-2836 / RUSTSEC-2026-0035 | pingora-cache ≤ 0.7.0, high: default cache key | No: edge does not use pingora-cache (own cache, key configured with `proxy_cache_key`/`fastcgi_cache_key`) | — |
| GHSA-hj7x-879w-vrp7 / CVE-2026-2835 / RUSTSEC-2026-0033 | pingora-core ≤ 0.7.0, critical: HTTP/1.0 + Transfer-Encoding smuggling | No (fixed in 0.8.0 ⊂ 0.9.1) | — |
| GHSA-xq2h-p299-vjwv / CVE-2026-2833 / RUSTSEC-2026-0034 | pingora-core ≤ 0.7.0, critical: smuggling through an early Upgrade | No (0.8.0 ⊂ 0.9.1; plus 8f6abe2/69b58ed already vendored) | — |
| GHSA-393w-9x6h-8gc7 / CVE-2025-8671 / RUSTSEC-2025-0070 | pingora-core < 0.6.0, high: HTTP/2 MadeYouReset | No (0.6.0 ⊂ 0.9.1; vendored h2 0.4.21 ≥ 0.4.12) | — |
| GHSA-93c7-7xqw-w357 / CVE-2025-4366 / RUSTSEC-2025-0037 | pingora-core < 0.5.0, high: request smuggling (cache) | No | — |
| RUSTSEC-2026-0258, -2024-0332, -2024-0003, -2023-0034 | h2 | No: vendored h2 0.4.21 ≥ every fix (0.4.16) | — |
| RUSTSEC-2026-0037/-0185/-0338…-0343/-0523/-0524, -2024-0373, -2023-0063 | quinn-proto | No: pinned `=0.11.19` ≥ every fix (0.11.19) | — |
| 11 RUSTSEC tracking issues on the upstream repo (#856 #843 #788 #772 #553 #552 #533 #463 #450 #373 #158) | rand, rustls-webpki, lru, rustls-pemfile, paste, protobuf, ring, derivative, atty, proc-macro-error, yaml-rust | No vulnerability in edge's lock (crates still present are at fixed versions; the ring advisory was withdrawn) | See section 7 of the [review](upstream-pingora-review-20261215.md) |

### Patches applied in v1.4.0

| Item | Kind | Change | Test |
|---|---|---|---|
| GHSA-mgg9 (HTTP/3) | security, own fix | `src/h3/session.rs::request_header` | `h3::session::tests::ambiguous_authority_rejected` |
| GHSA-vx4q (Connection) | security, own fix | `src/proxy/pass.rs::connection_nominated` | `proxy::pass::tests::connection_nominated_fields` |
| PR #1209 / issue #1208 | HTTP/1 bug (fragmented request line + URI with spaces → 400) | verbatim backport into `vendor/pingora-core/.../v1/server.rs` | upstream test `read_request_fragmented_illegal_uri` |
| Commit 10a8345 (issue #935) | defensive: an empty write in chunked mode no longer produces an early `0\r\n\r\n` | backport `vendor/pingora-core/.../v1/body.rs` | upstream test `write_body_chunked_ignores_empty_chunk` |
| PR #1003 (core part) | feature: PreTlsProcess also runs on cleartext listeners | `vendor/pingora-core/src/listeners/mod.rs` — groundwork for the PROXY protocol | `tests/kubernetes.rs` |
| PR #764 / issue #132 | feature: PROXY protocol v1/v2 | own implementation (`src/proxyproto.rs`) following #1003 + `SocketDigest::extensions`, #764 not backported | `proxyproto::tests::*`, `tests/kubernetes.rs` |
| #899/#977 (`h2_idle_timeout`), `keepalive_request_limit` | options available but not set by edge | `keepalive_timeout` (default 75 s) closes idle HTTP/2 connections; `keepalive_requests` (http) limits the requests per connection | — |
| least_conn ties picked the first peer | edge bug | ties → smooth WRR | `least_conn_ties_rotate` |
| Issue #222 / discussion (DNS discovery) | feature | `server name:port resolve` + `resolver_interval` | `resolve_lines_update_peers`, `tests/kubernetes.rs` |
| Issues #41 (Kubernetes ingress), #619 (automatic certificate reload), #690 (listener changes without SIGHUP) | feature | `hitechcloud-edge run` (supervisor + zero-downtime reload when files change), `/healthz` `/readyz`, image, Helm, ingress controller MVP — see [Kubernetes](kubernetes.md) | `tests/kubernetes.rs`, CI kind |

Not backported (reasons in the review): #1106 (keep accepting during graceful shutdown: 960 lines, conflicts — on
Kubernetes use preStop + readiness), #764 (done differently), #1198 (vendor already has #815), crates edge does not
use (lru/ketama/limits/cache/header-serde), OpenSSL/BoringSSL/s2n.

## 7 main requests

| Request | Issue | Result | Commit |
|---|---|---|---|
| Configurable upstream signature algorithm list, ed25519 included by default | #1189 | `PeerOptions::sigalgs` (rustls: the verifier advertises exactly that list and rejects other schemes; openssl: `SSL_CTRL_SET_SIGALGS_LIST`, ed25519 added to the default). Directives `proxy_ssl_sigalgs` and `proxy_ssl_conf_command SignatureAlgorithms`. The rustls/aws-lc-rs default already includes ed25519 and ML-DSA (confirmed by tests). BoringSSL: warning only (pingora-boringssl is not vendored); the openssl branch is not compiled in CI (edge only builds rustls). | `3a21713`, `314c2da` |
| PreTlsProcess attaches per-connection data readable from the Session | #1188 | `SocketDigest::extensions` (type-keyed map, insert through a shared reference) — read via `session.digest().socket_digest`. Edge has no PreTlsProcess yet, so it is not used. | `bb19b34` |
| HTTP/2 uploads capped at ~64 KB/RTT | #1174 | The default 1 MiB/4 MiB window (PR #1179, already present) is now configurable + auto-growing (BDP estimated via PING, doubled when an upload is window-limited, up to `http2_max_window_size`, connection window up to 4x). Directives `http2_initial_window_size` (1m), `http2_connection_window_size` (4m), `http2_adaptive_window` (on), `http2_max_window_size` (16m). | `b235f82`, `314c2da` |
| Sending 1xx (103 Early Hints, 100-continue) over HTTP/2 | #1170 | h2 `send_informational`; 101 is never sent; `set_ignore_info_resp` takes effect for HTTP/2. Directive `early_hints` (default: forward 1xx as before, now over HTTP/2 too). | `b235f82`, `314c2da` |
| Non-X.509 certificates | #1169 | No more panic when a credential is not a DER X.509 (previously an upstream with verify off returning a broken cert could panic). RFC 7250 raw public keys on the upstream side (rustls, TLS 1.3): `PeerOptions::server_raw_public_keys`, directive `proxy_ssl_trusted_public_key`. **Limits**: the listener does not offer RPK (browsers do not support it); OpenSSL/BoringSSL have no RPK in Pingora; RPK client certs (mTLS) not done. Backport of `WrappedX509::parse` (2578e3a, 9c7b63c). | `3a21713`, `314c2da` |
| Separate deadline for HTTP/1 upstream response headers | #1155, #992 | `PeerOptions::response_header_timeout`: absolute deadline counted from when the request has been fully sent, not reset by each read or by 1xx, cleared on the final header/101. Directive `proxy_header_timeout`. `proxy_read_timeout` still applies to each read and to the body (SSE/websocket are not cut). HTTP/2 upstream: not done (edge does not use it). | `583d16e`, `314c2da` |
| Issue #1149 (Extensions in PeerOptions) | #1149 | Already present (PR #1150 vendored); docs synced with the latest PR revision: `ext` is not part of the reuse hash, identity uses `group_key`. | `3a21713` |

## Additional patches from the triage

- **client_body_timeout / send_timeout** (#1029, #1031, #506, #447): previously edge did not apply these two
  directives; an HTTP/2 stream that announced a body and then went silent hung its task forever and kept the
  connection "active". Pingora now has a read deadline for HTTP/2 bodies and edge sets downstream read/write
  timeouts (HTTP/1.1 + HTTP/2, except Upgrade requests); a read timeout returns 408. `3c69672`
- **Cookie** (#892, #189): HTTP/2/HTTP/3 clients send several `cookie` fields; an HTTP/1.1 upstream now receives a
  single `Cookie` header joined with "; " (RFC 9113 §8.2.3). `314c2da`
- **Buffered proxy (WAF/intercept)**: an upstream 1xx was treated as the final response; 1xx is now skipped, and
  `proxy_read_timeout`/`proxy_send_timeout` apply on this path (previously the session had no timeout). `314c2da`
- **Keepalive pool**: backport of 80b68c3 + 56965c3 (PR #1005, issue #998) — taking a connection from the pool
  raced with the idle watcher and dropped healthy connections. Same commit: a554e71 (panic on non-UTF-8 trace
  header, #1023), 47613cc. `edde184`
- **TinyUFO** (cache index + gzip variants): vendored 0.9.1 + PR #823 (#768, weight underflow when put races
  evict), #1089 (stale queue entry after remove), #1172 (#1171, 4-row sketch). `9e43015`
- **Dependabot** (this repo): `failure` 0.1 (critical, RUSTSEC-2019-0036/2020-0036, no patched release) pulled in by
  wirefilter-engine 0.6.1 (the last release) → vendored `vendor/wirefilter-engine`, replaced `failure` with
  `thiserror`; `maxminddb` 0.24 → 0.27.3 (low, `Reader::open_mmap`). `7475eac`
- **cargo-audit** (this repo, 30 Dec 2026): `wasmtime` 51.0.1 → 51.0.2 (RUSTSEC-2026-0691, -0692, -0693; feature `wasm`
  only) and `maxminddb` 0.27.3 → 0.31.0 (RUSTSEC-2026-0712).

## Upstream main commits (after 0.9.1) not backported

| Commit | Reason |
|---|---|
| 69b58ed (H1 upgrade when the body ends after 101) | Code already present via 8f6abe2; the commit only adds tests/comments |
| 17f5ac9, 394ae31, 0720194, 298e06a | h2 upstream / h2 upstream ALPN only (edge does not use it) |
| f993e8a, 9cc79fd, 5104a3e, adf9946, 4a9d66d, 5dc98c4, b0c6e44, 79b44fa, 33a9e21, 81463f8, b62452f, 6dad9c4 | New opt-in features, large API changes, not needed by edge |
| 4fa603e, cb16c87, 42df06a, 4487f7b, df2257c, aa0719e, fb3c639 | OpenSSL/BoringSSL/s2n or upstream verify (edge has verify off) |
| da2af11, 9836342, 7b709f1, 7de472d | Early request body buffering — edge buffers bodies itself |
| 5641e50 | Parser compatibility layer + configurable limits: 1446 lines, conflicts; high risk, needs a decision |
| 018abe0, 6cc56b6 | Async response filter: trait signature change, not needed by edge |
| lru/cache/limits/ketama (2642b03, 59f0c42, ac63f3d, 11b9eb3, 9c58933, 989ed97, 0741cf0, 565ec1e, ac7cf04, 1889a63, ef23407, c1c4a0d, 1adcb38, …) | Crates not used |
| 790916e | Changes how the no-steal runtime is registered; 0358ae7 (the bug fix) is already present |
| b5dea5a | brotli not used (edge only does gzip) |

## Classification table

Total: 206 open issues (13 patched in this round, 20 already present in vendor, 173 not done), 25 issues closed
after 0.9.1 (3 already present, 22 not relevant/not needed), 50 discussions (no bug to patch; 2 relevant items were
handled via #1188/#1189/#1169). "Not done" comes with a reason; most are crates/features edge does not use.

| # | Title | Type | Classification | Status / reason | Commit |
|---|---|---|---|---|---|
| 1190 | custom_l4 is not part of the HttpPeer connection reuse key | open issue | Not relevant | Not done: edge does not use custom_l4 |  |
| 1189 | Make the upstream TLS signature algorithm list configurable (SIGALG_LIST excludes ed25519 and ML-DSA) | open issue | Useful feature | Patched: `proxy_ssl_sigalgs` / `proxy_ssl_conf_command SignatureAlgorithms`, PeerOptions::sigalgs (rustls + openssl), ed25519/ML-DSA included by default | `3a21713` `314c2da` |
| 1188 | Let PreTlsProcess attach per-connection data that is readable from the Session | open issue | Useful feature | Patched: SocketDigest::extensions (read via Session::digest()) | `bb19b34` |
| 1186 | Expose downstream requests that Pingora rejects before any `ProxyHttp` callback | open issue | Useful feature | Mostly already present (PR #1004: custom response for malformed request headers); the rest needs a trait API change — not done |  |
| 1185 | body_bytes_sent() returns zero when a client disconnects partway through a response | open issue | Bug affecting edge | Already present (PR #1184) |  |
| 1177 | LoadBalancerGroup never becomes ready if one-shot discovery fails once | open issue | Not relevant | Not done: edge does not use LoadBalancerGroup (own upstreams) |  |
| 1174 | HTTP/2 uploads to a pingora server are capped at ~64 KB per round trip | open issue | Bug affecting edge | Patched: 1 MiB/4 MiB window (PR #1179, already present) made configurable + auto-growing by BDP (`http2_*_window_size`, `http2_adaptive_window`) | `b235f82` `314c2da` |
| 1171 | TinyUFO: frequency sketch uses log2(n) rows, which makes puts slow and the sketch huge | open issue | Bug affecting edge | Backport of PR #1172 (4-row sketch) | `9e43015` |
| 1170 | Support HTTP/2 informational response sending | open issue | Useful feature | Patched: 1xx (103/100) sent over HTTP/2; directive `early_hints` | `b235f82` `314c2da` |
| 1169 | Support for non-X509 certificates | open issue | Bug affecting edge | Patched: no more panic when a credential is not X.509; RFC 7250 raw public keys for upstreams (rustls, `proxy_ssl_trusted_public_key`). Limits: the listener side does not offer RPK (browsers do not support it); the openssl/boringssl backends have no RPK | `3a21713` `314c2da` |
| 1156 | rustls: empty SNI fails with InvalidDnsNameError instead of connecting without SNI | open issue | Bug affecting edge | Already present (PR #1157) |  |
| 1155 | Add a separate deadline for HTTP/1 upstream response headers | open issue | Useful feature | Patched: PeerOptions::response_header_timeout + `proxy_header_timeout` (HTTP/1; HTTP/2 upstream not yet: edge does not use h2 upstream) | `583d16e` `314c2da` |
| 1153 | rustls: verify_cert/verify_hostname ignored for custom Peers without get_peer_options() | open issue | Bug affecting edge | Already present (PR #1154) |  |
| 1149 | Add an Extensions field to PeerOptions | open issue | Useful feature | Already present (PR #1150 in vendor); reuse-hash docs added per the latest PR revision | `3a21713` |
| 1145 | chrono 0.4.45 | open issue | Not relevant | Dependency; edge manages its own lock |  |
| 1144 | Let services share a runtime | open issue | Not relevant | Not done: edge runs one service per listener, no shared runtime needed |  |
| 1143 | HTTP/1 body writer: Content-Length bodies are not flushed until the last byte, so slow downloads stall | open issue | Bug affecting edge | Already present (PR #1147) |  |
| 1141 | rustls counterpart of upstream_tls_verify_callback | open issue | Not relevant | Not needed: since v1.4.0 edge verifies upstream certificates itself with rustls (`proxy_ssl_verify`, default on; `proxy_ssl_trusted_certificate`, `proxy_ssl_name`); before v1.4.0 verification was off |  |
| 1140 | HTTP/2 responses that end in trailers never reach response_body_filter with end_of_stream = true | open issue | Bug affecting edge | Not done: PR #1166 conflicts heavily; only affects HTTP/2 trailers (gRPC) — edge does not proxy gRPC yet. Needs a decision if gRPC is enabled |  |
| 1139 | No way to set an upgraded tunnel's read timeout, or end it from the application | open issue | Not relevant | Not done: websocket tunnels already follow read/write timeouts (reference behaviour) |  |
| 1134 | Make connector tests independent of TEST-NET and Class E addresses | open issue | Not relevant | Upstream internal tests |  |
| 1133 | RUSTSEC-2026-0543: chrono is unmaintained | open issue | Not relevant | chrono is used in edge for logging; no vulnerability, only an unmaintained notice — monitoring |  |
| 1131 | Replace Chrono in cached HTTP Date formatting with existing httpdate dependency | open issue | Not relevant | Same as #1133 |  |
| 1130 | Cache miss is never finished when an HTTP/2 upstream sends END_STREAM in a separate frame and the downstream is HTTP/1.1 with Content-Length | open issue | Not relevant | pingora-cache not used (edge has its own cache) |  |
| 1129 | Support async private key operations in the BoringSSL TLS handshake (WANT_PRIVATE_KEY_OPERATION) | open issue | Not relevant | BoringSSL only |  |
| 1128 | Make connection info available to TLS callbacks that run before certificate_callback | open issue | Not relevant | OpenSSL TLS callback; edge picks certs with its own rustls selector |  |
| 1125 | Let an application gracefully shut down (GOAWAY) a single downstream HTTP/2 connection | open issue | Useful feature | Already present (PR #1126) |  |
| 1114 | [bug] Upstream TLS connector never resumes sessions: each new upstream connection does a full handshake | open issue | Not relevant | rustls already does session resumption by default (store shared when ClientConfig is cloned); PR #1118 is OpenSSL/BoringSSL only |  |
| 1110 | Support mbrotli and mzstd as alternative backends for `br` and `zstd` response compression | open issue | Not relevant | Edge only compresses with gzip |  |
| 1104 | pingora-limits: Rate panics on subtract overflow when threads race to reset it | open issue | Not relevant | pingora-limits not used |  |
| 1100 | Tests: five load balancing, pool and eviction behaviours the unit tests don't pin down | open issue | Not relevant | Tests |  |
| 1087 | Retry buffer truncates at 64 KiB: request bodies above it can never be retried | open issue | Not relevant | Edge only retries on connect errors (body not yet sent); PR #1070 conflicts |  |
| 1064 | HeaderSerde round-trip drops HTTP version and custom reason phrase | open issue | Not relevant | header-serde not used |  |
| 1063 | range_header_filter ignores Range when the range count equals max_multipart_ranges | open issue | Not relevant | range_header_filter only runs inside pingora-cache (not used) |  |
| 1058 | RUSTSEC-2024-0449: unsafe-libyaml is unmaintained | open issue | Not relevant | Dependency of pingora-core (serde_yaml) — only reads YAML config, not used by edge |  |
| 1057 | RUSTSEC-2024-0436: paste - no longer maintained | open issue | Not relevant | Dependency notice |  |
| 1056 | Per-peer CA is not part of the connection-reuse key | open issue | Not relevant | Edge does not set a per-peer CA |  |
| 1055 | HTTP/1 body writer does not treat 205 Reset Content as bodyless | open issue | Bug affecting edge | Not done: PR #1065 closed without merge, no official fix yet; only affects upstreams returning 205 with a body (rare) |  |
| 1053 | msrv: MSRV is now 1.88.0 | open issue | Not relevant | MSRV |  |
| 1050 | HTTP/1.1 websocket upgrade closed right after the 101 when the 101 is read before the request's end of body | open issue | Bug affecting edge | Already present (8f6abe2 in vendor; 69b58ed on main only adds tests/comments) |  |
| 1049 | Add cargo-fuzz targets for the HTTP/1 downstream request parser | open issue | Not relevant | Fuzzing |  |
| 1045 | Expose HTTP/1.1 half-close tolerance (set_abort_on_close) via server configuration | open issue | Not relevant | Not needed |  |
| 1044 | H2 upstream: upstream_body_bytes_sent is never populated (no body_bytes_sent on the HTTP/2 client session) | open issue | Not relevant | Edge does not use h2 upstream |  |
| 1042 | HTTP/1 client TE parsing diverges from CPython http.client when multiple Transfer-Encoding headers are present (GHSA-hj7x sibling) | open issue | Bug affecting edge | Already present (PR #1109) |  |
| 1040 | pingora-limits: Estimator::incr panics on overflow with overflow checks enabled | open issue | Not relevant | pingora-limits not used |  |
| 1033 | cache: background stale-while-revalidate subrequest fails for HTTP/2 downstream sessions | open issue | Not relevant | Already present (PR #1043); pingora cache not used |  |
| 1032 | [bug] Health checks have no total deadline: an endless response body stalls the load balancer | open issue | Not relevant | Edge has its own health check (TCP connect, 2s timeout) |  |
| 1031 | [bug] Downstream HTTP/2 response-body writes have no deadline: a never-reading client parks the stream forever | open issue | Bug affecting edge | Patched on the edge side: `send_timeout` → session write_timeout (HTTP/1.1 + HTTP/2) | `3c69672` |
| 1029 | [bug] Downstream HTTP/2 request-body reads have no deadline: stalled streams defeat h2_idle_timeout | open issue | Bug affecting edge | Patched: read timeout for downstream HTTP/2 bodies; edge applies `client_body_timeout`/`send_timeout` (previously not applied) | `3c69672` |
| 1028 | [bug] HTTP/2 readiness reads have no deadline: a silent peer parks the connection forever | open issue | Bug affecting edge | Already present (PR #1030 in vendor) |  |
| 1024 | HTTP/2 connections leak when reused_http_session() races with release_http_session() | open issue | Bug affecting edge | Already present (PR #1025) |  |
| 1022 | pingora-core: unsound `setenv` during upstream TLS connector initialization can free `environ` under concurrent readers | open issue | Not relevant | OpenSSL only |  |
| 1014 | Add creates.io READMEs for all crates | open issue | Not relevant | Documentation |  |
| 1013 | Brotli response compression never finishes the stream (flush instead of finish), strict decoders reject every `br` body | open issue | Not relevant | Edge only does gzip (brotli not used) |  |
| 1010 | Add a per-frame HTTP/2 observation hook to Pingora | open issue | Not relevant | Not needed |  |
| 1006 | Zero-weight backend panics KetamaHashing and kills the load balancer's background update task | open issue | Not relevant | Ketama not used |  |
| 999 | connectors tests connect to the real 1.1.1.1, so the suite cannot run without internet access | open issue | Not relevant | Upstream internal tests |  |
| 994 | ConnectionFilter has no end-of-connection hook, so downstream connections can be counted starting but never ending | open issue | Not relevant | Not needed |  |
| 993 | Expose configurable HTTP/1 request-header parser admission limits | open issue | Useful feature | Not done: commit 5641e50 (parser limits) is large and conflicts; current header limits are sufficient. Needs a decision |  |
| 992 | Add an overall upstream response-header deadline distinct from read_timeout | open issue | Useful feature | Patched together with #1155 (absolute deadline, not reset by reads or 1xx) | `583d16e` |
| 988 | Report actual listener addresses after binding | open issue | Not relevant | Not needed |  |
| 984 | Security audit workflow still filters pushes to master | open issue | Not relevant | Upstream CI |  |
| 980 | Upstream timeouts (connect/read/write) synthesize 502 instead of 504 in fail_to_proxy's default status mapping | open issue | Bug affecting edge | Already present (PR #1148) + edge maps 504 itself |  |
| 978 | Hold final response headers until an async body verdict is ready | open issue | Not relevant | Not needed |  |
| 963 | closes_only_unclaimed_fds is racy: it asserts a closed fd number is invalid, but other test threads reuse it | open issue | Not relevant | Tests |  |
| 955 | feat(rustls): Expose negotiated key exchange group in SslDigest | open issue | Useful feature | Already present in another form (KxGroup in SslDigestExtension) |  |
| 951 | Allow 'response_body_filter' to end the downstream response cleanly after the current chunk | open issue | Not relevant | Not needed |  |
| 946 | HTTP/1 upgrade torn down when the upstream's 101 is read before the request's empty body | open issue | Bug affecting edge | Already present (8f6abe2) |  |
| 933 | Subrequest response finish can lose the terminal Done task if cancelled under channel backpressure | open issue | Not relevant | pingora-cache not used |  |
| 932 | Streaming partial cache reads can treat a cancelled cache writer as clean EOF | open issue | Not relevant | pingora-cache not used |  |
| 931 | RTCache lookup cancellation can leave same-key requests blocked on a stale coalescing lock | open issue | Not relevant | pingora-cache not used |  |
| 930 | Is there any plan to implement an io-uring based gateway | open issue | Not relevant | io_uring — no |  |
| 927 | Finishing TODO in pingora-core rustls listeners to avoid panicking | open issue | Not relevant | Edge uses its own Acceptor::from_selector, does not go through this panic path |  |
| 925 | Finishing TODO in pingora-header-serde for checking if path is a file + avoiding panics | open issue | Not relevant | header-serde |  |
| 921 | Avoid panics by removing unwraps during HttpPeer and HttpHealthCheck initialization | open issue | Not relevant | Edge builds HttpPeer from an already-resolved SocketAddr, no DNS unwrap (also with `server … resolve`, v1.4.0: names are resolved by edge's own periodic task) |  |
| 919 | Malformed HTTP requests bypass ProxyHttp layer, preventing custom error handling and logging | open issue | Useful feature | Already present (PR #1004) |  |
| 906 | RUSTSEC-2026-0173: proc-macro-error2 is unmaintained | open issue | Not relevant | Dependency |  |
| 892 | HTTP/2 multiple Cookie headers not concatenated when proxied to HTTP/1.1 upstream (RFC 9113 §8.2.3) | open issue | Bug affecting edge | Patched in edge: multiple Cookie fields (h2/h3) joined with "; " when sent to an HTTP/1.1 upstream | `314c2da` |
| 889 | RUSTSEC-2024-0388: `derivative` is unmaintained; consider using an alternative | open issue | Not relevant | Dependency |  |
| 883 | Reusable virtual L4 streams | open issue | Not relevant | Not used |  |
| 875 | Update prometheus Dependency to Resolve Vulnerability (Currently Locked to 0.13.x) | open issue | Not relevant | prometheus crate not used (own metrics) |  |
| 873 | Allow status-code-driven upstream retries via a ProxyHttp hook | open issue | Not relevant | Edge handles proxy_next_upstream itself |  |
| 866 | HTTP/1.1 upstream keep-alive lost when following 3xx via `response_filter` error + outer retry loop | open issue | Bug affecting edge | Already present (PR #952) |  |
| 852 | response_body_filter not called after overriding 204/304 status in response_filter | open issue | Not relevant | Not done: PR #853 conflicts; edge's gzip module does not depend on the body filter for 204/304 |  |
| 841 | SSE (Server-Sent Events) response body not flushed to downstream on macOS | open issue | Not relevant | macOS |  |
| 838 | TLS: structured certificate selection result for async certificate callbacks | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 834 | feat: implement TlsAcceptCallbacks support for rustls backend | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 832 | Support dynamic certificate selection (SNI) in rustls backend by accepting ServerConfig | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 831 | Make response_body_filter async to support async operations | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 804 | Draft Feature: Convert APIs using `&str` for addresses to `ToSocketAddr` | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 786 | Feature Request: TLS Handshake Completion Callback | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 779 | Make serde_yaml optional or configurable | open issue | Not relevant | Dependency / advisory of an upstream crate that is not on edge's runtime path |  |
| 776 | Inconsistency in the behavior of session.req_header().uri | open issue | Not relevant | Ergonomics |  |
| 775 | Provide TlsRef details to HTTP/2 requests | open issue | Not relevant | Not needed |  |
| 768 | TinyUfo: evict race condition updating weights | open issue | Bug affecting edge | Backport of PR #823 (TinyUFO vendored) | `9e43015` |
| 721 | Replace once_cell dependency with std LazyLock and OnceLock | open issue | Not relevant | Dependency |  |
| 704 | Add way to swap Flate2 feature zlib-ng => zlib-rs | open issue | Not relevant | Dependency |  |
| 703 | Feature Request: Using rustls, add support for verify_cert and verify_hostname | open issue | Bug affecting edge | Already present (PR #1154) |  |
| 694 | ExecutionPhase after server runtime has been created could usefully include current Tokio runtime handle. | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 690 | Feature Request: Dynamic listener updates without SIGHUP restart | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp). v1.4.0: `hitechcloud-edge run` reloads on file changes without SIGHUP (socket hand-over) |  |
| 686 | `ProxyHttp` types don't implement `Debug` trait | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 676 | Unclear how to get request host | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 674 | Never send incorrect requests to upstream servers, ever. | open issue | Not relevant | General discussion |  |
| 673 | Full pipelining support | open issue | Not relevant | Pipelining present since 0.9.0 |  |
| 667 | failure to bind listening socket not handled | open issue | Not relevant | Bind failure: edge checks before starting |  |
| 653 | Question: how to dynamically route a request to an instance of HttpProxy<SV>? | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 647 | Provide `ProxyHttp` method to take ownership of the `downstream_session` in case of skipping proxying (`response_sent`) | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 636 | Prometheus not show any values in http://localhost:1234/metrics | open issue | Not relevant | Docs / question |  |
| 619 | Feature Request: Automatic In-Memory TLS Certificate Reload Based on File Changes | open issue | Not relevant | Edge hot-reloads (fd hand-over); v1.4.0: `hitechcloud-edge run` does it automatically when certificate files change |  |
| 611 | Support loading TLS certificates from in-memory strings | open issue | Not relevant | Edge loads certs itself |  |
| 607 | Contributing new TLS implementation (s2n-tls) | open issue | Not relevant | Platform/backend not used |  |
| 602 | Adopt Criterion.rs for Benchmarks | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 601 | Add `Cargo.lock` | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 598 | pingora-core brings in tokio's test-util feature flag | open issue | Not relevant | Dependency / advisory of an upstream crate that is not on edge's runtime path |  |
| 594 | Feat: Server TLS Certificate bundle + SNI based resolver | open issue | Not relevant | Edge has its own SNI selector |  |
| 591 | Github CI test failed on case of test_eviction in pingora-memory-cache | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 588 | Security Visibility | open issue | Not relevant | Docs / question |  |
| 587 | Add associated type and methods to the DynamicCert and ProxyHttp trait for retrieving and reusing meta info of the stream | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 571 | Enable to close tcp socket for stale websocket connection | open issue | Not relevant | Already present (PR #1127 raw fd) |  |
| 570 | Result from a DNS lookup or similar operation causes panic | open issue | Not relevant | Edge resolves upstreams at config load, or periodically with `server … resolve` (v1.4.0; a failed lookup keeps the previous addresses, no panic) |  |
| 568 | sfv 0.11 breaks pingora cargo build | open issue | Not relevant | Dependency / advisory of an upstream crate that is not on edge's runtime path |  |
| 566 | Allow mutable reference gathering for custom ShutdownSignalWatch implementation | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 547 | Be able to get the SNI from the HTTP filter context | open issue | Useful feature | Already present (PR #880) |  |
| 546 | windows cargo run sample demo fail | open issue | Not relevant | Platform/backend not used |  |
| 545 | Create an example of constructing a load balancer with extensions included | open issue | Not relevant | Docs / question |  |
| 527 | Version of `sentry` dependency is 2 years old, many releases behind | open issue | Not relevant | Dependency / advisory of an upstream crate that is not on edge's runtime path |  |
| 523 | Issue with Compression of Response Body | open issue | Not relevant | Own compression |  |
| 513 | Incorrectly parsing gRPC-Web requests to native gRPC | open issue | Not relevant | gRPC-Web not used |  |
| 509 | Performance: remove async-trait | open issue | Not relevant | Dependency / advisory of an upstream crate that is not on edge's runtime path |  |
| 506 | Question - How to configure stream-level read and write timeouts for downstream connections? | open issue | Useful feature | Patched in edge: client_body_timeout/send_timeout | `3c69672` |
| 499 | Enable Pigora HttpServer Apps to stream Http Body. | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 498 | When I attempt to issue an HTTP Redirect from request_filter the connection hangs | open issue | Not relevant | Documentation |  |
| 492 | Support running `Server` without `std::process::exit` | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 491 | Is it possible to terminate iteration early in HttpModule | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 483 | Looking forward to pingora ssl supporting more functions. | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 481 | pingora-http test fails on patched_http1 feature | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 476 | pingora-http incorrectly handling URI with host | open issue | Not relevant | Edge builds upstream URIs itself |  |
| 474 | RTCache is prone to lookup storms on failure | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 473 | Add RTCache::remove | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 470 | Is it possible to cache based on request body? | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 466 | Make MAX_RETRIES configurable | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 465 | Can the `BackgroundService`  support a `&mut self` reference? | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 462 | Path rewriting utility function | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 460 | Examples not reproducible | open issue | Not relevant | Docs / question |  |
| 447 | Support for Configurable Timeout for Downstream Connections in HTTP/1.1 | open issue | Useful feature | Same as #506 | `3c69672` |
| 421 | More fields in `SslDigest` | open issue | Not relevant | Edge already has the $ssl_* variables it needs |  |
| 408 | Inspecting or modifying bodies requires at least one deep copy.  Make changes so that deep copy is not required | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 386 | `proxy_upstream_filter` return value has opposite meaning | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 381 | session.respond_error with custom headers | open issue | Not relevant | Edge has its own error pages |  |
| 374 | Start server on arbitrary free port or uds address | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 354 | Trait methods should not take patterns like `mut IDENT` as arguments | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 347 | Add async modifier for ProxyHttp::response_body_filter  | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 334 | Is it any future plan to make http_proxy crates able to proxy a TCP backend like redis? | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 331 | Daemonize should have a configurable working path | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 328 | Upgrade retries should be configurable | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 321 | Error "Fail to proxy: " is unable to be suppressed with suppress_error_log | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 317 | Support proxy tcp traffic | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 316 | How to get additional input when call new_ctx? | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 315 | Feature Request : MMAP / shm for tinyufo to be shared and used by other processes.  | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 314 | Allow cancelling caching when all downstreams disconnect prematurely | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 302 | [Doc] PeerOptions missing field documentation | open issue | Not relevant | Docs / question |  |
| 297 | Implement TCP Connection IP allowlist/blocklist in Pingora | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 276 | `LoadBalancer` and `Backends` interface are `SocketAddr` oriented, while `ProxyHttp::upstream_peer()` is `HttpPeer` oriented | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 266 | support request Mirroring? | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 258 | How-to doc for telemetry | open issue | Not relevant | Docs / question |  |
| 253 | example of web server uses only single thread, show examples that uses all thread in multi threaded of...  | open issue | Not relevant | Docs / question |  |
| 237 | OpenTelemetry with Tracing Integration for HttpProxy | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 232 | ServerConf::from_yaml() & Co. should be implemented via a trait | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 230 | pinogra_core::protocols::http get back the underlying stream | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 225 | Support observe backend health status | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 222 | Support DNS Discover  | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams). Done in edge v1.4.0: `server … resolve` + `resolver_interval` |  |
| 213 | Support more tcp socket option | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 212 | Potential memory leakage issues in ConnectionPool | open issue | Bug affecting edge | Fixed in 0.9.0 (#748 closed) |  |
| 210 | Disk cache | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 202 | Disable Chunk Encoding by Config | open issue | Not relevant | Not needed |  |
| 200 | Pingora In Front Of HTTP/HTTPS Proxies | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 195 | Implement the smooth weighted round-robin balancing for pingora. | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 189 | Handling of RFC7540 8.1.2.5 specification | open issue | Bug affecting edge | Same as #892 | `314c2da` |
| 187 | Guidelines for river and pingora frontend issues | open issue | Not relevant | Docs / question |  |
| 183 | IP addresses are often specified as `String`/`&str` | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 182 | File Paths are often specified as `String`/`str`, and file paths may not be UTF-8 | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 178 | Documentation for cache-related proxy filters | open issue | Not relevant | Docs / question |  |
| 171 | Support of SCGI protocol and connect upstream via unix domain socket file | open issue | Not relevant | UDS upstreams not used |  |
| 162 | Introduce real-world trace datasets for hit rate testing | open issue | Not relevant | Docs / question |  |
| 161 | Automatic DNS certificate generation via CloudFlare API (CF_API_TOKEN) | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 160 | implement zerocopy read/write on Stream with splice | open issue | Not relevant | Performance, not done (risky) |  |
| 159 | Support starting a `Server` with a `ServerConf`, and make `ServerConf` fields public | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 154 | Run forever supports not exit progam | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 144 | Implement least connection load balancing algorithm | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 137 | Add implementation of Storage based on pingora_memory_cache crate to use in HttpProxy | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 133 | Implement the FastCGI protocol | open issue | Not relevant | Edge has its own FastCGI |  |
| 132 | HAProxy PROXY protocol v1/v2 support | open issue | Useful feature | Done in v1.4.0: `listen … proxy_protocol` (v1/v2, own implementation on the #1003 pre-TLS callback + #1188 extensions), `real_ip_header proxy_protocol` |  |
| 125 | Header Availability with HTTP and HTTPS Request | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 122 | Add phase link in QuickStart. | open issue | Not relevant | Docs / question |  |
| 119 | SSL connection metadata should be available to request filters | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 110 | Optimize memory cache's singleflight performance | open issue | Not relevant | pingora-cache / memory-cache not used (edge has its own cache) |  |
| 109 | Consider Vec<Backend> over BTreeSet<Backend> in pingora::lb::selection::BackendSelection to preserve upstream order | open issue | Not relevant | Pingora load balancer not used (edge has its own upstreams) |  |
| 95 | HTTP3/QUIC Support | open issue | Not relevant | Edge has its own HTTP/3 (quinn) |  |
| 94 | monoio for pingora | open issue | Not relevant | Platform/backend not used |  |
| 92 | Suggestion for Simplifying Module Organization | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 87 | Include rate limiting documentation | open issue | Not relevant | Docs / question |  |
| 51 | Use GCD to reduce memory usage for WRR | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 47 | Replace BLAKE-2 with BLAKE-3 | open issue | Not relevant | API feature/ergonomics not needed by edge (edge builds its own logic on ProxyHttp) |  |
| 41 | Kubernetes Ingress Controller | open issue | Not relevant | Platform/backend not used. Edge v1.4.0 ships its own ingress controller MVP (`hitechcloud-edge-ingress`, see [Kubernetes](kubernetes.md)) |  |
| 40 | serve static file | open issue | Not relevant | Edge has its own static file serving |  |
| 17 | proxy-wasm support | open issue | Not relevant | Platform/backend not used |  |
| 1142 | HTTP/1.1 proxy: upgraded (WebSocket) tunnel closes right after the 101 when the pre-upgrade body end marker is read late | closed issue after 0.9.1 | Bug affecting edge | Duplicate of #1050; already present (8f6abe2) |  |
| 1119 | pingora-core does not compile on 32-bit Windows (i686-pc-windows-msvc): from_raw_socket(fd as u64) | closed issue after 0.9.1 | Not relevant | 32-bit Windows |  |
| 1115 | [bug] H2 upstream RST_STREAM(NO_ERROR) after an early response closes the downstream connection | closed issue after 0.9.1 | Bug affecting edge | h2 upstream only (PR #1116 merged into main); edge does not use h2 upstream — not done |  |
| 1086 | RUSTSEC-2026-0400: Use-after-free of a dictionary after a one-shot call on a context with an open stream | closed issue after 0.9.1 | Not relevant | zstd (already bumped in 0.9.1) |  |
| 1085 | RUSTSEC-2026-0399: Use-after-free through `init_using_cdict` and `init_using_ddict` | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1084 | RUSTSEC-2026-0396: `Seekable` reads a NULL or out-of-bounds seek table | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1083 | RUSTSEC-2026-0401: Out-of-bounds read in `train_from_buffer` when sample sizes overflow | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1082 | RUSTSEC-2026-0402: Heap buffer overflow in `CCtx::try_clone` on a multithreaded context | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1081 | RUSTSEC-2026-0406: Use-after-free when changing a multithreaded context with an unfinished frame | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1080 | RUSTSEC-2026-0404: Double free in `DCtx::try_clone` | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1079 | RUSTSEC-2026-0405: Out-of-bounds read with an out-of-range `InBuffer::pos` | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1078 | RUSTSEC-2026-0397: `OutBuffer::around_pos` exposes uninitialized memory | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1077 | RUSTSEC-2026-0395: Use-after-free with `CParameter::StableInBuffer` | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1076 | RUSTSEC-2026-0403: Uninitialized memory exposed when streaming decompression of a legacy frame fails | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1075 | RUSTSEC-2026-0398: `Seekable::decompress` sets a `Vec` length beyond its capacity for offsets past the end | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1074 | RUSTSEC-2026-0391: Data from an abandoned stream leaks into the next stream on a reused context | closed issue after 0.9.1 | Not relevant | zstd |  |
| 1072 | Update pingora-header-serde zstd requirements for RustSec advisories | closed issue after 0.9.1 | Not relevant | zstd already bumped in 0.9.1 |  |
| 1069 | RUSTSEC-2026-0387: Multiple timing variability issues in operations intended to be constant-time | closed issue after 0.9.1 | Not relevant | Advisory for a test-dependency crate |  |
| 1062 | RUSTSEC-2026-0381: Bundled root certificates allow trust in distrusted emSign intermediates | closed issue after 0.9.1 | Not relevant | webpki-roots: edge uses webpki-roots 1.x |  |
| 1061 | RUSTSEC-2026-0382: Certificate verification may accept distrusted intermediates | closed issue after 0.9.1 | Not relevant | Same as #1062 |  |
| 1059 | Panic "capacity must be greater than zero" on first accepted connection with tokio 1.54 | closed issue after 0.9.1 | Bug affecting edge | Already present in 0.9.1 |  |
| 1020 | h1: body read buffer lives for the whole request and is 64 KiB regardless of Content-Length | closed issue after 0.9.1 | Bug affecting edge | Already present (f8ecae9) |  |
| 1018 | docs.rs page failed to build for 0.9.0 | closed issue after 0.9.1 | Not relevant | docs.rs |  |
| 1015 | Link to the user guide from the docs.rs | closed issue after 0.9.1 | Not relevant | Documentation |  |
| 981 | current_handle() can return a NoStealRuntime that has already shut down | closed issue after 0.9.1 | Bug affecting edge | Already present (0358ae7) |  |
| 1183 | Pingora Proxy Manager — a self-hosted management panel built on Pingora | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 1093 | Plans to move the rustls backend out of experimental? | discussion | Useful feature | Client-side rustls TODOs: sigalgs (done), panic on non-X.509 certs (fixed); upstream CRL/OCSP: not done (edge has upstream verify off) | `3a21713` |
| 789 | Use of threads and version | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 774 | How to Create an HttpPeer with Rustls and Self-Signed Certificates | discussion | Not relevant | rustls + self-signed question: edge has upstream verify off |  |
| 1111 | A file system cache implementation for Pingora | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 1099 | Technical write-up for CVE-2026-105299 | discussion | Not relevant | CVE-2026-105299 (GHSA-vx4q-2c55-cvmg, Connection header) fixed in 0.9.0; edge filters hop-by-hop + Connection: close itself |  |
| 886 | Use TangleGuard to show the internal code structure | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 900 | Fallible BackgroundService | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 835 | Looking for review help on community-maintained features | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 517 | Broadcasting a request to multiple upstreams | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 641 | Pattern for dynamically adding new listeners/services | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 802 | Pingora Guide | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 656 | Feature Request: Investigate JA4 Fingerprint Calculation via SSL/TLS Handshake Data in Pingora | discussion | Useful feature | Groundwork: #1188 extensions for ClientHello data; JA4 not done yet (needs a decision) | `bb19b34` |
| 762 | if early_request_filter  can return Result<bool>,just like request_filter? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 725 | More flexible load balancer selector | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 722 | Is there anyone willing to do mentoring? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 714 | Reverse Proxy Similar to [classic server] | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 709 | Unit testing proxy | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 700 | How to use pingora cache | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 698 | LB: set a backend health | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 376 | Runtime flavours | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 664 | Failed to send upstream header to pipe cause: channel closed | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 661 | ProxyHttp and websocket proxy | discussion | Not relevant | Websocket: already present |  |
| 662 | "Upstream" vs. "Downstream" Terminology | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 639 | Stop pingora in background service | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 633 | `request_body_filter` not working in `HttpModule` | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 503 | Simple Reverse Proxy Doesn't Work (HTTP/1.1 502 Bad Gateway) | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 627 | I got error "UnsupportedCertVersion" when using rustls. | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 620 | How to implement health checking (readiness, liveness) for pingora server? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 614 | Which trait for implementing websockets inside pingora? | discussion | Not relevant | Question |  |
| 589 | Pingora memory cache types | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 584 | Stopping a daemon via cli | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 581 | Getting "Connection refused" when connects ARE successfull | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 550 | Easier way to return grpc (h2c) status in response in `request_filter`? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 520 | rustls ready for production? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 490 | I want to find the best practices for recording access logs in Pingora. | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 486 | ssl hw offloading | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 478 | Pass redis connection to HttpProxy | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 472 | Downstream handshake error TLSHanshakeFailure context: TLS accept() failed: unexpected EOF | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 453 | The purpose of the examples folders | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 459 | Relationship between ServerApp and ProxyHttp | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 440 | How to do upgrades in a containerized environment | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 439 | How Do you Dynamically Add and Remove Backends from upstream without shutting down the pingora http service? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 428 | How does pingora implement zero downtime reload? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 426 | issue | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 417 | How to Add Custom CLI Flags/Options? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 418 | whats the performance penalty like for read/write in compact mode for tinyufo? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 379 | Evaluate using Profile-Guided Optimization (PGO) | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 366 | Retrieve an entry from pingora-lru | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
| 365 | How to setup a multi-node pingora cluster ? | discussion | Not relevant | Q&A / project showcase, no bug to patch |  |
