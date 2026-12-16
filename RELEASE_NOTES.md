> **English** | [Tiếng Việt](RELEASE_NOTES.vi.md)

# hitechcloud-edge v1.7.0

Security and identity. Every new feature is **off by default**: an existing configuration keeps its behaviour.

- **CrowdSec bouncer** (module `http.security.crowdsec`): `crowdsec_lapi <url> api_key_file=…` pulls the decisions
  stream of a CrowdSec Local API (full set at start, then changes every `interval`), `crowdsec on` checks the client
  address after the real IP rules — so it works behind a CDN or WAF, unlike a firewall bouncer — against `Ip` and
  `Range` decisions (IPv4/IPv6, at most 1,000,000), `crowdsec_status` (default 403). `captcha` decisions go to the bot
  challenge when it is enabled. `failure_mode=open` (default) keeps the last decisions while the LAPI is unreachable;
  `failure_mode=closed` answers 503 once they are older than `max_stale`. `$crowdsec_decision`, metrics
  `hitechcloud_edge_crowdsec_*`.
- **Bot challenge** (module `http.security.challenge`): `bot_challenge js | pow [difficulty=N]` serves a small page
  that proves JavaScript runs (or solves a SHA-256 proof of work), then sets an HMAC-signed clearance cookie bound to
  the client network, User-Agent and host (`bot_challenge_secret_file`, `bot_challenge_ttl`); exemptions
  (`bot_challenge_exempt`) and verified crawler ranges (`bot_challenge_verified_ranges`, the JSON published by search
  engines or CIDR lists). `$bot_challenge`, `$bot_verified`, `hitechcloud_edge_bot_challenge_total{result}`.
- **Distributed rate limiting**: `limit_req_zone … backend=redis://[user@]host[:port][/db]` (with
  `backend_password_file`, `backend_timeout` default 50 ms, `backend_prefix`) keeps the zone in Valkey/Redis, shared
  by every process and machine using it: the same leaky bucket as local zones, run by one Lua script per request and
  backend with the server's clock. When the backend does not answer in time the zone's local state decides (the
  request is still limited). Metrics `hitechcloud_edge_limit_req_backend_*`.
- **JA4 TLS fingerprints**: `$ja4` and `$ja4_r` (raw), computed from the ClientHello of TCP TLS listeners (also
  after the PROXY protocol), only when the configuration references them or with `ja4 on;`; usable in `log_format`,
  `map`, `if`, limit keys, headers, and as the firewall field `tls.ja4`. JA4H and the other JA4+ methods are under a
  non-open-source licence and are not provided (`$ja4h` warns at load time).
- **OpenID Connect** (module `http.auth.oidc`): `oidc_provider` (discovery, `client_secret_basic|post`) and
  `auth_oidc <provider>`: authorization code flow with PKCE, `state` and `nonce`, ID token validation (JWKS with key
  rotation, or the client secret for HS*), an encrypted session cookie (JWE `dir`/`A256GCM`,
  `oidc_cookie_key_file`), `auth_oidc_claim_header`, `auth_oidc_require` (403), `$oidc_claim_*`, logout through the
  provider's `end_session_endpoint`. Non-browser requests get 401. Metrics `hitechcloud_edge_oidc_*`. JWE
  decryption (`dir`, `A128KW`/`A256KW`, `RSA-OAEP(-256)`, `ECDH-ES(+A*KW)` with GCM and CBC-HMAC) is also used by the
  JWT module for encrypted tokens.
- **Envoy-compatible external services**: `ext_authz grpc://… | grpcs://…` (`envoy.service.auth.v3` Check:
  header mutations, denied responses, `with_request_body`, `ext_authz_context`, `failure_mode_allow`) and the HTTP
  variant `ext_authz http[s]://host[/prefix]` (the request replayed to the service; 200 allows,
  `allowed_upstream_headers`; any other answer goes to the client); `ext_proc grpc://…`
  (`envoy.service.ext_proc.v3` streaming: request headers, buffered request body, upstream response headers,
  immediate responses). Metrics `hitechcloud_edge_ext_authz_*`, `hitechcloud_edge_ext_proc_*`.
- **Module API**: `edge-api` 0.1.4 adds `Hooks::upstream_response_hook` / `on_upstream_response` (asynchronous hook on
  the upstream response header).

Behaviour changes: none for existing configurations. `limit_req_zone … sync` still has no effect but now logs a
warning that points to `backend=`.

Limits: TLS (`rediss://`) Valkey backends are not supported (use a local endpoint or a TLS tunnel); OIDC sessions are
not refreshed (a new login after `session_ttl`) and cannot be revoked server-side before it; `ext_proc` does not
stream bodies nor process response bodies; no CAPTCHA images (the challenge stops scripts, not headless browsers).

# hitechcloud-edge v1.6.1

Closes the gaps left open in 1.5.x–1.6.0: directives that used to warn "not implemented" now work. Nothing changes for
an existing configuration, except the first point under **Behaviour changes**.

- **Cleartext HTTP/2 from clients (h2c)**: a cleartext socket with `http2 on` (or `listen … http2`) accepts HTTP/2
  with prior knowledge next to HTTP/1.1 (the preface is recognised on the first byte that differs, so HTTP/1.1
  clients are not delayed); `h2c_upgrade on` (default off) also accepts the HTTP/1.1 `Upgrade: h2c` handshake (first
  request of a connection, without a body; its response comes back on HTTP/2 stream 1). `Upgrade: h2c` and
  `HTTP2-Settings` are never passed to upstreams.
- **gRPC**: `grpc_intercept_errors` (upstream HTTP errors go to `error_page`; the request body is read first),
  `grpc_bind`, `grpc_ssl_certificate` / `grpc_ssl_certificate_key`. The buffered gRPC path (also used when the WAF reads
  the request body) now passes trailers, bridges gRPC-Web and answers upstream failures as gRPC statuses — before,
  such calls lost their `grpc-status`.
- **Upstream connections**: `proxy_ssl_certificate` / `proxy_ssl_certificate_key` (client certificate for HTTPS
  upstreams, checked against its key at load time), `proxy_bind <address>[:port] [transparent] | off` for HTTP and
  stream (TCP and UDP) upstreams. Connections with different client certificates or source addresses are never
  shared in the pool.
- **Request rewriting**: `proxy_method`, `proxy_set_body` (variables allowed).
- **Bandwidth**: `limit_rate`, `limit_rate_after`, `$limit_rate` (`set`), the upstream's `X-Accel-Limit-Rate`, and
  `proxy_limit_rate` — for proxied responses, static files and FastCGI.
- **Circuit breaker**: `circuit_breaker max_pending=N` (requests waiting in the group's `queue`; more get 503) and
  `max_retries=N` (requests of the group retrying at the same time; beyond that the failure is answered), for HTTP and
  stream groups. Metrics `hitechcloud_edge_upstream_circuit_breaker_pending_rejected_total`,
  `_retries_rejected_total`, `_retries_active`; `hitechcloud_edge_upstream_retries_limited_total{limit="circuit_breaker"}`.
- **TLS**: `ssl_reject_handshake on` refuses handshakes for a server (typically the default server, for unknown
  names); such a server needs no certificate.
- **HTTP/3**: a GET (or HEAD, OPTIONS, DELETE, TRACE) without `Content-Length` whose end of stream arrives in a
  later packet than its headers is no longer forwarded with an empty chunked body (the edge waits up to 200 ms for
  the end of such requests).
- **Queue**: a request no longer waits out the queue timeout for a peer that is at `max_conns` but failed,
  unhealthy or ejected; it is answered at once.

Behaviour changes:

- A cleartext socket whose servers have `http2 on` now also accepts HTTP/2 with prior knowledge (as the classic
  server does). HTTP/1.1 requests are not affected.

Still not implemented (warning at load time): `ssi`, `add_trailer`, `proxy_store`, `secure_link`.

# hitechcloud-edge v1.6.0

Load balancing, gRPC, caching and TLS. An existing configuration keeps its behaviour, except for the three points listed
under **Behaviour changes**.

- **Outlier detection** (`outlier_detection` in `upstream`, HTTP and stream groups): ejects peers after consecutive
  errors or gateway errors, an error rate or a slow response header time; ejections grow with each repeat, at most
  `max_ejected` of the group and never every peer; `slow_start` again after an ejection. Events
  `upstream.peer_down|peer_up` with `"reason": "outlier"`, metrics `hitechcloud_edge_upstream_peer_ejections_total`,
  `hitechcloud_edge_upstream_peer_ejected`.
- **Circuit breaker** (`circuit_breaker max_requests=N`): refuses new requests with 503 (stream: closes the session)
  while the group has N in progress; `hitechcloud_edge_upstream_circuit_breaker_rejected_total`.
- **Traffic splitting**: `split_clients` (MurmurHash2, the same buckets as the classic server) for canary releases.
- **Mirroring**: `mirror <uri>` / `mirror_request_body` send a background copy of each request to a shadow location
  (at most 512 in flight, bodies up to 8 MiB); `hitechcloud_edge_mirror_requests_total{result}`.
- **gRPC**: `grpc_pass grpc://|grpcs://|<upstream>` over HTTP/2 (h2c or TLS, verified by default), unary and streaming
  calls, `grpc_set_header` / `_hide_header` / `_pass_header`, timeouts, `grpc_next_upstream*`; errors of the edge are
  answered as gRPC statuses (`grpc-status` 14 / 4 …); `grpc_web on` bridges gRPC-Web (binary and text) for browsers;
  `hitechcloud_edge_grpc_requests_total{status}`.
- **Cache revalidation**: `proxy_cache_revalidate on` / `fastcgi_cache_revalidate on` now work — an expired entry with
  `ETag` / `Last-Modified` is revalidated with the entry's validators (the client's own conditional headers are not
  passed on); a `304` refreshes the entry and serves it with `X-Cache: REVALIDATED`;
  `hitechcloud_edge_cache_revalidated_total{zone}`.
- **Cache purge**: `proxy_cache_purge` / `fastcgi_cache_purge <condition>` (key or `prefix*`, 204/404) and the admin API
  `POST /cache/purge`; `hitechcloud_edge_cache_purged_total{zone}`.
- **Response buffering**: `proxy_buffering on` + `proxy_buffers <n> <size>` read the upstream response ahead of a slow
  client (up to `n × size`, at most 32 MiB per response) without delaying the first byte; `proxy_buffering off`,
  `X-Accel-Buffering: no` and `text/event-stream` responses are passed on unheld, compressed chunk by chunk.
  **`proxy_read_ahead_limit`** (default `256m`) caps the read-ahead of the whole process: responses beyond it keep the
  default depth (`hitechcloud_edge_proxy_read_ahead_bytes`, `hitechcloud_edge_proxy_read_ahead_limited_total`).
- **TLS**: on-demand certificates (`acme_on_demand` with `acme_on_demand_allow` / `acme_on_demand_ask`, a rate limit
  and a cap; the handshake waits for the order up to `acme_on_demand_timeout`; `hitechcloud_edge_acme_on_demand_total`),
  OCSP stapling (`ssl_stapling`, `ssl_stapling_verify`, `ssl_trusted_certificate`, `ssl_stapling_responder`,
  `ssl_stapling_file`; `hitechcloud_edge_ocsp_response_expiry_timestamp_seconds`) and session tickets
  (`ssl_session_tickets`, default **off**, keys shared by the processes of the host and rotated every 12 hours,
  `ssl_session_ticket_key`, `ssl_session_timeout`). These directives were accepted without effect before; all of
  them are off unless configured.
- **YAML configuration**: `.yaml` / `.yml` files are read wherever a file is read (`-c`, `include`); `adapt` converts
  between `conf`, `json` and `yaml`.
- **DNS SRV discovery**: `server <name> service=<svc> resolve` builds the peers from SRV records (weights, lower
  priorities as `backup`), refreshed every `resolver_interval`.

Behaviour changes:

- With `proxy_cache_revalidate on` (it had no effect before), an expired entry that has a validator is revalidated:
  `X-Cache` / `$upstream_cache_status` say `REVALIDATED` instead of `EXPIRED` when the upstream answers 304. Entries
  without `ETag` / `Last-Modified` behave as before.
- With `proxy_buffering on` and a large `proxy_buffers`, up to that many bytes per response may be held in memory for a
  slow client (before: at most 4 chunks), within the `proxy_read_ahead_limit` budget.
- `proxy_buffering off` / `X-Accel-Buffering: no` / server-sent events: compressed responses are flushed after every
  chunk (better latency, slightly larger output).

An end-to-end test (`tests/prod_profile.rs`) runs a production-shaped configuration — HTML micro-cache with lock,
`use_stale updating`, background update and `proxy_cache_revalidate on`, large `proxy_buffers`, gzip, a FastCGI
micro-cache — and, with `EDGE_BASELINE_BIN`, compares every step with an older binary.

# hitechcloud-edge v1.5.1

Completes the parts of 1.5 that were still open. Nothing changes for an existing configuration unless one of the new
directives or parameters is used.

- **Upstream queue** (`queue <n> [timeout=60s]`): when every usable peer is at `max_conns`, up to `n` requests wait
  for a free slot instead of getting 502 at once (502 when the queue is full or the wait times out). HTTP and TCP
  stream groups. Metrics `hitechcloud_edge_upstream_queue_waiting{upstream}`,
  `hitechcloud_edge_upstream_queue_rejected_total{upstream,reason}`. Requests served through the buffered path
  (cache, `proxy_intercept_errors`, `proxy_next_upstream http_*`) now also count against `max_conns`.
- **Session persistence**: `sticky route $var …` (the first non-empty variable names the peer through the new
  `server … route=<id>` parameter) and `sticky learn create=$upstream_cookie_<name> lookup=$cookie_<name>
  zone=<name>:<size> [timeout=]` (sessions created by the upstream stay on their peer; bounded table, metric
  `hitechcloud_edge_upstream_sticky_sessions`). Both were refused before.
- **HTTPS health checks**: `health_check … tls [tls_verify=on|off] [tls_name=] [tls_trusted_certificate=]` — HTTPS
  `GET` with `uri=`, else a TLS handshake check; verified against the system trust store by default.
- **Stream proxy**: `proxy_ssl on` (TLS to the upstream: `proxy_ssl_verify` (default on), `proxy_ssl_trusted_certificate`,
  `proxy_ssl_name`, `proxy_ssl_server_name`, `proxy_ssl_certificate`/`_key`, `proxy_ssl_protocols`; the PROXY header
  goes before the handshake; a failed handshake tries the next peer), bandwidth limits `proxy_upload_rate` /
  `proxy_download_rate` (per session, variables allowed; UDP: replies paced, excess client datagrams dropped),
  `geo` in the `stream` block. These directives were accepted with a "not implemented" warning before.
- **Stream hooks for modules** (`edge-api` 0.1.3): `Instance::stream_hooks` → `StreamHooks::on_stream_connect`
  (read the session, set variables, reject) and `on_stream_close`; metrics `hitechcloud_edge_module_calls_total{phase="stream_connect"}`,
  `hitechcloud_edge_module_stream_rejects_total`. The example module gained `hello_stream_set` / `hello_stream_reject`.
  In a TCP stream server, `return` now runs after `ssl_preread` and the module hooks.
- **proxy-wasm** (feature `wasm`): request and response bodies (`wasm_filter … body=request|response|both
  body_limit=1m`: `proxy_on_request_body` / `proxy_on_response_body` once with the whole buffered body, buffer
  get/set, local responses in the body phase; a larger request body gets 413, a larger response body passes
  unchanged), `proxy_http_call` to the authorities allowed by `wasm_plugin … http_calls=` (none = refused) with
  `proxy_on_http_call_response`, timers (`proxy_on_tick`) and shared queues (`proxy_on_queue_ready`) on a root VM per
  filter, shared data CAS fixes. Metrics for HTTP calls, call errors and body overflows.
- **Module hooks for `return`**: access hooks (and wasm filters) now also run for locations that answer with
  `return` or a `rewrite … redirect`. `edge-api` 0.1.3 adds the body hooks `Hooks::request_body_limit`,
  `on_request_body`, `response_body` / `BodyFilter` (default methods; bodies are buffered only where a hook asks).

# hitechcloud-edge v1.5.0

Milestones M1–M4 of 1.5: modules, ACME, headers, compression, authentication, OpenTelemetry (M1–M3, first shipped
in v1.5.0-alpha.1) and, new in this release, the TCP/UDP proxy, the admin API, the JSON configuration, the event bus
and proxy-wasm filters (M4).

**Upgrade note:** retries to the next peer are now limited by default since 1.5.0-alpha.1 — see "Retries". Nothing
in M4 is enabled unless configured (no `stream`, `admin_api`, `event_sink` or `wasm_*` directive = 1.5.0-alpha.1
behaviour).

- **TCP/UDP proxy** (`stream { }`, [docs/en/stream.md](docs/en/stream.md)): `listen … [udp] [ssl] [reuseport]
  [proxy_protocol]`, `proxy_pass` to a group, an address, a unix socket or a `map` variable, `return`; upstream
  groups with the HTTP load balancer (`hash $remote_addr [consistent]`, `least_conn`, `random`, weights, backup,
  `max_fails`, TCP/HTTP `health_check`, `resolve`); `ssl_preread` (`$ssl_preread_server_name`, ALPN, version) with
  `map` (`hostnames`, wildcards, regex) for TLS passthrough by name; TLS termination; PROXY protocol received and
  sent (v1, or v2 with `proxy_protocol_version 2`); `proxy_connect_timeout`, `proxy_timeout`, retries,
  `proxy_responses`; `limit_conn`, `allow`/`deny`; stream access log with its own variables; metrics
  `hitechcloud_edge_stream_*`. TCP sockets are handed over on reload like HTTP ones; UDP uses SO_REUSEPORT.
- **Admin API** ([docs/en/admin-api.md](docs/en/admin-api.md)), off by default: `admin_api unix:… | 127.0.0.1:…
  token=file:…|env:…` (loopback or unix socket only, token required). `GET /config`, `POST /config/validate`,
  `POST /reload`, `GET /upstreams`, `PATCH /upstreams/<name>/peers` (drain, down, up, weight), `POST /cache/purge`
  (key, prefix, all), `GET /acme`, `GET /events`, `GET /metrics`. Every change and refused token is written to an
  audit log (`admin_audit_log`, JSON lines, the token never appears).
- **JSON configuration**: files ending in `.json` (main file or `include`) are read as the JSON form of the
  directive tree; `hitechcloud-edge adapt --from conf --to json` and back convert without changing the tree
  (round trip tested).
- **Event bus** ([docs/en/events.md](docs/en/events.md)): `cert.issued`, `cert.renewed`, `cert.failed`,
  `upstream.peer_up`, `upstream.peer_down`, `config.reloaded`, `config.failed`; sinks `event_sink log`,
  `exec PROGRAM` (JSON on stdin) and `webhook URL` (JSON POST, retries with back-off, optional HMAC-SHA256
  signature `X-Edge-Signature`); modules receive events through `edge-api`; metrics `hitechcloud_edge_events_total`,
  `_event_deliveries_total`.
- **proxy-wasm filters** ([docs/en/wasm.md](docs/en/wasm.md)), Cargo feature `wasm` (not in the release packages):
  proxy-wasm ABI 0.2.1 on wasmtime — request and response headers, local responses, plugin/VM configuration,
  properties, shared data, metrics; `wasm_plugin` requires a `sha256=` pin and sets memory, fuel and per-call deadline
  limits; `wasm_filter … fail=closed|open`. Example plugin in Rust: `examples/wasm/add-header`. Without the feature,
  `wasm_plugin`/`wasm_filter` are refused at load time.
- **Upstream peers**: run-time state (drain/down/up, weight override) used by the admin API; `available()`
  recovery after `fail_timeout`, health checks and `max_fails` now emit peer events.
- **Cache**: purge by key, prefix or all (admin API); metric `hitechcloud_edge_cache_purged_total{zone}`.
- **edge-api 0.1.2**: `Instance::on_event`, `Exchange::slot`, `ResponseHeaders::all`, contexts `STREAM`,
  `STREAM_SERVER`, `STREAM_UPSTREAM` (all with default implementations; modules built against 0.1.x keep working).

- **XDP program license**: `xdp/hitechcloud_xdp.c` is now dual-licensed MIT or GPL-2.0 (`SPDX: GPL-2.0 OR MIT`,
  license section `Dual MIT/GPL`, which the kernel accepts as GPL-compatible); a test checks the section and, where
  eBPF may be loaded, that the kernel verifier still accepts the program. See `NOTICE`.
- **License**: hitechcloud-edge is now licensed under the Apache License 2.0 (`LICENSE`, `NOTICE` with the
  third-party components). Packages install both files; the rpm metadata says `Apache-2.0` instead of `NOASSERTION`.
  CI checks the licenses of every dependency (`cargo deny check licenses`, allow-list in `deny.toml`).
- **Retries** (`proxy_next_upstream`): the default class stays `error timeout` and `POST`/`PATCH`/`LOCK` are still
  not resent once sent, but retries no longer multiply load and latency without bound:
  - `proxy_next_upstream_tries` not set = the number of peers, **at most 3** (before: every peer);
  - `proxy_next_upstream_timeout` not set = the location's **`proxy_read_timeout`** (before: unlimited): no new
    attempt starts after one read timeout, so a slow group is answered 504 instead of being waited on peer by peer;
  - `0` keeps its meaning (unlimited); `proxy_next_upstream_tries 0; proxy_next_upstream_timeout 0;` restores the
    1.4 behaviour;
  - metrics `hitechcloud_edge_upstream_retries_total{upstream,reason}` (`error`, `timeout`, `invalid_header`,
    `status`, `stale_connection`) and `hitechcloud_edge_upstream_retries_limited_total{upstream,limit}` (`tries`,
    `timeout`, `peers`).
- **Modules and the directive registry** (milestone M1 of the 1.5 roadmap; [docs/en/extensions.md](docs/en/extensions.md)):
  - Every directive is now checked against a registry (the core table plus the directives of compiled-in modules).
    Unknown names give `[warn] unknown directive "…" in file:line (did you mean "…"?); ignored`; classic directives
    that change behaviour but are not implemented (`proxy_cookie_flags`, `auth_request`, `mirror`…) give
    `[warn] directive "…" is not implemented`; tuning directives without effect (`sendfile`, `proxy_buffers`…) are
    accepted silently and listed by `-t --stats`. Policy: `unknown_directives warn|error|ignore;` (main level) or
    `--unknown-directives` (default `warn`; `ignore` = 1.4 behaviour). The configuration is accepted as before.
  - Module API crate `edge-api` 0.1 (`crates/edge-api`, Apache-2.0, no Pingora types): module identity, directive
    specifications (levels, arguments, block kind), provisioning into typed state at load time, hooks
    `on_access` (may answer) and `on_response_headers`, a request view with variables and template evaluation.
    Hooks are compiled per location at load time; locations without module hooks cost nothing. Panics in hooks are
    caught (500 for the request, the process continues).
  - `hitechcloud-edge list-modules`; metrics `hitechcloud_edge_module_info`, `_module_calls_total{phase}`,
    `_module_responses_total`, `_module_panics_total`.
  - `edge-build` (`crates/edge-build`): custom binaries with extra module crates (`--with crate[@version]`,
    `crate=path:DIR`, `crate=git:URL[#REF]`; sources from a release tag, a Git URL or a directory).
  - Example module `examples/modules/hello` (`--features example-module`); the repository is now a Cargo workspace.
- **Automatic certificates (ACME)** (milestone M2; [docs/en/acme.md](docs/en/acme.md)): `acme on;` in a server
  replaces `ssl_certificate`. HTTP-01 (answered on every plain-HTTP listener before rewrites and redirects),
  TLS-ALPN-01 (RFC 8737) and DNS-01 (wildcards) with the DNS providers `cpanel` (UAPI), `cloudflare`, `rfc2136`
  (TSIG) and `exec`, plus providers from modules. Renewal by ACME Renewal Information (RFC 9773) when the CA offers
  it, otherwise `acme_renew_before` (30 days); several CAs in order (`acme_ca`, external account binding); storage
  shared by every process of the host with a lock (one process orders, all reload the new files without restart);
  self-signed placeholder until the first certificate; events in the log and through `acme_hook`; metrics
  `hitechcloud_edge_acme_*`. Secrets in parameters can be read with `env:NAME` / `file:PATH`. Tested in CI against
  Pebble.
- **Headers, CORS, security headers** ([docs/en/headers.md](docs/en/headers.md)), as the built-in module
  `http.middleware.headers` written with `edge-api`: `header [+|?|-]name value` for every status (set, append,
  default, remove), `request_header` (variables, upstream request, FastCGI), `cors` (preflight answered by the
  edge, exact and wildcard origins, credentials), `security_headers [strict]` (nosniff, Referrer-Policy,
  X-Frame-Options, HSTS on HTTPS, COOP and Permissions-Policy with `strict`). Core directive `alt_svc auto|off|"…"`.
- `edge-api` 0.1 gains (with default implementations, compatible): `Exchange::set_request_header`,
  `Module::dns_provider` and the `DnsProvider` trait.
- **Compression** (milestone M3; [docs/en/compression.md](docs/en/compression.md)): `brotli` and `zstd` next to
  `gzip`, each with `*_types`, `*_comp_level`, `*_min_length`; the coding is negotiated from `Accept-Encoding` with
  q-values (ties: br, zstd, gzip). Responses already encoded upstream, `Cache-Control: no-transform`, `HEAD` and
  HTTP/1.0 are never compressed; `Vary: Accept-Encoding` is set on every response that could be compressed (also
  the identity ones); a compressed response loses `Accept-Ranges` and its strong `ETag` becomes weak.
  Precompressed files: `precompressed br zstd gzip;` (or `gzip_static`, `brotli_static`, `zstd_static`). The
  micro-cache never serves an encoding the client does not accept; `$edge_accept_encoding` gives the negotiated
  coding for cache keys. Fix of the vendored brotli encoder, which did not finish the stream (strict decoders
  rejected the body). Metric `hitechcloud_edge_compressed_responses_total{coding}`.
- **Directory listings**: `autoindex on;` with `autoindex_format html|json`, `autoindex_exact_size`,
  `autoindex_localtime` (escaped names, dot files hidden, at most 10 000 entries).
- **Static files**: `If-Match` / `If-Unmodified-Since` (412) and `If-Range` (range only when the validator still
  matches).
- **Unix socket upstreams**: `server unix:/path;` in `upstream` (health checks included) and
  `proxy_pass http://unix:/path:/uri;`.
- **Cookies of proxied responses**: `proxy_cookie_flags` (`secure`, `httponly`, `samesite=…` and their `no…`
  forms; `~` matches every cookie), `proxy_cookie_path`, `proxy_cookie_domain`. Before, these were reported as not
  implemented and ignored — a configuration that relied on `proxy_cookie_flags ~ secure;` now gets the flag.
- **Authentication** ([docs/en/auth.md](docs/en/auth.md)): `auth_request` + `auth_request_set` (sub-request to a
  location: 2xx allowed, 401 with its challenge, 403, else 500); module `http.auth.forward` — `forward_auth <url>`
  (external service, copied headers that clients cannot forge, denials such as login redirects passed through,
  optional cache of allowed answers); module `http.auth.jwt` — `auth_jwt` (HS/RS/PS/ES/EdDSA, keys from files or a
  JWKS URL with refresh and key rotation, `iss`/`aud`/`exp`/`nbf` with leeway, claims to variables and upstream
  headers, `$jwt_claim_*`). `edge-api` 0.1.1: `Exchange::set_var`.
- **OpenTelemetry** ([docs/en/opentelemetry.md](docs/en/opentelemetry.md)): `otel_trace`, W3C Trace Context
  extraction and injection (`otel_trace_context`), parent-based ratio sampling, server and upstream spans with the
  HTTP semantic conventions, export over OTLP/HTTP or OTLP/gRPC (`otel_exporter`, batching, bounded queue), optional
  OTLP metrics, `$otel_trace_id` for logs.
- `HITECHCLOUD_EDGE_CACHE_DIR` moves the root of the cache zones (default `/var/cache/hitechcloud-edge`), for
  unprivileged runs.
- Tests: the Kubernetes supervisor test waits on conditions instead of fixed delays (it failed on loaded runners).

# hitechcloud-edge v1.4.1

Release-pipeline fix; the code is the same as v1.4.0. The v1.4.0 release was published by hand after its publish job failed (the image build record artifact could not be extracted), so its packages carry no build provenance attestation. v1.4.1 is the complete release: packages with SHA256SUMS and attestations, the signed and attested container image, and the Helm chart. Use v1.4.1 instead of v1.4.0. The v1.4.0 notes follow.

- **Release workflow**: the publish job downloads only the package artifacts; image builds no longer upload a build record.

# hitechcloud-edge v1.4.0 (released with v1.4.1)

Security fixes, Kubernetes support, upstream TLS verification and load balancing. **Upgrade notes:** HTTPS upstreams are now verified by default — see "Upstream TLS verification" below before upgrading; upstream timeouts are now retried on the next peer — see "Load balancing".

- **Security**:
  - HTTP/3: requests whose `Host` differs from `:authority`, with several `Host` headers, with userinfo or without an authority are rejected (RFC 9114 §4.3.1; upstream advisory GHSA-mgg9-6xw2-jfgp). Before, the virtual host was chosen by `Host` while the WAF and the upstream saw `:authority`.
  - Proxying drops the request fields that the client nominates in its `Connection` header (RFC 9110 §7.6.1; GHSA-vx4q-2c55-cvmg), except `upgrade` (websocket keeps working), at most 32 options.
  - CI runs `cargo audit` on every pull request; vendored crates are checked by hand. Review of every upstream Pingora advisory, PR, issue and discussion: [docs/en/upstream-pingora.md](docs/en/upstream-pingora.md) and [docs/en/upstream-pingora-review-20261215.md](docs/en/upstream-pingora-review-20261215.md).
- **Kubernetes and containers** ([docs/en/kubernetes.md](docs/en/kubernetes.md)):
  - `hitechcloud-edge run [-c FILE] [serve options] [--watch-interval S] [--watch PATH]…`: supervisor for containers (PID 1). It watches the directory of the configuration file recursively (following symlinks, so ConfigMap/Secret updates are seen) and the `--watch` paths; a stable change is checked with `-t`, then a new process takes over the sockets and the old one drains (same zero-downtime hand-over as `systemctl reload`). An invalid configuration keeps the running one. `SIGHUP` forces a reload; `SIGTERM`/`SIGINT` are forwarded.
  - Admin listener (`--metrics`): `/healthz` (also `/livez`) and `/readyz` (503 once a shutdown or hand-over starts); metrics `hitechcloud_edge_ready`, `hitechcloud_edge_build_info{version}`, `hitechcloud_edge_upstream_peers{upstream}`.
  - `--log-format text|json` (or `EDGE_LOG_FORMAT=json`): daemon/error log as one JSON object per line `{"time","level","target","msg"}`.
  - **PROXY protocol** v1 and v2 on TCP listeners (cleartext and TLS): `listen … proxy_protocol` now reads the header (before: accepted, no effect). The header is required on such a listener (connection closed otherwise; 5 s to arrive); `UNKNOWN`/`LOCAL` are accepted without an address. Variables `$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr`, `$proxy_protocol_server_port`; `real_ip_header proxy_protocol;` with `set_real_ip_from` makes it `$remote_addr`.
  - **Upstream DNS re-resolution**: `server name:port resolve;` in `upstream` looks the name up again every `resolver_interval` (http or upstream level, default `5s`) through the system resolver — for example a headless Service, one peer per pod. Peers that stay keep their counters and health state; a failed lookup keeps the previous addresses; a name that does not resolve at start gives an empty group (502) until DNS answers (warning, not an error).
  - Container image `ghcr.io/hitechcloudvn/hitechcloud-edge:<version>` (linux/amd64 + arm64, distroless, non-root uid 65532, entrypoint `run`, ports 8080/8443 (+UDP)/9180; cosign keyless signature, build provenance and SBOM). Helm chart `charts/hitechcloud-edge` (release asset and `oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge`), Kustomize manifests in `deploy/kubernetes/`.
  - Ingress controller MVP `hitechcloud-edge-ingress` (sidecar, [ingress/README.md](ingress/README.md)): IngressClass `hitechcloud-edge`, controller `hitechcloud-edge.io/ingress-controller`, host/path rules, TLS from Secrets, annotations `hitechcloud-edge.io/*`. HTTPS backends get `proxy_ssl_verify off` unless `hitechcloud-edge.io/proxy-ssl-verify: "on"`.
- **Upstream TLS verification**: `proxy_ssl_verify on|off` (http/server/location, **default `on`**) verifies the certificate chain and name of HTTPS upstreams against the system trust store; `proxy_ssl_trusted_certificate <file.pem>` uses these CA certificates instead; `proxy_ssl_name <name>` sets the SNI and the verified name (default: the host of `proxy_pass`). `proxy_ssl_trusted_public_key` still pins raw keys and replaces the chain check. **Upgrade note:** upstreams with self-signed or private-CA certificates fail with 502 after upgrading until a CA is configured or verification is turned off; `proxy_ssl_verify off;` at http level restores the previous behaviour.
- **Load balancing** ([docs/en/configuration.md](docs/en/configuration.md#upstreams-and-load-balancing)):
  - New methods (one per `upstream` block; a second one is an error `load balancing method redefined`): `hash <key> [consistent];` (any variables as key, e.g. `$request_uri`, `$cookie_session`; without `consistent` a weight-expanded modulo with rehash over unusable peers; `consistent` = ketama ring, 160 points per weight unit, adding or removing a peer moves about 1/n of the keys), `random;` (weighted) and `random two [least_conn|least_time=header|least_time=last_byte];` (power of two choices, default `least_conn`), `least_time header|last_byte [inflight];` (lowest moving average of the time to header or last byte × (active + 1), per weight; peers never measured are tried first).
  - `least_conn`: ties (for example idle peers at low traffic) are broken by smooth weighted round-robin; before, the first peer always won.
  - `backup` peers work with every method. If every peer is marked failed, the one with the fewest active requests is tried anyway (never above `max_conns`).
  - `server` parameters `max_conns=N` (cap on active requests; every peer at its cap → 502) and `slow_start=T` (after a peer comes back its weight grows linearly from 1 to `weight` over `T`). `weight` is limited to 1–10000.
  - `health_check [interval=5s] [timeout=2s] [fails=2] [passes=1] [uri=/path] [port=N] [status=200-399] [host=name] [body=text];` (`rise=`/`fall=` aliases): TCP connect check, or a plain-text HTTP/1.1 `GET` with `uri=` checking the status and the first 64 KiB of the body. Without it every group keeps the TCP check every 5 s. HTTPS checks are not implemented.
  - `sticky cookie <name> [expires=T|max] [domain=D] [path=P] [httponly] [secure] [samesite=strict|lax|none];`: session persistence; the route is a hash of the peer address, stable across reloads and instances. `sticky route`/`sticky learn` are not implemented.
  - `proxy_next_upstream error|timeout|invalid_header|http_500|http_502|http_503|http_504|http_403|http_404|http_429|non_idempotent|off`, `proxy_next_upstream_tries`, `proxy_next_upstream_timeout` now work (before: accepted, no effect). Connection failures are always retried; `POST`/`PATCH`/`LOCK` already sent only with `non_idempotent`; `http_500/502/503/504/429` also count as a passive failure; any `http_*` buffers the request body; at most 16 attempts. **Upgrade note:** before, a timeout was answered with 504 at once; the default `error timeout` (the classic server's default) now passes it to the next peer — set `proxy_next_upstream error;` for the old behaviour.
  - Upstream connections: `keepalive_requests N` (default 1000) and `keepalive_time T` (default 1h) now take effect; `keepalive N` sizes the shared idle pool (sum over groups, at least 1024). `zone` is still accepted without effect.
  - Metrics per group `hitechcloud_edge_upstream_info{upstream,method}` and per peer `hitechcloud_edge_upstream_peer_up`, `_peer_backup`, `_peer_weight`, `_peer_max_conns`, `_peer_health_checks_total{result}`, `_peer_header_seconds_sum`/`_count`, `_peer_header_seconds_avg`, `_peer_response_seconds_avg` ([docs/en/operations.md](docs/en/operations.md#metrics-and-status)).
- **HTTP/2 keepalive**: idle HTTP/2 connections are closed after `keepalive_timeout` (http level, default 75 s; before, only when the client closed them). `keepalive_requests <n>` at http level limits the requests per client connection (no limit by default).
- **Pingora backports** (still based on Pingora 0.9.1, the latest release): #1209 (a request line split across packets with unescaped spaces no longer gives 400), 10a8345 (an empty chunk is not written as the terminating chunk), #1003 core part (pre-TLS callback on cleartext listeners, used by the PROXY protocol).
- **CI**: `audit` job (`cargo audit`); new workflow `kubernetes.yml`: manifest validation (`helm lint`/`template`, `kustomize build`, kubeconform), image build for amd64 and arm64, end-to-end test on kind (hot reload of the ConfigMap without pod restart); the release workflow publishes the container image and the Helm chart.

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
