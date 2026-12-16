# Directive reference

> Tiếng Việt: [../vi/directives.md](../vi/directives.md)

All directives supported by hitechcloud-edge 1.7.0, grouped by topic. **Context** abbreviations: `main`, `http`,
`server`, `location` (`loc`), `if`, `upstream`. "—" in the Default column means "not set". Syntax conventions are
explained in [the documentation guide](README.md#conventions).

Every directive is checked against the directive registry ([Modules](extensions.md#the-directive-registry)):
names not listed here and classic directives that are not implemented are reported with a warning (or an error
with `unknown_directives error;`) and ignored. Directives marked *accepted, no effect* are recognised for
compatibility only (listed by `-t --stats`). Directives of compiled-in modules are listed by `list-modules`.

## Core and command line

| Directive | Context | Default | Description |
|---|---|---|---|
| `include <file or glob>;` | any | — | Inserts files in place at parse time (relative to the configuration directory). |
| `log_timezone local \| utc;` | main | `local` | Time zone of the daemon/error log. `--log-timezone` overrides it. See [Logging](logging.md). |
| `unknown_directives warn \| error \| ignore;` | main | `warn` | How unknown and unimplemented directives are reported; `--unknown-directives` overrides it. Since 1.5.0. See [Modules](extensions.md#the-directive-registry). |
| `events { }` | main | — | Accepted, no effect. |
| `http { }` | main | — | Required, exactly once. |
| `worker_processes`, `pid`, `error_log`, `load_module`, `user`… | main | — | Accepted, no effect (use `--threads`, `--pid`, `--error-log`). |

## Servers and listening

| Directive | Context | Default | Description |
|---|---|---|---|
| `server { }` | http | — | Virtual host. |
| `listen <addr>[:port] [ssl] [http2] [quic] [default_server] [proxy_protocol];` | server | `*:80` | Listening socket. `proxy_protocol`: connections must start with a PROXY protocol v1/v2 header (TCP only). Other parameters are accepted, no effect. See [Configuration](configuration.md#listen). |
| `server_name <name>…;` | server | `""` | Exact, `*.wildcard`, `.domain`, `prefix.*`, `~regex`. The first name is `$server_name`. |
| `http2 on \| off;` | http, server | `off` | Offer HTTP/2 through ALPN on TLS sockets; on a cleartext socket (or `listen … http2`), accept HTTP/2 with prior knowledge (h2c) next to HTTP/1.1 (since 1.6.1). |
| `h2c_upgrade on \| off;` | http, server | `off` | Also accept the HTTP/1.1 `Upgrade: h2c` handshake on cleartext sockets with HTTP/2 (first request of a connection, without a body). Since 1.6.1. See [Configuration](configuration.md#cleartext-http2-h2c). |
| `underscores_in_headers on \| off;` | http, server | `off` | Keep request headers whose name contains `_`. |
| `ignore_invalid_headers on \| off;` | http, server | `on` | With `off`, headers with `_` are kept too. |
| `client_max_body_size <size>;` | http, server, loc | `1m` | Maximum request body (`0` = unlimited); larger → 413. |
| `client_body_timeout <time>;` | http, server | `60s` | Time between two reads of the request body (HTTP/1.1, HTTP/2); → 408. Not applied to websocket upgrades. |
| `send_timeout <time>;` | http, server | `60s` | Time between two writes of the response. |
| `client_header_timeout <time>;` | http | `60s` | HTTP/3 only: time to receive the request header. |
| `keepalive_timeout <time>;` | http | `75s` | Idle timeout of HTTP/2 connections (no open stream) and of QUIC (HTTP/3) connections. |
| `keepalive_requests <n>;` | http | — | Maximum number of requests on one client connection (no limit when not set). |
| `http2_initial_window_size <size>;` | http | `1m` | HTTP/2 stream receive window. |
| `http2_connection_window_size <size>;` | http | `4m` | HTTP/2 connection receive window (at least the stream window). |
| `http2_max_window_size <size>;` | http | `16m` | Upper bound for the adaptive window. |
| `http2_adaptive_window on \| off;` | http | `on` | Grow HTTP/2 windows with bandwidth × RTT (measured with PING). |
| `early_hints <condition>;` | http, server, loc | forward | Forward upstream 1xx responses (103, 100) to the client when the value is non-empty and not `0`. |

## Locations and rewrites

| Directive | Context | Default | Description |
|---|---|---|---|
| `location [= \| ^~ \| ~ \| ~*] <uri> { }` / `location @name { }` | server, loc | — | See [Configuration](configuration.md#locations). |
| `internal;` | loc | — | Location reachable only by internal redirects. |
| `rewrite <regex> <replacement> [last \| break \| redirect \| permanent];` | server, loc, if | — | URI rewrite or redirect. |
| `return <code> [<text or URL>];` / `return <URL>;` | server, loc, if | — | Respond immediately; `444` closes the connection. |
| `set $<var> <value>;` | server, loc, if | — | Assign a variable. |
| `if (<condition>) { }` | server, loc | — | Conditional block (`=`, `!=`, `~`, `~*`, `!~`, `!~*`, `-f`, `-d`, `-e`, `-x`). |
| `break;` | server, loc, if | — | Stop processing the rewrite directives of the current level. |
| `error_page <code>… [=[<code>]] <uri or @name>;` | http, server, loc, if | — | Internal redirect on error status. |
| `recursive_error_pages on \| off;` | http, server, loc | `off` | Allow `error_page` inside the error page target. |
| `try_files <file>… <uri or =code>;` | loc | — | Serve the first existing file, else the last argument (internal redirect or `=code`). |

## Variables tables

| Directive | Context | Default | Description |
|---|---|---|---|
| `map <source> $<var> { [hostnames;] [volatile;] [default <v>;] <key> <value>; … }` | http | — | Value lookup; `~` / `~*` regex keys. |
| `geo [<source>] $<var> { [default <v>;] <cidr> <value>; … }` | http | source `$remote_addr` | Longest-prefix CIDR lookup. `proxy`, `proxy_recursive`, `ranges`, `delete` are rejected. |
| `geoip2 <file.mmdb> { $<var> [default=<v>] <path>…; }` | http | — | MaxMind database lookup for the client address. `source=` is rejected. |
| `split_clients <key> $<var> { <percent>% <value>; … * <value>; }` | http | — | Percentage split by a MurmurHash2 of the key (same buckets as the classic server); canary releases. Since 1.6.0. See [Traffic](traffic.md#split_clients). |

## Access control

| Directive | Context | Default | Description |
|---|---|---|---|
| `allow <cidr> \| all;` / `deny <cidr> \| all;` | http, server, loc, if | — | First match wins; the innermost level that has rules is used; denied → 403. |
| `limit_except <method>… { allow …; deny …; }` | loc | — | Rules applied to methods not listed (`GET` implies `HEAD`). |
| `auth_basic <realm> \| off;` | http, server, loc, if | `off` | HTTP basic authentication (checked after `allow`/`deny`). |
| `auth_basic_user_file <file>;` | http, server, loc, if | — | htpasswd file: `$apr1$`, bcrypt `$2y$`/`$2b$`/`$2a$`, `{SHA}`, `{PLAIN}`. Re-read when it changes. |
| `auth_request <uri> \| off;` | http, server, loc | — | Sub-request that decides access: 2xx allowed, 401 (with its `WWW-Authenticate`) and 403 passed on, anything else 500. Since 1.5.0. See [Authentication](auth.md#auth_request). |
| `auth_request_set $<var> <value>;` | http, server, loc | — | Set a variable from the sub-request's result (`$upstream_http_*`, `$upstream_status`). Since 1.5.0. |
| `forward_auth <url> [copy_headers=…] [cache=…] [cache_key=…] [timeout=…] \| off;` | http, server, loc | — | External authentication service; its denial (redirect, 401…) goes back to the client. Module `http.auth.forward`, since 1.5.0. See [Authentication](auth.md#forward_auth-module-httpauthforward). |
| `auth_jwt <realm> [token=…] \| off;` and `auth_jwt_key_file`, `auth_jwt_key_url`, `auth_jwt_algorithms`, `auth_jwt_issuer`, `auth_jwt_audience`, `auth_jwt_leeway`, `auth_jwt_claim_set`, `auth_jwt_claim_header`, `auth_jwt_decrypt_key_file`, `auth_jwt_allow_unsigned_jwe` | http, server, loc | — | JSON Web Token validation (HS/RS/PS/ES/EdDSA, JWKS with rotation, claims to variables/headers). Module `http.auth.jwt`, since 1.5.0. See [Authentication](auth.md#jwt-module-httpauthjwt). |
| `ext_authz grpc://<host>:<port> \| grpcs://<host>[:port] \| http[s]://<host>[:port][/prefix] \| off [timeout=200ms] [failure_mode_allow=on\|off] [with_request_body=<size>] [include_peer_certificate=off] [allowed_upstream_headers=<name>,…];` | http, server, loc | — | Access decided by an Envoy-compatible gRPC authorization service (`envoy.service.auth.v3.Authorization/Check`). Module `http.auth.ext_authz`, since 1.7.0. See [External services](external-services.md#ext_authz). |
| `ext_authz_context <key> <template>;` | http, server, loc | — | Adds an entry to `context_extensions` of the `CheckRequest` (variables allowed; repeatable). Since 1.7.0. |
| `ext_proc grpc://<host>:<port> \| grpcs://<host>[:port] \| off [timeout=200ms] [failure_mode_allow=on\|off] [request_header_mode=send\|skip] [response_header_mode=send\|skip] [request_body_mode=none\|buffered] [response_body_mode=none] [max_body=1m];` | http, server, loc | — | Requests and responses changed by an Envoy-compatible gRPC external processor (`envoy.service.ext_proc.v3.ExternalProcessor/Process`). Module `http.ext_proc`, since 1.7.0. See [External services](external-services.md#ext_proc). |
| `oidc_provider <name> issuer=<url> client_id=<id> client_secret_file=<file> […];` | http | — | An OpenID Connect provider (discovery, code flow + PKCE). Module `http.auth.oidc`, since 1.7.0. See [Authentication](auth.md#openid-connect-module-httpauthoidc). |
| `oidc_cookie_key_file <file>;` | http | random per process (warning) | 32-byte key of the encrypted session cookies. Since 1.7.0. |
| `auth_oidc <provider> \| off;` and `auth_oidc_claim_header <Header> <claim>;`, `auth_oidc_require <claim> <value>…;` | http, server, loc | — | Require an OpenID Connect session (browsers are sent to the provider, other clients get 401); claims to request headers; required claim values (403). Since 1.7.0. |

## Real client address

| Directive | Context | Default | Description |
|---|---|---|---|
| `set_real_ip_from <cidr>;` | http, server | — | Trusted proxy addresses (in addition to CDN lists). |
| `real_ip_header <header> \| proxy_protocol;` | http, server | `X-Real-IP` | Header holding the client address; `proxy_protocol` takes the address of the PROXY protocol header (`listen … proxy_protocol`). |
| `real_ip_recursive on \| off;` | http, server | `off` | Skip trusted addresses from the right of the header. |

The three directives are read from the server if it has any, otherwise from `http`.

## Proxy

| Directive | Context | Default | Description |
|---|---|---|---|
| `proxy_pass http[s]://<host or upstream>[:port][/uri];` / `proxy_pass http://unix:<path>:[/uri];` | loc, if | — | Forward to an upstream; the `unix:` form connects to a unix domain socket (since 1.5.0). |
| `proxy_set_header <name> <value>;` | http, server, loc, if | `Host $proxy_host`, `Connection close` | Set or replace a request header (empty value = not sent). |
| `proxy_pass_request_headers on \| off;` | http, server, loc | `on` | Pass the client's headers. |
| `proxy_hide_header <name>;` | http, server, loc | `Date Server X-Pad X-Accel-*` | Hide an upstream response header. |
| `proxy_pass_header <name>;` | http, server, loc | — | Pass a header hidden by default. |
| `proxy_redirect default \| off \| <from> <to>;` | http, server, loc | `default` | Rewrite `Location` of upstream responses. |
| `proxy_connect_timeout <time>;` | http, server, loc | `60s` | Connection timeout. |
| `proxy_read_timeout <time>;` | http, server, loc | `60s` | Time between two reads from the upstream (also bodies, SSE). |
| `proxy_send_timeout <time>;` | http, server, loc | `60s` | Time between two writes to the upstream. |
| `proxy_header_timeout <time>;` | http, server, loc | — | Total time to receive the upstream response header after the request was sent (HTTP/1 upstreams); → 504. |
| `proxy_intercept_errors on \| off;` | http, server, loc | `off` | Let `error_page` handle upstream errors (buffered path). |
| `proxy_method <method>;` | http, server, loc | client's method | Method of the upstream request (variables allowed; empty = the client's). Since 1.6.1. |
| `proxy_set_body <value>;` | http, server, loc | — | Body of the upstream request instead of the client's (variables allowed; the request takes the buffered path). Since 1.6.1. |
| `proxy_bind <address>[:port] [transparent] \| off;` | http, server, loc | — | Source address of upstream connections (variables allowed; an empty value = no bind; `transparent` binds a non-local address, needs `CAP_NET_ADMIN`). Since 1.6.1. |
| `proxy_ssl_certificate <file>;`, `proxy_ssl_certificate_key <file>;` | http, server, loc | — | Client certificate presented to HTTPS upstreams (PEM chain and key, checked to match at load; variables allowed). Since 1.6.1. |
| `proxy_limit_rate <rate>;` | http, server, loc | `0` | Bytes per second read from the upstream for one response (`0` = no limit). Since 1.6.1. |
| `proxy_next_upstream error \| timeout \| invalid_header \| http_500 \| http_502 \| http_503 \| http_504 \| http_403 \| http_404 \| http_429 \| non_idempotent \| off …;` | http, server, loc | `error timeout` | Failures that pass the request to the next peer. `POST`/`PATCH`/`LOCK` already sent are retried only with `non_idempotent`; any `http_*` buffers the request body. Since 1.4.0 (before: fixed, timeouts not retried). See [Configuration](configuration.md#retries-proxy_next_upstream). |
| `proxy_next_upstream_tries <n>;` | http, server, loc | number of peers, at most `3` | Maximum attempts, the first one included (`0` = every peer once; never more than 16). Default since 1.5.0 (before: unlimited). |
| `proxy_next_upstream_timeout <time>;` | http, server, loc | `proxy_read_timeout` | No new attempt after this time since the first one (`0` = unlimited). Default since 1.5.0 (before: unlimited). |
| `proxy_buffering on \| off;` | http, server, loc | `on` | `on`: the response may be read ahead of a slow client up to `proxy_buffers`; `off` (or `X-Accel-Buffering: no` from the upstream): nothing is held, compression flushes every chunk. Never delays the first byte. Since 1.6.0 (before: no effect). See [Configuration](configuration.md#response-buffering-proxy_buffering-since-160). |
| `proxy_buffers <number> <size>;` | http, server, loc | 4 chunks | Read-ahead per response with `proxy_buffering on` (`number × size`, at most 32 MiB; below 128 KiB the built-in depth). Since 1.6.0. |
| `proxy_read_ahead_limit <size>;` | http, server, loc | `256m` | Total read-ahead all responses of the process may hold; a response that would go over it keeps the built-in depth (counted in `hitechcloud_edge_proxy_read_ahead_limited_total`; in use: `hitechcloud_edge_proxy_read_ahead_bytes`). `0` = no read-ahead beyond the built-in depth. Since 1.6.0. |
| `mirror <uri> \| off;` | http, server, loc | `off` | Sends a copy of each main request to an internal location; its answer is discarded. Since 1.6.0. See [Traffic](traffic.md#mirroring-mirror). |
| `mirror_request_body on \| off;` | http, server, loc | `on` | Whether the copies carry the request body (read before the request goes on). Since 1.6.0. |
| `proxy_ssl_sigalgs <list>;` | http, server, loc | backend default | Signature algorithms offered to TLS upstreams, e.g. `ed25519:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:mldsa65`. |
| `proxy_ssl_conf_command SignatureAlgorithms <list>;` | http, server, loc | — | Same as `proxy_ssl_sigalgs` (other commands are rejected). |
| `proxy_ssl_verify on \| off;` | http, server, loc | `on` | Verify the certificate chain and name of TLS upstreams (since 1.4.0; before, never verified). See [Configuration](configuration.md#upstream-tls-verification). |
| `proxy_ssl_trusted_certificate <file.pem>;` | http, server, loc | system trust store | CA certificates used for the verification instead of the system store. |
| `proxy_ssl_name <name>;` | http, server, loc | host of `proxy_pass` | Name sent as SNI and verified. No variables. |
| `proxy_ssl_trusted_public_key <file.pem>…;` | http, server, loc | — | Accept only these raw public keys (RFC 7250, TLS 1.3) from the upstream; replaces the chain verification. |
| `proxy_cookie_domain off \| <domain> <replacement>;` | http, server, loc | — | Rewrite the `Domain` attribute of upstream `Set-Cookie` (case-insensitive, leading dot ignored; `~regex` with `$1`…). Since 1.5.0. |
| `proxy_cookie_path off \| <path> <replacement>;` | http, server, loc | — | Replace a `Path` prefix (`~`/`~*` regex on the whole value). Since 1.5.0. |
| `proxy_cookie_flags off \| <name \| ~regex \| ~> [secure] [httponly] [samesite=strict\|lax\|none] [nosecure] [nohttponly] [nosamesite];` | http, server, loc | — | Add, change or remove cookie flags; `~` alone matches every cookie. The first matching directive applies; a level without its own lines inherits them. Since 1.5.0. |
| `proxy_cache`, `proxy_cache_*`, `proxy_no_cache`, `proxy_ignore_headers` | | | See [Cache](#cache). |

Other `proxy_ssl_*` directives (`proxy_ssl_protocols`, `proxy_ssl_session_reuse`…) are accepted, no effect. Still
not implemented (warning at load time): `proxy_store`.

## Upstream block

| Directive | Context | Default | Description |
|---|---|---|---|
| `upstream <name> { }` | http | — | Group of peers. |
| `server <addr>[:port] \| unix:<path> [weight=N] [max_fails=N] [fail_timeout=T] [max_conns=N] [slow_start=T] [route=id] [backup] [down] [resolve] [service=name];` | upstream | `weight=1 max_fails=1 fail_timeout=10s` | Peer. `weight` 1–10000; `max_conns` caps active requests (`0` = none); `slow_start` ramps the weight up after the peer comes back; `route=` is the peer's id for `sticky` (since 1.5.1); `resolve` (host names only) re-resolves the name every `resolver_interval`, each address becomes a peer; `service=` (with `resolve`, since 1.6.0) discovers the peers from DNS SRV records. Other parameters are rejected. `unix:/path` (or `unix:@abstract`) is a unix domain socket peer (since 1.5.0; shown as `unix:/path` in `$upstream_addr`). See [Configuration](configuration.md#upstreams-and-load-balancing). |
| (no method) | upstream | smooth weighted round-robin | Default method. Only one method per block (`load balancing method redefined`). See [Configuration](configuration.md#load-balancing-methods). |
| `least_conn;` | upstream | — | Fewest active requests / weight; ties rotate (smooth weighted round-robin). |
| `ip_hash;` | upstream | — | Client address hash (first three IPv4 octets, whole IPv6 address). |
| `hash <key> [consistent];` | upstream | — | Hash of a key with variables (`$request_uri`, `$cookie_…`); `consistent`: ketama ring, adding or removing a peer moves about 1/n of the keys. |
| `random [two [least_conn \| least_time=header \| least_time=last_byte]];` | upstream | — | Weighted random peer; `two`: the better of two random peers (default `least_conn`). |
| `least_time header \| last_byte [inflight];` | upstream | — | Lowest moving average of the time to header / last byte × (active + 1) / weight. |
| `health_check [interval=5s] [timeout=2s] [fails=2] [passes=1] [uri=/path] [port=N] [status=200-399] [host=name] [body=text] [tls] [tls_verify=on\|off] [tls_name=name] [tls_trusted_certificate=file];` | upstream | TCP check every 5 s, `fails=2 passes=1` | Active health checks: TCP connect, or HTTP/1.1 `GET` with `uri=`; `tls` (since 1.5.1) runs it over TLS (verified by default). `rise=`/`fall=` are aliases. See [Configuration](configuration.md#health-checks). |
| `sticky cookie <name> [expires=T\|max] [domain=D] [path=P] [httponly] [secure] [samesite=strict\|lax\|none];` | upstream | — | Session persistence by a cookie the edge sets. See [Configuration](configuration.md#session-persistence-sticky). |
| `sticky route $var …;` | upstream | — | The first non-empty variable names the peer (its `route=`). Since 1.5.1. |
| `sticky learn create=$upstream_cookie_<name> lookup=$cookie_<name> zone=<name>:<size> [timeout=1h] [header] [sync];` | upstream | `timeout=1h` | Learns the sessions created by the upstream and keeps them on their peer. Since 1.5.1. |
| `queue <n> [timeout=60s];` | upstream, s-upstream | — | Requests wait for a peer below `max_conns` instead of 502. Since 1.5.1. See [Configuration](configuration.md#queue-queue). |
| `resolver_interval <time>;` | http, upstream | `5s` | How often `server … resolve` names are looked up again (system resolver). See [Configuration](configuration.md#re-resolving-host-names-resolve). |
| `keepalive <n>;` | upstream | `0` | Sizes the shared idle-connection pool (sum over groups, at least 1024); connections are pooled in any case. |
| `keepalive_timeout <time>;` | upstream | `60s` | Idle time of pooled connections. |
| `keepalive_requests <n>;` | upstream | `1000` | Requests per upstream connection; the last one is sent with `Connection: close` (`0` = unlimited). |
| `keepalive_time <time>;` | upstream | `1h` | Maximum lifetime of an upstream connection. |
| `outlier_detection [consecutive_errors=5] [consecutive_gateway_errors=N] [error_rate=P%] [latency=T] [min_requests=20] [window=10s] [base_ejection=30s] [max_ejection=300s] [max_ejected=50%];` | upstream, s-upstream | off | Ejects peers that fail, answer 5xx or are slow; never the whole group. Since 1.6.0. See [Configuration](configuration.md#outlier-detection-outlier_detection). |
| `circuit_breaker [max_requests=N] [max_pending=N] [max_retries=N];` | upstream, s-upstream | off | `max_requests`: refuses new requests with 503 (stream: closes the session) while the group has N in progress (1.6.0); `max_pending`: at most N requests wait in the group's `queue`, more get 503; `max_retries`: at most N requests of the group retry on another peer at once (1.6.1). See [Configuration](configuration.md#circuit-breaker-circuit_breaker). |
| `zone` | upstream | — | Accepted, no effect (state is per process). Any other directive in `upstream` is rejected. |

## FastCGI

| Directive | Context | Default | Description |
|---|---|---|---|
| `fastcgi_pass <host:port>;` | loc, if | — | FastCGI application (TCP). |
| `fastcgi_param <name> <value> [if_not_empty];` | http, server, loc | — | Parameter sent to the application. Request headers are sent as `HTTP_*`. |
| `fastcgi_index <file>;` | http, server, loc | — | Appended to URIs ending in `/` for `$fastcgi_script_name`. |
| `fastcgi_split_path_info <regex>;` | http, server, loc | — | Sets `$fastcgi_script_name` and `$fastcgi_path_info` from two captures. |
| `fastcgi_hide_header <name>;` | http, server, loc | `Status X-Accel-*` | Hide a response header. |
| `fastcgi_connect_timeout`, `fastcgi_read_timeout`, `fastcgi_send_timeout <time>;` | http, server, loc | `60s` | Timeouts. |
| `fastcgi_cache`, `fastcgi_cache_*`, `fastcgi_no_cache`, `fastcgi_ignore_headers` | | | See [Cache](#cache). |

## gRPC

Since 1.6.0. See [gRPC](grpc.md).

| Directive | Context | Default | Description |
|---|---|---|---|
| `grpc_pass grpc://host:port \| grpcs://host:port \| host:port \| <upstream>;` | loc, if | — | Proxy to a gRPC server over HTTP/2 (h2c or TLS); an upstream group uses its balancing. |
| `grpc_web on \| off;` | http, server, loc | `off` | gRPC-Web bridge for browsers. |
| `grpc_set_header`, `grpc_pass_request_headers`, `grpc_hide_header`, `grpc_pass_header` | http, server, loc | as `proxy_*` | Request / response headers. |
| `grpc_connect_timeout`, `grpc_read_timeout`, `grpc_send_timeout <time>;` | http, server, loc | `60s` | Timeouts. |
| `grpc_next_upstream`, `grpc_next_upstream_tries`, `grpc_next_upstream_timeout` | http, server, loc | as `proxy_*` | Retries (in practice connection failures only). |
| `grpc_ssl_verify`, `grpc_ssl_trusted_certificate`, `grpc_ssl_name` | http, server, loc | verify `on` | Verification of `grpcs://` upstreams. |
| `grpc_ssl_certificate <file>;`, `grpc_ssl_certificate_key <file>;` | http, server, loc | — | Client certificate presented to `grpcs://` upstreams. Since 1.6.1. |
| `grpc_bind <address>[:port] [transparent] \| off;` | http, server, loc | — | Source address of upstream connections, as `proxy_bind`. Since 1.6.1. |
| `grpc_intercept_errors on \| off;` | http, server, loc | `off` | Upstream responses with an HTTP status of 300 or more go to `error_page`; the request body is read before the call (not for interactive bidirectional streams). Since 1.6.1. |

`grpc_buffer_size`, `grpc_socket_keepalive`, `grpc_ssl_session_reuse`, `grpc_ssl_server_name`, `grpc_ssl_protocols`,
`grpc_ssl_ciphers` are accepted, no effect.

## Static files

| Directive | Context | Default | Description |
|---|---|---|---|
| `root <path>;` | http, server, loc, if | `/usr/share/hitechcloud-edge/html` | Document root. |
| `alias <path>;` | loc | — | Replace the location prefix by a path. |
| `index <file>…;` | http, server, loc | `index.html` | Files tried for URIs ending in `/`. |
| `default_type <mime>;` | http, server, loc | `text/plain` | Type for unknown extensions. |
| `types { <mime> <ext>…; }` | http, loc | built-in table | Extension → MIME type table. |
| `expires off \| epoch \| max \| [-][modified ]<time>;` | http, server, loc, if | `off` | `Expires` and `Cache-Control` for 2xx/3xx responses. |
| `charset <name> \| off;` | http, server, loc, if | `off` | Append `; charset=` to `charset_types` responses. |
| `charset_types <mime>…;` | http, server, loc | `text/html text/xml text/plain text/vnd.wap.wml application/javascript application/rss+xml` | Types that get the charset. |
| `stub_status;` | loc | — | Plain-text counters (active connections, accepts, requests). |
| `autoindex on \| off;` | http, server, loc | `off` | Directory listing when no `index` file exists. Since 1.5.0. See [Compression and listings](compression.md#directory-listings-autoindex). |
| `autoindex_format html \| json;` | http, server, loc | `html` | Listing format. |
| `autoindex_exact_size on \| off;` | http, server, loc | `on` | Sizes in bytes or rounded (`1.2K`). |
| `autoindex_localtime on \| off;` | http, server, loc | `off` | Dates in local time instead of UTC. |
| `precompressed off \| <br \| zstd \| gzip>…;` | http, server, loc | `off` | Serve `<file>.br` / `.zst` / `.gz` when the client accepts the coding. Since 1.5.0. See [Compression](compression.md#precompressed-files). |
| `gzip_static`, `brotli_static`, `zstd_static on \| off \| always;` | http, server, loc | `off` | Classic forms of `precompressed` for one coding. Since 1.5.0. |

Static responses support `GET`, `HEAD` and `POST`, single-range `Range` requests, `ETag`/`Last-Modified`, 304,
`If-Match`/`If-Unmodified-Since` (412) and `If-Range` (since 1.5.0).

## Response headers and body filters

| Directive | Context | Default | Description |
|---|---|---|---|
| `add_header <name> <value> [always];` | http, server, loc, if | — | Add a response header for 200, 201, 204, 206, 301, 302, 303, 304, 307, 308 (any status with `always`). Empty value = not added. |
| `header [+\|?\|-]<name> [<value>];` | http, server, loc | — | Response header for every status: set, `+` append, `?` only when missing, `-` remove. Since 1.5.0. See [Headers](headers.md). |
| `request_header [-]<name> [<value>];` | http, server, loc | — | Set or remove a request header (variables, upstream request, FastCGI). Since 1.5.0. |
| `cors <origin>… [credentials] [methods=…] [headers=…] [expose=…] [max_age=…];` | http, server, loc | — | CORS: preflight answered by the edge, `Access-Control-*` for allowed origins. Since 1.5.0. |
| `security_headers [strict] [hsts=<s>\|off] [hsts_subdomains] [hsts_preload];` | http, server, loc | — | `nosniff`, `Referrer-Policy`, `X-Frame-Options`, HSTS on HTTPS (+ COOP, Permissions-Policy with `strict`). Since 1.5.0. |
| `alt_svc auto \| off \| "<value>";` | http, server, loc | `off` | `Alt-Svc` header advertising HTTP/3 (`auto`: port of `listen … quic`). Since 1.5.0. |
| `gzip`, `brotli`, `zstd on \| off;` | http, server, loc, if | `off` | Compress responses with status 200/403/404 (brotli and zstd since 1.5.0); the coding is negotiated from `Accept-Encoding`. See [Compression](compression.md). |
| `gzip_types`, `brotli_types`, `zstd_types <mime>… \| *;` | http, server, loc | `text/html` | Types to compress (`text/html` is always included). |
| `gzip_comp_level <1-9>;`, `brotli_comp_level <0-11>;`, `zstd_comp_level <1-19>;` | http, server, loc | `1`, `6`, `3` | Compression level. |
| `gzip_min_length`, `brotli_min_length`, `zstd_min_length <bytes>;` | http, server, loc | `20` | Minimum `Content-Length`. |
| `gzip_proxied off \| any …;` | http, server, loc | `off` | Requests with `Via` are compressed only with `any` (every coding). |
| `gzip_vary on \| off;` | http, server, loc | `off` | Add `Vary: Accept-Encoding` (always added when brotli or zstd is enabled). |
| `sub_filter <string> <replacement>;` | http, server, loc | — | Case-insensitive literal replacement in response bodies (not encoded). |
| `sub_filter_once on \| off;` | http, server, loc | `on` | Replace only the first occurrence of each string. |
| `sub_filter_types <mime>…;` | http, server, loc | `text/html` | Types processed by `sub_filter`. |
| `sub_filter_last_modified on \| off;` | http, server, loc | `off` | Keep `Last-Modified` (otherwise removed and `ETag` made weak). |

Every response carries `Server: hitechcloud-edge` (no version) and `Date`. Compressed variants of static files are
kept in a 64 MiB in-memory cache (variants up to 2 MiB) so each file is compressed once per modification.

## Cache

`<p>` is `proxy` or `fastcgi`. See [Caching](caching.md).

| Directive | Context | Default | Description |
|---|---|---|---|
| `<p>_cache_path <path> keys_zone=<name>:<size> [levels=1:2] [max_size=<size>] [inactive=<time>];` | http | `levels=1:2 max_size=1g inactive=10m` | Declare a cache zone. Files are stored in `/var/cache/hitechcloud-edge/<name>/` whatever `<path>` says. |
| `<p>_cache <zone> \| off;` | http, server, loc | `off` | Enable a zone (variables allowed). |
| `<p>_cache_key <string>;` | http, server, loc | `$scheme$proxy_host$request_uri` | Cache key. |
| `<p>_cache_valid [<code>… \| any] <time>;` | http, server, loc | — | Validity per status; without codes: 200, 301, 302. |
| `<p>_cache_methods <method>…;` | http, server, loc | `GET HEAD` | Cacheable methods (`HEAD` uses the `GET` entry). |
| `<p>_cache_bypass <string>…;` | http, server, loc | — | Do not take the response from the cache when a value is non-empty and not `0`. |
| `<p>_no_cache <string>…;` | http, server, loc | — | Do not store the response when a value is non-empty and not `0`. |
| `<p>_ignore_headers <name>…;` | http, server, loc | — | Ignore `X-Accel-Expires`, `Cache-Control`, `Expires`, `Set-Cookie`, `Vary` from the upstream. |
| `<p>_cache_use_stale <cond>…;` | http, server, loc | `off` | Serve a stale entry on `error`, `timeout`, `invalid_header`, `updating`, `http_500`, `http_502`, `http_503`, `http_504`. |
| `<p>_cache_lock on \| off;` | http, server, loc | `off` | One request fills a missing entry, others wait. |
| `<p>_cache_lock_timeout <time>;` | http, server, loc | `5s` | Maximum wait for the lock. |
| `<p>_cache_background_update on \| off;` | http, server, loc | `off` | Used by `fastcgi_cache` with `updating`; `proxy_cache` refreshes within the request that found the stale entry. |
| `<p>_cache_revalidate on \| off;` | http, server, loc | `off` | An expired entry with `ETag` / `Last-Modified` is revalidated with a conditional request; a `304` serves it again (`REVALIDATED`). Since 1.6.0 (before: no effect). |
| `<p>_cache_purge <condition>…;` | http, server, loc | — | When a condition is non-empty and not `0`, the request removes its own key (`*` at the end: a prefix) — `204`/`404`. Since 1.6.0. See [Caching](caching.md). |

## Rate and connection limits

See [Rate limiting](rate-limiting.md).

| Directive | Context | Default | Description |
|---|---|---|---|
| `limit_req_zone <key> zone=<name>:<size> rate=<n>r/s \| <n>r/m [backend=redis://[user@]host[:port][/db]] [backend_password_file=<file>] [backend_timeout=<time>] [backend_prefix=<string>] [sync];` | http | — | Request rate zone. `backend=` keeps the state in Valkey/Redis, shared by every edge (fails to the local state when the backend does not answer); `sync` accepted, no effect (warning). Backend since 1.7.0. See [Rate limiting](rate-limiting.md#sharing-a-zone-between-processes-and-machines-backend). |
| `limit_req zone=<name> [burst=<n>] [nodelay \| delay=<n>];` | http, server, loc, if | — | Apply a request limit. |
| `limit_req_status <code>;` | http, server, loc | `503` | Status for rejected requests. |
| `limit_req_dry_run on \| off;` | http, server, loc | `off` | Count and log only. |
| `limit_conn_zone <key> zone=<name>:<size>;` | http | — | Concurrent request zone. |
| `limit_conn <zone> <n>;` | http, server, loc, if | — | Apply a concurrency limit. |
| `limit_conn_status <code>;` | http, server, loc | `503` | Status for rejected requests. |
| `limit_conn_dry_run on \| off;` | http, server, loc | `off` | Count and log only. |
| `limit_rate <rate>;` | http, server, loc, if | `0` | Bytes per second sent to the client for one response (variables allowed; `set $limit_rate …` and the upstream's `X-Accel-Limit-Rate` win). Since 1.6.1. See [Rate limiting](rate-limiting.md#response-bandwidth-limit_rate). |
| `limit_rate_after <size>;` | http, server, loc, if | `0` | Bytes sent at full speed before `limit_rate` applies. Since 1.6.1. |

## WAF

See [WAF and firewall rules](waf.md).

| Directive | Context | Default | Description |
|---|---|---|---|
| `modsecurity on \| off;` | http, server, loc, if | `off` | Inspect requests with ModSecurity v3. Rejected by `-t` in builds without ModSecurity. |
| `modsecurity_rules_file <file>;` | http, server, loc | — | Load a rules file (e.g. OWASP CRS setup). |
| `modsecurity_rules '<rules>';` | http, server, loc | — | Inline rules. |
| `modsecurity_rules_remote` | — | — | Rejected (not supported). |
| `crowdsec_lapi <url> api_key_file=<file> [interval=10s] [timeout=5s] [failure_mode=open\|closed] [max_stale=<time>];` | http | — | CrowdSec Local API whose decisions stream is pulled. Module `http.security.crowdsec`, since 1.7.0. See [Bot protection](bot-protection.md). |
| `crowdsec on \| off;` | http, server, loc | `off` | Check the client address against the CrowdSec decisions. Since 1.7.0. |
| `crowdsec_status <code>;` | http, server, loc | `403` | Status sent to banned clients. Since 1.7.0. |
| `bot_challenge off \| js \| pow [difficulty=<bits>];` | http, server, loc, if | `off` | JavaScript / proof-of-work challenge with a signed clearance cookie. Module `http.security.challenge`, since 1.7.0. See [Bot protection](bot-protection.md#bot-challenge-module-httpsecuritychallenge). |
| `bot_challenge_status`, `bot_challenge_ttl`, `bot_challenge_secret_file` (http), `bot_challenge_exempt`, `bot_challenge_verified_ranges` | http, server, loc | `403`, `1h`, —, —, — | Status of the challenge, cookie lifetime, HMAC key, exemptions, verified crawler ranges. Since 1.7.0. |
| `ja4 on \| off;` | http | `off` | Read the TLS ClientHello for the firewall field `tls.ja4` even when no `$ja4` / `$ja4_r` is referenced. Since 1.7.0. See [Client fingerprints](fingerprints.md). |

## Logging

See [Logging](logging.md).

| Directive | Context | Default | Description |
|---|---|---|---|
| `log_format <name> [escape=default \| json \| none] <string>…;` | http | `combined` predefined | Access log format. |
| `access_log <path> [<format>] [if=<condition>] \| off;` | http, server, loc, if | `/var/log/hitechcloud-edge/access.log combined` | Access log file (variables allowed in the path); buffered parameters (`buffer=`, `flush=`, `gzip`) are accepted, no effect. |

## OpenTelemetry

| Directive | Context | Default | Description |
|---|---|---|---|
| `otel_exporter <url> [protocol=http\|grpc] [interval=…] [batch_size=…] [queue=…] [timeout=…] [header=…] [metrics=on] [metrics_interval=…];` | http | — | OTLP exporter for spans (and metrics). Since 1.5.0. See [OpenTelemetry](opentelemetry.md). |
| `otel_service_name <name>;` / `otel_resource_attr <key> <value>;` | http | `hitechcloud-edge` | Resource attributes. |
| `otel_trace on \| off \| <template>;` | http, server, loc | `off` | Trace requests of this scope. |
| `otel_trace_context ignore \| extract \| inject \| propagate;` | http, server, loc | `ignore` | W3C `traceparent` from the client / to upstreams. |
| `otel_sample_ratio <0..1>;` | http, server, loc | `1` | Sampling of new traces (continued traces follow the client's flag). |
| `otel_span_name <template>;` / `otel_span_attr <key> <template>;` | http, server, loc | `<METHOD> <location>` | Span name and extra attributes. |

## TLS

| Directive | Context | Default | Description |
|---|---|---|---|
| `ssl_certificate <file>;` | http, server | — | PEM certificate chain; repeatable (paired in order with keys). |
| `ssl_certificate_key <file>;` | http, server | — | PEM private key. |
| `ssl_protocols <TLSv1.2 \| TLSv1.3>…;` | http, server | `TLSv1.2 TLSv1.3` | Allowed versions. |
| `ssl_verify_client off \| on \| optional;` | http, server | `off` | Client certificate verification (any value other than `off` and `on` behaves like `optional`). |
| `ssl_client_certificate <file>;` | http, server | — | CA certificates for client verification (required with `ssl_verify_client`). |
| `ssl_reject_handshake on \| off;` | http, server | `off` | Refuses TLS handshakes for this server (by name, or as the default server for unknown names); such a server needs no certificate. Since 1.6.1. |
| `ssl_session_tickets on \| off;` | http, server | `off` | Stateless session tickets (keys shared by the processes of the host, rotated every 12 h). Since 1.6.0 (before: accepted, no effect). See [Configuration](configuration.md#session-tickets). |
| `ssl_session_ticket_key <file>;` | http, server | automatic keys | 48- or 80-byte key file; the first encrypts, every file decrypts. Since 1.6.0. |
| `ssl_session_timeout <time>;` | http, server | `5m` | Lifetime hint of a ticket. Since 1.6.0. |
| `ssl_stapling on \| off;` | http, server | `off` | OCSP stapling, fetched in the background. Since 1.6.0. See [Configuration](configuration.md#ocsp-stapling). |
| `ssl_stapling_verify on \| off;`, `ssl_trusted_certificate <file>;`, `ssl_stapling_responder <url>;`, `ssl_stapling_file <file>;` | http, server | `off`, —, from the certificate, — | Response signature check, issuer certificates, responder override, response from a file. Since 1.6.0. |
| `acme_on_demand on \| off;` | server | `off` | Certificate ordered during the handshake for a name that has none; needs `acme_on_demand_allow` and/or `acme_on_demand_ask`. Since 1.6.0. See [ACME](acme.md#on-demand-certificates). |
| `acme_on_demand_allow`, `acme_on_demand_ask`, `acme_on_demand_rate`, `acme_on_demand_timeout` | http, server | —, —, `10/m burst=10 max=1000`, `30s` | Who may get a certificate, rate and cap, handshake wait. Since 1.6.0. |
| `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_prefer_server_ciphers`, `ssl_session_cache`, `ssl_dhparam` | — | — | Accepted, no effect (fixed modern policy, see [Configuration](configuration.md#tls)). |
| `acme on \| off \| <name>…;` | server | — | Automatic certificate for the server's names (instead of `ssl_certificate`). Since 1.5.0. See [ACME](acme.md). |
| `acme_ca <url> [root=…] [eab_kid=… eab_hmac_key=…];` | http | `letsencrypt` | ACME CA (repeatable, tried in order). |
| `acme_email`, `acme_storage`, `acme_renew_before`, `acme_key_type`, `acme_hook` | http | see [ACME](acme.md) | Account contact, storage directory, renewal margin without ARI, key type, event program. |
| `acme_challenge`, `acme_dns <provider> key=value…`, `acme_dns_propagation` | http, server | `http-01 tls-alpn-01` | Challenge types, DNS provider for `dns-01` (cpanel, cloudflare, rfc2136, exec), propagation wait. |

## Control: admin API and events

| Directive | Context | Default | Description |
|---|---|---|---|
| `admin_api unix:<path> \| <loopback addr>:<port> token=file:<path> \| token=env:<name>;` | main | off | Local admin API. Since 1.5.0. See [Admin API](admin-api.md). |
| `admin_audit_log <file>;` | main | `/var/log/hitechcloud-edge/admin-audit.log` | JSON line per change made through the API. |
| `admin_reload_command <program> [args…];` | main | — | Command run by `POST /reload` (e.g. the service manager's reload). |
| `event_sink log \| exec <program> \| webhook <url> [events=…] [timeout=…] [retries=…] [header=N:V] [secret=…];` | main | — | Event delivery, repeatable. Since 1.5.0. See [Event bus](events.md). |

## WebAssembly (feature `wasm`)

| Directive | Context | Default | Description |
|---|---|---|---|
| `wasm_plugin <name> <file> sha256=<hex> [memory=] [timeout=] [fuel=] [vm_config=] [instances=] [http_calls=host:port,…];` | http | — | Loads a pinned proxy-wasm module; `http_calls=` allows `proxy_http_call` targets (1.5.1). Since 1.5.0. See [WebAssembly filters](wasm.md). |
| `wasm_filter <name> [config=] [fail=closed\|open] [vars=…] [body=off\|request\|response\|both] [body_limit=1m] \| off;` | http, server, loc | — | Runs the plugin on requests and responses; repeatable. `body=`/`body_limit=` since 1.5.1. |

## Stream (TCP/UDP)

Context `stream` = the `stream` block, `s-server` = a server in it, `s-upstream` = an upstream in it. Directives
allowed in `stream` and `s-server` are inherited by servers that do not set them. See [TCP and UDP proxy](stream.md).
Since 1.5.0.

| Directive | Context | Default | Description |
|---|---|---|---|
| `stream { }` | main | — | TCP/UDP proxy block. |
| `server { }`, `upstream <name> { }` | stream | — | A listening service; a group of peers. |
| `listen <addr> [udp] [ssl] [reuseport] [proxy_protocol];` | s-server | — | Listening socket (one server per socket). |
| `proxy_pass <group \| host:port \| unix:path \| $var>;` | s-server | — | Destination. |
| `return <text>;` | s-server | — | Sends the text and closes. |
| `proxy_connect_timeout`, `proxy_timeout` | stream, s-server | `60s`, `10m` | Connection timeout; idle timeout of a session. |
| `proxy_next_upstream on \| off;`, `proxy_next_upstream_tries <n>;`, `proxy_next_upstream_timeout <time>;` | stream, s-server | `on`, `0`, `0` | Retries to the next peer when a connection fails. |
| `proxy_protocol on \| off;`, `proxy_protocol_version 1 \| 2;` | stream, s-server | `off`, `1` | Sends a PROXY protocol header to the upstream. |
| `proxy_responses <n>;` | stream, s-server | — | UDP: answers after which the session ends. |
| `ssl_preread on \| off;`, `preread_timeout <time>;` | stream, s-server | `off`, `30s` | Reads the TLS ClientHello (`$ssl_preread_*`). |
| `limit_conn_zone <key> zone=<name>:<size>;`, `limit_conn <zone> <n>;` | stream; stream, s-server | — | Concurrent sessions per key. |
| `allow`, `deny` | stream, s-server | — | Address access rules. |
| `log_format <name> <text>…;`, `access_log <file> [format] \| off;` | stream; stream, s-server | `basic`, none | Stream access log. |
| `map <source> $<var> { }` | stream | — | Mapping for stream variables (`hostnames`, wildcards, regex). |
| `geo [<source>] $<var> { }` | stream | source `$remote_addr` | Value by client network (longest prefix). Since 1.5.1. |
| `proxy_ssl on \| off;` | stream, s-server | `off` | TLS to the upstream (TCP). Since 1.5.1. |
| `proxy_ssl_verify on \| off;`, `proxy_ssl_trusted_certificate <file>;`, `proxy_ssl_name <name>;`, `proxy_ssl_server_name on \| off;` | stream, s-server | `on`, system store, host of `proxy_pass`, `on` | Verification of the upstream certificate and the name sent (SNI). Since 1.5.1. |
| `proxy_ssl_certificate <file>;`, `proxy_ssl_certificate_key <file>;`, `proxy_ssl_protocols …;` | stream, s-server | —, —, `TLSv1.2 TLSv1.3` | Client certificate; protocol versions. Since 1.5.1. |
| `proxy_upload_rate <rate>;`, `proxy_download_rate <rate>;` | stream, s-server | `0` (no limit) | Bytes per second per session (`k`/`m` suffixes, variables allowed). Since 1.5.1. |
| `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols` | stream, s-server | — | TLS termination for `listen … ssl`. |
| `server <addr> [params]`, `hash <key> [consistent]`, `least_conn`, `random [two [least_conn]]`, `health_check`, `resolver_interval`, `queue` | s-upstream | — | As in HTTP upstreams (`queue`: TCP only). |
| `tcp_nodelay`, `proxy_buffer_size`, `preread_buffer_size`, `resolver`, `ssl_ciphers`, `ssl_session_*`, `proxy_ssl_ciphers`, `proxy_ssl_session_reuse`, `proxy_ssl_verify_depth`, `zone` | stream, s-server, s-upstream | — | Accepted, no effect. |
| `proxy_bind <address>[:port] [transparent] \| off;` | stream, s-server | — | Source address of upstream connections (TCP and UDP; variables allowed). Since 1.6.1. |
