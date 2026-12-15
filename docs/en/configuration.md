# Configuration

> Tiếng Việt: [../vi/configuration.md](../vi/configuration.md)

This page describes the configuration language and how a request travels through it. Every directive is listed
with its context and default in the [Directive reference](directives.md); variables are in [Variables](variables.md).

## File and command line

The default file is `/etc/hitechcloud-edge/hitechcloud-edge.conf`; another one is chosen with `-c FILE`.
**Relative paths** anywhere in the configuration (`include`, `ssl_certificate`, `auth_basic_user_file`,
`modsecurity_rules_file`, access log files…) are resolved from the directory of the main file.

Always check a change before applying it:

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
```

`-t` parses the whole tree, builds every table (upstreams, maps, geo, cache and limit zones, ModSecurity rules,
GeoIP databases) and validates the custom firewall rules. It prints `… syntax is ok` and exits 0, or prints an
`[emerg]` line with the file and line number and exits 1.

> **Note** Directives the program does not know are **accepted and ignored**, so a typo in a directive name is
> not reported. Use the [Directive reference](directives.md) and, when migrating, the `--stats` listing described
> in [Migration](migration.md).

## Syntax

```
# comment
name arg1 arg2;             # simple directive
name arg1 {                 # block directive
    child value;
}
```

- Words are separated by whitespace; `;` ends a directive; `{ … }` opens a block; `#` starts a comment outside
  quotes.
- `"…"` and `'…'` quote a word that contains spaces, `;`, `{` or `}`. Inside quotes a backslash escapes `"`, `'`
  and `\`; any other escaped character keeps its backslash (so regular expressions such as `"\d+"` work).
- `$name` and `${name}` insert a variable into an argument that accepts variables (`${name}` is needed when a
  letter follows: `${host}abc`).

### include

```
include conf.d/*.conf;
include snippets/security-headers.conf;
```

`include` takes a file name or a glob pattern (relative to the configuration directory) and is expanded in place
when the file is read, so it works in every context — at the top level, in `http`, `server`, `location`,
`upstream`, `map`, `geo` and `types` blocks. Files matched by a glob are included in alphabetical order; a glob
that matches nothing is not an error.

### Contexts

```
log_timezone local;           # main context: outside http
events {}                     # accepted for compatibility, ignored

http {
    # http context: shared tables and defaults
    upstream app { … }
    map $http_upgrade $connection_upgrade { … }
    limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;

    server {
        # server context: one virtual host
        listen 443 ssl;
        server_name example.com;

        location /api/ {
            # location context: one URI space
            if ($request_method = OPTIONS) { return 204; }   # if context
            proxy_pass http://app;
        }
    }
}
```

Exactly one `http` block is required. Main-context directives other than `log_timezone` (for example
`worker_processes`, `pid`, `error_log`, `load_module`) are accepted and ignored: the equivalent settings are
command-line options (`--threads`, `--pid`, `--error-log`; see [Operations](operations.md#command-line)).

### Inheritance

A directive written at an outer level applies to inner levels unless an inner level sets it again. The lookup order
for a request is: the `if` block that matched (if any) → the selected location → its parent locations → the server
→ `http`.

Directives that can be repeated (`add_header`, `proxy_set_header`, `fastcgi_param`, `error_page`, `limit_req`,
`limit_conn`, `access_log`, `sub_filter`, `allow`/`deny`, `proxy_cache_valid`…) are taken **as a group from the
innermost level that has at least one of them**; outer ones are not merged. For example, a single `add_header` in a
location hides every `add_header` of the server.

## Virtual servers

### listen

```
listen 80;
listen [::]:80;
listen 443 ssl;
listen [::]:443 ssl http2 default_server;
listen 443 quic;              # HTTP/3 (UDP)
listen 127.0.0.1:8080;
```

| Parameter | Meaning |
|---|---|
| `ssl` | TLS on this socket |
| `http2` | offer HTTP/2 through ALPN (same as `http2 on;` in the server) |
| `quic` | HTTP/3 on a UDP socket with the same address |
| `default_server` (or `default`) | server used when no `server_name` matches on this socket |
| `proxy_protocol` | every connection must start with a PROXY protocol header (v1 text or v2 binary); see [PROXY protocol](#proxy-protocol) |
| others (`reuseport`, `backlog=`, `ipv6only=`, `fastopen=`…) | accepted and ignored; IPv6 sockets are always IPv6-only and TCP Fast Open is always enabled |

A port alone (`listen 80`) or `*:80` binds all IPv4 addresses only; add `listen [::]:80` for IPv6. A server without
`listen` listens on `*:80`.

### PROXY protocol

A load balancer that works at the TCP level (L4) hides the client address. With the PROXY protocol it sends a
short header with the original addresses before the client's data:

```
set_real_ip_from 10.0.0.0/8;          # addresses of the load balancer
real_ip_header proxy_protocol;         # $remote_addr = address from the header

server {
    listen 80 proxy_protocol;
    listen 443 ssl proxy_protocol;
    …
}
```

- Versions 1 (text) and 2 (binary) are recognised, with TCP over IPv4 or IPv6. `UNKNOWN` (v1) and `LOCAL` (v2,
  e.g. health checks of the load balancer) are accepted without an address: the connection keeps its peer address.
- Supported on TCP listeners, cleartext and TLS (the header comes before the TLS handshake); not on `quic`.
- The parameter applies to the whole socket: if one server sets it on an address, every connection to that address
  must start with the header. A connection without a valid header, or whose header does not arrive within 5
  seconds, is closed.
- The values are in `$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr` and
  `$proxy_protocol_server_port` (see [Variables](variables.md)). `$remote_addr` stays the load balancer's address
  unless `real_ip_header proxy_protocol;` is set and the peer matches `set_real_ip_from` (or a CDN list).
- Enable the header on the load balancer too, and only accept it from the load balancer: anyone who can connect to
  a `proxy_protocol` port directly can claim any address.

### server_name and server selection

```
server_name example.com www.example.com;     # exact names
server_name *.example.com;                   # leading wildcard
server_name .example.com;                    # example.com and every subdomain
server_name www.example.*;                   # trailing wildcard
server_name ~^(?<sub>[a-z0-9-]+)\.example\.net$;   # regular expression (always case-insensitive)
```

For each listening socket, the `Host` header (or the TLS SNI name for certificate selection) is matched in this
order: exact name → longest leading wildcard → longest trailing wildcard → first matching regular expression in
file order. Without a match the `default_server` of that socket is used, or the first server declared on it. Named
captures of a `server_name` regex become variables.

## Locations

```
location = /healthz        { return 200 "ok\n"; }        # exact
location ^~ /static/       { root /srv/www; }            # prefix, stops regex search
location ~ \.php$          { fastcgi_pass 127.0.0.1:9000; } # regex, case-sensitive
location ~* \.(png|jpe?g)$ { expires 30d; }              # regex, case-insensitive
location /                 { proxy_pass http://app; }    # prefix
location @fallback         { proxy_pass http://legacy; } # named, only for internal redirects
```

Selection for a (normalised) URI:

1. An exact `=` match ends the search.
2. Otherwise the longest matching prefix is remembered; if it has nested locations they are searched the same way.
3. Unless that prefix is `^~`, regular-expression locations are tested in file order and the first match wins.
4. Otherwise the remembered prefix is used.

Locations can be nested inside prefix and regex locations. A named location (`@name`) cannot be nested or contain
locations; it is reached only by `try_files`, `error_page` or `rewrite … last` targets. `internal;` makes a location
reachable only by internal redirects (a direct request gets 404).

## Rewrites and conditions

The rewrite directives `set`, `rewrite`, `return`, `if` and `break` run in order, first at server level, then in
the selected location.

```
rewrite ^/old/(.*)$ /new/$1 permanent;   # 301
rewrite ^/a$ /b last;                     # restart location search with /b
return 301 https://$host$request_uri;
return 444;                               # close the connection without a response

if ($http_user_agent ~* (curl|wget)) { return 403; }
if (!-f $request_filename) { rewrite ^ /index.php last; }
```

- `rewrite` flags: `last` (search the location again with the new URI), `break` (stop rewriting, stay in the
  location), `redirect` (302), `permanent` (301). A replacement starting with `http://` or `https://` redirects.
- `return <code> [text|URL]`; for 301, 302, 303, 307 and 308 the second argument is the `Location`. Relative
  `Location` values are made absolute with the request's scheme and host.
- `if` conditions: `$var` (true unless empty or `0`), `=`, `!=`, `~`, `~*`, `!~`, `!~*`, and file tests `-f`, `-d`,
  `-e`, `-x` (each with `!`). Regex captures (`$1`, named groups) are available after a match.
- Allowed inside `if`: the rewrite directives plus content and header directives such as `proxy_pass`,
  `fastcgi_pass`, `add_header`, `allow`/`deny`, `limit_req`.

## map, geo and geoip2

```
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

map $host $site {
    hostnames;
    default        main;
    example.com    main;
    *.example.net  partner;
    ~^api\d+\.     api;
}

geo $trusted {
    default        0;
    192.0.2.0/24   1;
    2001:db8::/32  1;
}

geoip2 /usr/share/GeoIP/GeoLite2-Country.mmdb {
    $geoip2_data_country_code default=ZZ country iso_code;
}
```

- `map` (http context) computes a variable from another value: exact strings, `~`/`~*` regular expressions
  (named captures usable in the result), `hostnames` (wildcard host patterns), `default`, `volatile`. The first
  definition of a duplicate key wins.
- `geo [$source] $var` (http context) maps an address (default `$remote_addr`) to a value by longest CIDR match;
  IPv4-mapped IPv6 addresses match IPv4 networks. `proxy`, `proxy_recursive`, `ranges` and `delete` are rejected.
- `geoip2 <file.mmdb> { $var [default=<v>] <path…>; }` (http context) reads MaxMind-format databases for the
  client address. `source=` is not supported. The database is loaded at start and by `-t`.

## Upstreams and load balancing

```
upstream app {
    least_conn;                          # or ip_hash; default: weighted round-robin
    server 192.0.2.10:8080 weight=3;
    server 192.0.2.11:8080 max_fails=3 fail_timeout=30s;
    server 192.0.2.12:8080 backup;
    server 192.0.2.13:8080 down;
    keepalive 64;
    keepalive_timeout 60s;
}
```

- `server <address>[:port] [weight=N] [max_fails=N] [fail_timeout=T] [backup] [down]`; defaults `weight=1`,
  `max_fails=1`, `fail_timeout=10s`, port 80. Host names are resolved once when the configuration is loaded,
  unless the `resolve` parameter is given (see below).
- Methods:
  - **weighted round-robin** (default) — smooth weighted distribution;
  - **`ip_hash`** — the first three octets of an IPv4 client (or the whole IPv6 address) pick the peer;
  - **`least_conn`** — the peer with the fewest active requests relative to its weight; ties (for example idle
    peers at low traffic) are broken by smooth weighted round-robin, so idle peers take turns.
- `backup` peers are used only when no primary peer is usable; `down` peers never.
- **Passive health**: `max_fails` failures (connection error or timeout) within `fail_timeout` mark the peer
  unavailable for `fail_timeout` (`max_fails=0` disables this).
- **Active health checks** are always on: every 5 seconds each peer receives a TCP connect (2 s timeout); two
  failures in a row mark it unhealthy, one success marks it healthy again.
- If every peer is marked failed, one is still tried instead of answering 502 at once, so a backend that has just
  restarted is used again immediately.
- A connection error or timeout moves the request to the next peer; a reused keepalive connection that the
  peer had already closed is retried transparently for idempotent methods.
- `keepalive N` enables a pool of idle connections (`keepalive_timeout`, default 60 s). `keepalive_requests`,
  `keepalive_time` and `zone` inside `upstream` are accepted and ignored; `hash`, `random` and other methods are
  rejected.
- `proxy_pass http://192.0.2.10:8080` without an `upstream` block creates an implicit group with a keepalive pool
  of 32.

### Re-resolving host names (`resolve`)

```
http {
    resolver_interval 5s;                                        # default 5s; also allowed inside upstream
    upstream app {
        least_conn;
        server app.internal.example.com:8080 resolve max_fails=2;
        keepalive 32;
    }
}
```

- `server <name>:<port> resolve` keeps the name and looks it up again every `resolver_interval` through the system
  resolver (`/etc/hosts`, `/etc/resolv.conf`). Every address returned becomes a peer with the parameters of the
  line, so a name with several addresses (for example a Kubernetes headless Service, one address per ready pod)
  spreads the load over all of them. `resolve` with an IP address is rejected by the configuration check.
- Peers whose address is still returned keep their counters and health state; new addresses are added and
  missing ones removed without a reload.
- A failed lookup keeps the previous addresses. A name that cannot be resolved at start gives an empty group
  (the check prints a warning, not an error); requests get 502 (`no live upstreams` in the error log) until the
  name resolves.
- The current number of peers is in the metric `hitechcloud_edge_upstream_peers{upstream="…"}`
  ([Operations](operations.md#metrics-and-status)).

## Proxying

```
location /api/ {
    proxy_pass http://app/v2/;          # /api/x → /v2/x
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;          # websocket
    proxy_set_header Connection $connection_upgrade;
    proxy_read_timeout 300s;
}
```

- With a URI part in `proxy_pass`, the matched location prefix is replaced by it; without one the original
  request URI is sent (or the rewritten URI after `rewrite`). With variables in `proxy_pass`, the URI part is sent
  as written.
- Request headers: the client's headers are passed (minus hop-by-hop headers and, since 1.4.0, the fields the client
  names in its `Connection` header, except `upgrade`), `proxy_set_header` adds or replaces; defaults are
  `Host: $proxy_host` and `Connection: close`. A header set to an empty value is not sent. Multiple `Cookie` fields from HTTP/2 and HTTP/3 clients are joined into one header.
- Response headers `Date`, `Server`, `X-Pad` and `X-Accel-*` from the upstream are hidden (see
  `proxy_hide_header`, `proxy_pass_header`); `Location` is rewritten by `proxy_redirect default`.
- **HTTPS upstreams** (`proxy_pass https://…`) send SNI and, since 1.4.0, **verify the upstream certificate**
  (chain and name) against the system trust store — see [Upstream TLS verification](#upstream-tls-verification).
- `proxy_intercept_errors on` lets `error_page` replace upstream error responses; such locations, and locations with
  ModSecurity or `proxy_cache`, use a buffered path (the request body is read completely before it is sent).

### Upstream TLS verification

```
location / {
    proxy_pass https://backend.internal.example.com;
    proxy_ssl_verify on;                                           # default since 1.4.0
    proxy_ssl_trusted_certificate /etc/hitechcloud-edge/ssl/internal-ca.pem;   # instead of the system store
    proxy_ssl_name backend.internal.example.com;                   # SNI and name checked
}
```

- `proxy_ssl_verify on | off` (http, server, location; default `on`): the upstream certificate must chain to a
  trusted CA and match the name; otherwise the connection fails and the client gets 502.
- `proxy_ssl_trusted_certificate <file.pem>`: CA certificates used **instead of** the system trust store.
- `proxy_ssl_name <name>`: the name sent as SNI and verified; default the host of `proxy_pass` (for an
  `upstream` group, its name). Variables are not supported.
- `proxy_ssl_trusted_public_key <file>` (RFC 7250 raw public keys) pins the exact key and replaces the chain
  verification when it is set.

> **Note — upgrading from 1.3.x.** Before 1.4.0 upstream certificates were never verified. Upstreams with
> self-signed or private-CA certificates now fail with 502 until you configure `proxy_ssl_trusted_certificate`
> (or a pinned key), or turn verification off. `proxy_ssl_verify off;` at http level restores the previous
> behaviour for the whole configuration.

FastCGI (`fastcgi_pass`, `fastcgi_param`, `fastcgi_split_path_info`, `fastcgi_index`, `fastcgi_cache`) and static
files (`root`, `alias`, `index`, `try_files`, `expires`, single `Range` requests, `ETag`/`Last-Modified`/304) follow
the same model; see the [Directive reference](directives.md).

## TLS

```
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name example.com;

    ssl_certificate     ssl/example.com.ecdsa.crt;
    ssl_certificate_key ssl/example.com.ecdsa.key;
    ssl_certificate     ssl/example.com.rsa.crt;      # several pairs: chosen by the client's algorithms
    ssl_certificate_key ssl/example.com.rsa.key;
    ssl_protocols TLSv1.2 TLSv1.3;
}
```

- TLS is provided by rustls with the aws-lc-rs cryptography provider (no OpenSSL on the data path).
- Key exchange groups, in order of preference: **X25519MLKEM768** (hybrid post-quantum), X25519, P-256, P-384.
- Cipher suites are AEAD only: TLS 1.3 AES-GCM and ChaCha20-Poly1305; TLS 1.2 ECDHE with AES-GCM or
  ChaCha20-Poly1305. `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_prefer_server_ciphers` are accepted and ignored.
- `ssl_protocols` narrows the versions (`TLSv1.2`, `TLSv1.3`; default both). Session tickets are not issued.
- Certificates are chosen per server after the ClientHello (SNI), with the same name rules as `server_name`; several
  `ssl_certificate`/`ssl_certificate_key` pairs per server are allowed (e.g. ECDSA + RSA). PEM files with the full
  chain are expected.
- **Mutual TLS**: `ssl_verify_client on | optional` with `ssl_client_certificate <CA file>`; the result is in
  `$ssl_client_verify` and `$ssl_client_s_dn`. Only hosts that ask for client certificates send the request.
- ALPN offers `h2` only when the server has `http2 on;` or a `listen … http2`.

## HTTP/2

HTTP/2 flow control is tuned at http level: `http2_initial_window_size` (default `1m`),
`http2_connection_window_size` (`4m`), `http2_max_window_size` (`16m`) and `http2_adaptive_window on|off` (`on`;
the window grows with the measured bandwidth × round-trip time, which makes large uploads fast).
`early_hints` controls whether 103 Early Hints and other 1xx responses from the upstream are forwarded.

An HTTP/2 connection without open streams is closed after `keepalive_timeout` (http level, default 75 s; before
1.4.0 it stayed open until the client closed it). `keepalive_requests <n>` at http level limits the number of
requests served on one client connection (no limit by default).

## HTTP/3

```
server {
    listen 443 ssl;
    listen 443 quic;
    http2 on;
    server_name example.com;
    ssl_certificate     ssl/example.com.crt;
    ssl_certificate_key ssl/example.com.key;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;
}
```

- `listen … quic` opens a UDP socket; HTTP/3 uses QUIC with TLS 1.3 only, ALPN `h3`, the same key exchange
  preference and per-SNI certificates as TCP. 0-RTT is not accepted.
- Every HTTP/3 request runs through the same engine (rewrites, WAF, firewall rules, proxy, FastCGI, static files,
  logs). `$server_protocol` is `HTTP/3.0` and `$http3` is `h3`.
- Browsers use HTTP/3 only after it is advertised: the server does **not** add `Alt-Svc` by itself. Add it with
  `add_header` as above when the UDP port is reachable.
- Servers with `ssl_verify_client` are not offered over QUIC (clients fall back to TCP).
- A request whose `Host` header differs from `:authority`, that carries several `Host` headers, userinfo in the
  authority, or no authority at all is rejected (RFC 9114 §4.3.1), so the virtual host, the WAF and the upstream
  always see the same host.
- Protection: address validation (Retry) when more than 512 handshakes are in progress, 10 s handshake timeout;
  the idle timeout is `keepalive_timeout` (default 75 s) and the header timeout `client_header_timeout`
  (default 60 s), both read from the http level.
- On reload, the UDP socket is handed to the new process, but open QUIC connections are closed (clients reconnect,
  possibly over TCP).
- Test with the bundled client: `cargo run --release --example h3get -- -I https://example.com/`.

## Real client address and CDN lists

When requests arrive through a CDN, WAF or load balancer, the peer address is the proxy's. Two mechanisms
restore the client address in `$remote_addr`:

```
set_real_ip_from 192.0.2.0/24;          # trusted proxies
real_ip_header X-Forwarded-For;         # default X-Real-IP
real_ip_recursive on;                   # skip trusted addresses from the right
```

and **CDN address lists**: files `/etc/hitechcloud-edge/cdn-ips.d/<name>.list` with one CIDR per line (`#`
comments). Peers in any list are trusted like `set_real_ip_from`, and `$edge_cdn` (`1` or empty) and
`$edge_cdn_name` (the list name) tell whether the request came through such a node. Files are re-read within
10 seconds of a change — no reload is needed. The directory can be changed with `HITECHCLOUD_EDGE_CDN_DIR`. No
provider list is built in; only the files you install are trusted.

`$realip_remote_addr` keeps the original peer address. The real-IP directives are read from the server, or from
`http` when the server has none.

## Request headers

- Header names containing `_` are dropped (not visible in `$http_*`, not proxied) unless
  `underscores_in_headers on`; `ignore_invalid_headers off` keeps them as well.
- `client_max_body_size` (default `1m`, `0` = unlimited) answers 413 to larger bodies.
- `client_body_timeout` and `send_timeout` (default 60 s, server or http level) bound the time between two reads
  of the request body and between two writes of the response, on HTTP/1.1 and HTTP/2; a body read timeout answers
  408.

## Error pages

```
error_page 404 /404.html;
error_page 500 502 503 504 /50x.html;
error_page 418 = @backend;        # internal delegate: the response of @backend is returned as is
error_page 403 =200 /blocked.json;
recursive_error_pages on;
```

Built-in error pages are small HTML documents that name hitechcloud-edge without a version.
