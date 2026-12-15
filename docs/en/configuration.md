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

> **Note** Since 1.5.0 every directive is checked against the directive registry: an unknown name (a typo) or a
> classic directive that is not implemented gives a `[warn]` line naming the file, the line and the closest known
> directive; the configuration is still accepted unless `unknown_directives error;` (or `--unknown-directives
> error`) is set. See [Modules and custom builds](extensions.md#the-directive-registry).

**JSON form.** Since 1.5.0 a file whose name ends in `.json` (main file or `include`) is read as the JSON form of the
same directive tree, and `hitechcloud-edge adapt --from conf --to json` / `--from json --to conf` converts between
the two without changing the tree. See [Admin API and JSON configuration](admin-api.md#json-configuration).
TCP/UDP proxying (`stream { }`) is described in [TCP and UDP proxy](stream.md).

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
    least_conn;                          # one method per block; default: weighted round-robin
    server 192.0.2.10:8080 weight=3;
    server 192.0.2.11:8080 max_fails=3 fail_timeout=30s;
    server 192.0.2.12:8080 backup;
    server 192.0.2.13:8080 down;
    keepalive 64;
    keepalive_timeout 60s;
}
```

- `server <address>[:port] [weight=N] [max_fails=N] [fail_timeout=T] [max_conns=N] [slow_start=T] [route=id] [backup]
  [down] [resolve]`; defaults `weight=1`, `max_fails=1`, `fail_timeout=10s`, port 80. Host names are resolved once when the
  configuration is loaded, unless the `resolve` parameter is given (see
  [Re-resolving host names](#re-resolving-host-names-resolve)). Other parameters are rejected.
- `server unix:/run/app.sock;` (since 1.5.0) is a peer listening on a unix domain socket (`unix:@name` for the
  Linux abstract namespace); it takes the same parameters except `resolve`, health checks work on it, and it shows
  as `unix:/run/app.sock` in `$upstream_addr`, logs and metrics. A single socket can also be written directly:
  `proxy_pass http://unix:/run/app.sock:/prefix/;` (the colon ends the path).

| Parameter | Meaning |
|---|---|
| `weight=N` | relative weight, 1 to 10000 |
| `max_fails=N` | failures within `fail_timeout` that mark the peer unavailable for `fail_timeout` (default 1; `0` = no passive accounting) |
| `fail_timeout=T` | window and duration of the passive failure state (default `10s`) |
| `max_conns=N` | cap on the active requests of the peer (`0` = none); a peer at its cap is skipped, and when every peer is at its cap the request gets 502 — or waits in the group's `queue` (since 1.5.1) |
| `slow_start=T` | after the peer comes back (end of a `fail_timeout`, or passing health checks again) its weight grows linearly from 1 to `weight` over `T`; not applied at start |
| `backup` | used only when no primary peer is usable |
| `down` | never used (and not health-checked) |
| `resolve` | keep the host name and look it up again every `resolver_interval` |
| `service=<name>` | with `resolve`: discover the peers from DNS SRV records (since 1.6.0, see below) |
| `route=id` | route id of the peer for `sticky` (letters, digits, `_-.`, up to 64 characters; default: a hash of the address). Since 1.5.1 |

### Load-balancing methods

One method per `upstream` block; a second one is rejected with `load balancing method redefined`.

| Method | Selection |
|---|---|
| (none) | **smooth weighted round-robin** |
| `least_conn;` | fewest active requests relative to the weight; ties (for example idle peers at low traffic) rotate by weighted round-robin |
| `ip_hash;` | the first three octets of an IPv4 client (or the whole IPv6 address) pick the peer |
| `hash <key>;` | the key — any text with variables, e.g. `$request_uri`, `$arg_user`, `$cookie_session` — picks the peer by a modulo over the weight-expanded peer list; when that peer is unusable the key is rehashed to another one |
| `hash <key> consistent;` | consistent hashing (ketama ring, 160 points per weight unit): adding or removing a peer moves only about 1/n of the keys |
| `random;` | a random peer, in proportion to the weights |
| `random two [least_conn \| least_time=header \| least_time=last_byte];` | "power of two choices": two random peers, the better one by the given criterion wins (default `least_conn`) |
| `least_time header \| last_byte [inflight];` | lowest moving average of the time to the response header (`header`) or to the last byte (`last_byte`), multiplied by (active requests + 1), per weight; peers never measured are tried first. `inflight` is accepted (active requests always count) |

- The moving averages used by `least_time` (and `random two least_time=…`) are exponential (each new sample weighs
  1/4); they are exported as metrics (see [Operations](operations.md#metrics-and-status)).
- `backup` peers are used, by weighted round-robin, when no primary peer is usable — with every method.
- **Passive health**: `max_fails` failures (connection error, timeout, or a status listed in `proxy_next_upstream`
  among `http_500`/`502`/`503`/`504`/`429`) within `fail_timeout` mark the peer unavailable for `fail_timeout`.
- If every peer is marked failed, one is still tried (the one with the fewest active requests, never above its
  `max_conns`) instead of answering 502 at once, so a backend that has just restarted is used again immediately.
- `proxy_pass http://192.0.2.10:8080` without an `upstream` block creates an implicit group with one peer (and the
  default TCP health check).

### Health checks

```
upstream app {
    server 192.0.2.10:8080;
    server 192.0.2.11:8080;
    health_check interval=5s timeout=2s fails=2 passes=1 uri=/healthz status=200-399 host=app.example.com body=ok;
}
```

`health_check [interval=5s] [timeout=2s] [fails=2] [passes=1] [uri=/path] [port=N] [status=200-399] [host=name]
[body=text] [tls] [tls_verify=on|off] [tls_name=name] [tls_trusted_certificate=file];` inside `upstream` sets the active checks of the group (`rise=`/`fall=` are aliases of
`passes=`/`fails=`):

- Without `uri=`: a TCP connect check. With `uri=`: a plain HTTP/1.1 `GET` (`Connection: close`, `User-Agent:
  hitechcloud-edge-health-check`, `Host` = `host=` or the peer address). The peer is healthy when the status is in
  `status=` (a code, a range or a list: `200`, `200-399`, `200,204,301-302`) and, with `body=`, the first 64 KiB of the
  body contain that text. `host=` and `body=` need `uri=`.
- `port=` checks another port of the peer (for example a separate plain-text health port).
- `fails` consecutive failed checks mark a peer unhealthy, `passes` consecutive successes mark it healthy again.
- `tls` (since 1.5.1) runs the check over TLS: an HTTPS `GET` with `uri=`, otherwise a TLS handshake. The
  certificate is verified against the system trust store (or `tls_trusted_certificate=`, a PEM file read when the
  configuration is loaded) and the name `tls_name=` (default: `host=`, else the peer address), unless
  `tls_verify=off`. The `tls_*` parameters need `tls`. Example for peers that only speak HTTPS:
  `health_check uri=/healthz tls tls_name=app.example.com;`.
- Without the directive every group — also the implicit ones of `proxy_pass host:port` — gets TCP checks every 5 s
  (2 s timeout, `fails=2`, `passes=1`), as before 1.4.0.
- Checks of one group run concurrently; peers marked `down` are not checked.

### Session persistence (`sticky`)

```
upstream app {
    server 192.0.2.10:8080;
    server 192.0.2.11:8080;
    sticky cookie srv_id expires=1h path=/ httponly secure samesite=lax;
}
```

`sticky cookie <name> [expires=T|max] [domain=D] [path=/] [httponly] [secure] [samesite=strict|lax|none];` pins a
client to a peer:

- The response gets `Set-Cookie: <name>=<route>` when the request did not already carry the cookie for the chosen
  peer. The route is 16 hexadecimal characters, a hash of the peer address — stable across reloads and across
  instances. Without `expires=` the cookie is a session cookie.
- A request with the cookie goes to that peer while it is usable; otherwise the normal method chooses a peer and a
  new cookie is set.

`sticky route $variable …;` (since 1.5.1): the first non-empty variable is the route id of the peer — the `route=`
parameter of its `server` line. The application (or a `map`) decides the route, for example from a cookie suffix:

```
map $cookie_jsessionid $route_cookie { ~.+\.(?P<r>\w+)$ $r; }
upstream app {
    sticky route $route_cookie $arg_route;
    server 192.0.2.10:8080 route=a;
    server 192.0.2.11:8080 route=b;
}
```

`sticky learn create=$upstream_cookie_<name> lookup=$cookie_<name> zone=<name>:<size> [timeout=1h] [header]
[sync];` (since 1.5.1): the edge learns the sessions the application creates. When a response of a peer sets the
cookie named in `create=` (several `create=` are allowed), the value is remembered for that peer; a later request
whose `lookup=` value (the first non-empty one) is known goes to the same peer while it is usable.

- The table holds about `<size> / 128` sessions (at least 64); entries unused for `timeout` are forgotten, and when
  it is full the least recently used ones go first. Each serving process has its own table (`sync` has no effect
  and logs a warning); `header` is accepted (sessions are always learned from the response header).
- The number of sessions known is the metric `hitechcloud_edge_upstream_sticky_sessions{upstream,zone}`.

One `sticky` line per group. A request bound to a peer that is not usable (down, failing, at `max_conns`) is
balanced normally.

### Queue (`queue`)

```
upstream app {
    server 192.0.2.10:8080 max_conns=100;
    server 192.0.2.11:8080 max_conns=100;
    queue 500 timeout=30s;
}
```

`queue <n> [timeout=60s];` (since 1.5.1): when every usable peer is at its `max_conns`, up to `n` requests wait for a
free slot instead of getting 502 at once. A waiting request is woken when a request of the group ends; it gets 502
when the queue is already full or when no slot frees up within `timeout`. Waiting requests do not count against
`proxy_next_upstream_timeout`. The queue applies to TCP stream groups too (a session waits for a connection slot);
UDP sessions are not queued.

Metrics: `hitechcloud_edge_upstream_queue_waiting{upstream}` and
`hitechcloud_edge_upstream_queue_rejected_total{upstream,reason="full"|"timeout"}`.

### Outlier detection (`outlier_detection`)

```
upstream app {
    server 192.0.2.10:8080 slow_start=30s;
    server 192.0.2.11:8080 slow_start=30s;
    server 192.0.2.12:8080 slow_start=30s;
    outlier_detection consecutive_errors=5 consecutive_gateway_errors=3 error_rate=50% min_requests=20 window=10s
                      latency=800ms base_ejection=30s max_ejection=300s max_ejected=34%;
}
```

`outlier_detection [parameters];` (since 1.6.0) watches the result of every attempt on every peer — the response
status, or a local failure (connection refused, timeout, broken response) — and **ejects** a peer that misbehaves:
it is not selected until the ejection ends, exactly like a peer failing its health check. Criteria (each can be
used alone; at least one must be on):

| Parameter | Default | Ejects the peer when… |
|---|---|---|
| `consecutive_errors=N` | `5` (`0` = off) | N attempts in a row were failures or 5xx responses |
| `consecutive_gateway_errors=N` | off | N attempts in a row were failures or 502/503/504 |
| `error_rate=P%` | off | within `window`, at least `min_requests` attempts were made and P percent of them failed |
| `latency=T` | off | after `min_requests` attempts in the window, the moving average of its response header time is above T |

Other parameters: `min_requests=20`, `window=10s` (the rate window), `base_ejection=30s`, `max_ejection=300s`,
`max_ejected=50%`.

- The n-th ejection of a peer lasts `base_ejection × n`, at most `max_ejection`. The multiplier starts over once the
  peer stayed in service for `max_ejection`.
- At most `max_ejected` percent of the group (at least one peer) is ejected at the same time, and **never every peer
  of the group**: a group where everything fails keeps one peer outside outlier ejection instead of answering 502
  (peers down for `max_fails` or a failed health check are not taken into account).
- When an ejection ends the peer gets its `slow_start` again (its weight ramps up).
- Outlier detection is independent of `max_fails`/`fail_timeout` and of health checks; all of them can be used
  together. Responses with a 5xx status count for outlier detection even when `proxy_next_upstream` does not retry
  them.
- Mirror copies (`mirror`) count as attempts on the shadow group's peers.
- It applies to stream groups too: a failed connection is a failure, an established one a success.

Events: `upstream.peer_down` and `upstream.peer_up` with `"reason": "outlier"` (the down event also carries
`ejection_s`). Metrics: `hitechcloud_edge_upstream_peer_ejections_total{upstream,peer}` and
`hitechcloud_edge_upstream_peer_ejected{upstream,peer}` (stream groups: `hitechcloud_edge_stream_upstream_peer_*`).

### Circuit breaker (`circuit_breaker`)

```
upstream app {
    server 192.0.2.10:8080;
    circuit_breaker max_requests=2000;
}
```

`circuit_breaker max_requests=N;` (since 1.6.0): when the group already has N requests in progress (over all of its
peers), new requests are refused at once with **503** instead of piling more load on a struggling backend. Unlike
`queue`, nothing waits. For stream groups the limit counts TCP sessions (refused sessions are closed). Refusals are
counted in `hitechcloud_edge_upstream_circuit_breaker_rejected_total{upstream}`. Use `max_conns` for a per-peer limit.

Since 1.6.1 two more limits can be set (each one alone, or together):

```
upstream app {
    server 192.0.2.10:8080 max_conns=200;
    server 192.0.2.11:8080 max_conns=200;
    queue 500 timeout=10s;
    circuit_breaker max_requests=2000 max_pending=100 max_retries=20;
}
```

- `max_pending=N`: at most N requests wait in the group's `queue` at once; more are refused with **503** at once
  (a full `queue` itself answers 502). Needs a `queue` in the group. Counted in
  `hitechcloud_edge_upstream_circuit_breaker_pending_rejected_total{upstream}`.
- `max_retries=N`: at most N requests of the group are retrying on another peer at the same time (a request takes a
  slot at its first retry and keeps it until it ends). When they are all taken, a failure is answered instead of
  retried — a failing group does not multiply its load with retries. Counted in
  `hitechcloud_edge_upstream_circuit_breaker_retries_rejected_total{upstream}` and
  `hitechcloud_edge_upstream_retries_limited_total{upstream,limit="circuit_breaker"}`; slots in use:
  `hitechcloud_edge_upstream_circuit_breaker_retries_active{upstream}`. Stream groups apply it to connection retries.

### Retries (`proxy_next_upstream`)

```
location / {
    proxy_pass http://app;
    proxy_next_upstream error timeout http_502 http_503;
    proxy_next_upstream_tries 3;
    proxy_next_upstream_timeout 10s;
}
```

- `proxy_next_upstream error | timeout | invalid_header | http_500 | http_502 | http_503 | http_504 | http_403 |
  http_404 | http_429 | non_idempotent | off …;` (http, server, location; default `error timeout`) chooses which
  failures pass the request to the next peer.
- `proxy_next_upstream_tries N` limits the attempts, the first one included; `0` = every peer once. **Default
  (since 1.5.0): the number of peers, at most 3** — a request is never sent to more than three peers unless the
  limit is raised, so a failing group does not multiply the load.
- `proxy_next_upstream_timeout T` limits the time spent on retries: no new attempt starts once `T` has passed since
  the first one; `0` = unlimited. **Default (since 1.5.0): the `proxy_read_timeout` of the location** (60 s unless
  set). Fast failures (connection refused or reset, connect timeout, a listed status) are still retried, but a
  request that already waited a whole read timeout is answered 504 instead of waiting another one on the next peer.
- A request is never sent twice to the same peer, and at most 16 attempts are made in any case.
- Connection failures are always retried (the request has not been sent yet). After the request was sent, `POST`,
  `PATCH` and `LOCK` are retried only with `non_idempotent`.
- `http_500`, `http_502`, `http_503`, `http_504` and `http_429` also count as a passive failure of the peer
  (`max_fails`); `http_403` and `http_404` do not.
- Listing any `http_*` makes the location buffer the request body, because the status must be seen before answering
  (upgrade/websocket requests excepted). In streaming mode an error after the response has started is never retried;
  request bodies over 64 KiB are not replayed.
- A reused keepalive connection that the peer had already closed is retried transparently for idempotent methods
  (on the same peer, not counted as an attempt).
- Metrics: `hitechcloud_edge_upstream_retries_total{upstream,reason}` counts retries by reason (`error`, `timeout`,
  `invalid_header`, `status`, `stale_connection`); `hitechcloud_edge_upstream_retries_limited_total{upstream,limit}`
  counts the failures that could have been retried but were stopped by `tries`, `timeout` or `peers` (every peer
  tried). A rising `limited{limit="tries"}` with healthy peers usually means a slow or failing group, not a reason
  to raise the limit.

> **Note — upgrading from 1.4.x.** Before 1.5.0 `proxy_next_upstream_tries` and `proxy_next_upstream_timeout` had
> no default limit: a request could be tried on every peer, waiting one full timeout on each. Set
> `proxy_next_upstream_tries 0; proxy_next_upstream_timeout 0;` to restore that behaviour.

> **Note — upgrading from 1.3.x.** Before 1.4.0 a timeout was not retried (504 at once) and `proxy_next_upstream*`
> had no effect. The default `timeout` class now passes timeouts to the next peer, like the classic server; set
> `proxy_next_upstream error;` to keep the old behaviour.

### Upstream connection reuse

- Connections to the peers are pooled whether or not `keepalive` is set. `keepalive N` sizes the shared pool of idle
  connections: the sum over all groups, at least 1024.
- `keepalive_timeout T` (default `60s`): idle time of a pooled connection.
- `keepalive_requests N` (default `1000`, `0` = unlimited): the N-th request on an upstream connection is sent with
  `Connection: close`.
- `keepalive_time T` (default `1h`): maximum lifetime of an upstream connection (same mechanism).
- `zone` is accepted and has no effect: the state is per process and needs no shared memory. `queue` is not
  implemented.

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

#### DNS SRV discovery (`service=`, since 1.6.0)

```
upstream app {
    server app.service.example.com service=http resolve max_fails=2;    # SRV _http._tcp.app.service.example.com
    server db.example.com service=_pg._tcp resolve;                      # SRV _pg._tcp.db.example.com
    resolver_interval 10s;
}
```

- The name is given without a port. `service=http` queries `_http._tcp.<name>`; a value starting with `_`
  (`_svc._proto`) is used as it is.
- Every `resolver_interval` the edge asks the nameservers of `/etc/resolv.conf` for the SRV records (UDP, TCP when
  the answer is truncated; search domains are not applied, write the full name). Each record's target is resolved to
  its addresses through the system resolver and every address becomes a peer on the record's port.
- Weight = the record's weight (at least 1, at most 100). The records with the lowest priority present are the
  primary peers; records with a higher priority become `backup` peers (used only when every primary peer is down).
  The other parameters of the line (`max_fails`, `max_conns`, `slow_start`…) apply to every peer.
- As with `resolve`: unchanged peers keep their state; a failed query (timeout, NXDOMAIN, server error) keeps the
  previous peers; an empty answer empties the group; a target `.` ("service not available") gives no peer.

### Full example

```
upstream app {
    hash $cookie_session consistent;
    server 192.0.2.10:8080 weight=2 max_conns=200 slow_start=30s;
    server 192.0.2.11:8080 max_conns=200 slow_start=30s;
    server 198.51.100.10:8080 backup;
    health_check interval=3s fails=3 passes=2 uri=/healthz status=200 body=ok;
    sticky cookie srv_id path=/ httponly secure samesite=lax;
    keepalive 64;
    keepalive_requests 1000;
    keepalive_time 1h;
}

server {
    listen 443 ssl;
    server_name example.com;
    location / {
        proxy_pass http://app;
        proxy_set_header Host $host;
        proxy_next_upstream error timeout http_502 http_503;
        proxy_next_upstream_tries 2;
    }
}
```

Requests with the `srv_id` cookie stay on their peer; the others are spread by the session cookie on a consistent
ring. A peer that fails its checks (or answers 502/503 `max_fails` times) is skipped on the ring and, when it is back, takes
traffic again gradually over 30 s. Per-peer counters are in the `hitechcloud_edge_upstream_peer_*` metrics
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

### Response buffering (`proxy_buffering`, since 1.6.0)

The edge never waits for the upstream response to be complete before sending it: every chunk is passed on as soon
as the client can take it, so `proxy_buffering` does not change the time to first byte.

- `proxy_buffering on` (default): the upstream response may be **read ahead** of a slow client, up to
  `proxy_buffers <number> <size>` bytes (for example `proxy_buffers 128 32k` = 4 MiB, at most 32 MiB) per response
  in memory, so the upstream connection is released sooner. Without `proxy_buffers` (or with less than 128 KiB) the
  read-ahead stays at the built-in depth of 4 chunks — the behaviour of earlier versions. Nothing is written to disk
  (`proxy_max_temp_file_size`, `proxy_temp_path` have no effect).
- `proxy_buffering off`, or the header `X-Accel-Buffering: no` from the upstream (for that response only; the
  header is not passed to the client): nothing is held anywhere — in particular gzip / brotli / zstd compression
  flushes after every chunk instead of collecting a block. Responses of type `text/event-stream` (server-sent
  events) are always handled this way, whatever `proxy_buffering` says.
- `proxy_read_ahead_limit <size>` (default `256m`): a process-wide budget for the read-ahead. Each response that reads
  ahead beyond the built-in depth takes `(depth − 4) × 32 KiB` from it until it ends; when the budget is used up, a
  new response keeps the built-in depth (it is still served, only the upstream connection is held a little longer).
  The memory a burst of slow clients can make the edge hold is bounded this way. Metrics:
  `hitechcloud_edge_proxy_read_ahead_bytes` (granted now) and `hitechcloud_edge_proxy_read_ahead_limited_total`.
  `0` turns the read-ahead off everywhere it applies.
- `proxy_buffer_size`, `proxy_busy_buffers_size` are accepted and have no effect.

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

**Client certificates and source address** (since 1.6.1): `proxy_ssl_certificate` + `proxy_ssl_certificate_key`
present a client certificate to HTTPS upstreams that require one (mutual TLS); the key is checked against the
certificate when the configuration is loaded. `proxy_bind <address>[:port] [transparent]` sets the source address
of upstream connections (`proxy_bind $remote_addr transparent;` keeps the client's address, with `CAP_NET_ADMIN` and
matching routing); `proxy_bind off;` cancels an inherited one. Connections with different client certificates or
source addresses are never shared in the connection pool. The `grpc_` forms work the same for `grpc_pass`.

**Method and body** (since 1.6.1): `proxy_method POST;` changes the upstream method, `proxy_set_body "…";` replaces
the request body (both allow variables).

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
- `ssl_protocols` narrows the versions (`TLSv1.2`, `TLSv1.3`; default both). Session tickets are only issued with
  `ssl_session_tickets on` (see [Session tickets](#session-tickets)).
- Certificates are chosen per server after the ClientHello (SNI), with the same name rules as `server_name`; several
  `ssl_certificate`/`ssl_certificate_key` pairs per server are allowed (e.g. ECDSA + RSA). PEM files with the full
  chain are expected.
- **Mutual TLS**: `ssl_verify_client on | optional` with `ssl_client_certificate <CA file>`; the result is in
  `$ssl_client_verify` and `$ssl_client_s_dn`. Only hosts that ask for client certificates send the request.
- ALPN offers `h2` only when the server has `http2 on;` or a `listen … http2`.
- Certificates can also be obtained automatically, including on demand for names not known in advance: see
  [ACME](acme.md).

### Session tickets

Stateless session tickets (RFC 5077, RFC 8446 §4.6.1) let returning clients skip the full handshake even when they
reach another worker or process. They are **off by default** (unlike the classic server, where they are on):
resumption then uses the in-memory session cache of the process.

```
server {
    listen 443 ssl;
    ssl_session_tickets on;
    ssl_session_timeout 1h;                          # lifetime hint of a ticket (default 5m)
    # ssl_session_ticket_key keys/current.key;       # optional: 48- or 80-byte key files
    # ssl_session_ticket_key keys/previous.key;      # further files only decrypt (rotation by hand)
}
```

| Directive | Context | Default | Description |
|---|---|---|---|
| `ssl_session_tickets on \| off;` | http, server | `off` | Issue and accept session tickets. |
| `ssl_session_ticket_key <file>;` | http, server | — | Key file (48 or 80 random bytes, the classic formats). The first file encrypts, every file decrypts. Without it keys are automatic. Has no effect without `ssl_session_tickets on` (a warning says so). |
| `ssl_session_timeout <time>;` | http, server | `5m` | Lifetime announced with each ticket (at most the 12-hour rotation of automatic keys). |

Automatic keys are created on the first ticket and kept in one file shared by every process of the host,
`/run/hitechcloud-edge/ticket-keys` (mode 0600; the `HITECHCLOUD_EDGE_TICKET_KEYS` environment variable sets
another path). A new key is created every 12 hours under an exclusive lock and the previous one is kept for
decryption, so tickets survive a zero-downtime upgrade and work across processes. When the directory cannot be
written the keys stay in the memory of each process and a warning is logged. Tickets are sealed with AES-256-GCM;
ticket keys are as sensitive as certificate keys — keep key files readable by the server only. Tickets apply to
TCP listeners; HTTP/3 keeps per-process resumption.

### OCSP stapling

With `ssl_stapling on` the edge asks the OCSP responder of each certificate in the background and sends ("staples")
the current answer in the handshake, so clients do not have to ask the CA themselves.

```
server {
    listen 443 ssl;
    ssl_certificate     ssl/example.com.crt;         # chain: leaf + intermediate
    ssl_certificate_key ssl/example.com.key;
    ssl_stapling on;
    ssl_stapling_verify on;
    # ssl_trusted_certificate ssl/issuer.pem;        # issuer when the chain does not contain it
}
```

| Directive | Context | Default | Description |
|---|---|---|---|
| `ssl_stapling on \| off;` | http, server | `off` | Staple OCSP responses for the certificates of the server (also `acme on` certificates). |
| `ssl_stapling_verify on \| off;` | http, server | `off` | Check the response signature: by the issuer or by a delegated OCSP responder certificate signed by it. |
| `ssl_trusted_certificate <file>;` | http, server | — | PEM certificates used to find the issuer when it is not in the served chain. |
| `ssl_stapling_responder <url>;` | http, server | from the certificate | Responder URL (`http://` or `https://`) instead of the one in the certificate (Authority Information Access). |
| `ssl_stapling_file <file>;` | http, server | — | Staple the DER response in this file instead of asking a responder (re-read when it changes). |

- A response is only stapled when it is successful, about this certificate, `good` and current (`thisUpdate` not in
  the future, `nextUpdate` not passed). It is refreshed half-way to `nextUpdate`; a failed refresh is retried
  every 5 minutes while the previous answer stays stapled until it expires.
- A certificate used by several servers has one OCSP source: the `ssl_stapling_file` of one of them if any,
  otherwise its responder.
- Certificates without an OCSP responder are skipped quietly (Let's Encrypt and other CAs stopped OCSP in 2025).
  Certificates with the "must-staple" extension (RFC 7633) and no responder get a warning.
- Metric: `hitechcloud_edge_ocsp_response_expiry_timestamp_seconds{certificate}` (`nextUpdate` of the stapled
  response, 0 without one).

## HTTP/2

HTTP/2 flow control is tuned at http level: `http2_initial_window_size` (default `1m`),
`http2_connection_window_size` (`4m`), `http2_max_window_size` (`16m`) and `http2_adaptive_window on|off` (`on`;
the window grows with the measured bandwidth × round-trip time, which makes large uploads fast).
`early_hints` controls whether 103 Early Hints and other 1xx responses from the upstream are forwarded.

An HTTP/2 connection without open streams is closed after `keepalive_timeout` (http level, default 75 s; before
1.4.0 it stayed open until the client closed it). `keepalive_requests <n>` at http level limits the number of
requests served on one client connection (no limit by default).

### Cleartext HTTP/2 (h2c)

Since 1.6.1, a cleartext socket whose servers have `http2 on` (or `listen … http2`) also accepts HTTP/2 with prior
knowledge: a connection that starts with the HTTP/2 preface is served as HTTP/2, any other as HTTP/1.1 (told apart
on the first byte, so HTTP/1.1 clients are not delayed). `$http2` is `h2c` for such requests.

`h2c_upgrade on` (http or server level) additionally accepts the HTTP/1.1 upgrade handshake (`Connection: Upgrade,
HTTP2-Settings`, `Upgrade: h2c`, one `HTTP2-Settings` field): the first request of a connection, if it has no body,
is answered `101 Switching Protocols` and its response comes back as HTTP/2 stream 1; later requests use HTTP/2.
Requests with a body and later requests on an HTTP/1.1 connection are served over HTTP/1.1, as the protocol allows.
RFC 9113 deprecates this handshake, so it is off by default. `Upgrade: h2c` and `HTTP2-Settings` are never passed to
upstreams.

```
server {
    listen 8080;
    http2 on;           # prior knowledge, e.g. gRPC clients without TLS
    h2c_upgrade on;     # also `curl --http2 http://…`
}
```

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
