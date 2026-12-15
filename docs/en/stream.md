# TCP and UDP proxy (`stream`)

> Tiếng Việt: [../vi/stream.md](../vi/stream.md)

The `stream { }` block proxies TCP connections and UDP datagrams (layer 4): databases, mail, DNS, MQTT, TLS
passthrough by server name, or anything that is not HTTP. It uses the same load balancer as `http` (methods,
weights, backup peers, passive and active health checks, DNS re-resolution) and the same admin API and metrics.

## Example

```text
stream {
    log_format l4 '$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time "$upstream_addr"';
    access_log /var/log/hitechcloud-edge/stream.log l4;

    limit_conn_zone $binary_remote_addr zone=per_ip:10m;

    upstream postgres {
        hash $remote_addr consistent;
        server 10.0.0.11:5432 max_fails=2 fail_timeout=10s;
        server 10.0.0.12:5432;
        server 10.0.0.13:5432 backup;
        health_check interval=5s fails=2 passes=1;      # TCP connect
    }

    upstream web_tls { least_conn; server 10.0.1.10:443; server 10.0.1.11:443; }
    upstream mail_tls { server 10.0.2.10:443; }

    # TLS passthrough: route by the server name of the ClientHello, without terminating TLS
    map $ssl_preread_server_name $tls_backend {
        hostnames;
        mail.example.com  mail_tls;
        .example.com      web_tls;
        default           web_tls;
    }

    server {
        listen 5432;
        proxy_pass postgres;
        proxy_connect_timeout 3s;
        proxy_timeout 30m;
        limit_conn per_ip 50;
        deny 192.0.2.0/24;
        allow all;
    }

    server {
        listen 443 reuseport;
        ssl_preread on;
        proxy_pass $tls_backend;
        proxy_protocol on;            # the backends see the client address (PROXY protocol v1)
        proxy_protocol_version 2;     # or the binary v2
    }

    server {
        listen 853 ssl;               # TLS termination: the upstream receives plain TCP
        ssl_certificate     /etc/hitechcloud-edge/ssl/dot.pem;
        ssl_certificate_key /etc/hitechcloud-edge/ssl/dot.key;
        proxy_pass 127.0.0.1:53;
    }

    server {
        listen 53 udp reuseport;
        proxy_pass 10.0.3.53:53;
        proxy_responses 1;            # one answer per query: the session ends at once
        proxy_timeout 5s;
    }
}
```

## Listening

`listen <address>:<port> | <port> [udp] [ssl] [reuseport] [proxy_protocol]` inside a stream `server`.

- One server per listening socket: there are no name-based virtual hosts at layer 4. Use `ssl_preread` + `map` to
  route TLS by server name, or one port per service.
- `ssl` terminates TLS with `ssl_certificate` / `ssl_certificate_key` (several pairs: the first one whose key
  matches the client's signature algorithms) and `ssl_protocols` (TLS 1.2 and 1.3 by default; post-quantum key
  exchange X25519MLKEM768 first, as for HTTP). `$ssl_server_name`, `$ssl_protocol`, `$ssl_cipher` are set.
- `proxy_protocol` expects a PROXY protocol v1/v2 header from a load balancer in front; `$remote_addr` then is the
  address it announces (`$proxy_protocol_addr` / `_port` also hold it). TCP only.
- `reuseport` sets SO_REUSEPORT on TCP sockets. UDP sockets always use it (see "Reloads").
- `udp` and `ssl` / `proxy_protocol` cannot be combined.

## Directives

Directives may be written in the `stream` block (default for all its servers) or in a `server`, which overrides it.

| Directive | Default | Meaning |
|---|---|---|
| `proxy_pass <group> \| <host>:<port> \| unix:<path> \| $variable` | — | where to send the session; a variable is resolved per session (`map`) |
| `return <text>` | — | sends the text (variables allowed) and closes; instead of `proxy_pass` |
| `proxy_connect_timeout <time>` | `60s` | connection to one peer |
| `proxy_timeout <time>` | `10m` | idle time (no byte either way) after which the session is closed; for UDP, idle time of a client session |
| `proxy_next_upstream on \| off` | `on` | try the next peer when a connection fails |
| `proxy_next_upstream_tries <n>` | `0` (every peer once) | attempts per session |
| `proxy_next_upstream_timeout <time>` | `0` (none) | no new attempt after this time |
| `proxy_protocol on \| off` | `off` | send a PROXY protocol header to the upstream (client and local address) |
| `proxy_protocol_version 1 \| 2` | `1` | text v1 or binary v2 header (edge extension) |
| `proxy_responses <n>` | — | UDP: end the session after `n` answers (DNS: `1`) |
| `ssl_preread on \| off` | `off` | read the ClientHello: `$ssl_preread_server_name`, `$ssl_preread_alpn_protocols`, `$ssl_preread_protocol` |
| `preread_timeout <time>` | `30s` | maximum time to receive the ClientHello |
| `limit_conn_zone <key> zone=<name>:<size>` | — | (stream level) connection counter keyed by `<key>` |
| `limit_conn <zone> <n>` | — | at most `n` concurrent sessions per key; more get status 503 and are closed |
| `allow` / `deny <address>/<len> \| all` | — | first match wins; refused sessions get status 403 |
| `log_format <name> <text>…` | `basic` | (stream level) access log format |
| `access_log <path> [<format>] \| off` | none | stream access log (no log unless set) |
| `map <source> $<variable> { … }` | — | (stream level) `hostnames`, exact, `.suffix` / `*.suffix`, `prefix.*`, `~regex`, `~*regex`, `default` |
| `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols` | — | TLS termination (`listen … ssl`) |

Accepted without effect (the edge does it another way): `tcp_nodelay` (always on), `proxy_buffer_size`,
`preread_buffer_size`, `resolver`, `ssl_ciphers`, `ssl_session_*`, hash sizes. Not implemented yet (a warning at
load time): `proxy_download_rate`, `proxy_upload_rate`, `proxy_ssl` (TLS towards the upstream), `proxy_bind`, `geo`.

## Upstream groups

`upstream <name> { … }` inside `stream` accepts `server <address> [weight= max_fails= fail_timeout= max_conns=
slow_start= backup down resolve]`, `hash <key> [consistent]` (key with stream variables, e.g. `$remote_addr`),
`least_conn`, `random [two [least_conn]]`, `health_check`, `resolver_interval`, `zone` (accepted). Details of each
method are in [Configuration](configuration.md#upstreams-and-load-balancing).

- Passive checks: a failed connection counts against `max_fails` within `fail_timeout`; a UDP socket error
  (ICMP port unreachable) too.
- Active checks run only for groups with a `health_check` line (TCP connect, or HTTP when `uri=` is given). UDP
  groups should rely on passive checks.
- The admin API can drain, disable, enable a peer or change its weight at run time
  (`PATCH /upstreams/<name>/peers?context=stream`, see [Admin API](admin-api.md)).

## Variables

`$remote_addr`, `$remote_port`, `$binary_remote_addr`, `$server_addr`, `$server_port`, `$protocol` (`TCP`/`UDP`),
`$status`, `$bytes_sent` (to the client), `$bytes_received` (from the client), `$session_time` (seconds with
milliseconds), `$connection`, `$hostname`, `$pid`, `$time_local`, `$time_iso8601`, `$msec`,
`$ssl_preread_server_name`, `$ssl_preread_alpn_protocols`, `$ssl_preread_protocol`, `$ssl_server_name`,
`$ssl_protocol`, `$ssl_cipher`, `$upstream_addr`, `$upstream_connect_time`, `$upstream_bytes_sent`,
`$upstream_bytes_received`, `$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr`,
`$proxy_protocol_server_port`, and the `map` variables of the stream block.

Session status codes: `200` normal end, `400` bad preread (not a ClientHello in time), `403` refused by
`allow`/`deny`, `500` internal error, `502` no peer could be reached, `503` refused by `limit_conn`.

## Metrics

`hitechcloud_edge_stream_connections_total{server}`, `_stream_active{server}`, `_stream_received_bytes_total`,
`_stream_sent_bytes_total`, `_stream_sessions_total{server,status}`, `_stream_limit_conn_rejected_total{zone}`, and
per peer `hitechcloud_edge_stream_upstream_peer_sessions_total`, `_errors_total`, `_active`, `_up`
(`{upstream,peer}`). `server` is the first `listen` of the server (`/udp` appended for UDP).

## Reloads

TCP listening sockets are handed over to the new process like HTTP ones: established sessions keep running in
the old process until they end or the grace period expires (`--grace`, 30 s by default; long-lived sessions such as
database connections are closed then and clients reconnect). UDP sockets are opened with SO_REUSEPORT so the new
process binds next to the old one; the kernel spreads new datagrams over both until the old process exits, and the
old one keeps answering the sessions it holds.

## Limits of this version

- No TLS towards the upstream (`proxy_ssl`), no bandwidth limits, no `geo` in `stream`.
- PROXY protocol is sent for TCP only.
- One server per socket; a port cannot be shared between a stream server and an HTTP server.
