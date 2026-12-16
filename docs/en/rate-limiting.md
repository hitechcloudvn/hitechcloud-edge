# Rate limiting

> Tiếng Việt: [../vi/rate-limiting.md](../vi/rate-limiting.md)

Two mechanisms protect applications from bursts and abusive clients:

- **`limit_req`** — limits the **rate** of requests per key (leaky bucket);
- **`limit_conn`** — limits the number of **concurrent** requests per key.

Keys are any string built from variables, typically `$binary_remote_addr` (one bucket per client address), but
also a `map` result to classify traffic. **An empty key is not limited**, which is the standard way to exempt
trusted clients.

## limit_req

```
http {
    limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;

    server {
        location /login {
            limit_req zone=perip burst=20 nodelay;
            limit_req_status 429;
            proxy_pass http://app;
        }
    }
}
```

- `rate=` is `<n>r/s` or `<n>r/m`. Internally the bucket counts milli-requests: each request adds 1, the bucket
  drains at `rate`.
- `burst=<n>` is how far a client may exceed the rate. A request that would exceed `burst` is rejected with
  `limit_req_status` (default 503; 429 is recommended).
- Without `nodelay`, accepted requests above the rate are **delayed** so that they leave at the configured rate.
  With `nodelay` they pass at once; `delay=<n>` passes the first `<n>` excess requests at once and delays the rest.
- Several `limit_req` directives in the same level are all checked; a request is counted only when it passes
  every one.
- Limits are checked once per request, before the content handler (after `rewrite` and `return` of the selected
  location). Requests answered by `return` before reaching a location with `limit_req` are not counted.
- The zone size bounds the number of keys (about 128 bytes per key; `10m` ≈ 80,000 keys). When a zone is full,
  drained keys are dropped first.
- `limit_req_dry_run on` logs and counts rejections without rejecting — use it to tune a new limit.

## limit_conn

```
http {
    limit_conn_zone $binary_remote_addr zone=connperip:10m;

    server {
        location /download/ {
            limit_conn connperip 4;
            limit_conn_status 429;
        }
    }
}
```

The counter is the number of requests in progress for the key (an HTTP/2 connection with many streams counts
each stream). It is released when the request ends. `limit_conn_dry_run on` only logs.

## Exempting trusted clients

```
geo $limit_exempt {
    default         0;
    192.0.2.0/24    1;    # office
    2001:db8::/32   1;
}

map $limit_exempt $limit_key {
    0 $binary_remote_addr;
    1 "";                 # empty key: not limited
}

limit_req_zone $limit_key zone=perip:10m rate=5r/s;
```

`$edge_cdn` (peer in a CDN address list) and a `map` on `$http_user_agent` can be combined the same way. Remember
that behind a CDN `$remote_addr` is the client only if the real-IP settings are correct (see
[Configuration](configuration.md#real-client-address-and-cdn-lists)).

## Shared budget per traffic class

A key does not have to be per client. A constant key gives a single budget for a whole class of traffic, which helps
against distributed crawlers that send one request per address:

```
map $http_user_agent $ua_class {
    default                         browser;
    ~*(bot|crawler|spider|scrapy)   bot;
}

map $ua_class $bot_budget_key {
    default "";
    bot     "all-bots";
}

limit_req_zone $bot_budget_key zone=bots:1m rate=3r/s;

location / {
    limit_req zone=bots burst=60 nodelay;
    limit_req_status 429;
    …
}
```

Combine it with an error page that returns a small body and `Retry-After`:

```
error_page 429 @rate_limited;
location @rate_limited {
    add_header Retry-After 20 always;
    return 429 "Too many requests\n";
}
```

## Response bandwidth (limit_rate)

Since 1.6.1. `limit_rate` caps the speed at which one response is sent to the client, `limit_rate_after` lets the
first bytes go at full speed:

```
location /downloads/ {
    limit_rate_after 1m;
    limit_rate 512k;          # bytes per second, per response
}
```

The rate is taken, in this order, from `set $limit_rate …` in the request, the upstream's `X-Accel-Limit-Rate`
response header (unless `proxy_ignore_headers X-Accel-Limit-Rate`; `off` = no limit) and the `limit_rate`
directive (variables allowed). `0` means no limit. The limit applies to proxied responses, static files and FastCGI;
responses served whole from the micro-cache are sent at once. `proxy_limit_rate <rate>` limits how fast one response
is read from the upstream (the slower of the two limits wins). The limit is per response: a client opening several
connections gets the rate on each of them — combine with `limit_conn`.

## Sharing a zone between processes and machines (backend)

Since 1.7.0. By default a `limit_req` zone lives in the memory of one edge process: two edges behind a load
balancer each allow the full rate. With `backend=` the state of every key of the zone is kept in Valkey or Redis
instead, so all edges that use the same backend (and the same zone name) enforce **one** combined limit:

```
limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m
               backend=redis://edge@127.0.0.1:6379/2
               backend_password_file=/etc/hitechcloud-edge/valkey.pass
               backend_timeout=50ms;

location /login {
    limit_req zone=login burst=10 nodelay;
    limit_req_status 429;
}
```

| Parameter | Default | Meaning |
|---|---|---|
| `backend=redis://[user@]host[:port][/db]` | — (local zone) | Valkey/Redis server (`valkey://` is accepted too). Port 6379 and database 0 by default. A single server or a primary: Redis Cluster / Sentinel are not supported. |
| `backend_password_file=<file>` | — | File holding the password (one line; relative to the configuration directory). Sent with `AUTH` (`AUTH user password` with a user in the URL). A password inside the URL is refused, so it never appears in the configuration. |
| `backend_timeout=<time>` | `50ms` | Deadline of one backend call (1ms … 10s). |
| `backend_prefix=<string>` | `hitechcloud-edge:lr:` | Prefix of the keys; the key of a client is `<prefix><zone>:<key>`. |

How it works:

- The algorithm is exactly the local one (rate, `burst`, `nodelay`, `delay=N`, dry run): a Lua script run with
  `EVALSHA` (loaded with `EVAL` when the server answers `NOSCRIPT`) computes the excess with the **server's** clock,
  so edges with slightly different clocks still agree. Delays are applied by the edge, as for local zones.
- All the shared limits of one request that use the same backend are checked and committed in one call (one
  round trip). Local zones are checked first; a request rejected by a local zone does not reach the backend. When
  a request uses several backends, a later backend can reject a request that an earlier one already counted.
- Each key is a small hash that expires once the bucket is drained (`PEXPIRE`), so idle clients cost nothing. The
  zone size (`:10m`) still bounds the local fallback state; the backend's memory is bounded by its own
  `maxmemory`.
- Connections: a small pool per backend (at most 32 connections), reused between requests; TCP only — `rediss://`
  (TLS) is refused at load time: put the server on the same host or private network, or use a local TLS tunnel.
- **Fail to local**: when the backend does not answer within `backend_timeout` (refused, timed out, error reply),
  the request is decided by the zone's state in this process instead, so clients are still limited (per process)
  while the backend is down. After a failed connect, new connects wait a backoff (100 ms doubling up to 5 s) and
  requests are decided locally at once in between. A warning is logged at most every 10 s per backend:

  ```
  limit_req backend redis://127.0.0.1:6379/2: connection refused; zone "login" is limited by this process only until it answers again
  ```

- The former `sync` parameter has no effect (a warning says so): `backend=` is the way to share a zone.
- `limit_conn` zones are always local to one process (no backend).

Metrics of shared zones (per zone): `hitechcloud_edge_limit_req_backend_errors_total` (failed calls),
`hitechcloud_edge_limit_req_backend_fallback_total` (requests decided locally because of a failure) and the summary
`hitechcloud_edge_limit_req_backend_latency_seconds_sum` / `_count`. `hitechcloud_edge_limit_req_total` counts
shared and local decisions alike.

Valkey/Redis tips: give the edge its own user restricted to the prefix and the commands it needs
(`ACL SETUSER edge on >… ~hitechcloud-edge:lr:* +evalsha +eval +hmget +hset +pexpire +time +select +ping`), turn
persistence off for a database used only for limits, and keep the server close (the default deadline is 50 ms).

## Logging and metrics

Rejections are written to the daemon/error log at `warn` level:

```
limiting requests, excess: 20.500 by zone "perip", client: 192.0.2.7, server: example.com, request: "GET /login"
```

Metrics: `hitechcloud_edge_limit_req_total{zone, result="passed|delayed|rejected"}` and
`hitechcloud_edge_limit_conn_rejected_total{zone}`.

## Changing a zone

Zones are rebuilt on reload. To change the key or the size of a zone that is in use, give it a **new name** and
switch the `limit_req` directives to it; counters start from zero. A shared zone (`backend=`) keeps its state in
the backend across reloads and restarts.
