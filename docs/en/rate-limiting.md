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

## Logging and metrics

Rejections are written to the daemon/error log at `warn` level:

```
limiting requests, excess: 20.500 by zone "perip", client: 192.0.2.7, server: example.com, request: "GET /login"
```

Metrics: `hitechcloud_edge_limit_req_total{zone, result="passed|delayed|rejected"}` and
`hitechcloud_edge_limit_conn_rejected_total{zone}`.

## Changing a zone

Zones are rebuilt on reload. To change the key or the size of a zone that is in use, give it a **new name** and
switch the `limit_req` directives to it; counters start from zero.
