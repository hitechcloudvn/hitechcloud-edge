# Caching

> Tiếng Việt: [../vi/caching.md](../vi/caching.md)

hitechcloud-edge caches responses of `proxy_pass` (**proxy_cache**) and `fastcgi_pass` (**fastcgi_cache**). The
typical use is a **micro-cache**: public HTML kept for a few seconds absorbs traffic peaks while visitors still see
fresh content.

## How it works

- A **zone** is declared with `proxy_cache_path` or `fastcgi_cache_path` and enabled in a location with
  `proxy_cache <zone>` / `fastcgi_cache <zone>`.
- Entries are files under `/var/cache/hitechcloud-edge/<zone>/` (directory levels from `levels=`, default
  `1:2`). The path argument of `*_cache_path` is **ignored**: the cache never writes into another server's cache
  directory.
- An in-memory index uses Cloudflare's **TinyUFO** (TinyLFU admission + S3-FIFO eviction), weighted by entry size,
  bounded by `max_size` (default `1g`). Evicted entries have their file removed. The index is rebuilt from disk
  in the background at start, so the cache survives restarts and reloads.
- The key is `*_cache_key` (default `$scheme$proxy_host$request_uri`), hashed with MD5.

### What is stored

A response is stored when all of these hold:

- the method is in `*_cache_methods` (default `GET HEAD`; `HEAD` uses the `GET` entry) and the request has no body;
- no `*_no_cache` value is non-empty/non-zero;
- the response has no `Set-Cookie` (unless ignored by `*_ignore_headers`);
- `Vary` is not `*`, and `Cache-Control` has no `no-cache`, `no-store` or `private` (unless ignored);
- a lifetime is found, in this order: `X-Accel-Expires` (seconds or `@timestamp`), `Cache-Control: s-maxage/max-age`,
  `Expires`, then the first matching `*_cache_valid`;
- for `proxy_cache`: the body is at most 8 MiB and `error_page` did not change the status.

`proxy_cache` never stores a response carrying `Set-Cookie`, whatever `proxy_ignore_headers` says.

### Serving

| `X-Cache` / `$upstream_cache_status` | Meaning |
|---|---|
| `HIT` | served from the cache |
| `MISS` | not in the cache; fetched and possibly stored |
| `EXPIRED` | entry too old; fetched again |
| `REVALIDATED` | entry too old, the upstream confirmed it with `304 Not Modified` (`*_cache_revalidate on`); the stored response is served and fresh again |
| `UPDATING` | entry too old, another request is refreshing it, the old one is served (`*_cache_use_stale updating`) |
| `STALE` | upstream failed (error, timeout, 5xx per `*_cache_use_stale`), the old entry is served |
| `BYPASS` | `*_cache_bypass` matched; fetched without using the cache |

`proxy_cache` adds the `X-Cache` response header automatically. `$upstream_cache_status` can be logged in both cases.

- `*_cache_lock on`: when several requests miss the same key, one fetches and the others wait (up to
  `*_cache_lock_timeout`, default 5 s) and then read the cache.
- `*_cache_use_stale updating`: for `proxy_cache`, the first request that finds an expired entry refreshes it
  in-line; concurrent ones get `UPDATING`. No background task is used.
- `*_cache_revalidate on` (since 1.6.0): when an entry has expired and has a validator (`ETag` and/or
  `Last-Modified`), the request to the upstream carries `If-None-Match` / `If-Modified-Since` with the **entry's**
  values; the client's own conditional headers (`If-None-Match`, `If-Modified-Since`, `If-Match`,
  `If-Unmodified-Since`, `If-Range`) are removed from that request. A `304` refreshes the entry (the fields of the
  304 replace the stored ones, except `Content-*`, framing fields and `Set-Cookie`; the new lifetime comes from the
  304's `X-Accel-Expires` / `Cache-Control` / `Expires` unless ignored, else from `*_cache_valid` of the stored status)
  and the client gets the stored response with `REVALIDATED`. Any other answer replaces the entry as before
  (`EXPIRED`). Fresh entries, misses and entries without a validator are not affected, so `HIT`/`MISS` and the
  number of upstream requests do not change. It works with `*_cache_lock`, `*_cache_use_stale updating` (the request
  that refreshes the entry is the one that revalidates; the others get `UPDATING`) and, for `fastcgi_cache`, with
  `fastcgi_cache_background_update` (the background request revalidates too). Counted in
  `hitechcloud_edge_cache_revalidated_total{zone}`.
- Locations with `proxy_cache` always use the buffered proxy path (the upstream response is read completely
  before it is sent).

## Micro-cache example

```
http {
    proxy_cache_path /var/cache/hitechcloud-edge/pages keys_zone=PAGES:50m max_size=2g inactive=10m;

    # Do not use the cache for logged-in users or private requests.
    map $http_cookie $skip_cache_cookie {
        default                 0;
        ~*(session|auth|token)= 1;
    }
    map $request_method $skip_cache_method {
        default 1;
        GET     0;
        HEAD    0;
    }

    server {
        listen 443 ssl;
        server_name example.com;
        …

        location / {
            proxy_pass http://app;
            proxy_set_header Host $host;

            proxy_cache PAGES;
            proxy_cache_key "$scheme|$host|$request_uri|$edge_accept_encoding";
            proxy_cache_valid 200 15s;
            proxy_cache_lock on;
            proxy_cache_use_stale updating error timeout http_500 http_502 http_503 http_504;
            proxy_cache_bypass $skip_cache_cookie $skip_cache_method $http_authorization;
            proxy_no_cache     $skip_cache_cookie $skip_cache_method $http_authorization;
            proxy_ignore_headers Cache-Control Expires;   # the application sends "private, no-store"
        }
    }
}
```

Design rules for a safe micro-cache:

1. **Put everything that changes the page in the key** — host, URI, language cookie or header, device class,
   compression (`$edge_accept_encoding`, the negotiated coding, since 1.5.0 — fewer variants than the raw
   `Accept-Encoding`). The cache never answers with an encoding the client does not accept.
2. **Bypass everything personal** — session cookies, `Authorization`, non-GET methods, preview/draft parameters.
   Prefer an allow-list of harmless cookies (analytics, consent) and bypass on any other cookie.
3. Keep the lifetime short (5–30 s) for HTML; longer lifetimes belong in the application's own `Cache-Control`.
4. Remember that a `HIT` does not reach the application: request counters, per-request security checks and
   personalisation in the application do not run for cached responses.

## FastCGI cache example

```
fastcgi_cache_path /var/cache/hitechcloud-edge/php keys_zone=PHP:20m max_size=512m;

location ~ \.php$ {
    fastcgi_pass 127.0.0.1:9000;
    include fastcgi_params.conf;
    fastcgi_cache PHP;
    fastcgi_cache_key "$scheme$request_method$host$request_uri";
    fastcgi_cache_valid 200 301 302 10s;
    fastcgi_cache_use_stale updating error timeout;
    fastcgi_cache_background_update on;
    add_header X-Cache $upstream_cache_status;
}
```

## Monitoring

Prometheus metrics (see [Operations](operations.md#metrics-and-status)):

- `hitechcloud_edge_cache_requests_total{zone, result="hit|miss"}`
- `hitechcloud_edge_cache_stores_total{zone}`
- `hitechcloud_edge_cache_bytes{zone}`
- `hitechcloud_edge_cache_purged_total{zone}`, `hitechcloud_edge_cache_revalidated_total{zone}` (1.6.0)

## Clearing the cache

- Admin API: `POST /cache/purge` with a key, a key prefix or everything ([Admin API](admin-api.md#cache-purge)).
- `proxy_cache_purge <condition>…` / `fastcgi_cache_purge` (since 1.6.0): when one of the conditions (variables
  allowed) is neither empty nor `0`, the request purges its own cache key (`*_cache_key`) in the location's zone
  instead of being proxied. `204` = the entry was removed, `404` = nothing was cached under that key. A key ending in
  `*` removes every key with that prefix (always `204`; files are deleted in the background, entries stored in the
  same second as the purge are dropped too). The purge runs after the access phase, so protect it with
  `allow`/`deny` (or `auth_request`):

```
geo $purger { default 0; 127.0.0.1 1; 10.0.0.0/8 1; }
map "$request_method:$purger" $purge { "PURGE:1" 1; default 0; }
server {
    location / {
        proxy_pass http://app;
        proxy_cache PAGES;
        proxy_cache_key "$scheme$host$request_uri";
        proxy_cache_purge $purge;    # PURGE /blog/post → that page; PURGE /blog/* → every key under /blog/
    }
}
```

Without more, a `PURGE` from another address is proxied like any other request; refuse it with a second map, e.g.
`map "$request_method:$purger" $purge_denied { "PURGE:0" 1; default 0; }` and `if ($purge_denied) { return 403; }`
in the location, or put the purge in its own location guarded by `allow`/`deny`.

Without the API or a purge location, stop the service, delete `/var/cache/hitechcloud-edge/<zone>/` and start it
again.

## Limitations (1.4.0)

- `proxy_cache_background_update` has no effect (refresh happens in the request).
- Bodies over 8 MiB are not stored by `proxy_cache`.
