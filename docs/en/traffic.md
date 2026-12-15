# Traffic splitting, canary releases and mirroring

> Tiếng Việt: [../vi/traffic.md](../vi/traffic.md)

Since 1.6.0 hitechcloud-edge can split traffic between upstream groups by percentage (`split_clients`), route
chosen clients to a canary by header or cookie, and send a copy of requests to a shadow service (`mirror`). Peer
health inside a group is covered in [Configuration → Upstreams](configuration.md#upstreams-and-load-balancing)
(`outlier_detection`, `circuit_breaker`).

## split_clients

```
http {
    split_clients "${remote_addr}${http_user_agent}" $variant {
        10%   canary;
        5.5%  beta;
        *     stable;
    }
}
```

`split_clients <key> $<variable> { <percent>% <value>; … * <value>; }` (http level). The key (a string with
variables) is hashed with **MurmurHash2** — the same 32-bit hash as the classic server, so a configuration moved
here puts every client in the same bucket. Percentages are cumulative slices of the hash space, in order, with up
to two decimals; `*` takes the rest. Without `*`, clients outside every slice get an empty value. The total may not
exceed 100% (configuration error).

- The value is computed once per request, when the variable is first used, and may contain variables.
- The same key always lands in the same bucket: use a stable key (client address, a user id cookie, an argument).
- The variable can be used anywhere variables are: `proxy_pass`, `map`, `add_header`, `return`, logs…

## Canary releases

Choose the group per request with a variable in `proxy_pass`. A `proxy_pass http://$var` whose value is the name of
an `upstream` block uses that group (load balancing, health checks and all); any other value is resolved as a host
name.

```
upstream stable { server 192.0.2.10:8080; server 192.0.2.11:8080; }
upstream canary { server 192.0.2.20:8080; }

# 5% of users by a user id cookie (client address when there is none)
split_clients "${cookie_uid}${remote_addr}" $by_percent { 5% canary; * stable; }

# testers opt in with a header or a cookie
map $http_x_canary $by_header { default ""; 1 canary; }
map $cookie_canary $by_cookie { default $by_header; 1 canary; always canary; never stable; }

map $by_cookie $pool { "" $by_percent; default $by_cookie; }

server {
    location / {
        proxy_pass http://$pool;
        add_header X-Variant $pool always;
    }
}
```

To ramp a release up, raise the canary percentage and reload; clients already in the canary stay there because
the slices grow from the start of the hash space. Pair the canary group with `outlier_detection` so that a broken
canary peer is taken out quickly, and compare `hitechcloud_edge_upstream_peer_*` metrics of both groups.

## Mirroring (`mirror`)

```
location /api/ {
    mirror /shadow;
    mirror_request_body on;
    proxy_pass http://app;
}

location = /shadow {
    internal;
    proxy_pass http://app_next$request_uri;
    proxy_connect_timeout 1s;
    proxy_read_timeout 5s;
}
```

`mirror <uri> | off;` (http, server, location) sends a copy of each main request to the location `<uri>`, usually
an `internal` location with `proxy_pass` to a shadow group. Several `mirror` lines send several copies; `mirror off`
cancels mirrors inherited from an outer level. `mirror_request_body on | off;` (default `on`) decides whether the
copy carries the request body.

- The copy is sent in the **background** and its response is read and thrown away; the client never waits for it
  and never sees its errors.
- It is one attempt to one peer of the shadow group (no retries, no queueing), limited by the shadow location's
  `proxy_connect_timeout` + `proxy_read_timeout`. At most 512 copies are in flight at once; beyond that copies are
  dropped.
- With `mirror_request_body on`, a request with a body is read completely before it is passed on (like the classic
  module), then replayed from memory to both the main upstream and the copy. Copies of bodies above 8 MiB are
  skipped (the main request is unaffected). Turn the body off for endpoints with large uploads.
- The copy is built from the main request: same method, headers and arguments; the shadow location decides the
  URI (`$request_uri` keeps the original). Headers set with `proxy_set_header` in the shadow location apply.
- Mirroring runs once per main request (internal redirects and `error_page` do not copy again), before
  `try_files` and the content handler, after access checks (`allow`/`deny`, `auth_request`, rate limits).
- If the shadow location answers by itself (`return`) or has no `proxy_pass`, nothing is sent.

Metric: `hitechcloud_edge_mirror_requests_total{result}` with `ok` (the shadow answered, any status), `error`,
`timeout`, `dropped` (all slots busy, or the shadow group's `circuit_breaker` is open) and `skipped`.

Mirrored requests change state on the shadow side (writes are repeated): point mirrors at services built for it.
