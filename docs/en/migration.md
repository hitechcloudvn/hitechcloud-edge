# Migration

> Tiếng Việt: [../vi/migration.md](../vi/migration.md)

hitechcloud-edge reads the familiar block/directive configuration style (`http { server { location … } }`), so
most existing configurations of that style can be moved with small changes. This page explains how to do it safely.

## 1. Copy the configuration

Put the configuration under `/etc/hitechcloud-edge/` with the main file named `hitechcloud-edge.conf`:

```sh
sudo mkdir -p /etc/hitechcloud-edge
sudo cp -a /path/to/old/config/. /etc/hitechcloud-edge/
sudo mv /etc/hitechcloud-edge/<old-main-file>.conf /etc/hitechcloud-edge/hitechcloud-edge.conf
```

Relative paths (`include conf.d/*.conf`, `ssl/…`) are resolved from `/etc/hitechcloud-edge/`. Search the files for
absolute paths that point to the old location (includes, certificates, password files, log files, MIME types,
FastCGI parameter files) and update them.

## 2. Inventory the directives

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf --stats
```

`--stats` prints how many times each directive appears. Compare the list with the
[Directive reference](directives.md):

- directives **listed** there work as documented;
- directives listed as **accepted, no effect** need no change, but the behaviour they configured is either built in
  (TLS policy) or not available;
- directives **not listed** are reported by `-t` (`unknown directive …` or `… is not implemented`) and ignored —
  decide for each one whether its behaviour matters; `--stats` also prints the directives accepted without effect.
  Once the warnings are resolved, `unknown_directives error;` keeps new ones out.

Things to look for in particular:

| Old setting | In hitechcloud-edge |
|---|---|
| `worker_processes`, `worker_connections`, `pid`, `error_log` | command-line options `--threads`, `--pid`, `--error-log`; `RUST_LOG` for the level |
| `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_session_cache` | fixed modern policy (AEAD only, post-quantum key exchange first) |
| `ssl_session_tickets`, `ssl_session_ticket_key`, `ssl_session_timeout` | supported since 1.6.0, but tickets are **off unless `ssl_session_tickets on`** (the classic default is on); automatic keys are shared by the processes of the host — see [Configuration](configuration.md#session-tickets) |
| `ssl_stapling`, `ssl_stapling_verify`, `ssl_stapling_file`, `ssl_stapling_responder`, `ssl_trusted_certificate` | supported since 1.6.0 — see [Configuration](configuration.md#ocsp-stapling) |
| `proxy_ssl_verify`, `proxy_ssl_trusted_certificate`, `proxy_ssl_name` | supported; verification is **on by default** (old configurations often relied on it being off): add `proxy_ssl_verify off;` or a CA with `proxy_ssl_trusted_certificate` where upstreams use self-signed or private certificates |
| `proxy_next_upstream …`, `proxy_next_upstream_tries`, `proxy_next_upstream_timeout` | supported (default `error timeout`, like the classic server); `http_*` classes buffer the request body — see [Configuration](configuration.md#retries-proxy_next_upstream) |
| `proxy_buffering`, `proxy_buffer_size`, `proxy_buffers` | `proxy_buffering on` reads ahead up to `proxy_buffers` (memory only); `off` / `X-Accel-Buffering: no` / SSE: nothing held, compression flushes per chunk; `proxy_buffer_size` has no effect |
| `hash` (also `consistent`), `random` (also `two`), `least_time` in `upstream` | supported — see [Configuration](configuration.md#load-balancing-methods) |
| `health_check` in `upstream`; `server … max_conns= slow_start=` | supported, also over TLS (`tls`, since 1.5.1) — see [Configuration](configuration.md#health-checks) |
| `sticky cookie` | supported, as are `sticky route` and `sticky learn` (since 1.5.1) — see [Configuration](configuration.md#session-persistence-sticky) |
| `keepalive_requests`, `keepalive_time`, `zone`, `queue` in `upstream` | `keepalive_requests`/`keepalive_time` supported; `zone` accepted, no effect (state is per process); `queue` supported since 1.5.1 |
| `server … resolve`, `resolver` | `resolve` is supported and uses the system resolver; the `resolver` directive is ignored — set the interval with `resolver_interval` |
| `geo` with `ranges`/`proxy`, `geoip2 … source=` | rejected |
| `listen … proxy_protocol`, `real_ip_header proxy_protocol` | supported (PROXY protocol v1/v2 on TCP listeners) |
| `http2_push`, `brotli`, `sendfile`, `aio`, `open_file_cache` | not applicable or not available |
| `proxy_cache_path /some/dir …` | files always go to `/var/cache/hitechcloud-edge/<zone>/` |
| `access_log … buffer= flush=` | lines are always batched and flushed every second |
| log reopening signal in `postrotate` | not needed: files are reopened when their inode changes |
| built-in server name/version tokens | `Server: hitechcloud-edge` without version; `$edge_version` holds the version |

## 3. Check and run in parallel

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
sudo hitechcloud-edge serve -c /etc/hitechcloud-edge/hitechcloud-edge.conf --port-offset 10000 \
     --pid /run/hitechcloud-edge-test.pid --upgrade-sock /run/hitechcloud-edge-test.sock --metrics 127.0.0.1:19180
```

With `--port-offset 10000` every listener moves (80 → 10080, 443 → 10443) so the new server runs next to the old one.
Compare responses host by host:

```sh
for h in example.com www.example.com api.example.com; do
  for p in / /robots.txt /missing-page; do
    a=$(curl -sk -o /dev/null -w '%{http_code} %{size_download}' --resolve $h:443:127.0.0.1 https://$h$p)
    b=$(curl -sk -o /dev/null -w '%{http_code} %{size_download}' --resolve $h:10443:127.0.0.1 https://$h:10443$p)
    [ "$a" = "$b" ] || echo "DIFF $h$p: old=$a new=$b"
  done
done
```

Also compare headers (`curl -skI`), redirects, error pages, authentication, rate limits (with `*_dry_run on`
first) and logs.

## 4. Switch over

1. Stop and disable the old server (ports 80/443 must be free).
2. `sudo systemctl enable --now hitechcloud-edge`.
3. Watch `daemon.log`, the access logs and `/metrics`.

The interruption is the time between stopping the old server and the new one listening (a few seconds; more if
large ModSecurity rule sets are loaded). Keep the old server installed until you are confident, so that switching
back is "stop hitechcloud-edge, start the old server".

## 5. Update tooling

Scripts that called the old server's check or reload commands must use
`hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf` and `systemctl reload hitechcloud-edge`.
`logrotate` rules no longer need a `postrotate` signal. Monitoring should read `/metrics`.
