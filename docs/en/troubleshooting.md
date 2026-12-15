# Troubleshooting / FAQ

> Tiếng Việt: [../vi/troubleshooting.md](../vi/troubleshooting.md)

## First steps

1. `sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf` — does the configuration load?
2. `systemctl status hitechcloud-edge` and `tail -n 100 /var/log/hitechcloud-edge/daemon.log` — start-up errors,
   upstream errors, limit rejections.
3. `curl -sv -o /dev/null --resolve example.com:443:127.0.0.1 https://example.com/` — test the host locally, bypassing
   DNS and CDNs.
4. `curl -s 127.0.0.1:9180/metrics | grep hitechcloud_edge_` — counters (if `--metrics` is set).

To see more detail temporarily, run a test instance with `RUST_LOG=info` (or `debug`) and `--port-offset` (see
[Operations](operations.md#running-a-test-instance-next-to-production)).

## Configuration check messages

| Message | Cause / fix |
|---|---|
| `no "http" block` | the file has no `http { }` |
| `"http" directive is duplicate` | two `http` blocks (often through `include`) |
| `invalid number of arguments in "…"` | wrong argument count — see the [Directive reference](directives.md) |
| `host not found in upstream "…"` | a `server` or `proxy_pass` host name cannot be resolved at load time (with `server … resolve` this is only a warning and the group starts empty) |
| `"resolve" needs a host name, not an address` | `resolve` on a `server` line with an IP address; remove the parameter |
| `invalid resolver_interval` | `resolver_interval` must be a positive time (`5s`, `1m`) |
| `invalid value in "proxy_ssl_verify" (on or off)` / `variables are not supported in "proxy_ssl_name"` | use `on`/`off`; write the name literally |
| `"…" is not supported in upstream` | a directive not implemented in `upstream` (for example `queue`) |
| `load balancing method redefined` | two methods (`least_conn`, `hash`, `random`…) in one `upstream`; keep one |
| `only "sticky cookie <name>" is supported` | `sticky route` / `sticky learn`; use `sticky cookie` |
| `invalid parameter "…"` | unknown parameter in `server` of an upstream, `limit_req_zone`, `rewrite` flag… |
| `geo "ranges" is not supported` / `geoip2 source= is not supported` | unsupported options; remove them |
| `modsecurity_rules_remote is not supported` | download the rules and use `modsecurity_rules_file` |
| `"modsecurity on": this build of hitechcloud-edge has no ModSecurity support` | musl/macOS/FreeBSD binary or a build with `--no-default-features`; use a glibc package or remove `modsecurity on` |
| `invalid value "…" in "log_timezone"` | only `local` and `utc` |
| `firewall rules: <file>:<line>: …` | syntax error in a `.rules` file |
| `[warn] unknown directive "…" (did you mean "…"?); ignored` | a typo or a directive the edge does not have: fix the name or remove it; `unknown_directives error;` makes it fatal |
| `[warn] directive "…" is not implemented …; ignored` | a classic directive whose behaviour is not available (for example `mirror`): reach the goal another way, or check the [directive reference](directives.md) of your version |
| `"…" directive is not allowed in … context` | the directive is at a wrong level; for a module directive this is an error |
| `acme: certificate_failed "…": … order is Invalid: …` | the CA could not validate: the name does not resolve to this host, port 80 (HTTP-01) or 443 (TLS-ALPN-01) is filtered, or the DNS provider failed; check `acme_challenge`, the firewall in front of the host, or use `dns-01`. The next attempt is delayed (1 min … 6 h) |
| browser warns about a certificate "hitechcloud-edge ACME placeholder" | the real certificate is not issued yet (or every order failed): read the `acme:` lines of the daemon log and `hitechcloud_edge_acme_orders_total` |
| `pingora_proxy: custom was called on an empty on_custom` (warn) | logged once per TLS-ALPN-01 validation by the CA; harmless |

## Behaviour questions

**A directive seems to have no effect.** It may be one that is accepted and ignored (see the [Directive
reference](directives.md)), or it is hidden by inheritance: one `add_header`, `proxy_set_header` or `error_page`
at an inner level replaces all of them from outer levels.

**502 Bad Gateway.** No peer could be reached (connection refused, DNS changed after start — host names are resolved
at load time unless `server … resolve` is used, so reload after a backend address change). Check `upstream … failed`
lines in the daemon log and `hitechcloud_edge_upstream_peer_healthy`. With `resolve`, `no live upstreams` and
`hitechcloud_edge_upstream_peers` = 0 mean the name does not resolve (yet); `cannot resolve` warnings show the DNS
error.

**A peer never gets traffic.** Check its metrics: `hitechcloud_edge_upstream_peer_up` = 0 means it cannot be selected
now — `hitechcloud_edge_upstream_peer_healthy` = 0 (active checks fail: see
`hitechcloud_edge_upstream_peer_health_checks_total{result="failed"}`; a `health_check uri=` on a TLS port or a
`status=`/`body=` that does not match the answer), it is inside `fail_timeout` after `max_fails` errors, or it is at
`max_conns` (`hitechcloud_edge_upstream_peer_active`). A `backup` peer (`hitechcloud_edge_upstream_peer_backup` = 1)
only gets traffic when no primary peer is up; `down` peers never. With `hash`, `ip_hash` or `sticky` a few keys or
clients can legitimately land on the same peer. See [Configuration](configuration.md#health-checks).

**502 after upgrading to 1.4.0, HTTPS upstream.** Upstream certificates are verified since 1.4.0. A self-signed or
private-CA certificate, or a name that does not match `proxy_pass` (for an `upstream` group, its name is checked),
fails the handshake. Configure `proxy_ssl_trusted_certificate` and `proxy_ssl_name`, or set `proxy_ssl_verify off;`
(at http level for the previous behaviour) — see [Configuration](configuration.md#upstream-tls-verification).

**Connections on a `proxy_protocol` port are closed at once.** Every connection to that address must start with a
PROXY protocol header — also health checks and `curl` tests. Enable the header on the load balancer, or add a
separate `listen` without `proxy_protocol` for direct clients.

**504 Gateway Timeout.** The upstream did not answer within `proxy_read_timeout` / `proxy_header_timeout`
(default 60 s for reads). Raise the timeout for slow endpoints only. Since 1.4.0 a timeout is passed to the next peer
(default `proxy_next_upstream error timeout`). Since 1.5.0 the defaults limit this to at most 3 peers and no new
attempt after one `proxy_read_timeout`, so a read timeout is not waited twice; tune with `proxy_next_upstream_tries` /
`proxy_next_upstream_timeout`, or set `proxy_next_upstream error;`. `hitechcloud_edge_upstream_retries_total` shows
how often it happens.

**413 Request Entity Too Large.** `client_max_body_size` (default 1 MiB). Set it in the server or location.

**Headers with underscores disappear.** Default behaviour; set `underscores_in_headers on;` in the server.

**The client IP in logs is the CDN's.** Configure `set_real_ip_from` + `real_ip_header` or a CDN list in
`/etc/hitechcloud-edge/cdn-ips.d/` (see [Configuration](configuration.md#real-client-address-and-cdn-lists)).

**`X-Cache` is always MISS or BYPASS.** The response has `Set-Cookie`, `Cache-Control: private/no-store` (use
`proxy_ignore_headers Cache-Control`), a bypass variable is set, the method is not GET/HEAD, or no lifetime matched
(`proxy_cache_valid`). See [Caching](caching.md#what-is-stored).

**Browsers do not use HTTP/3.** The server never adds `Alt-Svc` itself; add it with `add_header … always`, open UDP 443
in both directions, and make sure the server has no `ssl_verify_client`.

**Reload took effect but old behaviour persists for some clients.** Long-lived connections stay on the old
process until they end or `--grace` (30 s) expires.

**Port already in use at start.** Another server is bound to 80/443, or an old instance is still running. `ss -ltnp
'( sport = :80 or sport = :443 )'`.

**Is `--help` safe to run on a production host?** From 1.3.2 on, `--help` and `--version` only print text. With older
binaries use only `-t` to inspect a host.

## Getting help

Search existing issues on GitHub, then open one with the version (`hitechcloud-edge --version`), the platform, the
smallest configuration that reproduces the problem (with example names and addresses) and the relevant log lines.
Security problems: see [SECURITY.md](../../SECURITY.md) — do not open a public issue.
