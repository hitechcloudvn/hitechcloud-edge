# Operations

> Tiếng Việt: [../vi/operations.md](../vi/operations.md)

## Command line

```
hitechcloud-edge -t [-c FILE]                 check the configuration and firewall rules
hitechcloud-edge serve [-c FILE] [OPTIONS]    run the server
hitechcloud-edge run [-c FILE] [OPTIONS]      run the server under a supervisor that reloads it on file changes
hitechcloud-edge -v | --version
hitechcloud-edge -h | --help
```

The default `FILE` is `/etc/hitechcloud-edge/hitechcloud-edge.conf`. Any first argument other than `serve`, `run`,
`--version` or `--help` runs the check (by convention, `-t`).

| `serve` option | Default | Meaning |
|---|---|---|
| `-d`, `--daemon` | off | run in the background (systemd `Type=forking`) |
| `-u`, `--upgrade` | off | take over the listening sockets of the running process (hot upgrade) |
| `--threads N` | number of CPUs | worker threads per listening service |
| `--metrics ADDR` | off | admin listener, e.g. `127.0.0.1:9180` (keep it on loopback) |
| `--xdp IFACE` | off | attach the count-only XDP program to `IFACE` (Linux) |
| `--pid FILE` | `/run/hitechcloud-edge.pid` | PID file |
| `--upgrade-sock FILE` | `/run/hitechcloud-edge-upgrade.sock` | socket used to hand over listeners |
| `--error-log FILE` | `/var/log/hitechcloud-edge/daemon.log` | daemon log when `-d` |
| `--log-timezone local\|utc` | `local` | time zone of the daemon log |
| `--log-format text\|json` | `text` | daemon log format; `json` writes one object per line (also `EDGE_LOG_FORMAT=json`, see [Logging](logging.md#daemon--error-log)) |
| `--grace S` | `30` | seconds the old process keeps serving after an upgrade/stop signal |
| `--shutdown-timeout S` | `30` | maximum seconds for a graceful shutdown |
| `--port-offset N` | `0` | add `N` to every listening port (run a second instance next to production for tests) |

Diagnostic options for `-t`: `--sockets` prints the listening sockets and the number of servers on each;
`--stats` prints counters (maps, geo, GeoIP), how many times each directive appears and the directives accepted
without effect; `--unknown-directives warn|error|ignore` sets how unknown directives are reported (see
[Modules](extensions.md)). `hitechcloud-edge list-modules` lists the modules compiled into the binary. `--plain-tls` (with
`serve`) serves TLS listeners as plain HTTP and is meant only for tests.

Environment variables:

| Variable | Meaning |
|---|---|
| `RUST_LOG` | daemon log level (default `warn`) |
| `HITECHCLOUD_EDGE_RULES_DIR` | firewall rules directory (default `/etc/hitechcloud-edge/rules.d`) |
| `HITECHCLOUD_EDGE_CDN_DIR` | CDN address lists directory (default `/etc/hitechcloud-edge/cdn-ips.d`) |
| `HITECHCLOUD_EDGE_CACHE_DIR` | root of the cache zones (default `/var/cache/hitechcloud-edge`; each zone in `<root>/<zone>`). Since 1.5.0 |
| `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` | overrides ModSecurity's `SecAuditLog` path |
| `EDGE_LOG_FORMAT` | `json` = same as `--log-format json` (the option wins) |

## Supervisor (`run`)

`hitechcloud-edge run` is meant for containers (as PID 1) and other environments without a service manager. It
accepts every `serve` option plus:

| `run` option | Default | Meaning |
|---|---|---|
| `--watch-interval S` | `2` | polling interval in seconds (0.1 to 3600) |
| `--watch PATH` | — | another file or directory to watch (repeatable) |

How it works:

- It starts `serve` as a child process and polls the directory of the configuration file recursively (following
  symlinks, so Kubernetes ConfigMap and Secret updates are seen) plus every `--watch` path. Sockets, `*.log`,
  `*.pid`, `*.sock` and the `--pid`/`--upgrade-sock` files are ignored.
- When the set of files changes and then stays unchanged for one more interval, the new configuration is checked
  like `-t`. If it is valid, a new `serve -u` process takes over the listening sockets and the old one drains —
  the same zero-downtime hand-over as `systemctl reload`. If it is invalid, the error is logged and the running
  server keeps serving.
- `SIGHUP` forces a reload. `SIGTERM` and `SIGINT` are forwarded to the server; `run` exits with the server's exit
  status. If the supervisor dies, its servers receive `SIGTERM`.
- Without `--pid` / `--upgrade-sock`, both files are placed in the temporary directory (`$TMPDIR`, usually `/tmp`).
- During a hand-over the old process may still accept connections on the shared socket for a few seconds, so
  both versions can answer briefly.

```sh
hitechcloud-edge run -c /etc/hitechcloud-edge/hitechcloud-edge.conf --metrics 0.0.0.0:9180 --watch /etc/ssl/example
```

The container image uses `run` as its entrypoint; see [Kubernetes](kubernetes.md).

## Checking a configuration

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
```

Run it after every change. It loads everything a start would load (upstreams, maps, zones, ModSecurity rules,
GeoIP databases, firewall rules) **except** listening sockets and TLS certificates/keys, which are read only when
the server starts. Check new certificate files before a reload, for example with
`openssl x509 -noout -subject -enddate -in ssl/example.com.crt`, and look at `systemctl status hitechcloud-edge` and
the daemon log after it.

## Reload and upgrade

`systemctl reload hitechcloud-edge` runs `hitechcloud-edge-reload`, which:

1. checks the configuration with `-t` (stops on error, nothing changes);
2. starts a new process with `serve … -d -u`; it receives the listening sockets (TCP and UDP) from the running process
   through the upgrade socket;
3. sends `SIGQUIT` to the old process, which stops accepting, finishes in-flight requests (up to `--grace`) and
   exits;
4. waits until the PID file names the new process (up to 30 s), otherwise reports failure.

No listening socket is closed, so clients never see a refused connection. Long-lived connections (websocket, SSE)
stay on the old process until they end or the grace period expires. Open QUIC (HTTP/3) connections are closed and
clients reconnect.

The same mechanism replaces the **binary**: install the new binary, then reload.

Avoid reloading while heavy scheduled jobs run on the host (backups, database dumps): the old and new processes
coexist for a short time and need memory for both.

## Upgrade and rollback

```sh
sudo cp /usr/sbin/hitechcloud-edge /usr/sbin/hitechcloud-edge.prev     # keep the running version
sudo dnf install ./hitechcloud-edge-<new>-1.x86_64.rpm                  # or apt install ./….deb
sudo hitechcloud-edge -t && sudo systemctl reload hitechcloud-edge
hitechcloud-edge --version
```

Rollback:

```sh
sudo cp /usr/sbin/hitechcloud-edge.prev /usr/sbin/hitechcloud-edge
sudo systemctl reload hitechcloud-edge
```

Check [RELEASE_NOTES.md](../../RELEASE_NOTES.md) before upgrading: configuration changes, if any, are listed there.

## Signals

| Signal | Effect |
|---|---|
| `SIGQUIT` | graceful upgrade: hand listening sockets to a process started with `-u`, drain, exit |
| `SIGTERM` | graceful shutdown: every listener (including the admin listener) stops accepting at once, so new connections are refused; requests in progress finish within `--grace` + `--shutdown-timeout` |
| `SIGINT` | fast shutdown (used by the systemd unit to stop) |
| `SIGHUP` | to `run` only: check the configuration and reload now |

## Metrics and status

With `--metrics 127.0.0.1:9180` an admin listener serves:

| Path | Content |
|---|---|
| `/metrics` | Prometheus text format |
| `/healthz` (also `/livez`) | `200 ok` while the process runs (liveness) |
| `/readyz` | `200 ready` while the server accepts traffic; `503` once a graceful shutdown (`SIGTERM`) or a hand-over to a new process starts (readiness) |
| `/status` | active requests, total requests, p50/p99 latency (ms) |
| `/xdp/top` | JSON: heaviest source addresses seen by XDP (when `--xdp` is used) |

The admin listener has no authentication: bind it to loopback or a private address only.

Main metrics (prefix `hitechcloud_edge_`):

| Metric | Labels | Meaning |
|---|---|---|
| `ready` | | `1` while the server accepts new traffic (same as `/readyz`) |
| `build_info` | `version` | always `1`; the label holds the version |
| `requests_total` | | completed requests |
| `responses_total` | `class` (`1xx`…`5xx`) | responses by status class |
| `request_duration_seconds` | `le` | latency histogram |
| `request_duration_p99_seconds` | | p99 estimate |
| `requests_in_flight` | | requests being processed |
| `bytes_sent_total` | | bytes sent |
| `tls_requests_total` | `kx` (`post-quantum`, `classical`) | TLS requests by key exchange |
| `upstream_errors_total` | | upstream failures |
| `upstream_info` | `upstream`, `method` | always `1`; `method` is `round_robin`, `least_conn`, `ip_hash`, `hash`, `hash_consistent`, `random`, `random_two` or `least_time` |
| `upstream_peers` | `upstream` | current number of peers of a named upstream (changes with `server … resolve`) |
| `upstream_peer_requests_total`, `upstream_peer_errors_total` | `upstream`, `peer` | requests and failures per peer of named upstreams |
| `upstream_peer_active` | `upstream`, `peer` | active requests of the peer |
| `upstream_peer_healthy` | `upstream`, `peer` | `1` when the active health checks pass |
| `upstream_peer_up` | `upstream`, `peer` | `1` when the peer can be selected now: not `down`, healthy, outside `fail_timeout`, below `max_conns` |
| `upstream_peer_backup` | `upstream`, `peer` | `1` for a `backup` peer |
| `upstream_peer_weight` | `upstream`, `peer` | effective weight (lower during `slow_start`) |
| `upstream_peer_max_conns` | `upstream`, `peer` | configured `max_conns` (`0` = none) |
| `upstream_peer_health_checks_total` | `upstream`, `peer`, `result` (`ok`, `failed`) | active health checks |
| `upstream_peer_header_seconds_sum` / `upstream_peer_header_seconds_count` | `upstream`, `peer` | time to the response header |
| `upstream_peer_header_seconds_avg`, `upstream_peer_response_seconds_avg` | `upstream`, `peer` | moving averages of the time to header / to last byte (used by `least_time`) |
| `upstream_retries_total` | `upstream`, `reason` | retries (`proxy_next_upstream`) by reason: `error`, `timeout`, `invalid_header`, `status`, `stale_connection` |
| `upstream_retries_limited_total` | `upstream`, `limit` | retryable failures stopped by `tries`, `timeout` or `peers` |
| `cache_requests_total` / `cache_stores_total` / `cache_bytes` | `zone`, `result` | cache |
| `limit_req_total` | `zone`, `result` (`passed`, `delayed`, `rejected`) | request limits |
| `limit_conn_rejected_total` | `zone` | connection limits |
| `waf_transactions_total` | `result` (`inspected`, `blocked`) | ModSecurity |
| `firewall_evaluated_total`, `firewall_reload_errors_total`, `firewall_rule_hits_total` | `rule`, `action` | custom firewall rules |
| `gzip_variant_total` | `result` (`hit`, `miss`) | cached compressed variants of static files (every coding) |
| `compressed_responses_total` | `coding` (`br`, `zstd`, `gzip`) | responses compressed by the edge (see [Compression](compression.md)) |
| `auth_requests_total`, `jwt_total`, `jwks_fetches_total` | `result` | `auth_request` and JWT checks (see [Authentication](auth.md)) |
| `otel_spans_total`, `otel_export_failures_total` | `result` | OpenTelemetry export (see [OpenTelemetry](opentelemetry.md)) |
| `http3_listeners`, `http3_connections_total`, `http3_connections_active`, `http3_handshake_failures_total`, `http3_retries_total`, `http3_requests_total`, `http3_stream_errors_total` | | HTTP/3 |
| `module_info`, `module_calls_total`, `module_responses_total`, `module_panics_total` | `module`, … | compiled-in modules and their hooks (see [Modules](extensions.md#metrics)) |
| `acme_certificate_expiry_timestamp_seconds`, `acme_orders_total`, `acme_issuer` | `certificate`, `result` | automatic certificates (see [ACME](acme.md#metrics)) |
| `xdp_packets_total`, `xdp_bytes_total` | `class` | XDP counters |

Standard process metrics are included: `process_cpu_seconds_total`, `process_resident_memory_bytes`,
`process_open_fds`.

`stub_status;` in a location serves a short plain-text summary on the public listeners if you need one there
(protect it with `allow`/`deny`).

## XDP

`serve --xdp eth0` attaches a small eBPF program in **generic (SKB) mode**. It only **counts** packets and bytes
(IPv4/IPv6, TCP/UDP/ICMP, SYN, fragments) and the top source addresses; it always passes the packet (`XDP_PASS`), so
it cannot drop traffic, and generic mode never resets the network card. It is detached automatically when the
process exits. The systemd unit's capability set includes what XDP needs (`CAP_BPF`, `CAP_NET_ADMIN`,
`CAP_PERFMON`). On non-Linux systems the option logs a warning and is ignored.

## Running a test instance next to production

```sh
sudo hitechcloud-edge serve -c /etc/hitechcloud-edge/hitechcloud-edge.conf --port-offset 10000 \
     --pid /run/hitechcloud-edge-test.pid --upgrade-sock /run/hitechcloud-edge-test.sock --metrics 127.0.0.1:19180
curl -k --resolve example.com:10443:127.0.0.1 https://example.com:10443/
```

Use a separate PID file and upgrade socket so the test instance never interferes with the production one, and set
`HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` to a different file if ModSecurity is enabled.
