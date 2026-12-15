# Getting started

> Tiếng Việt: [../vi/getting-started.md](../vi/getting-started.md)

## What hitechcloud-edge is

hitechcloud-edge is a single binary that terminates HTTP/1.1, HTTP/2 and HTTP/3 connections, serves static files,
and forwards requests to application servers (HTTP or FastCGI). It is built on
[Pingora](https://github.com/cloudflare/pingora), Cloudflare's Rust framework for proxies, and is configured with
a block/directive language (`http { server { location … } }`) so that existing configurations of that style can be
reused with few changes.

What it adds on top of Pingora:

- a request engine that implements server/location selection, rewrites, variables, `map`/`geo`, error pages,
  static files and FastCGI;
- post-quantum TLS by default (X25519MLKEM768), certificate per SNI, mutual TLS;
- HTTP/3 (QUIC) using the same request engine;
- ModSecurity v3 and a second, lightweight rule engine (Cloudflare wirefilter) that reloads by itself;
- micro-caching for proxied and FastCGI responses, rate and connection limiting;
- hot reload and binary upgrade without closing TCP connections;
- Prometheus metrics, optional XDP packet counters.

## Five-minute tour

The commands below use a release package on Linux; see [Installation](installation.md) for the other platforms.

1. Install and check the version:

   ```sh
   sudo apt install ./hitechcloud-edge_<version>-1_amd64.deb     # or: sudo dnf install ./hitechcloud-edge-<version>-1.x86_64.rpm
   hitechcloud-edge --version
   ```

2. Look at the sample configuration installed in `/etc/hitechcloud-edge/hitechcloud-edge.conf`. It listens on
   port 80 and answers every request with a short text.

3. Check it and start the service:

   ```sh
   sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
   sudo systemctl enable --now hitechcloud-edge
   curl -i http://127.0.0.1/
   ```

   The answer carries `Server: hitechcloud-edge`.

4. Turn it into a reverse proxy. Replace the `server` block with:

   ```
   upstream app {
       server 127.0.0.1:8080;
   }

   server {
       listen 80 default_server;
       server_name example.com;

       location / {
           proxy_pass http://app;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto $scheme;
       }
   }
   ```

   (`upstream` goes inside `http`, next to `server`.) Then check and reload:

   ```sh
   sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf && sudo systemctl reload hitechcloud-edge
   ```

   The reload starts a new process that takes over the listening sockets; in-flight requests finish on the old
   one. No connection is refused.

5. Add HTTPS: put a certificate and key in `/etc/hitechcloud-edge/ssl/` and add a second server:

   ```
   server {
       listen 443 ssl;
       http2 on;
       server_name example.com;
       ssl_certificate     ssl/example.com.crt;
       ssl_certificate_key ssl/example.com.key;

       location / {
           proxy_pass http://app;
           proxy_set_header Host $host;
       }
   }
   ```

   Relative paths are resolved from the directory of the main configuration file. Clients that support it
   negotiate the post-quantum key exchange X25519MLKEM768 automatically.

6. Watch it: start the service with `--metrics 127.0.0.1:9180` (set `EDGE_OPTS` in
   `/etc/hitechcloud-edge/hitechcloud-edge.env`) and read `curl -s 127.0.0.1:9180/metrics`.

## Where to go next

- [Configuration](configuration.md) — the language in depth.
- [Caching](caching.md), [Rate limiting](rate-limiting.md), [WAF and firewall rules](waf.md).
- [Operations](operations.md) — reloads, upgrades, rollback, metrics.
- [examples/](../../examples/README.md) — complete configurations.
