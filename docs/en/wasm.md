# WebAssembly filters (proxy-wasm)

> Tiếng Việt: [../vi/wasm.md](../vi/wasm.md)

The edge runs HTTP filters compiled to WebAssembly with the **proxy-wasm ABI 0.2.1**, the ABI used by Envoy,
Istio, Kong and APISIX. Filters written with the proxy-wasm SDKs (Rust, Go/TinyGo, C++, AssemblyScript) run in a
sandbox: no file system, network or environment access, a memory limit, a CPU budget and a deadline per call.

The host is built only with the Cargo feature `wasm` (wasmtime with Cranelift, about +10 MB):

```sh
cargo build --release --features wasm
hitechcloud-edge list-modules | grep wasm     # http.middleware.wasm
```

Release packages are built without it. In a binary without the feature, `wasm_plugin` / `wasm_filter` are
refused at load time (instead of being ignored).

## Configuration

```text
http {
    wasm_plugin hdr /etc/hitechcloud-edge/wasm/add_header.wasm
                sha256=3f1c…e9 memory=32m timeout=5ms fuel=100000000 instances=64
                http_calls=auth.example.internal:8080;

    server {
        location /api/ {
            wasm_filter hdr config='{"header":"X-Env"}' fail=closed vars=host,remote_user body=both body_limit=256k;
            proxy_pass http://app;
        }
        location /static/ {
            wasm_filter off;
        }
    }
}
```

`wasm_plugin <name> <file> sha256=<hex> [memory=<size>] [timeout=<ms|s>] [fuel=<n>] [vm_config=<text|file:path>]
[instances=<n>] [http_calls=host:port,…]` (http level):

- `sha256=` is required: the file must have exactly this digest (`sha256sum file.wasm`). A different file is a
  configuration error — a plugin is never loaded unpinned.
- `memory` (default `64m`) caps the linear memory of each instance; `timeout` (default `10ms`) is the deadline of
  one callback; `fuel` (default 100 000 000) is the instruction budget of one callback. Exceeding any of them traps. Starting an instance
  (instantiation, `_initialize`, configuration) gets 10 times the fuel and at least one second.
- `vm_config` is what the plugin reads as VM configuration; `instances` (default 64) is the number of idle
  instances kept per filter.
- `http_calls` is the allow-list of `proxy_http_call`: the authorities (`host:port`, exactly as the plugin passes
  them as cluster name) the plugin may call. Without it every call is refused (`BadArgument`, logged).
- The module is compiled once when the configuration is loaded; `-t` compiles it too (catches invalid files).

`wasm_filter <name> [config=<text|file:path>] [fail=closed|open] [vars=a,b] [body=off|request|response|both]
[body_limit=<size>]` (http, server, location;
repeatable, applied in order; the innermost level that has `wasm_filter` lists all of them; `wasm_filter off`
disables inheritance):

- `config` is the plugin configuration (`proxy_on_configure`); each `wasm_filter` line has its own instances
  configured with it. A plugin that refuses its configuration fails the load, not the first request.
- `fail=closed` (default): a trap or an instance that cannot start answers 500. `fail=open`: the request goes on
  without the filter.
- `vars` lists edge variables readable as properties `edge.<name>` (e.g. `edge.host`, `edge.remote_user`).
- `body` (default `off`) passes bodies to the plugin, buffered: `request` calls `proxy_on_request_body` once with
  the whole request body (end of stream = true) before the content, `response` calls `proxy_on_response_body` once
  with the whole response body. Bodies are opt-in because SDKs export every callback: buffering every response of a
  header-only plugin would cost memory and latency for nothing.
- `body_limit` (default `1m`, at most `64m`): a larger request body is answered with 413; a larger response body is
  passed unchanged (the stream ends without the body callback, `hitechcloud_edge_wasm_body_overflows_total`).
- A `wasm_filter` line inherited by several locations is one filter: one instance pool and one root instance.

## What a filter can do

| Callback / host call | Supported |
|---|---|
| `proxy_on_request_headers` | yes — read, add, replace, remove request headers (applied before the content: proxy, FastCGI…), `send_local_response` (answers instead of the location) |
| `proxy_on_request_body` (`body=request`) | yes — once with the whole body; `proxy_get_buffer_bytes` / `proxy_set_buffer_bytes` (buffer 0) read and change it (passed upstream with a new `Content-Length`), `send_local_response`, request header changes |
| `proxy_on_response_headers` | yes — read, add, replace, remove response headers of every response of the location: proxied, FastCGI, static, cached, error pages and, since 1.5.1, `return` / `rewrite … redirect` |
| `proxy_on_response_body` (`body=response`) | yes — once with the whole body; buffer 1 is read and changed in place (the response goes out without `Content-Length`) |
| `proxy_http_call` → `proxy_on_http_call_response` | yes, to the authorities of `http_calls=`; see below |
| `proxy_set_tick_period_milliseconds` → `proxy_on_tick` | yes, on the root instance (minimum period 10 ms) |
| shared queues (`register` / `resolve` / `enqueue` / `dequeue`) → `proxy_on_queue_ready` | yes, process-wide; notifications go to the root instance of the filter that registered the queue |
| `proxy_on_log`, `proxy_on_done`, `proxy_on_delete` | called at the end of the stream (after the response headers, or after the response body with `body=response`) |
| plugin / VM configuration, `proxy_log` (daemon log, target `wasm`) | yes |
| properties | `request.path`, `request.url_path`, `request.query`, `request.method`, `request.host`, `request.scheme`, `source.address`, `source.port`, `destination.address`, `connection.tls_version`, `plugin_name`, `plugin_root_id`, `response.code`, `edge.<var>` (listed in `vars=`); `set_property edge.<name>` sets an edge variable |
| shared data (`get/set_shared_data` with CAS) | yes, per plugin, process-wide; a non-zero CAS must match the version of an existing key, a new key is created whatever the CAS |
| metrics (`define/increment/record/get_metric`) | yes → `hitechcloud_edge_wasm_metric{plugin,name}` |
| gRPC calls and streams, trailers, per-chunk (streaming) bodies | not supported |

Pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`, `:status`) are readable; changing them has no effect.
A local response or an HTTP call in the response phases is ignored (logged).

`return` and `rewrite … redirect` locations run their filters too (since 1.5.1): the request headers callback (a
local response replaces the `return`), then the response callbacks on the `return` answer.

### HTTP calls

`proxy_http_call(cluster, headers, body, trailers, timeout)` sends a request to `cluster`, which must be one of the
authorities of `http_calls=`. The pseudo-headers of `headers` give the request line: `:method` (default `GET`),
`:path` (default `/`), `:authority` (sent as `Host`, default the cluster) and `:scheme` (`https` = TLS verified
against the system trust store; default `http`). The timeout is capped at 60 s; a filter may have 16 calls in flight
per callback. The request waits for the calls dispatched during `proxy_on_request_headers` /
`proxy_on_request_body` (whatever the callback returned): each response is delivered to
`proxy_on_http_call_response(context, token, headers, body_size, trailers)` with the response headers in map 6
(`:status` first), trailers in map 7 and the body in buffer 4 (at most 1 MiB). A failed call (connection, timeout)
is delivered with 0 headers. Calls made from a response callback are delivered in the next round (8 rounds at most);
then the request goes on — or is answered when a callback called `send_local_response`. Calls dispatched in the
response phases are dropped (logged).

### Root instance: timers and queues

Each filter that sets a tick period or registers a shared queue while it starts gets a root instance on its own
thread (context 1): `proxy_on_tick` runs at the period, `proxy_on_queue_ready` when an item is enqueued in a queue
it registered, and HTTP calls they dispatch are delivered there. The thread stops when the configuration is
replaced. Queues are process-wide, named by `(plugin name, queue name)` (`proxy_resolve_shared_queue` with an empty
VM id resolves in the plugin's own namespace), hold at most 10 000 items of at most 1 MiB, and a trap in the root
instance stops its timer and notifications (logged, counted as a trap). Header changes made by a filter are seen by later
filters and modules, by the upstream request and by `$http_…` variables.

## Sandbox

- No WASI capabilities: files, sockets, environment and arguments are empty or refused; `random_get`,
  `clock_time_get` and writes to stdout/stderr (→ daemon log) are provided because SDK runtimes need them.
- Imports the host does not provide trap when called (not at load time), so plugins built against a newer SDK load
  as long as they do not use the missing calls.
- A trap drops the instance (a new one is created for the next request) and applies `fail=`.

## Example plugin

`examples/wasm/add-header` (Rust, proxy-wasm SDK 0.2.7):

```sh
rustup target add wasm32-wasip1     # or the distribution's rust-std for wasm32-wasip1
cd examples/wasm/add-header && cargo build --release --target wasm32-wasip1
sha256sum target/wasm32-wasip1/release/edge_wasm_add_header.wasm
```

It adds `x-wasm-filter: <config>` to the request and the response, `x-wasm-path` to the response, answers 403 to
requests with `x-wasm-block`, and counts requests in the metric `requests`. CI builds it and runs it through the edge
(`tests/wasm.rs`).

## Metrics

`hitechcloud_edge_wasm_calls_total`, `hitechcloud_edge_wasm_traps_total`, `hitechcloud_edge_wasm_local_responses_total`,
`hitechcloud_edge_wasm_http_calls_total`, `hitechcloud_edge_wasm_http_call_errors_total`,
`hitechcloud_edge_wasm_body_overflows_total`, `hitechcloud_edge_wasm_metric{plugin,name}`.
