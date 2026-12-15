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

Release packages of 1.5.0 are built without it. In a binary without the feature, `wasm_plugin` / `wasm_filter` are
refused at load time (instead of being ignored).

## Configuration

```text
http {
    wasm_plugin hdr /etc/hitechcloud-edge/wasm/add_header.wasm
                sha256=3f1c…e9 memory=32m timeout=5ms fuel=100000000 instances=64;

    server {
        location /api/ {
            wasm_filter hdr config='{"header":"X-Env"}' fail=closed vars=host,remote_user;
            proxy_pass http://app;
        }
        location /static/ {
            wasm_filter off;
        }
    }
}
```

`wasm_plugin <name> <file> sha256=<hex> [memory=<size>] [timeout=<ms|s>] [fuel=<n>] [vm_config=<text|file:path>]
[instances=<n>]` (http level):

- `sha256=` is required: the file must have exactly this digest (`sha256sum file.wasm`). A different file is a
  configuration error — a plugin is never loaded unpinned.
- `memory` (default `64m`) caps the linear memory of each instance; `timeout` (default `10ms`) is the deadline of
  one callback; `fuel` (default 100 000 000) is the instruction budget of one callback. Exceeding any of them traps. Starting an instance
  (instantiation, `_initialize`, configuration) gets 10 times the fuel and at least one second.
- `vm_config` is what the plugin reads as VM configuration; `instances` (default 64) is the number of idle
  instances kept per filter.
- The module is compiled once when the configuration is loaded; `-t` compiles it too (catches invalid files).

`wasm_filter <name> [config=<text|file:path>] [fail=closed|open] [vars=a,b]` (http, server, location;
repeatable, applied in order; the innermost level that has `wasm_filter` lists all of them; `wasm_filter off`
disables inheritance):

- `config` is the plugin configuration (`proxy_on_configure`); each `wasm_filter` line has its own instances
  configured with it. A plugin that refuses its configuration fails the load, not the first request.
- `fail=closed` (default): a trap or an instance that cannot start answers 500. `fail=open`: the request goes on
  without the filter.
- `vars` lists edge variables readable as properties `edge.<name>` (e.g. `edge.host`, `edge.remote_user`).

## What a filter can do (MVP)

| Callback / host call | Supported |
|---|---|
| `proxy_on_request_headers` | yes — read, add, replace, remove request headers (applied before the content: proxy, FastCGI…), `send_local_response` (answers instead of the location) |
| `proxy_on_response_headers` | yes — read, add, replace, remove response headers (responses of requests that went through the request phase: proxied, FastCGI, static, cached, error pages; not answers of `return` / `rewrite`, which come before it) |
| `proxy_on_log`, `proxy_on_done`, `proxy_on_delete` | called after the response headers |
| plugin / VM configuration, `proxy_log` (daemon log, target `wasm`) | yes |
| properties | `request.path`, `request.url_path`, `request.query`, `request.method`, `request.host`, `request.scheme`, `source.address`, `source.port`, `destination.address`, `connection.tls_version`, `plugin_name`, `plugin_root_id`, `response.code`, `edge.<var>` (listed in `vars=`); `set_property edge.<name>` sets an edge variable |
| shared data (`get/set_shared_data` with CAS) | yes, per plugin, process-wide |
| metrics (`define/increment/record/get_metric`) | yes → `hitechcloud_edge_wasm_metric{plugin,name}` |
| request/response bodies, `dispatch_http_call`, gRPC calls, timers (`tick`), queues, pause/resume | not yet (planned for 1.6–1.7) |

Pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`, `:status`) are readable; changing them has no effect.
A local response in the response phase is ignored (logged). Header changes made by a filter are seen by later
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
`hitechcloud_edge_wasm_metric{plugin,name}`.
