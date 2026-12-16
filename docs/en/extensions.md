# Modules and custom builds

> Tiếng Việt: [../vi/extensions.md](../vi/extensions.md)

Since 1.5.0 hitechcloud-edge has a module system: a **module** is a Rust crate compiled into the binary that owns
configuration directives and runs **hooks** on the requests of the servers and locations where they appear. Every
directive of the configuration is also checked against a **directive registry**, so a misspelled name is reported
instead of being ignored. This page explains the registry, the module API (`edge-api`), the custom-build tool
(`edge-build`) and how modules are observed.

Modules are linked statically. There is no run-time loading of native libraries (`.so`): a different set of
modules means a different binary. Sandboxed plugins (WebAssembly) and scripting are planned separately (see the
roadmap in the release notes).

## The directive registry

At every load (`-t`, `serve`, `run`, reload) each directive is looked up in the registry: the core table (every
directive of the [Directive reference](directives.md) plus classic directives accepted for compatibility) and the
directives of the compiled-in modules.

| Finding | 1.5 behaviour |
|---|---|
| unknown name | warning `unknown directive "proxy_read_timout" in edge.conf:12 (did you mean "proxy_read_timeout"?); ignored` |
| known classic directive that changes behaviour but is not implemented (`proxy_store`, `secure_link`, `ssi`…) | warning `directive "…" is not implemented in …; ignored` |
| classic tuning directive without effect here (`sendfile`, `proxy_buffers`, `worker_connections`, `ssl_session_cache`…) | accepted silently; `-t --stats` lists them as `accepted without effect` |
| core directive at a level where it is not allowed (`listen` in a `location`) | warning |
| module directive at a wrong level or with a wrong number of arguments | **error** (the configuration is refused) |

The data blocks of `map`, `geo`, `geoip2`, `types` and `split_clients` hold entries, not directives, and are not
checked.

The policy for unknown and unimplemented directives:

```
unknown_directives warn;        # main level: warn (default) | error | ignore
```

or on the command line, which wins over the directive: `hitechcloud-edge -t --unknown-directives error`. Use
`error` in CI to keep configurations clean; `ignore` restores the behaviour of 1.4 (no messages). The `run`
supervisor passes `--unknown-directives` to its checks.

> **Note — upgrading from 1.4.x.** The configuration is accepted exactly as before; only new warnings appear.
> Before upgrading, run the new binary with `-t` on the production configuration and review them.

## Listing the modules

```
$ hitechcloud-edge list-modules
edge-api 0.1
core	1.5.0	334 directives
http.middleware.headers	1.5.0	api 0.1	crate hitechcloud-edge	header, request_header, cors, security_headers	header request_header cors security_headers
http.auth.forward	1.5.0	api 0.1	crate hitechcloud-edge	forward_auth: access decided by an external HTTP service	forward_auth
http.auth.jwt	1.5.0	api 0.1	crate hitechcloud-edge	auth_jwt: JSON Web Token validation (HS/RS/PS/ES/EdDSA, JWKS)	auth_jwt auth_jwt_key_file …
http.middleware.hello	0.1.0	api 0.1	crate edge-mod-hello	example: response header, direct response	hello_header hello_respond hello_panic
```

One line per module: identifier, version, the `edge-api` version it was built against, the crate it comes from,
a description and its directives. The standard release binaries have no module yet besides the core (first-party
features move into modules progressively).

## How a module works

1. **Declaration.** The module lists its directives (`DirectiveSpec`: name, allowed levels, number of arguments,
   block kind). Two modules cannot own the same name.
2. **Provisioning.** At load time the module receives the main and `http` directives and returns its compiled
   state (`Instance`). Regexes, templates, sizes and files are parsed here, once; an error refuses the
   configuration with the module's identifier in the message.
3. **Hooks per location.** For every server and every location (nested and named ones too) the instance is asked
   for its hooks, with the directives in effect there (classic inheritance: the innermost level that has a
   directive supplies all of its occurrences). A location where no module returns hooks has no pipeline: requests
   there pay nothing.
4. **Requests.** The hooks run in module order:

| Hook | When | Can |
|---|---|---|
| `on_access` | after the location is chosen and the built-in checks passed (`allow`/`deny`, `auth_basic`, `limit_req`/`limit_conn`, firewall, WAF), before the content (proxy, FastCGI, static files, cache) | answer instead (`Flow::Respond`), add response headers |
| `on_request_body` | after `on_access`, only when a hook of the scope returns `Some(limit)` from `request_body_limit`: the whole request body (at most `limit` bytes, a larger body gets 413) | change the body in place (passed upstream with a new `Content-Length`), answer instead |
| `on_response_headers` | last step of every response of the scope: proxied, cached, static, error pages, `return` | read the status, set/append/remove header fields |
| `response_body` | right after `on_response_headers` (`has_body` is false for `HEAD`, 1xx, 204, 304) | return a `BodyFilter` that receives the complete response body once (`on_body`, change in place) or is told it exceeded its `limit` (`on_overflow`, body passed unchanged) |

`return` and `rewrite … redirect` answer in the rewrite phase, where `allow`/`deny` do not apply. Since 1.5.1 the
module hooks of the location still run for them: `on_access` (it may answer instead), then `on_response_headers`
and `response_body`. Locations without module hooks behave as before. A bodiless error status returned by
`on_access` goes through `error_page` like any other error.

With a response body filter the edge removes `Content-Length` (the body goes out chunked over HTTP/1.1, framed by
HTTP/2 and HTTP/3) and buffers the body up to the largest filter limit before running the filters, after the WAF
and before `sub_filter` and compression. Bodies already compressed by the upstream are passed as they are.

A hook sees the request through `Exchange`: method, URI, query string, host, scheme, client address (after the
real IP rules), request headers, every configuration variable (`var("cookie_session")`) and template evaluation
(`eval("$scheme://$host$request_uri")`). Since the M2 milestone it can also change request headers
(`set_request_header`: seen by variables, the upstream request and FastCGI), and a module can provide DNS providers
for ACME DNS-01 (`Module::dns_provider`, trait `DnsProvider`; see [ACME](acme.md)). The built-in headers module
(`header`, `request_header`, `cors`, `security_headers`; see [Headers](headers.md)) is written with this API and is
listed by `list-modules` as `http.middleware.headers`; so are `forward_auth` (`http.auth.forward`) and `auth_jwt`
(`http.auth.jwt`, see [Authentication](auth.md)). Since `edge-api` 0.1.1 a hook can also set request variables
(`Exchange::set_var`, used by `auth_jwt_claim_set`); the default implementation does nothing, so modules built
against 0.1.0 keep working.

`edge-api` 0.1.2 (1.5.0) adds, all with default implementations: `Instance::on_event` (the [event bus](events.md)),
`Exchange::slot` (per-request state a module keeps from `on_access` to `on_response_headers`),
`ResponseHeaders::all`, and the contexts `STREAM`, `STREAM_SERVER`, `STREAM_UPSTREAM` for directives in
[`stream`](stream.md) blocks. The proxy-wasm host (`http.middleware.wasm`, feature `wasm`, see
[WebAssembly filters](wasm.md)) is a module written with this API.

`edge-api` 0.1.3 (1.5.1) adds **stream hooks**, also with default implementations: `Instance::stream_hooks(scope)`
is asked once per `stream` `server` block (scope = the server's directives, then the `stream` level) and returns a
`StreamHooks` value with

| Hook | When | Can |
|---|---|---|
| `on_stream_connect` | TCP: after `allow`/`deny`, `limit_conn` and `ssl_preread`, before `return` / the upstream choice; UDP: when a client's first datagram opens a session | read the session (`StreamSession`: client and local address, `TCP`/`UDP`, TLS server name, any stream variable), set variables (`set_var`, read by `proxy_pass $var`, `map`, logs), close the session (`StreamFlow::Reject`, status 403) |
| `on_stream_close` | the session ended | read its status and byte counts (accounting, audit) |

The example module shows both (`hello_stream_set`, `hello_stream_reject`).

`edge-api` 0.1.3 (1.5.1) adds the body hooks, all with default implementations: `Hooks::request_body_limit`,
`Hooks::on_request_body`, `Hooks::response_body` and the trait `BodyFilter` (`limit`, `on_body`, `on_overflow`).

`edge-api` 0.1.4 (1.7.0) adds an asynchronous hook on the upstream response, with default implementations:
`Hooks::upstream_response_hook` (true = run it in this scope; the location then proxies through the buffered path)
and `Hooks::on_upstream_response(x, resp)`, called with the upstream's response header of `proxy_pass` /
`grpc_pass` before the edge's own header processing. It may wait (an external call), change the header fields, or
answer instead (`Flow::Respond` discards the upstream response). The `ext_proc` module
([External services](external-services.md)) is built on it.

**Failures are contained.** A panic in a hook is caught: the request gets 500 (`on_access`) or keeps the headers
set so far (`on_response_headers`), the error log names the module, and `hitechcloud_edge_module_panics_total`
counts it. The process and the other requests are not affected. Hooks must not block; blocking work belongs in
`tokio::task::spawn_blocking`.

## Writing a module

A module crate depends on `edge-api` and exports a constructor:

```toml
[package]
name = "edge-mod-example"
version = "0.1.0"
edition = "2021"

[dependencies]
edge-api = "0.1"
```

```rust
pub fn module() -> Box<dyn edge_api::Module> {
    Box::new(Example)
}
```

The complete example in `examples/modules/hello` adds three directives:

| Directive | Context | Effect |
|---|---|---|
| `hello_header <name> <value>;` | http, server, location | adds a response header (variables allowed) |
| `hello_respond <status> [<text>];` | location | answers `text/plain` instead of the content |
| `hello_panic;` | location | the access hook panics (shows panic isolation) |

`edge-api` does not expose Pingora or the edge's internal types, so a module keeps compiling when they change. It is
versioned separately (semver); while it is 0.x a minor version may change the API (listed in the release notes),
1.0 is planned with edge 2.0. New trait methods always get a default implementation. A module built against
another major version of `edge-api` is refused when the registry is built.

Checklist for modules meant to be shared: safe Rust only (no `unsafe` outside reviewed FFI), a license compatible
with Apache-2.0 (`cargo deny check licenses`), tests, and documentation of the directives in English and
Vietnamese.

## Custom builds with `edge-build`

`edge-build` (crate `crates/edge-build`) builds the edge with extra module crates:

```sh
cargo install --git https://github.com/hitechcloudvn/hitechcloud-edge edge-build   # or: cargo build -p edge-build
edge-build --version 1.5.0 \
  --with edge-mod-example@0.1 \
  --with edge-mod-local=path:../edge-mod-local \
  --with edge-mod-git=git:https://git.example.com/edge-mod-git#v0.2.0 \
  --no-default-features -o ./hitechcloud-edge
```

| Option | Meaning |
|---|---|
| `--version X.Y.Z` | sources of the release tag `vX.Y.Z` from the official repository |
| `--git URL [--ref REF]` / `--source DIR` | other sources (a fork, a local checkout) |
| `--with crate` / `crate@version` / `crate=path:DIR` / `crate=git:URL[#REF]` | a module crate from crates.io, a directory or a Git repository (repeatable) |
| `--no-default-features`, `--features LIST` | Cargo features of the edge (`--no-default-features` builds without ModSecurity) |
| `--target TRIPLE` | cross build (the `list-modules` check is skipped) |
| `-o FILE` | output binary (default `./hitechcloud-edge`) |
| `--work DIR`, `--keep`, `--dry-run` | work directory, keep it, print the generated manifest only |

It copies or clones the sources into a work directory, adds each crate as a dependency, builds with
`EDGE_MODULES` naming them (the build script generates the module table from that list), copies the binary out
and checks with `list-modules` that every module is in it. The module crates use the edge's own `edge-api`
(through `[patch.crates-io]`), so they must accept its version. Building needs the same tools as
[Building from source](building.md) (Rust, clang/libbpf headers for XDP on Linux, libmodsecurity unless
`--no-default-features`).

Inside this repository, `cargo build --features example-module` compiles the example module into the normal binary
(used by the tests).

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `hitechcloud_edge_module_info` | `module`, `version`, `crate`, `api` | one series per compiled-in module |
| `hitechcloud_edge_module_calls_total` | `module`, `phase` (`access`, `response_headers`, `stream_connect`, `request_body`) | hook calls |
| `hitechcloud_edge_module_stream_rejects_total` | `module` | stream sessions closed by `on_stream_connect` |
| `hitechcloud_edge_module_responses_total` | `module` | requests answered by an access hook |
| `hitechcloud_edge_module_panics_total` | `module` | panics caught in hooks |

## Limits in 1.5

- Hooks: `on_access`, `on_request_body`, `on_response_headers`, `response_body`. Bodies are whole (buffered), not
  streamed per chunk. Upstream request/response hooks and background tasks follow (added with default
  implementations).
- Module directives inside `if` blocks are not supported (the check reports them as being at the wrong level).
- A body returned by `on_access` is sent as text (invalid UTF-8 is replaced).
- Stream hooks see a session at its start and end, not its bytes (no stream data filters).
