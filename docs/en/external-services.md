# External services: ext_authz and ext_proc (Envoy-compatible)

> Tiếng Việt: [../vi/external-services.md](../vi/external-services.md)

Since 1.7.0 the edge can call the two external services of the Envoy API over gRPC, so authorization servers and
external processors written for Envoy (Open Policy Agent's Envoy plugin, Authorino, Coraza's ext_proc, in-house
services built from the Envoy protos) work unchanged:

| Directive | Module | Service called |
|---|---|---|
| `ext_authz` | `http.auth.ext_authz` | `envoy.service.auth.v3.Authorization/Check` (unary) |
| `ext_proc` | `http.ext_proc` | `envoy.service.ext_proc.v3.ExternalProcessor/Process` (bidirectional stream) |

Both are **off by default**: nothing changes until a directive appears. Both are inherited like other directives
(the innermost of `http`, `server`, `location` that has one applies) and `ext_authz off;` / `ext_proc off;` turn
an inherited one off.

The service address is `grpc://host:port` (HTTP/2 with prior knowledge, cleartext) or `grpcs://host[:port]` (TLS,
verified against the system trust store, port 443 by default). Connections are pooled and reused.

## ext_authz

```
ext_authz grpc://127.0.0.1:9191 [timeout=200ms] [failure_mode_allow=off] [with_request_body=<size>]
          [include_peer_certificate=off];
ext_authz http://127.0.0.1:9002[/prefix] [allowed_upstream_headers=<name>,…] […];   # HTTP service
ext_authz_context <key> <template>;     # repeatable: CheckRequest.attributes.context_extensions
```

Example (an OPA-style policy service in front of an API, the tenant passed as a context extension):

```
location /api/ {
    ext_authz grpc://127.0.0.1:9191 timeout=250ms;
    ext_authz_context tenant "$host";
    ext_authz_context route api;
    proxy_pass http://127.0.0.1:8080;
}
location /upload/ {
    ext_authz grpc://127.0.0.1:9191 with_request_body=8k;
    proxy_pass http://127.0.0.1:8080;
}
```

Every request of the scope runs one `Check` call after the built-in access checks (`allow`/`deny`, `auth_basic`,
limits, `auth_request`), before the content. The answer:

| Answer | Result |
|---|---|
| `status.code` 0 (OK) | Allowed. `ok_response.headers` are set on the request sent upstream (appended when `append` is true), `headers_to_remove` are removed, `response_headers_to_add` are added to the response sent to the client. |
| other `status.code` | Denied: `denied_response` is sent to the client (its `status`, default 403; its `headers`; its `body`). |
| `error_response`, transport error, `timeout`, gRPC status other than OK, malformed answer | 403 (or the `error_response` status, headers and body). With `failure_mode_allow=on` the request goes on and the upstream gets `x-envoy-auth-failure-mode-allowed: true`. |

`with_request_body=<size>` reads the whole request body first (a larger body is answered with 413, like Envoy
without `allow_partial_message`) and sends it in `body` (when it is valid UTF-8) and `raw_body`, with the header
`x-envoy-auth-partial-body: false`.

### HTTP authorization service

`ext_authz` also speaks the HTTP variant of Envoy's authorization service: give an `http://` or `https://`
address, optionally with a path prefix.

```
location /api/ {
    ext_authz http://127.0.0.1:9002/authz allowed_upstream_headers=x-user-id,x-user-roles timeout=300ms;
    proxy_pass http://127.0.0.1:8080;
}
```

The request is replayed to `<prefix><request URI>` (here `GET /api/orders?page=2` → `GET
/authz/api/orders?page=2`) with the client's method and header fields; hop-by-hop fields are removed, and the body
is only sent with `with_request_body`. A `200` answer allows the request; the fields of that answer named by
`allowed_upstream_headers` (comma-separated, none by default) are set on the request sent upstream. Any other
status denies it: the status, the header fields and the body of the answer go to the client. A transport error or
the `timeout` is handled as above (403, or the request goes on with `failure_mode_allow=on`). `ext_authz_context`
needs a gRPC service. For finer control of the HTTP call (cached decisions, copied fields, redirects to a login
page) see `forward_auth` in [Authentication](auth.md).

`include_peer_certificate=on` is refused at load time: the client certificate is not available to modules yet.

## ext_proc

```
ext_proc grpc://127.0.0.1:50051 [timeout=200ms] [failure_mode_allow=off]
         [request_header_mode=send|skip] [response_header_mode=send|skip]
         [request_body_mode=none|buffered] [response_body_mode=none] [max_body=1m];
```

Example (a processor that adds identity headers and filters responses; request bodies buffered for inspection):

```
location / {
    ext_proc grpc://127.0.0.1:50051 request_body_mode=buffered max_body=256k;
    proxy_pass http://127.0.0.1:8080;
}
```

Each HTTP request opens one `Process` stream (at its first message) and sends, as configured:

1. `request_headers` (default `send`) after the access checks: pseudo-header fields `:authority`, `:method`,
   `:path`, `:scheme` and the request fields, `end_of_stream` true when the request has no body. The first message
   also carries `protocol_config` (the body modes).
2. `request_body` (`request_body_mode=buffered`): the whole body, at most `max_body` (larger → 413), with
   `end_of_stream` true. The answer's `body_mutation` replaces (`body`) or empties (`clear_body`) the body passed
   upstream; `Content-Length` follows.
3. `response_headers` (default `send`) for proxied responses (`proxy_pass`, `grpc_pass`): `:status` and the
   upstream's fields, `end_of_stream` true when the response has no body.

The `header_mutation` of every answer is applied (request fields for the request phases, response fields for the
response phase). An `immediate_response` at any phase answers the client at once with its `status` (default 200),
`headers` and `body`; the upstream response, if any, is discarded.

`timeout` bounds every step (sending a message, waiting for its answer). A stream error, a timeout, an answer for
another phase or an unsupported answer is an error: the client gets 500, or — with `failure_mode_allow=on` — the
request goes on unchanged and the stream is abandoned for the rest of the request.

**Proxying path.** With `response_header_mode=send` the location proxies through the edge's buffered path (the
request body is read before the upstream is contacted, as with `proxy_intercept_errors`); the response body is
still streamed. Responses the edge produces itself (static files, `return`, error pages) and responses served from
`proxy_cache` are not sent to the processor.

## Compatibility with Envoy

### Sent

| Field | ext_authz | ext_proc |
|---|---|---|
| source / destination address and port | yes (`source` after the real IP rules) | — |
| `request.time` | yes | — |
| `request.http.id` | `$request_id` | — |
| method, path (with query), host, scheme, protocol (`HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, `HTTP/3`) | yes | in the header map |
| header fields (lowercase, pseudo-header fields, `host` as `:authority`) | `headers` map (repeated fields joined with `,`) | `HeaderMap`, values in `raw_value` (one entry per field) |
| `request.http.size` | `Content-Length`, the body length, 0 without a body, -1 unknown | — |
| request body | `body` + `raw_body` with `with_request_body` | `request_body` (buffered) |
| `context_extensions` | `ext_authz_context` | — |
| `tls_session.sni` | yes (TLS requests) | — |
| `protocol_config` | — | first message |
| `query`, `fragment`, `header_map`, `metadata_context`, `route_metadata_context`, peer `principal` / `certificate` / `labels` | not sent | — |
| `attributes`, `metadata_context`, trailers, streamed / partial bodies, response bodies | — | not sent |

### Honoured

| Field | ext_authz | ext_proc |
|---|---|---|
| request header set / append / remove | yes (`append` flag; default set) | yes (`append` flag; default set) |
| `response_headers_to_add` with `append_action` (`APPEND_IF_EXISTS_OR_ADD`, `ADD_IF_ABSENT`, `OVERWRITE_IF_EXISTS_OR_ADD`, `OVERWRITE_IF_EXISTS`) | yes | — |
| response header mutation | — | yes |
| denied / immediate response status, headers, body | yes | yes |
| `error_response` | yes | — |
| body replacement / clearing (`body_mutation`) | — | request body |
| `query_parameters_to_set` / `_remove` | **not applied** (a warning is logged once) | — |
| `CONTINUE_AND_REPLACE`, trailer mutations, streamed body mutations, `streamed_immediate_response` | — | **refused**: treated as an error (`failure_mode_allow` applies) |
| `mode_override`, `override_message_timeout`, `dynamic_metadata`, `clear_route_cache`, `request_drain` | ignored | ignored |
| `grpc_status` of an immediate response | — | ignored |

Changes to pseudo-header fields (`:path`, `:status`…) and `host` are refused (like Envoy's default header mutation
rules), as are invalid names and values; `hitechcloud_edge_ext_proc_rejected_mutations_total` counts them. An
appended request field is joined to the existing value with `, `. A field set to an empty value is not added.

### Not supported (refused at load time)

| Setting | Why |
|---|---|
| `ext_authz … include_peer_certificate=on` | the client certificate is not available to modules |
| `ext_proc … response_body_mode=buffered` (and any streamed mode) | response body hooks are synchronous; not yet supported |
| `ext_proc` with every phase skipped | it would do nothing |

## Metrics

| Metric | Meaning |
|---|---|
| `hitechcloud_edge_ext_authz_total{result="ok\|denied\|error\|failure_mode_allowed"}` | `Check` outcomes (`failure_mode_allowed` is also counted as `error`) |
| `hitechcloud_edge_ext_authz_duration_seconds_sum` / `_count` | duration of the `Check` calls |
| `hitechcloud_edge_ext_proc_streams_total` | `Process` streams opened |
| `hitechcloud_edge_ext_proc_messages_total{direction="sent\|received"}` | messages on the streams |
| `hitechcloud_edge_ext_proc_immediate_responses_total` | immediate responses sent to clients |
| `hitechcloud_edge_ext_proc_errors_total` | failed exchanges (stream errors, timeouts, refused answers) |
| `hitechcloud_edge_ext_proc_failure_mode_allowed_total` | errors let through by `failure_mode_allow` |
| `hitechcloud_edge_ext_proc_rejected_mutations_total` | refused header changes |

Errors are logged with the service address (`ext_authz http://127.0.0.1:9191/…: timed out after 0.2s`).
