# gRPC (`grpc_pass`, gRPC-Web)

> Tiếng Việt: [../vi/grpc.md](../vi/grpc.md)

`grpc_pass` proxies gRPC calls to an HTTP/2 upstream: cleartext with prior knowledge (`grpc://`) or TLS with
ALPN `h2` (`grpcs://`). Calls stream both ways without buffering, and the upstream trailers (`grpc-status`,
`grpc-message` and any other field) reach the client unchanged. `grpc_web on` adds a bridge for browser clients
(gRPC-Web, binary and base64 text) over HTTP/1.1 or HTTP/2.

## Example

```text
upstream greeter {
    server 10.0.0.21:50051 max_fails=2 fail_timeout=10s;
    server 10.0.0.22:50051;
    keepalive 32;
}

server {
    listen 443 ssl;
    http2 on;                      # gRPC clients need HTTP/2 to the edge
    server_name api.example.com;
    ssl_certificate     /etc/hitechcloud-edge/ssl/api.example.com.pem;
    ssl_certificate_key /etc/hitechcloud-edge/ssl/api.example.com.key;

    location /helloworld.Greeter/ {
        grpc_pass grpc://greeter;
        grpc_read_timeout 300s;            # long server streams
        grpc_set_header X-Client-IP $remote_addr;
        grpc_hide_header x-internal-trace;
    }

    location /billing.Invoices/ {
        grpc_pass grpcs://billing.internal.example:8443;
        grpc_ssl_trusted_certificate /etc/hitechcloud-edge/ssl/internal-ca.pem;
        grpc_ssl_name billing.internal.example;
    }

    # browser clients (grpc-web JS, Connect in grpc-web mode)
    location /chat.Rooms/ {
        grpc_web on;
        grpc_pass grpc://10.0.0.30:9000;
    }
}
```

## Directives

| Directive | Context | Default | Meaning |
|---|---|---|---|
| `grpc_pass grpc://host:port \| grpcs://host:port \| host:port \| <upstream>` | location, if in location | — | Proxies the request to a gRPC server. Without a scheme, `grpc://`. An upstream group name uses its balancing (all methods, weights, `backup`, `max_conns`, `queue`, sticky, health checks). No URI part: the request URI is passed as it is. |
| `grpc_web on\|off` | http, server, location | `off` | gRPC-Web bridge (see below). |
| `grpc_connect_timeout <time>` | http, server, location | `60s` | Connection to the upstream (TCP + TLS). |
| `grpc_read_timeout <time>` | http, server, location | `60s` | Between two reads from the upstream (also the wait for the response header). Raise it for long streams. |
| `grpc_send_timeout <time>` | http, server, location | `60s` | Between two writes to the upstream. |
| `grpc_set_header <name> <value>` | http, server, location, if | — | Sets a request header for the upstream (variables allowed; an empty value removes the field). The default `:authority` is `$host`; `grpc_set_header Host …` changes it. |
| `grpc_pass_request_headers on\|off` | http, server, location | `on` | Passes the client's request headers. |
| `grpc_hide_header <name>` | http, server, location | — | Removes a response header of the upstream. |
| `grpc_pass_header <name>` | http, server, location | — | Passes a header hidden by default (`Date`, `Server`, `X-Accel-*`). |
| `grpc_next_upstream`, `grpc_next_upstream_tries`, `grpc_next_upstream_timeout` | http, server, location | `error timeout`, number of peers (at most 3), `grpc_read_timeout` | Like the `proxy_` versions. A failed connection always goes to the next peer; after the request was sent, only idempotent methods are retried (gRPC uses `POST`, so in practice only connection failures). |
| `grpc_ssl_verify on\|off` | http, server, location | `on` | Verifies the certificate chain and name of a `grpcs://` upstream. |
| `grpc_ssl_trusted_certificate <file>` | http, server, location | system trust store | CA certificates (PEM) for the verification. |
| `grpc_ssl_name <name>` | http, server, location | host of `grpc_pass` | Name sent as SNI and verified. |

Accepted without effect (listed by `hitechcloud-edge -t --stats`): `grpc_buffer_size`, `grpc_socket_keepalive`,
`grpc_ssl_session_reuse`, `grpc_ssl_server_name`, `grpc_ssl_protocols`, `grpc_ssl_ciphers`.

Since 1.6.1:

| Directive | Context | Default | Meaning |
|---|---|---|---|
| `grpc_ssl_certificate <file>`, `grpc_ssl_certificate_key <file>` | http, server, location | — | Client certificate presented to a `grpcs://` upstream (mutual TLS); the key is checked against the certificate at load time. |
| `grpc_bind <address>[:port] [transparent] \| off` | http, server, location | — | Source address of upstream connections (variables allowed), like `proxy_bind`. |
| `grpc_intercept_errors on\|off` | http, server, location | `off` | An upstream response with HTTP status 300 or more (a proxy or load balancer in front of the gRPC server answering 503, a 404 from a non-gRPC server…) goes to `error_page` for that status. The request body is read before the call, so use it for unary, server-streaming and client-streaming calls, not for interactive bidirectional streams. Responses with status 200 keep their messages and trailers. |

The `proxy_` directives do not apply to a `grpc_pass` location (except `proxy_ssl_sigalgs`,
`proxy_ssl_trusted_public_key` and `proxy_header_timeout`, shared by both).

## Errors

When the upstream cannot be reached or does not answer before the response starts, the client gets HTTP 200 with
`content-type: application/grpc` and the status in the trailers, as gRPC clients expect:

| Cause | `grpc-status` | `grpc-message` |
|---|---|---|
| connection refused, no peer available, TLS failure, connection lost | `14` (UNAVAILABLE) | `upstream unavailable` |
| `grpc_connect_timeout`, `grpc_read_timeout` or `grpc_send_timeout` reached | `4` (DEADLINE_EXCEEDED) | `upstream timed out` |

`$upstream_status` in the access log keeps `502` / `504`. Once the response has started, an upstream failure resets
the HTTP/2 stream (the client sees `CANCELLED` / `INTERNAL`, depending on the library). Requests rejected before
the proxy (`deny`, `limit_req`, `auth_request`, WAF…) keep their HTTP status.

## gRPC-Web

With `grpc_web on`, a request with `Content-Type: application/grpc-web[+proto]` or
`application/grpc-web-text[+proto]` is sent to the upstream as `application/grpc[+proto]` over HTTP/2:

- text mode (`-text`): the request body is base64-decoded, the response body base64-encoded chunk by chunk (each
  chunk padded, so streamed messages are not held back);
- the response content type becomes `application/grpc-web[-text]` with the upstream's suffix;
- the upstream trailers become the last body frame (flag `0x80`, `name:value\r\n` lines), as the gRPC-Web
  protocol requires; on an upstream failure the body is that one frame with `grpc-status` 14 or 4;
- other requests of the location (plain gRPC) are not changed.

CORS for browsers on another origin is configured as for any location (see [Headers](headers.md)); remember
`Access-Control-Expose-Headers: grpc-status, grpc-message` for clients that read them from the headers.

## Metrics

`hitechcloud_edge_grpc_requests_total{status="<code>"}` counts the finished `grpc_pass` calls by `grpc-status`
(trailers, Trailers-Only headers or an edge answer); `status="unknown"` when none was seen (client cancelled,
stream reset). Codes appear once they occurred.

## Limits

- Clients reach the edge over HTTP/2 with TLS (ALPN `h2`) or, since 1.6.1, over cleartext HTTP/2 (h2c, prior
  knowledge) on a socket with `http2 on`. gRPC-Web also works over HTTP/1.1.
- ModSecurity request-body inspection reads the whole body before the upstream: such calls go through the buffered
  path (since 1.6.1 it passes the trailers and bridges gRPC-Web), which suits unary and streaming calls but not
  interactive bidirectional streams.
- `proxy_cache` and `sub_filter` do not apply to gRPC; `error_page` applies to upstream HTTP errors only with
  `grpc_intercept_errors on`.
- Compressed gRPC-Web trailers (flag `0x81`) are not produced; the upstream's compressed messages are passed as is.
