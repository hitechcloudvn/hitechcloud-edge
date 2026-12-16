# Variables

> Tiếng Việt: [../vi/variables.md](../vi/variables.md)

Variables are written `$name` or `${name}` in arguments that accept them (`return`, `rewrite`, `set`, `if`,
`map`/`geo` sources, `proxy_pass`, `proxy_set_header`, `add_header`, `log_format`, cache keys, limit keys, …).
An unknown or unset variable expands to an empty string. Variables defined by `set`, `map`, `geo`, `geoip2` and
regex captures (`$1`…`$9`, named groups) are available as well.

## Request

| Variable | Value |
|---|---|
| `$host` | Host from the request (lower case, without port), else the server name |
| `$hostname` | Machine host name |
| `$scheme` | `http` or `https` |
| `$https` | `on` for TLS requests, else empty |
| `$request_method` | Method |
| `$request` | `METHOD URI PROTOCOL` as received |
| `$edge_request_masked` | Same as `$request` with the values of sensitive query parameters replaced by `***` (see [Logging](logging.md#masking)) |
| `$request_uri` | Original URI with query string |
| `$uri`, `$document_uri` | Current normalised URI (after rewrites), without query |
| `$args`, `$query_string` | Query string |
| `$is_args` | `?` when there is a query string, else empty |
| `$arg_<name>` | Query parameter `<name>` |
| `$http_<name>` | Request header (`-` → `_`, lower case); repeated `Cookie` joined with `; `, `X-Forwarded-For` with `, ` |
| `$cookie_<name>` | Cookie value |
| `$content_type`, `$content_length` | Request headers |
| `$server_protocol` | `HTTP/1.0`, `HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0` |
| `$http2` | `h2` for HTTP/2 over TLS, `h2c` for cleartext, else empty |
| `$http3` | `h3` for HTTP/3, else empty |
| `$protocol` | `TCP`, or `UDP` for HTTP/3 |
| `$request_id` | Random 32-hex-digit identifier |
| `$request_body` | Request body when it was read into memory (buffered paths) |
| `$request_length`, `$bytes_received` | Bytes received for the request |

## Connection and server

| Variable | Value |
|---|---|
| `$remote_addr`, `$remote_port` | Client address/port (after real-IP processing) |
| `$binary_remote_addr` | Client address in binary form (4 or 16 bytes) — compact key for limit zones |
| `$realip_remote_addr`, `$realip_remote_port` | TCP peer address/port before real-IP processing |
| `$proxy_add_x_forwarded_for` | `X-Forwarded-For` of the request plus `$remote_addr` |
| `$server_addr`, `$server_port` | Local address/port |
| `$server_name` | First `server_name` of the selected server |
| `$connection` | Connection serial number |
| `$connection_requests` | Requests on this connection |
| `$edge_cdn` | `1` when the peer is in a CDN address list, else empty |
| `$edge_cdn_name` | Name of that list (file name without `.list`) |
| `$edge_fw_rule` | Id of the custom firewall rule that matched (see [WAF](waf.md#custom-firewall-rules)) |
| `$proxy_protocol_addr`, `$proxy_protocol_port` | Client address/port from the PROXY protocol header (`listen … proxy_protocol`); empty without a header or for `UNKNOWN`/`LOCAL` |
| `$proxy_protocol_server_addr`, `$proxy_protocol_server_port` | Destination address/port from the PROXY protocol header |
| `$edge_version` | hitechcloud-edge version (e.g. `1.4.0`) |
| `$pid` | Process id |

## TLS

| Variable | Value |
|---|---|
| `$ssl_protocol` | `TLSv1.2`, `TLSv1.3` |
| `$ssl_cipher` | Negotiated cipher suite |
| `$ssl_server_name` | SNI name |
| `$ssl_curve` | Key exchange group, `X25519MLKEM768`, `X25519`, `prime256v1`, `secp384r1` |
| `$ssl_early_data` | `1` when the request arrived as TLS early data, else empty |
| `$ssl_client_verify` | `SUCCESS`, `FAILED:…` or `NONE` |
| `$ssl_client_s_dn` | Subject DN of the client certificate |
| `$ja4`, `$ja4_r` | JA4 fingerprint of the TLS ClientHello (hashed / raw); empty on cleartext and HTTP/3. Read only when referenced. Since 1.7.0. See [Client fingerprints](fingerprints.md) |

## Files and FastCGI

| Variable | Value |
|---|---|
| `$document_root`, `$realpath_root` | Root of the current location |
| `$request_filename` | File path for the current URI (root/alias) |
| `$fastcgi_script_name`, `$fastcgi_path_info` | From `fastcgi_split_path_info` / `fastcgi_index` |
| `$remote_user` | User authenticated by `auth_basic` |

## Upstream and response (for logs)

| Variable | Value |
|---|---|
| `$status` | Response status |
| `$body_bytes_sent`, `$bytes_sent` | Bytes sent (body / total) |
| `$request_time`, `$session_time` | Seconds with millisecond resolution |
| `$msec` | Current time, seconds with milliseconds |
| `$time_local` | `15/Dec/2026:13:05:42 +0700` (host time zone) |
| `$time_iso8601` | `2026-12-15T13:05:42+07:00` (host time zone) |
| `$upstream_addr` | Peer address used (`unix:/path` for unix sockets) |
| `$upstream_status` | Upstream status (`502`/`504` on failure) |
| `$upstream_connect_time`, `$upstream_header_time`, `$upstream_response_time` | Seconds |
| `$upstream_cache_status` | `HIT`, `MISS`, `EXPIRED`, `UPDATING`, `STALE`, `BYPASS` |
| `$upstream_http_<name>` | Upstream response header |
| `$sent_http_<name>` | Response header sent to the client |
| `$proxy_host`, `$proxy_port` | Host and port written in `proxy_pass` (`localhost` and empty for unix sockets) |

## Compression, authentication, tracing (since 1.5.0)

| Variable | Value |
|---|---|
| `$edge_accept_encoding` | Best coding the client accepts: `br`, `zstd`, `gzip` or empty (see [Compression](compression.md#micro-cache-and-encodings)) |
| `$jwt_claim_<name>` | Top-level claim of a validated JWT; `$jwt_header_alg`, `$jwt_header_kid`, `$jwt_header_typ` (see [Authentication](auth.md#jwt-module-httpauthjwt)) |
| `$oidc_claim_<name>` | Claim of the OpenID Connect session (`auth_oidc`; arrays comma-joined). Since 1.7.0. See [Authentication](auth.md#openid-connect-module-httpauthoidc) |
| `$crowdsec_decision` | `ban` / `captcha` for a client with a CrowdSec decision, `unavailable` when refused by `failure_mode=closed`, else empty. Since 1.7.0. See [Bot protection](bot-protection.md) |
| `$bot_challenge`, `$bot_verified` | Outcome of `bot_challenge` (`passed`, `challenged`, `exempt` or empty); `1` for a client in `bot_challenge_verified_ranges`. Since 1.7.0 |
| `$otel_trace_id`, `$otel_span_id`, `$otel_parent_id`, `$otel_parent_sampled` | Trace of the request; empty when not traced (see [OpenTelemetry](opentelemetry.md)) |

GeoIP variables have the names you declare in the `geoip2` block (for example `$geoip2_data_country_code`).
