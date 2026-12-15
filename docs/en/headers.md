# Headers, CORS and security headers

> Tiếng Việt: [../vi/headers.md](../vi/headers.md)

Since 1.5.0 the built-in module `http.middleware.headers` (written with the [module API](extensions.md), always
compiled in) adds header rules that work for every status, a CORS handler and a set of security headers. The classic
`add_header` and `proxy_set_header` keep working unchanged.

All four directives are allowed in `http`, `server` and `location`. As for `add_header`, a level that has its own
`header` (or `request_header`) lines does not inherit those of the outer levels; `cors` and `security_headers` are
taken from the innermost level that has them.

## header

```
header <name> <value>;     # set (replaces any value from the upstream or the file)
header +<name> <value>;    # append another field
header ?<name> <value>;    # set only when the response has no such field
header -<name>;            # remove
```

Values may contain variables (`header X-Served-By "$hostname";`); an empty result adds nothing. Unlike `add_header`,
`header` applies to every status (no `always` needed) and can remove or replace fields of the upstream response.

## request_header

```
request_header <name> <value>;   # set the request field
request_header -<name>;          # remove it
```

The change is seen by everything after the access phase: variables (`$http_<name>`), the request sent by
`proxy_pass` (it wins over the client's field and over `proxy_set_header`) and the FastCGI parameters. `Host`,
`Content-Length` and hop-by-hop fields of the upstream request are not changed.

## cors

```
cors <origin>… [credentials] [methods=<list>] [headers=<list>|*] [expose=<list>] [max_age=<seconds>];
```

- Origins: `*`, exact origins (`https://app.example.com`, port included when not the default) or one level of
  wildcard (`https://*.example.com`, any depth of subdomain, not `example.com` itself).
- Preflight requests (`OPTIONS` with `Access-Control-Request-Method`) are answered by the edge with `204` and never
  reach the upstream. Allowed origins get `Access-Control-Allow-Origin`, `-Methods` (default
  `GET, POST, PUT, PATCH, DELETE, OPTIONS`), `-Headers` (the requested ones unless `headers=` is given), and
  `-Credentials` / `-Max-Age` when configured; other origins get a `204` without CORS headers.
- Other requests with an allowed `Origin` get `Access-Control-Allow-Origin` (and `-Credentials`, `-Expose-Headers`)
  unless the upstream already set it. `Vary: Origin` is added unless the answer is a plain `*`.
- With `credentials` the origin is echoed even for `*` (browsers refuse `*` with credentials).

```
location /api/ {
    cors https://app.example.com https://*.example.org credentials max_age=600 expose=X-Total-Count;
    proxy_pass http://api;
}
```

## security_headers

```
security_headers [strict] [hsts=<seconds>|off] [hsts_subdomains] [hsts_preload];
```

Adds, when the response does not already carry them: `X-Content-Type-Options: nosniff`,
`Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: SAMEORIGIN` (`DENY` with `strict`) and, on
HTTPS only, `Strict-Transport-Security: max-age=31536000` (changed by `hsts=`, `hsts_subdomains`, `hsts_preload`).
`strict` also adds `Cross-Origin-Opener-Policy: same-origin` and a `Permissions-Policy` that disables camera,
microphone, geolocation, payment and USB. Content-Security-Policy depends on each site: set it with `header`.

## alt_svc

```
alt_svc auto | off | "<value>";      # http, server, location; default off
```

Core directive: advertises HTTP/3 to clients. `auto` sends `h3=":<port>"; ma=86400` with the port of the server's
`listen … quic`; a quoted value is sent as is. Nothing is added when the response already has `Alt-Svc`.
