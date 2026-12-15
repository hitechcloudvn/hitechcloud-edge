# Authentication: auth_request, forward_auth, JWT

> Tiếng Việt: [../vi/auth.md](../vi/auth.md)

Besides `allow`/`deny` and `auth_basic` ([Directive reference](directives.md#access-control)), 1.5.0 can delegate
the access decision to a sub-request (`auth_request`), to an external authentication service (`forward_auth`) or
check JSON Web Tokens itself (`auth_jwt`). The checks run in this order: `allow`/`deny`, `auth_basic`,
`auth_request`, then the modules (`forward_auth`, `auth_jwt`, `cors`…). The first one that refuses answers.

## auth_request

```
location = /_auth {
    internal;
    proxy_pass http://auth-service.example.com/verify;
    proxy_set_header X-Original-URI $request_uri;
}

location /app/ {
    auth_request /_auth;
    auth_request_set $user $upstream_http_x_user;
    proxy_set_header X-User $user;
    proxy_pass http://app;
}
```

| Directive | Context | Meaning |
|---|---|---|
| `auth_request <uri> \| off;` | http, server, loc | Before the request is handled, a sub-request to `<uri>` (a location of the same server, usually `internal`) decides. |
| `auth_request_set $<var> <value>;` | http, server, loc | After an allowed sub-request, set a variable from its result: `$upstream_http_<name>` are the headers of the sub-request's response, `$upstream_status` its status. |

The sub-request has the method `GET`, the client's headers and no body (`Content-Length: 0`). Its location may
`proxy_pass` to an upstream (one peer is tried, with the location's connect and read timeouts) or answer by
itself (`return`). The response body is discarded. Result:

- **2xx**: the request continues;
- **401**: the client gets 401, with the `WWW-Authenticate` header of the sub-request's response;
- **403**: the client gets 403;
- anything else (including an unreachable upstream): 500.

`error_page 401 = /login;` can turn the refusal into a login page. Counter:
`hitechcloud_edge_auth_requests_total{result="allowed|denied|error"}`.

## forward_auth (module `http.auth.forward`)

The same idea as used by many ingress controllers: an external service answers for every request, and its
**denial goes back to the client as it is** — a login redirect works without an `error_page`.

```
location / {
    forward_auth https://auth.example.com/verify copy_headers=X-User,X-Email cache=30s;
    proxy_pass http://app;
}
```

`forward_auth <url> [copy_headers=<Name>,…] [cache=<time>] [cache_key=<template>] [timeout=<time>] | off;`
(http, server, location).

- The request to the service is `GET <url>` with the client's headers (except hop-by-hop and framing fields and
  any client-sent `X-Forwarded-*`) plus `X-Forwarded-Method`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
  `X-Forwarded-Uri` and `X-Forwarded-For`. `timeout` defaults to 5 s.
- **2xx**: allowed. The headers named in `copy_headers` are copied from the service's answer onto the request
  (upstream, FastCGI, `$http_…`); a listed header missing from the answer is **removed** from the request, so a
  client cannot forge it.
- **Any other status**: sent to the client with its body and the headers `Location`, `WWW-Authenticate`,
  `Set-Cookie`, `Content-Type`, `Cache-Control`, `Retry-After`.
- Service unreachable: 502; timeout: 504.
- `cache=<time>` keeps **allowed** answers (with their copied headers) per `cache_key` — by default method, host,
  URI, `Authorization` and `Cookie`. Denials are never cached. At most 10 000 entries.

## JWT (module `http.auth.jwt`)

```
location /api/ {
    auth_jwt api;
    auth_jwt_key_url https://idp.example.com/.well-known/jwks.json;
    auth_jwt_issuer https://idp.example.com/;
    auth_jwt_audience api.example.com;
    auth_jwt_claim_header X-User-Id sub;
    auth_jwt_claim_set $tenant org tenant;
    proxy_pass http://api;
}
```

| Directive | Meaning |
|---|---|
| `auth_jwt <realm> [token=<template>] \| off;` | Require a valid token. By default from `Authorization: Bearer …`; `token=$cookie_session` (any template) reads it elsewhere. |
| `auth_jwt_key_file <file>;` | Keys: a JWKS (`{"keys": […]}`), a single JWK, or PEM public keys / certificates. Repeatable. Read at load time. |
| `auth_jwt_key_url <url> [refresh=<time>];` | A JWKS endpoint (`jwks_uri`). Fetched at the first request, then every `refresh` (default `1h`), and also when a token names an unknown `kid` (key rotation; at most once per 30 s, or per `refresh` when shorter). A failed refresh keeps the last good keys. |
| `auth_jwt_algorithms <alg>…;` | Accepted algorithms. Default: HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512 (P-256, P-384, P-521), EdDSA (Ed25519). `none` is never accepted. |
| `auth_jwt_issuer <iss>…;` | `iss` must be one of these. |
| `auth_jwt_audience <aud>…;` | `aud` (string or array) must contain one of these. |
| `auth_jwt_leeway <time>;` | Allowed clock skew for `exp` and `nbf` (default `0`). |
| `auth_jwt_claim_set $<var> <claim> [<nested>…];` | Put a claim into a variable (nested objects by successive names; arrays comma-joined). |
| `auth_jwt_claim_header <Header> <claim> [<nested>…];` | Put a claim into a request header for the upstream; removed when the claim is missing. |

All directives are allowed in `http`, `server` and `location`. Checks: compact JWS form, at most 16 KiB, the
algorithm allowed and matching the key type (an HMAC key never verifies an RSA token and the reverse), `kid`
selects the key when present, no unknown `crit`, `exp` and `nbf` with the leeway, then issuer and audience.

Variables: `$jwt_claim_<name>` for every top-level claim (scalars as text, arrays comma-joined), `$jwt_header_alg`,
`$jwt_header_kid`, `$jwt_header_typ`. A missing token is answered `401` with
`WWW-Authenticate: Bearer realm="<realm>"`; an invalid one adds `error="invalid_token"`. Counters:
`hitechcloud_edge_jwt_total{result="valid|missing|invalid"}`, `hitechcloud_edge_jwks_fetches_total{result}`.

**Note.** JWT validation authenticates a token, it does not log users in. Use short-lived tokens; revocation
before `exp` needs a check against the issuer (`forward_auth`).
