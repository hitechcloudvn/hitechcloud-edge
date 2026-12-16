# Authentication: auth_request, forward_auth, JWT, OpenID Connect

> Tiếng Việt: [../vi/auth.md](../vi/auth.md)

Besides `allow`/`deny` and `auth_basic` ([Directive reference](directives.md#access-control)), 1.5.0 can delegate
the access decision to a sub-request (`auth_request`), to an external authentication service (`forward_auth`) or
check JSON Web Tokens itself (`auth_jwt`); 1.7.0 adds OpenID Connect logins (`auth_oidc`) and Envoy-compatible
authorization services (`ext_authz`, see [External services](external-services.md)). The checks run in this order: `allow`/`deny`, `auth_basic`,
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
| `auth_jwt_decrypt_key_file <file>;` | Since 1.7.0. Decryption keys (JWKS / JWK with private or `oct` keys, PEM private keys): a five-segment token is an encrypted JWT (JWE: `dir`, `A128KW`, `A256KW`, `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW`; `A128GCM`, `A256GCM`, `A128CBC-HS256`, `A256CBC-HS512`), decrypted first, then its nested signed JWT is verified as usual. `RSA1_5` and compressed (`zip`) tokens are refused. Without it encrypted tokens are refused. |
| `auth_jwt_allow_unsigned_jwe on \| off;` | Since 1.7.0, default `off`. Accept a JWE whose content is the claims set itself, without a nested signature. Leave it off with public-key encryption: anyone holding the public key could mint such a token. |

All directives are allowed in `http`, `server` and `location`. Checks: compact JWS form, at most 16 KiB, the
algorithm allowed and matching the key type (an HMAC key never verifies an RSA token and the reverse), `kid`
selects the key when present, no unknown `crit`, `exp` and `nbf` with the leeway, then issuer and audience.

Variables: `$jwt_claim_<name>` for every top-level claim (scalars as text, arrays comma-joined), `$jwt_header_alg`,
`$jwt_header_kid`, `$jwt_header_typ`. A missing token is answered `401` with
`WWW-Authenticate: Bearer realm="<realm>"`; an invalid one adds `error="invalid_token"`. Counters:
`hitechcloud_edge_jwt_total{result="valid|missing|invalid"}`, `hitechcloud_edge_jwks_fetches_total{result}`.

**Note.** JWT validation authenticates a token, it does not log users in. Use short-lived tokens; revocation
before `exp` needs a check against the issuer (`forward_auth`).

## OpenID Connect (module `http.auth.oidc`)

Since 1.7.0. The edge is an OpenID Connect **relying party**: a location with `auth_oidc` requires a login at an
OpenID provider (any provider with discovery: Keycloak, Dex, Authentik, Entra ID, Google, an in-house IAM…). The
application behind it only reads request headers. Off unless `auth_oidc` appears.

```
http {
    oidc_provider iam issuer=https://id.example.com/realms/main client_id=edge-portal
                  client_secret_file=/etc/hitechcloud-edge/oidc/portal.secret
                  scopes="openid email profile" session_ttl=8h post_logout_redirect=/;
    oidc_cookie_key_file /etc/hitechcloud-edge/oidc/cookie.key;   # 32 bytes, raw or base64

    server {
        listen 443 ssl;
        server_name portal.example.com;
        …
        location / {
            auth_oidc iam;
            auth_oidc_claim_header X-User-Id sub;
            auth_oidc_claim_header X-User-Email email;
            proxy_pass http://127.0.0.1:3000;
        }
        location /admin/ {
            auth_oidc iam;
            auth_oidc_require groups admins ops;     # one of these groups
            proxy_pass http://127.0.0.1:3000;
        }
        location /health { auth_oidc off; return 200 "ok\n"; }
    }
}
```

| Directive | Meaning |
|---|---|
| `oidc_provider <name> issuer=<url> client_id=<id> client_secret_file=<file> [scopes="openid …"] [redirect_path=<path\|url>] [logout_path=<path>] [post_logout_redirect=<path\|url>] [session_ttl=8h] [cookie=<name>] [token_auth=client_secret_basic\|client_secret_post] [extra_auth_params=<a=b&c=d>] [discovery=<url>] [leeway=60s];` | A provider (http level, repeatable with different names). `issuer` must be `https://` (`http://` only for loopback hosts) and equal the `issuer` of the discovery document (default `<issuer>/.well-known/openid-configuration`). `scopes` must contain `openid`. `redirect_path` default `/.well-known/hitechcloud-edge/oidc/callback`, `logout_path` default `/.well-known/hitechcloud-edge/oidc/logout`; register `https://<host><redirect_path>` at the provider. `cookie` default `edge_oidc_<name>`. |
| `oidc_cookie_key_file <file>;` | Key of the encrypted cookies (http level). Without it each process draws a random key (warning): sessions do not survive a restart or reload and are not shared between processes or machines. |
| `auth_oidc <provider> \| off;` | Require a session (http, server, location; inherited). |
| `auth_oidc_claim_header <Header> <claim>;` | Set a request header from a claim of the session; a header sent by the client is always replaced or removed, so it cannot be forged. Repeatable. |
| `auth_oidc_require <claim> <value>…;` | The claim (a string, or an array of strings such as `groups`) must equal / contain one of the values, else 403. Several directives must all hold. |

**Flow.** A browser navigation (GET/HEAD accepting `text/html`) without a valid session gets `302` to the
provider's `authorization_endpoint` (authorization code flow, PKCE `S256`, random `state` and `nonce`); the
transaction (state, nonce, verifier, return path) travels in a short-lived (10 min) encrypted cookie. Other
requests (API calls, `fetch`) get `401`. At the redirect path the edge checks `state` (constant time), exchanges
the code at the `token_endpoint` (client secret by HTTP Basic or in the form), validates the ID token (signature by
the provider's JWKS — key rotation through the JWT module's key cache — or by the client secret for HS256/384/512;
`iss`, `aud` containing the client id, `azp` when present, `exp`, `iat`, `nonce`, with `leeway`), stores the
session and sends the browser back to the original path. The return path is always a local path: an absolute or
`//host` target becomes `/`.

**Session.** One cookie (`HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` over https or when `redirect_path` is an
https URL) holding a JWE (`dir` + `A256GCM`) of the claims `sub`, `email`, `email_verified`, `name`,
`preferred_username`, `groups`, `roles` and those named by the directives above (strings truncated to 256
bytes, arrays to 64 entries, the whole under 4 KiB), its provider and its expiry (`session_ttl`). The
session cookie is removed from the `Cookie` header passed upstream. Claims are also variables `$oidc_claim_<name>`
(arrays comma-joined). Sessions are not refreshed: after `session_ttl` the next navigation logs in again (usually
silent while the provider's own session lasts).

**Logout.** The logout path clears the cookie and redirects to the provider's `end_session_endpoint` (with
`client_id` and `post_logout_redirect_uri`) when the discovery document has one, else to `post_logout_redirect`
(default `/`).

**Security notes.** Use https: without TLS the cookie is not `Secure` (warning at load time on non-loopback
listeners). Keep `oidc_cookie_key_file` and the client secret `0600` and identical on every node that must accept
the same sessions; changing the key logs everyone out. The edge does not keep server-side sessions, so a session
cannot be revoked before `session_ttl` other than by changing the key — keep `session_ttl` short where it matters.
The logout path is a GET (a cross-site page can log a user out, not in).

Counters: `hitechcloud_edge_oidc_logins_started_total`, `hitechcloud_edge_oidc_logins_succeeded_total`,
`hitechcloud_edge_oidc_logins_failed_total{reason="state|provider_error|token_endpoint|id_token|nonce|discovery"}`,
`hitechcloud_edge_oidc_sessions_total{result="valid|missing|invalid|expired|forbidden"}`,
`hitechcloud_edge_oidc_logouts_total`, `hitechcloud_edge_oidc_fetch_errors_total{kind="discovery|jwks"}`.
