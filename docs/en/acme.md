# Automatic certificates (ACME)

> Tiếng Việt: [../vi/acme.md](../vi/acme.md)

Since 1.5.0 the edge can obtain and renew certificates itself from any ACME CA (RFC 8555): Let's Encrypt, ZeroSSL
(external account binding), a private CA (step-ca, Pebble…). No external client, no cron job, no reload.

```
http {
    acme_email ops@example.com;                    # contact of the ACME account (optional)

    server {
        listen 80;
        server_name example.com www.example.com;
        return 301 https://$host$request_uri;        # HTTP-01 validations are answered before this
    }
    server {
        listen 443 ssl;
        http2 on;
        server_name example.com www.example.com;
        acme on;                                     # instead of ssl_certificate / ssl_certificate_key
        location / { proxy_pass http://app; }
    }
}
```

`hitechcloud-edge -t` checks the ACME directives without contacting any CA. When the server starts, a self-signed
placeholder is served for the names until the CA has issued the certificate (usually a few seconds), so the listeners
start at once even on a new host.

## Directives

| Directive | Context | Default | Description |
|---|---|---|---|
| `acme on \| off \| <name>…;` | server | — | Manage the certificate of this server. `on`: the literal and wildcard `server_name`s (regex names are skipped); or the list of names. Cannot be combined with `ssl_certificate` in the same server. Servers with the same names share one certificate. |
| `acme_ca <url> [root=<pem>] [eab_kid=<id> eab_hmac_key=<b64url>];` | http | `letsencrypt` | ACME directory URL, or `letsencrypt` / `letsencrypt_staging`. Repeatable: CAs are tried in order when an order fails. `root=`: PEM root of the CA's own HTTPS endpoint (private CAs). `eab_*`: external account binding (ZeroSSL, commercial CAs). |
| `acme_email <address>;` | http | — | Contact address of the account. |
| `acme_storage <dir>;` | http | `/var/lib/hitechcloud-edge/acme` | Accounts, certificates, keys, pending challenges. Shared by every process of the host (see [Storage](#storage-and-several-processes)). |
| `acme_challenge http-01 \| tls-alpn-01 \| dns-01 …;` | http, server | `http-01 tls-alpn-01` | Allowed challenge types, in order of preference. Wildcard names always use `dns-01`. |
| `acme_dns <provider> key=value…;` | http, server | — | DNS provider for `dns-01` (required for wildcard names). See [DNS providers](#dns-providers). |
| `acme_dns_propagation <time>;` | http, server | provider default | Wait between creating the TXT records and asking the CA to validate. |
| `acme_renew_before <time>;` | http | `30d` | Renew this long before expiry when the CA gives no renewal window (ARI); capped at a third of the lifetime for short-lived certificates. |
| `acme_key_type ecdsa_p256 \| ecdsa_p384;` | http | `ecdsa_p256` | Key of the certificates. |
| `acme_hook <program>;` | http | — | Program run on each event (see [Events](#events)). |

Any `key=value` parameter of `acme_ca` and `acme_dns` may read its value from the environment or a file so secrets
stay out of the configuration: `token=env:CPANEL_TOKEN`, `api_token=file:/etc/hitechcloud-edge/secrets/cf.token`
(relative paths are relative to the configuration directory).

## On-demand certificates

Since 1.6.0 a server can obtain certificates for names that are not known in advance — customer domains pointed at
the edge, for instance. The first TLS handshake for a new name starts the order and waits for it; later handshakes
get the certificate at once.

```
http {
    acme_email ops@example.com;

    server {
        listen 80 default_server;                    # HTTP-01 validations
        return 301 https://$host$request_uri;
    }
    server {
        listen 443 ssl default_server;
        server_name _;
        acme_on_demand on;
        acme_on_demand_ask http://127.0.0.1:9000/allowed?domain=;   # your application decides
        acme_on_demand_allow *.customers.example.net .example.org;   # and/or a fixed list
        acme_on_demand_rate 10/m burst=20 max=500;
        location / { proxy_pass http://app; }
    }
}
```

| Directive | Context | Default | Description |
|---|---|---|---|
| `acme_on_demand on \| off;` | server | `off` | Obtain a certificate when a client asks for a name (SNI) that has none. Cannot be combined with `acme` or `ssl_certificate` in the same server. Requires `acme_on_demand_allow` or `acme_on_demand_ask`. |
| `acme_on_demand_allow <pattern>…;` | http, server | — | Names that may get a certificate: `a.example.com` (exact), `*.example.com` (any name below), `.example.com` (the name and any name below), `~regex` (case-insensitive). |
| `acme_on_demand_ask <url>;` | http, server | — | Asked with `GET` before each new name; HTTP 200 allows it, anything else (or no answer within 5 s) refuses. The name is appended when the URL ends with `=`, otherwise `?domain=<name>` is added. |
| `acme_on_demand_rate <N/s\|N/m\|N/h> [burst=<n>] [max=<n>];` | http, server | `10/m burst=10 max=1000` | Orders per process (token bucket) and the largest number of on-demand certificates. |
| `acme_on_demand_timeout <time>;` | http, server | `30s` | How long a handshake waits for an order; after that it gets the placeholder certificate (the order goes on). |

- A new name is checked in this order: valid DNS name (no wildcard, no IP address) → allow-list → ask endpoint → rate
  limit and cap. Names outside the allow-list never reach the ask endpoint. Refusals are remembered for a minute,
  failed orders for five minutes, so a client retrying in a loop does not reach the CA again.
- Concurrent handshakes for one name share one order; processes sharing `acme_storage` share it too (lock file per
  name in `on-demand/`), and a certificate stored by another process is used at once.
- Certificates use `http-01` or `tls-alpn-01` (`acme_challenge`; `dns-01` is not available on demand) and are
  stored in `certificates/<name>/` like the others; they are renewed by the process holding the storage lock.
- Without a server name (SNI) the placeholder certificate is served. HTTP/3 serves the certificates already obtained
  but does not start orders.
- Never enable on-demand certificates without an allow-list or an ask endpoint that only accepts your own domains:
  every accepted name costs an order at the CA and counts against its rate limits.

## Challenges

| Challenge | Needs | Notes |
|---|---|---|
| `http-01` | the names resolve to this host, port 80 reachable | Answered on every plain-HTTP listener for `/.well-known/acme-challenge/<token>`, before rewrites, `return`, redirects and firewall rules of the server. |
| `tls-alpn-01` | the names resolve to this host, port 443 reachable | Answered on every TLS listener when the client offers only the `acme-tls/1` protocol (RFC 8737). Works when port 80 is closed. |
| `dns-01` | a DNS provider (`acme_dns`) | The only way to get wildcard certificates; the host does not need to be reachable from the CA. |

## DNS providers

| Provider | Parameters | Notes |
|---|---|---|
| `cpanel` | `url=https://host:2083 user=<account> token=<API token> [zone=<zone>] [ttl=60] [propagation=60s]` | cPanel UAPI (`DNS::parse_zone`, `DNS::mass_edit_zone`). Create the token in cPanel → Security → Manage API Tokens. Without `zone=` the zone is found by trying the parent domains of the record. |
| `cloudflare` | `api_token=<token> [zone_id=<id>] [propagation=20s]` | API token with the *Zone → DNS → Edit* permission on the zone. |
| `rfc2136` | `server=<address[:port]> zone=<zone> [key_name=<name> key_secret=<base64> key_algorithm=hmac-sha256\|hmac-sha512] [ttl=60] [propagation=5s]` | Dynamic DNS update (RFC 2136) over TCP, signed with TSIG (RFC 8945). Works with BIND, Knot, PowerDNS… |
| `exec` | `program=<path> [propagation=0s]` | Runs `<program> present <record> <value>` then `<program> cleanup <record> <value>` (120 s at most each). Anything printed by `present` is ignored. |

Modules can add providers (`edge_api::Module::dns_provider`, see [Modules](extensions.md)).

Wildcard example with cPanel, token kept in a file readable by the service only:

```
http {
    acme_email ops@example.com;
    server {
        listen 443 ssl;
        server_name example.com *.example.com;
        acme on;
        acme_dns cpanel url=https://cpanel.example.net:2083 user=example token=file:secrets/cpanel.token;
        location / { proxy_pass http://app; }
    }
}
```

## Renewal

- Every minute the edge compares the stored certificates with the served ones and decides what to renew.
- When the CA supports ACME Renewal Information (ARI, RFC 9773; Let's Encrypt does), the CA's suggested window is
  fetched (every 6 h or as the CA asks) and the certificate is renewed at a fixed point inside it. A renewal order
  names the certificate it replaces.
- Otherwise the certificate is renewed `acme_renew_before` before expiry.
- A changed list of names (configuration edited, reloaded) orders a new certificate at once.
- After a failure the next attempt waits 1 min, 5 min, 30 min, 1 h, then every 6 h. With several `acme_ca`, each is
  tried in turn.
- New certificates are served by the running processes without reload or restart.

## Storage and several processes

```
<acme_storage>/
  lock                          only the process that holds it talks to the CAs
  accounts/<ca>.json            account key and URL (0600)
  certificates/<name>/cert.pem  chain     (the first name; "*" is written "_wildcard")
  certificates/<name>/key.pem   private key (0600)
  challenges/                   pending HTTP-01 tokens and TLS-ALPN-01 certificates (removed after each order)
```

During a hot reload or upgrade, or when several instances run on one host with the same storage, one process holds
the lock and orders; the others load what it writes within a minute. Run instances on different hosts with
different storage directories, or with `dns-01` only (the HTTP-01 / TLS-ALPN-01 requests of the CA may reach any
host). In a container, put `acme_storage` on a persistent, writable volume (the image runs as non-root with a read-only root file system). Back up the directory like any private key: losing it only means new orders (mind the rate limits of the
CA).

## Events

Each event is logged in the daemon log (`acme: certificate_obtained "example.com" from <CA> (expires …)`) and, with
`acme_hook`, runs `<program> <event> <certificate> <names>` with the variables `EDGE_ACME_EVENT`,
`EDGE_ACME_CERTIFICATE`, `EDGE_ACME_NAMES` (comma-separated), `EDGE_ACME_DIR`, `EDGE_ACME_CA` and `EDGE_ACME_ERROR`
(60 s at most):

| Event | When |
|---|---|
| `certificate_obtained` | first certificate for the names |
| `certificate_renewed` | renewal (ARI window, expiry, changed names) |
| `certificate_failed` | an order failed at every CA (`EDGE_ACME_ERROR` says why) |

Use it to copy certificates to other services or to send an alert.

## Metrics

| Metric | Meaning |
|---|---|
| `hitechcloud_edge_acme_certificate_expiry_timestamp_seconds{certificate}` | expiry (Unix time) of the served certificate; 0 while the placeholder is served |
| `hitechcloud_edge_acme_orders_total{certificate,result="success\|failure"}` | orders of this process |
| `hitechcloud_edge_acme_issuer` | 1 when this process holds the storage lock |
| `hitechcloud_edge_acme_on_demand_total{result="issued\|denied\|rate_limited\|failed"}` | on-demand decisions of this process (only with `acme_on_demand on`) |

Alert when `hitechcloud_edge_acme_certificate_expiry_timestamp_seconds - time() < 14 * 86400`.

## Testing

Use `acme_ca letsencrypt_staging;` while trying a configuration: the staging CA has high rate limits and issues
untrusted certificates. The CI tests every challenge type against Pebble (see [CI/CD](ci-release.md)).
