# Client fingerprints (JA4)

> Tiếng Việt: [../vi/fingerprints.md](../vi/fingerprints.md)

Since 1.7.0. A **JA4** fingerprint summarises the TLS ClientHello of a client: the TLS version, whether a server
name was sent, how many cipher suites and extensions were offered, the first ALPN protocol, and hashes of the
cipher suites, extensions and signature algorithms. Browsers, HTTP libraries and bots each produce their own
stable values, whatever their address or `User-Agent` claims — useful to recognise automated clients, to rate
limit them as one class, or simply to log them.

| Variable | Value |
|---|---|
| `$ja4` | JA4 of the client's TLS ClientHello, e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`; empty on cleartext connections and over HTTP/3 |
| `$ja4_r` | The same fingerprint before hashing ("raw"): the sorted cipher suites, the sorted extensions and the signature algorithms, e.g. `t13d1516h2_002f,0035,…_0005,000a,…_0403,0804,…` |

The variables are usable wherever variables are: `log_format`, `map`, `if`, `limit_req_zone` keys,
`proxy_set_header`, `return`…

```
http {
    log_format fp '$remote_addr "$request" $status ja4=$ja4';

    # known automation (example values) shares one small budget
    map $ja4 $fp_bot_key {
        default                                 "";
        t13d190900_9dc949149365_97f8aa674fd9    "scripted";
    }
    limit_req_zone $fp_bot_key zone=fpbots:1m rate=2r/s;

    server {
        listen 443 ssl;
        server_name example.com;
        ssl_certificate     /etc/hitechcloud-edge/ssl/example.com.pem;
        ssl_certificate_key /etc/hitechcloud-edge/ssl/example.com.key;
        access_log /var/log/hitechcloud-edge/fp.log fp;

        location / {
            limit_req zone=fpbots burst=10 nodelay;
            proxy_set_header X-JA4 $ja4;
            proxy_pass http://app;
        }
    }
}
```

## Firewall rules

The custom firewall rules ([WAF and firewall rules](waf.md)) have the field `tls.ja4`. Rules files are read
outside the configuration, so enable the capture with `ja4 on;` in `http` when no `$ja4` is referenced:

```
http {
    ja4 on;
    …
}
```

```
# /etc/hitechcloud-edge/rules.d/50-fingerprints.rules
block=429  tls.ja4 eq "t13d190900_9dc949149365_97f8aa674fd9" and http.request.uri.path contains "/search"
log        tls.ja4 eq "" and ssl
```

Rules run in the access phase: a location answered by `return` is not checked.

## How it is computed

The format follows the JA4 specification (`technical_details/JA4.md` of github.com/FoxIO-LLC/ja4):

```
t 13 d 15 16 h2 _ 8daaf6152771 _ e5627efa2ab1
│ │  │ │  │  │    │              └ SHA-256 (12 hex) of the sorted extensions without SNI/ALPN "_" signature algorithms
│ │  │ │  │  │    └ SHA-256 (12 hex) of the sorted cipher suites
│ │  │ │  │  └ first and last character of the first ALPN value (00 = none)
│ │  │ │  └ number of extensions (at most 99)
│ │  │ └ number of cipher suites (at most 99)
│ │  └ d = a server name (SNI) was sent, i = none
│ └ highest version of supported_versions (else the hello's version): 13, 12, 11, 10, s3…
└ t = TLS over TCP
```

GREASE values are ignored everywhere; a list without values hashes to `000000000000`.

- The ClientHello is read just before the TLS handshake of TCP listeners (`listen … ssl`), then handed to the
  handshake unchanged (after the PROXY protocol header with `listen … proxy_protocol`). It may span several TLS
  records; a ClientHello larger than 16 KiB, or one that does not arrive within 10 s, gets no fingerprint (the
  handshake itself is not affected).
- **Zero cost when unused**: the ClientHello is only read when the configuration references `$ja4` or `$ja4_r`
  somewhere, or has `ja4 on;` at the http level (for firewall rules on the field `tls.ja4`, which the
  configuration scan cannot see). The fingerprint is computed once per connection and shared by all its requests (HTTP/1.1 keep-alive,
  HTTP/2 streams).
- **HTTP/3**: the ClientHello travels in encrypted QUIC packets the edge does not see in clear, so `$ja4` is empty
  for HTTP/3 requests. Clients usually make their first request over TCP; use `$server_protocol` to tell them
  apart.
- Behind a CDN or a TLS-terminating load balancer, the fingerprint is the one of that intermediary, not of the
  client.
- The `stream` module (TCP proxy, `ssl_preread`) does not provide `$ja4`.

## JA4H is not provided

JA4 is published under the BSD 3-Clause licence. The other members of the family (JA4H for HTTP requests, JA4S,
JA4X, JA4T…, together "JA4+") are under the FoxIO License 1.1, which is not an open source licence (it restricts
commercial use and the methods are patent pending), so they are not part of hitechcloud-edge. A configuration that
references `$ja4h` gets a warning at load time and the variable is always empty. Header-order based
classification can still be written with `map` on `$http_*` variables.

## Licence notice

The JA4 algorithm is described by FoxIO, LLC under the BSD 3-Clause licence (Copyright (c) FoxIO). This
implementation was written from that description; no FoxIO code is included.
