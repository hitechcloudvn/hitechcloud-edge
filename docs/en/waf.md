# WAF and firewall rules

> Tiếng Việt: [../vi/waf.md](../vi/waf.md)

hitechcloud-edge has two independent filtering layers:

| | ModSecurity v3 | Custom firewall rules |
|---|---|---|
| Engine | libmodsecurity v3 through FFI | Cloudflare **wirefilter** (the language of Cloudflare Firewall Rules) |
| Typical content | OWASP Core Rule Set (CRS) and exclusions | Short allow/block/log expressions on address, country, host, path, user agent, TLS… |
| Configured in | the configuration file (`modsecurity*` directives) | `/etc/hitechcloud-edge/rules.d/*.rules` |
| Applied | per server/location where `modsecurity on` | every request, before ModSecurity |
| Change takes effect | on reload | automatically within 5 seconds |
| Available in | glibc Linux packages (and builds with the `modsecurity` feature) | every build |

## ModSecurity

```
http {
    modsecurity on;
    modsecurity_rules_file /etc/hitechcloud-edge/modsec/main.conf;

    server {
        server_name example.com;
        location /static/ {
            modsecurity off;              # skip inspection for static files
        }
        location /api/upload {
            modsecurity_rules 'SecRuleRemoveById 200002';   # level-specific exclusion
            proxy_pass http://app;
        }
    }
}
```

`main.conf` typically includes the ModSecurity recommended settings, the CRS setup and the rules:

```
Include /etc/hitechcloud-edge/modsec/modsecurity.conf
Include /etc/hitechcloud-edge/modsec/crs/crs-setup.conf
Include /etc/hitechcloud-edge/modsec/crs/rules/*.conf
```

Behaviour:

- `modsecurity on|off` is inherited like any directive. A level that declares rules
  (`modsecurity_rules_file`, `modsecurity_rules`) gets its own rule set: its rules merged with the parent's.
- Request phases: connection → URI → headers → body. The **body is read completely** before the upstream sees
  anything, so an intervention (deny, redirect) happens before the request is forwarded. HTTP/2 and HTTP/3
  requests expose their authority as `Host`.
- Response phases: headers (phase 3) can still block; the body (phase 4) is inspected and logged but cannot block
  once the header was sent.
- The audit log is written when the request ends, to the path given by `SecAuditLog` in your rules. The
  environment variable `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` overrides it (useful for a second instance running in
  parallel).
- Locations with `modsecurity on` use the buffered proxy path.
- `modsecurity_rules_remote` is rejected. Rule files are loaded by `-t`, so syntax errors in rules are reported
  by the configuration check.
- The statically linked ModSecurity of the release packages has no XML body processor, no `SecRemoteRules`, no
  LMDB/ssdeep/GeoIP support. Builds without the `modsecurity` feature (musl, macOS, FreeBSD) refuse
  `modsecurity on` at `-t` instead of running without protection.

Metrics: `hitechcloud_edge_waf_transactions_total{result="inspected|blocked"}`.

## Custom firewall rules

Rules live in `/etc/hitechcloud-edge/rules.d/*.rules` (directory overridable with `HITECHCLOUD_EDGE_RULES_DIR`).
One rule per line: an action, whitespace, an expression. Empty lines and lines starting with `#` are ignored.

```
# /etc/hitechcloud-edge/rules.d/10-basics.rules
allow      ip.src in {192.0.2.10 2001:db8::10}
block=444  http.request.uri.path matches "^/(wp-login|xmlrpc)\.php"
block      ip.src in {203.0.113.0/24} and http.host eq "admin.example.com"
log        ip.src.country in {"XX" "YY"} and http.request.uri.path contains "/admin"
block=429  http.user_agent contains "BadBot"
```

### Actions

| Action | Effect |
|---|---|
| `block` | answer 403 |
| `block=<code>` | answer `<code>` (400–599); `block=444` closes the connection without an answer |
| `log` | count and log only — use it to try a rule before blocking |
| `allow` | stop evaluating further rules for this request (it still goes through ModSecurity) |

Rules are evaluated once per request, files in name order then lines in order; the first `block` or `allow` that
matches decides. The id of a rule is `<file>:<line>`; the matching rule is available as `$edge_fw_rule` for logs.

### Fields

| Field | Type | Value |
|---|---|---|
| `ip.src` | IP | client address (after real-IP processing) |
| `ip.src.country` | string | ISO country code from the `geoip2` variable named `$geoip2_data_country_code` (empty without it) |
| `ip.src.cdn` | string | CDN list name when the peer is in a CDN address list, else empty |
| `http.host` | string | host |
| `http.request.method` | string | method |
| `http.request.uri` | string | path and query as received |
| `http.request.uri.path` | string | path |
| `http.request.uri.query` | string | query string |
| `http.request.version` | string | `HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0`… |
| `http.user_agent`, `http.referer`, `http.cookie`, `http.x_forwarded_for` | string | request headers |
| `ssl` | bool | TLS request |
| `tls.version` | string | `TLSv1.2`, `TLSv1.3` |
| `tls.post_quantum` | bool | a post-quantum key exchange (ML-KEM) was negotiated |
| `tls.ja4` | bytes | JA4 fingerprint of the ClientHello (empty unless `$ja4` is used or `ja4 on;`; since 1.7.0) |
| `edge.server_port` | int | local port |

Operators: `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `contains`, `matches` (regular expression), `in { … }` (sets of
addresses, networks or strings), `and`, `or`, `not`, parentheses.

### Reload and validation

- Files are re-read when their modification time changes (checked at most every 5 seconds); no reload is needed.
- A file with a syntax error is rejected **as a whole** and its previous rules stay active; the error is logged and
  counted in `hitechcloud_edge_firewall_reload_errors_total`.
- `hitechcloud-edge -t` validates every rules file and prints `firewall rules ok (N rules)`.

Metrics: `hitechcloud_edge_firewall_evaluated_total`, `hitechcloud_edge_firewall_rule_hits_total{rule, action}`.

## Other access controls

`allow`/`deny`, `limit_except` and `auth_basic` are described in the [Directive reference](directives.md#access-control);
rate limits in [Rate limiting](rate-limiting.md).
