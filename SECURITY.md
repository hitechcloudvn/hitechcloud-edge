# Security policy

> **English** | [Tiếng Việt](SECURITY.vi.md)

## Supported versions

Security fixes are made on the latest release. Upgrade to the newest version before reporting a problem, if you
can.

| Version | Supported |
|---|---|
| latest release (1.3.x) | yes |
| older versions | no |

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Report it privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability** (<https://github.com/hitechcloudvn/hitechcloud-edge/security/advisories/new>).

Please include:

- the affected version (`hitechcloud-edge --version`) and platform;
- a description of the problem and its impact;
- the smallest configuration and requests that reproduce it (use `example.com` and documentation addresses);
- whether the problem is already public.

What to expect:

- an acknowledgement within 3 working days;
- an assessment and, when confirmed, a fix plan; we coordinate the disclosure date with you;
- credit in the advisory and release notes if you wish.

## Scope

In scope: the hitechcloud-edge binary, its packages, the configuration engine, TLS/HTTP/HTTP/3 handling, caching,
rate limiting, the ModSecurity integration and the firewall rule engine, and the patches in `vendor/`.

Problems in upstream projects (Pingora, rustls, ModSecurity, OWASP CRS…) that are not specific to hitechcloud-edge
should be reported to those projects as well; tell us if hitechcloud-edge is affected.

## Hardening notes

- Keep the admin listener (`--metrics`) on loopback; it has no authentication.
- Upstream TLS certificates are not verified; use HTTPS upstreams only on trusted networks or pin keys with
  `proxy_ssl_trusted_public_key`.
- Use `$edge_request_masked` instead of `$request` in access logs to keep tokens and personal data out of logs.
