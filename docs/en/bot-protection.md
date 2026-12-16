# Bot protection: CrowdSec bouncer and bot challenge

> Tiếng Việt: [../vi/bot-protection.md](../vi/bot-protection.md)

Since 1.7.0 two first-party modules protect sites against abusive clients. Both are **off by default**; a
configuration that does not name their directives behaves exactly as before.

- `http.security.crowdsec` — a CrowdSec **bouncer**: it pulls the decisions of a CrowdSec Local API (LAPI) and
  refuses the banned clients.
- `http.security.challenge` — a **bot challenge**: a client must run a small JavaScript proof (optionally a proof of
  work) once, then carries a signed clearance cookie.

They run as module access hooks: after `allow`/`deny`, `auth_basic`, the limits, the firewall and the WAF, before
the content (see [Modules](extensions.md#how-a-module-works)). The bouncer runs before the challenge.

**Client address.** Both use the client address after the real IP rules (`set_real_ip_from`, `real_ip_header`,
the CDN lists), that is `$remote_addr` — not the address of the connection (`$realip_remote_addr`). Behind a load
balancer or a CDN, configure the real IP rules first, otherwise every client looks like the proxy.

## CrowdSec bouncer (module `http.security.crowdsec`)

| Directive | Context | Default | Description |
|---|---|---|---|
| `crowdsec_lapi <url> api_key_file=<file> [interval=<time>] [timeout=<time>] [failure_mode=open\|closed] [max_stale=<time>];` | http | — | The Local API (`http://` or `https://`) and the file holding the bouncer key. `interval`: time between two pulls (default `10s`); `timeout`: limit of one pull (default `5s`); `failure_mode`: what happens when the decisions cannot be refreshed (default `open`, see below); `max_stale` (only with `failure_mode=closed`): age of the last successful pull after which requests are refused (default three intervals, at least `30s`). |
| `crowdsec on \| off;` | http, server, location | `off` | Check the client address of every request. Needs `crowdsec_lapi`. |
| `crowdsec_status <code>;` | http, server, location | `403` | Status sent to banned clients (400–599, not 444). The answer has no body, so `error_page` applies. |

### Setup

On the CrowdSec host, register the edge as a bouncer and store the key it prints in a file only the edge can read:

```sh
cscli bouncers add hitechcloud-edge            # prints the API key
install -m 600 -o root /dev/null /etc/hitechcloud-edge/crowdsec.key
echo 'the-printed-key' > /etc/hitechcloud-edge/crowdsec.key
```

```
http {
    crowdsec_lapi http://127.0.0.1:8080 api_key_file=crowdsec.key interval=10s;

    # behind a load balancer: real client addresses first
    set_real_ip_from 192.0.2.0/24;
    real_ip_header X-Forwarded-For;

    server {
        listen 443 ssl;
        server_name www.example.com;
        crowdsec on;
        error_page 403 /blocked.html;
        location = /blocked.html { crowdsec off; root /srv/www; }
        location / { proxy_pass http://app; }
    }
}
```

A relative `api_key_file` is read from the directory of the main configuration file. The key is sent in the
`X-Api-Key` header, with `User-Agent: hitechcloud-edge/<version>`.

### How decisions are applied

- Each serving process runs one background task. It asks `GET <url>/v1/decisions/stream?startup=true` (the
  complete set) when it starts, then `?startup=false` (changes only) every `interval`. `-t` does not contact the LAPI.
- Decisions of scope `Ip` and `Range` (any case) are applied, IPv4 and IPv6; IPv4-mapped IPv6 addresses
  (`::ffff:192.0.2.1`) count as IPv4. Other scopes (`Country`, `AS`…) are ignored and counted in
  `hitechcloud_edge_crowdsec_ignored_decisions_total{reason="scope"}`.
- Type `ban` → the request gets `crowdsec_status`. Type `captcha` → the client is sent to the bot challenge when
  `bot_challenge` is enabled in that scope (it must pass it even if an exemption would apply); **without
  `bot_challenge` a `captcha` decision is treated as a ban**. Any other type is treated as a ban.
- A decision ends at its `duration` (Go syntax, `3h59m58.5s`), even if its deletion never arrives.
- Lookups cost one hash probe per distinct prefix length in use, whatever the number of decisions. At most
  1,000,000 decisions are kept; the rest is dropped with a warning and counted (`reason="limit"`).
- **Fail open (default).** When the LAPI cannot be reached, times out, answers an error or invalid JSON, the edge
  keeps the last decision set, logs the error (at most once a minute) and retries at the next interval. The first
  successful pull after a failure is a full resync (`startup=true`). A process that never reached the LAPI blocks
  nobody.
- **Fail closed (`failure_mode=closed`).** For sites where serving a banned client is worse than refusing everyone
  for a while: as long as the last successful pull is older than `max_stale` — and before the first one, right
  after a start or a reload — every request of a `crowdsec on` scope is answered `503` with `Retry-After`
  (counted in `hitechcloud_edge_crowdsec_stale_refused_total`, `$crowdsec_decision` = `unavailable`). Leave
  health-check and status locations on `crowdsec off`.
- The answer body is limited to 64 MiB.

Variable `$crowdsec_decision`: `ban` or `captcha` for a client with a decision, `unavailable` for a request refused
by `failure_mode=closed`, otherwise empty (useful in
`log_format` or `add_header`).

## Bot challenge (module `http.security.challenge`)

| Directive | Context | Default | Description |
|---|---|---|---|
| `bot_challenge off \| js \| pow [difficulty=<bits>];` | http, server, location, if | `off` | Require a clearance. `js`: the page only proves JavaScript runs. `pow`: the page also finds a proof of work of `difficulty` bits (1–24, default 16). |
| `bot_challenge_status <code>;` | http, server, location | `403` | Status of the challenge page and of refused requests (400–599, not 444). |
| `bot_challenge_ttl <time>;` | http, server, location | `1h` | Lifetime of the clearance cookie. |
| `bot_challenge_secret_file <file>;` | http | random | HMAC key (at least 32 bytes) signing challenges and cookies. |
| `bot_challenge_exempt <template>…;` | http, server, location | — | No challenge when a value is not empty and not `0` (like the classic `*_bypass` directives). Repeatable. |
| `bot_challenge_verified_ranges <file>…;` | http, server, location | — | IP ranges of verified crawlers: exempt, `$bot_verified` = `1`. |

### What a client sees

1. A request without a valid clearance cookie gets the status (`403` by default) with `Cache-Control: no-store`.
   A `GET`/`HEAD` request whose `Accept` includes `text/html` (a browser navigation) gets a small HTML page with an
   inline script; other methods and other `Accept` values get a short text — they cannot run the script.
2. The script computes the proof (`pow`: a nonce such that SHA-256(token ‖ nonce) starts with `difficulty` zero
   bits; it uses `crypto.subtle` on https and a built-in SHA-256 on plain http) and opens
   `/.well-known/hitechcloud-edge/challenge?t=…&n=…&r=<original path>`.
3. That request is verified; on success the edge sets the cookie `hitechcloud_edge_clearance` (`HttpOnly`,
   `SameSite=Lax`, `Path=/`, `Max-Age` = the ttl, `Secure` when the request came over https) and redirects (303) to
   the original path. The return path must be a local path: `//host`, `https://…`, backslashes and control
   characters are refused with 400 (no open redirect). A wrong or expired proof gets 403.

**The verification path** `/.well-known/hitechcloud-edge/challenge` is handled by every scope where `bot_challenge`
is enabled. When the challenge is enabled at the server level this is automatic. When it is enabled only in some
locations, make that path reach a challenge scope:

```
location = /.well-known/hitechcloud-edge/challenge { bot_challenge js; }
```

(the verification honours the mode and difficulty written into the signed challenge, not those of that location).

### The clearance cookie

The cookie holds its expiry, the level solved (0 for `js`, the difficulty for `pow`) and an HMAC-SHA256 over them,
the client's /24 (IPv4) or /64 (IPv6) network, a hash of the User-Agent and the host. A cookie copied to another
network, another browser or another site is refused; a forged or altered cookie is refused and counted as
`failed`. A `pow` scope accepts cookies of at least its difficulty, so a `js` clearance does not pass a `pow`
location; a `pow` clearance passes a `js` one.

`bot_challenge_secret_file` must be shared by every process and machine that should accept the same clearances
(a cluster behind one name). Without it each process draws a random key and `-t` warns: clearances then do not
survive a restart or a reload (a reload starts a new process) and are valid in one process only. Generate one with
`openssl rand -base64 48 > /etc/hitechcloud-edge/challenge.key`.

### Exemptions and search engines

```
map $http_authorization $api_client { default 0; "~^Bearer " 1; }

server {
    bot_challenge pow difficulty=16;
    bot_challenge_exempt $api_client $cookie_session;
    bot_challenge_verified_ranges /etc/hitechcloud-edge/crawlers/googlebot.json /etc/hitechcloud-edge/crawlers/bingbot.json;
    location /static/ { bot_challenge off; root /srv/www; }
    location /search {
        if ($arg_q) { bot_challenge pow difficulty=18; }    # harder for search queries only
        proxy_pass http://app;
    }
}
```

The ranges files take the JSON published by the large crawlers (`{"prefixes":[{"ipv4Prefix":"…"},{"ipv6Prefix":"…"}]}`)
or one CIDR per line (`#` starts a comment). They are read at load time (download them with a timer and reload).
**The User-Agent alone is never trusted**: a request that claims to be a search engine but comes from another
address is challenged like any other.

`bot_challenge` is also allowed in an `if` block of a location (since 1.7.0 module directives in `if` blocks of a
location work in general). In an `if` at the server level it has no effect and `-t` warns.

### Variables

| Variable | Value |
|---|---|
| `$bot_challenge` | `passed` (valid cookie), `challenged` (the request was answered with the challenge), `exempt`, or empty (no challenge in that scope) |
| `$bot_verified` | `1` when the client address is in `bot_challenge_verified_ranges`, else empty |
| `$crowdsec_decision` | `ban`, `captcha` or empty |

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `hitechcloud_edge_crowdsec_decisions{type="ban"\|"captcha"}` | gauge | decisions held |
| `hitechcloud_edge_crowdsec_blocked_total` | counter | requests answered with `crowdsec_status` |
| `hitechcloud_edge_crowdsec_challenged_total` | counter | requests with a `captcha` decision handed to the challenge |
| `hitechcloud_edge_crowdsec_stale_refused_total` | counter | requests refused with 503 because the decisions were stale (`failure_mode=closed`) |
| `hitechcloud_edge_crowdsec_pulls_total`, `hitechcloud_edge_crowdsec_pull_errors_total` | counter | decisions stream requests, failed ones |
| `hitechcloud_edge_crowdsec_last_sync_timestamp_seconds` | gauge | Unix time of the last successful pull (0 = never) |
| `hitechcloud_edge_crowdsec_ignored_decisions_total{reason="scope"\|"invalid"\|"limit"}` | counter | decisions not applied |
| `hitechcloud_edge_bot_challenge_total{result="issued"\|"solved"\|"failed"\|"exempt"}` | counter | challenges sent, proofs accepted, bad proofs / return paths / cookies, exempted requests |

Alert on `time() - hitechcloud_edge_crowdsec_last_sync_timestamp_seconds > 300`: the bouncer is running on old
decisions.

## Limits

- No CAPTCHA images or puzzles: the challenge stops simple scripts and makes mass requests expensive, it does not
  prove a human is present. Headless browsers pass it.
- JavaScript is required. Clients without it (some accessibility tools, text browsers, API clients, uptime
  checkers, link previews) are refused: exempt them (`bot_challenge_exempt`, `bot_challenge off` on API
  locations) or keep the challenge on the pages that need it. The page uses an inline script: a
  `Content-Security-Policy` header added by the edge in that scope must allow inline scripts there.
- **Proof-of-work cost.** The average number of hashes is 2^difficulty: 16 bits ≈ 65,000 hashes, well under a
  second on a phone; each extra bit doubles the time (20 bits ≈ 1 million hashes, several seconds on a slow phone).
  Use 14–18 for pages people visit, higher only for endpoints under attack (login, search). The server checks a
  proof with one hash.
- A solved challenge can be replayed for its 5 minutes, only from the same /24 or /64 network with the same
  User-Agent and host.
- CrowdSec decisions of scope other than `Ip` / `Range` are ignored. Only the stream mode is used (no live mode).
