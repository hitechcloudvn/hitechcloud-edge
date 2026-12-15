# Admin API and JSON configuration

> Tiếng Việt: [../vi/admin-api.md](../vi/admin-api.md)

The admin API changes a running edge without editing files or reloading: drain or disable upstream peers, change
weights, purge the cache, check a configuration, start a reload, read certificates, events and metrics. It is
**off by default**. There is no web interface: the API is meant for scripts, CI/CD and operators (`curl`).

## Enabling

```text
# main level (outside http/stream)
admin_api unix:/run/hitechcloud-edge/admin.sock token=file:/etc/hitechcloud-edge/admin.token;
# or a loopback address (127.0.0.0/8, ::1):
# admin_api 127.0.0.1:2019 token=env:EDGE_ADMIN_TOKEN;
admin_audit_log /var/log/hitechcloud-edge/admin-audit.log;     # default
# admin_reload_command /usr/bin/systemctl reload hitechcloud-edge;  # see POST /reload
```

- Only a unix socket (created with mode 0600) or a loopback address is accepted; any other address is a
  configuration error.
- The token is required, at least 16 characters, and read from a file (`file:`) or an environment variable (`env:`)
  — never written in the configuration. Generate one with `openssl rand -hex 32 > /etc/hitechcloud-edge/admin.token`
  and `chmod 600` it.
- Every request needs `Authorization: Bearer <token>`; the comparison is constant-time. A missing or wrong token is
  answered `401` and written to the audit log.

```sh
T=$(cat /etc/hitechcloud-edge/admin.token)
curl -s --unix-socket /run/hitechcloud-edge/admin.sock -H "Authorization: Bearer $T" http://edge/upstreams
```

## Endpoints

| Method and path | Answer |
|---|---|
| `GET /config` | the running configuration in JSON form (`?source=disk`: the file on disk now) |
| `POST /config/validate` | checks the body like `hitechcloud-edge -t`: JSON (`Content-Type: application/json` or a body starting with `{`/`[`), otherwise the classic syntax. `200 {"valid":true,"warnings":[…]}` or `422 {"valid":false,"error":"…"}` |
| `POST /reload` | checks the configuration file, then starts a zero-downtime reload: `202 {"reloading":true,"method":…}`; `422` (and a `config.failed` event) when invalid |
| `GET /upstreams` | every group (HTTP then stream) with its peers |
| `GET /upstreams/<name>` or `/upstreams/<name>/peers` | one group (`?context=http` or `?context=stream` when both kinds have the name) |
| `PATCH /upstreams/<name>/peers` | `{"peer":"10.0.0.1:8080","state":"drain\|down\|up\|config","weight":5}` |
| `POST /cache/purge` | `{"zone":"z","key":"<cache key>"}`, `{"prefix":"<key prefix>"}` or `{"all":true}`; without `zone`: every zone |
| `GET /acme` | managed certificates (names, validity, orders) |
| `GET /events` | the last 256 events of the [event bus](events.md) |
| `GET /metrics` | the Prometheus text (same as `--metrics`) |

Errors are JSON: `{"error":"…"}` with `400` (bad body), `401`, `404` (unknown path, group, peer or zone), `405`,
`413` (body over 4 MiB), `422`, `500`.

### Peers

- `state`: `drain` — no new requests or sessions, except requests bound to the peer by a `sticky` cookie; in-flight
  ones finish. `down` — out of service. `up` — in service even if the configuration says `down`. `config` — back to
  the configured state.
- `weight`: 1–10000 replaces the configured weight (`0` = configured weight again). Consistent hashing keeps the
  ring of the configured weights.
- A change that makes the peer selectable or not emits `upstream.peer_up` / `upstream.peer_down` (reason `admin`).
- Changes live in the running process only: a reload (or a DNS change of a `resolve` peer) starts from the
  configuration again. Put lasting changes in the configuration file.

The answer lists the peer with `state` (`up`, `drain`, `down`, `unhealthy`), `weight`, `configured_weight`,
`effective_weight` (with `slow_start`), `active`, `requests`, `errors`, `healthy`.

### Cache purge

`key` removes one entry at once (the cache key as built by `proxy_cache_key` / `fastcgi_cache_key`). `prefix` and
`all` make every matching entry stored until now invisible immediately and delete the files in the background, so a
reload does not bring them back. The answer is `202` for those.

### Reload

`POST /reload` runs the same check as `-t` on the configuration file, then, in this order of preference:

1. under `hitechcloud-edge run` (containers): asks the supervisor (SIGHUP);
2. with `admin_reload_command`: runs that command detached (recommended under systemd:
   `admin_reload_command /usr/bin/systemctl reload hitechcloud-edge;`, so the service manager follows the new
   process);
3. otherwise: starts `serve … -u` itself and hands the sockets over (the same steps as the packaged reload script).

## Audit log

One JSON object per line for every request that changes something (`POST`, `PATCH`) and every refused token:

```json
{"time":"2026-12-15T21:04:05.120+07:00","peer":"unix","method":"PATCH","path":"/upstreams/app/peers","status":200,"pid":1234,
 "detail":{"request":{"peer":"10.0.0.1:8080","state":"drain"},"result":{…}}}
```

The token is never written. The file is reopened after log rotation like the access logs.

## JSON configuration

The configuration can be written as JSON — the directive tree after `include` expansion:

```json
{"format": "hitechcloud-edge-config", "version": 1, "config": [
  {"directive": "http", "block": [
    {"directive": "server", "block": [
      {"directive": "listen", "args": ["8080"]},
      {"directive": "location", "args": ["/"], "block": [{"directive": "return", "args": ["200", "ok"]}]}
    ]}
  ]}
]}
```

- `args` is omitted when empty; `block` is present only on block directives (possibly empty). A bare array of
  directives is accepted too.
- A file whose name ends in `.json` is read as JSON wherever a file is read: `-c edge.json`, `include` of a `.json`
  file (and JSON files may `include` classic files).
- Convert with `hitechcloud-edge adapt --from conf --to json -c edge.conf -o edge.json` and back with
  `--from json --to conf -i edge.json`. Both directions keep the tree identical (names, arguments, nesting, order);
  comments and layout are not kept, `include` is expanded.

### YAML configuration (since 1.6.0)

The same tree can be written in YAML. Files ending in `.yaml` or `.yml` are read as YAML wherever a file is read
(`-c edge.yaml`, `include conf.d/*.yml`), and `adapt` converts in every direction
(`--from conf|json|yaml --to conf|json|yaml`):

```yaml
format: hitechcloud-edge-config
version: 1
config:
  - directive: http
    block:
      - directive: server
        block:
          - directive: listen
            args: [8080]
          - directive: gzip
            args: [on]
          - directive: location
            args: [/]
            block:
              - directive: return
                args: [200, ok]
```

- Arguments are taken as text exactly as written: `8080`, `on`, `off`, `yes`, `1.0`, `~` need no quotes. Quote a value
  that YAML would otherwise read as something else (`'#x'`, `'{x}'`, `': '`, a leading `*` or `&`).
- Unknown fields are refused; a bare sequence of directives is accepted. The parser limits nesting, aliases and
  size, so a hostile file cannot exhaust memory.

## Security notes

- Keep the socket in a directory only root (or the service user) can enter; prefer the unix socket to TCP.
- Rotate the token by replacing the file and reloading.
- The API has no rate limit and no remote access by design: expose it to a remote tool only through an
  authenticated tunnel (SSH) or a control plane.
