# Event bus

> Tiếng Việt: [../vi/events.md](../vi/events.md)

The edge publishes what happens to certificates, upstream peers and the configuration on an internal bus. Sinks
deliver events to a program, an HTTP endpoint or the daemon log; compiled-in modules receive them through
`edge-api`; the admin API keeps the last 256 (`GET /events`).

## Events

| Type | When | `data` |
|---|---|---|
| `cert.issued` | an ACME certificate was obtained for the first time | `certificate`, `names`, `ca`, `not_after` |
| `cert.renewed` | an ACME certificate was renewed | same |
| `cert.failed` | an ACME order failed (retried with back-off) | `certificate`, `names`, `error`, `retry_in_s` |
| `upstream.peer_down` | a peer stopped being selectable: health checks failed, `max_fails` reached, admin API | `upstream`, `peer`, `reason` (`health_check`, `max_fails`, `admin`)… |
| `upstream.peer_up` | a peer is selectable again: health check passed, `fail_timeout` over, admin API | `upstream`, `peer`, `reason` |
| `config.reloaded` | a new process took over (reload, upgrade) | `version`, `servers`, `upstreams` |
| `config.failed` | a reload through the admin API was refused (invalid configuration) | `error`, `source` |

Every event is a JSON object:

```json
{"id": 42, "type": "upstream.peer_down", "time": "2026-12-15T21:04:05.120+07:00", "pid": 1234,
 "data": {"upstream": "app", "peer": "10.0.0.1:8080", "reason": "health_check", "fails": 2}}
```

`id` increases within one process. `config.reloaded` is emitted by the new process once it serves.

## Sinks

`event_sink` lines at the main level (repeatable):

```text
event_sink log;                                                    # daemon log, target "event"
event_sink exec /usr/local/sbin/edge-event-hook events=cert.*,upstream.peer_down timeout=30s;
event_sink webhook https://hooks.example.com/edge events=* retries=5 timeout=5s
           header=Authorization:file:/etc/hitechcloud-edge/hook.auth secret=file:/etc/hitechcloud-edge/hook.key;
```

- `events=` — comma-separated types or prefixes ending in `*` (`cert.*`, `upstream.*`, `*`); default: every event.
  An unknown type is a configuration error.
- `exec PROGRAM` — runs the program with the type as its only argument, the JSON on standard input and in
  `EDGE_EVENT_JSON`, plus `EDGE_EVENT_TYPE` and `EDGE_EVENT_ID`; waited for up to `timeout` (default 10 s), then
  killed. Output is discarded; a non-zero exit is logged.
- `webhook URL` — `POST` of the JSON (`Content-Type: application/json`, `X-Edge-Event`, `X-Edge-Event-Id`).
  `header=Name:Value` adds a header (value may be `file:`/`env:`); `secret=file:…|env:…` adds
  `X-Edge-Signature: sha256=<hex HMAC-SHA256 of the body>`. A 2xx answer is a success; network errors, `408`,
  `425`, `429` and `5xx` are retried `retries` times (default 5) with an exponential back-off from 1 s (at most
  5 minutes between attempts); other statuses are not retried.
- At most 32 programs or webhook deliveries run at once; events wait in a queue of 1024, beyond which the oldest
  are dropped (counted).

Verifying a webhook signature (receiver side):

```sh
printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$(cat hook.key)" | sed 's/^.* /sha256=/'
```

## Modules

A module receives every event in order through `edge_api::Instance::on_event(&Event)` (edge-api 0.1.2): `kind`,
`id` and the whole event as JSON. The method must not block (spawn the work); a panic is caught and counted in
`hitechcloud_edge_module_panics_total`.

## Metrics

`hitechcloud_edge_events_total{type}` (emitted) and `hitechcloud_edge_event_deliveries_total{result}` (`ok`,
`failed`, `dropped`).

## Guarantees

Delivery is best effort and per process: events are not persisted; an event emitted while sinks are slow may be
dropped (counted as `dropped`); a reload starts a new bus (the old process delivers what it still has while it
drains). Use the events for notification and automation, and the metrics for alerting on states.
