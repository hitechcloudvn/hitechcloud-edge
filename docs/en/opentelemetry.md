# OpenTelemetry tracing

> Tiếng Việt: [../vi/opentelemetry.md](../vi/opentelemetry.md)

Since 1.5.0 hitechcloud-edge can record a span per request and per upstream attempt, propagate the W3C Trace
Context (`traceparent`, `tracestate`) to upstreams and export the spans to an OpenTelemetry collector over
**OTLP/HTTP** (protobuf) or **OTLP/gRPC**. Optional OTLP metrics complement the Prometheus endpoint.

```
http {
    otel_exporter http://otel-collector.example.com:4318 interval=5s;
    otel_service_name edge-public;
    otel_resource_attr deployment.environment production;

    server {
        otel_trace on;
        otel_trace_context propagate;
        otel_sample_ratio 0.1;
        location /api/ {
            otel_span_attr app.area api;
            proxy_pass http://api;
        }
    }
}
```

## Exporter (http level)

`otel_exporter <endpoint> [protocol=http|grpc] [interval=<time>] [batch_size=<n>] [queue=<n>] [timeout=<time>] [header=<Name>:<value>]… [metrics=on] [metrics_interval=<time>];`

| Parameter | Default | Meaning |
|---|---|---|
| `<endpoint>` | — | `http://` or `https://` base URL of the collector. OTLP/HTTP posts to `<endpoint>/v1/traces` and `/v1/metrics`. |
| `protocol=` | `grpc` when the port is 4317, else `http` | `grpc` uses HTTP/2 (TLS with ALPN for `https://`, prior knowledge for `http://`). |
| `interval=` | `5s` | Export period (a full batch is sent at once). |
| `batch_size=` | `512` | Spans per export request. |
| `queue=` | `8192` | Spans waiting for export; when full, new spans are dropped and counted. |
| `timeout=` | `10s` | Time limit of one export request. |
| `header=` | — | Extra header, e.g. `header=Authorization:Bearer…` (use a file included with restricted permissions for secrets). Repeatable. |
| `metrics=on` | off | Also export OTLP metrics every `metrics_interval` (default `30s`): `hitechcloud_edge.requests` (sum by status class), `hitechcloud_edge.active_requests` (gauge), `hitechcloud_edge.request.duration` (histogram, seconds). |

`otel_service_name <name>;` (default `hitechcloud-edge`) and `otel_resource_attr <key> <value>;` (repeatable) set
the resource; `service.version`, `host.name` and `telemetry.sdk.*` are added automatically. Export runs on its own
thread and never delays requests; failures are logged at most once a minute and counted.

## Tracing (http, server, location)

| Directive | Default | Meaning |
|---|---|---|
| `otel_trace on \| off \| <template>;` | `off` | Trace the requests of this scope. A template traces when it evaluates to a non-empty value other than `0` (e.g. a `map` on `$uri`). |
| `otel_trace_context ignore \| extract \| inject \| propagate;` | `ignore` | `extract`: continue the client's trace from `traceparent`/`tracestate`; `inject`: send `traceparent` to upstreams (replacing the client's); `propagate`: both. |
| `otel_sample_ratio <0..1>;` | `1` | Probability of recording a new trace. A continued trace follows the client's sampled flag (parent-based sampling). |
| `otel_span_name <template>;` | `<METHOD> <location>` | Name of the server span. |
| `otel_span_attr <key> <template>;` | — | Extra span attribute; repeatable. |

Spans follow the HTTP semantic conventions: the **server span** (`http.request.method`, `url.path`, `url.scheme`,
`server.address`, `client.address`, `network.protocol.version`, `http.response.status_code`, `http.route`,
`user_agent.original`, status `ERROR` for 5xx) and one **client span** per upstream attempt (`server.address`,
`http.response.status_code`), whose id is the parent sent upstream — retries appear as separate spans.

Variables: `$otel_trace_id`, `$otel_span_id`, `$otel_parent_id`, `$otel_parent_sampled` (`1`/`0`); empty when the
request is not traced. Add `$otel_trace_id` to the access log to jump from a log line to the trace:

```
log_format traced '$remote_addr "$request" $status trace=$otel_trace_id';
```

Counters: `hitechcloud_edge_otel_spans_total{result="exported|dropped"}`,
`hitechcloud_edge_otel_export_failures_total`.

**Limitations.** Only the W3C Trace Context is understood (no B3 or Jaeger headers). Logs are not exported over
OTLP; use the access log and [log shipping](logging.md).
