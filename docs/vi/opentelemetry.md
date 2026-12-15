# Truy vết OpenTelemetry

> English: [../en/opentelemetry.md](../en/opentelemetry.md)

Từ 1.5.0, hitechcloud-edge có thể ghi một span cho mỗi request và mỗi lần gọi upstream, truyền W3C Trace Context
(`traceparent`, `tracestate`) tới upstream và xuất span tới OpenTelemetry collector qua **OTLP/HTTP** (protobuf)
hoặc **OTLP/gRPC**. Metrics OTLP (tuỳ chọn) bổ sung cho endpoint Prometheus.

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

## Exporter (cấp http)

`otel_exporter <endpoint> [protocol=http|grpc] [interval=<time>] [batch_size=<n>] [queue=<n>] [timeout=<time>] [header=<Name>:<value>]… [metrics=on] [metrics_interval=<time>];`

| Tham số | Mặc định | Ý nghĩa |
|---|---|---|
| `<endpoint>` | — | URL gốc `http://` hoặc `https://` của collector. OTLP/HTTP gửi tới `<endpoint>/v1/traces` và `/v1/metrics`. |
| `protocol=` | `grpc` khi cổng là 4317, ngược lại `http` | `grpc` dùng HTTP/2 (TLS với ALPN cho `https://`, prior knowledge cho `http://`). |
| `interval=` | `5s` | Chu kỳ xuất (lô đầy được gửi ngay). |
| `batch_size=` | `512` | Số span mỗi request xuất. |
| `queue=` | `8192` | Số span chờ xuất; khi đầy, span mới bị bỏ và được đếm. |
| `timeout=` | `10s` | Giới hạn thời gian của một request xuất. |
| `header=` | — | Header bổ sung, ví dụ `header=Authorization:Bearer…` (với bí mật, đặt trong file include có quyền hạn chế). Lặp lại được. |
| `metrics=on` | tắt | Xuất thêm metrics OTLP mỗi `metrics_interval` (mặc định `30s`): `hitechcloud_edge.requests` (tổng theo nhóm mã trạng thái), `hitechcloud_edge.active_requests` (gauge), `hitechcloud_edge.request.duration` (histogram, giây). |

`otel_service_name <name>;` (mặc định `hitechcloud-edge`) và `otel_resource_attr <key> <value>;` (lặp lại được)
đặt resource; `service.version`, `host.name` và `telemetry.sdk.*` được thêm tự động. Việc xuất chạy trên luồng
riêng và không bao giờ làm chậm request; lỗi được ghi log tối đa một lần mỗi phút và được đếm.

## Truy vết (http, server, location)

| Directive | Mặc định | Ý nghĩa |
|---|---|---|
| `otel_trace on \| off \| <template>;` | `off` | Truy vết các request của phạm vi này. Template truy vết khi giá trị khác rỗng và khác `0` (ví dụ một `map` theo `$uri`). |
| `otel_trace_context ignore \| extract \| inject \| propagate;` | `ignore` | `extract`: tiếp tục trace của client từ `traceparent`/`tracestate`; `inject`: gửi `traceparent` tới upstream (thay của client); `propagate`: cả hai. |
| `otel_sample_ratio <0..1>;` | `1` | Xác suất ghi một trace mới. Trace được tiếp tục theo cờ sampled của client (lấy mẫu theo cha). |
| `otel_span_name <template>;` | `<METHOD> <location>` | Tên span server. |
| `otel_span_attr <key> <template>;` | — | Thuộc tính span bổ sung; lặp lại được. |

Span theo quy ước ngữ nghĩa HTTP: **span server** (`http.request.method`, `url.path`, `url.scheme`,
`server.address`, `client.address`, `network.protocol.version`, `http.response.status_code`, `http.route`,
`user_agent.original`, trạng thái `ERROR` với 5xx) và một **span client** cho mỗi lần gọi upstream
(`server.address`, `http.response.status_code`), id của nó là cha được gửi lên upstream — các lần thử lại hiện ra
thành span riêng.

Biến: `$otel_trace_id`, `$otel_span_id`, `$otel_parent_id`, `$otel_parent_sampled` (`1`/`0`); rỗng khi request
không được truy vết. Thêm `$otel_trace_id` vào access log để đi từ một dòng log tới trace:

```
log_format traced '$remote_addr "$request" $status trace=$otel_trace_id';
```

Bộ đếm: `hitechcloud_edge_otel_spans_total{result="exported|dropped"}`,
`hitechcloud_edge_otel_export_failures_total`.

**Giới hạn.** Chỉ hiểu W3C Trace Context (không có header B3 hay Jaeger). Log không được xuất qua OTLP; dùng access
log và [chuyển log](logging.md).
