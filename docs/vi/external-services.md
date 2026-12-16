# Dịch vụ ngoài: ext_authz và ext_proc (tương thích Envoy)

> English: [../en/external-services.md](../en/external-services.md)

Từ 1.7.0 edge có thể gọi hai dịch vụ ngoài của Envoy API qua gRPC, nên các máy chủ phân quyền và bộ xử lý ngoài
viết cho Envoy (plugin Envoy của Open Policy Agent, Authorino, ext_proc của Coraza, dịch vụ nội bộ sinh từ proto
của Envoy) chạy được mà không phải sửa:

| Directive | Module | Dịch vụ được gọi |
|---|---|---|
| `ext_authz` | `http.auth.ext_authz` | `envoy.service.auth.v3.Authorization/Check` (unary) |
| `ext_proc` | `http.ext_proc` | `envoy.service.ext_proc.v3.ExternalProcessor/Process` (stream hai chiều) |

Cả hai **mặc định tắt**: không có gì thay đổi cho tới khi directive xuất hiện. Cả hai được kế thừa như các directive
khác (cấp trong cùng trong số `http`, `server`, `location` có directive sẽ được dùng) và `ext_authz off;` /
`ext_proc off;` tắt cái được kế thừa.

Địa chỉ dịch vụ là `grpc://host:port` (HTTP/2 prior knowledge, không mã hoá) hoặc `grpcs://host[:port]` (TLS, kiểm
tra theo kho chứng chỉ của hệ thống, mặc định cổng 443). Kết nối được gom và dùng lại.

## ext_authz

```
ext_authz grpc://127.0.0.1:9191 [timeout=200ms] [failure_mode_allow=off] [with_request_body=<size>]
          [include_peer_certificate=off];
ext_authz http://127.0.0.1:9002[/prefix] [allowed_upstream_headers=<name>,…] […];   # HTTP service
ext_authz_context <key> <template>;     # lặp được: CheckRequest.attributes.context_extensions
```

Ví dụ (dịch vụ chính sách kiểu OPA đứng trước API, tenant được truyền làm context extension):

```
location /api/ {
    ext_authz grpc://127.0.0.1:9191 timeout=250ms;
    ext_authz_context tenant "$host";
    ext_authz_context route api;
    proxy_pass http://127.0.0.1:8080;
}
location /upload/ {
    ext_authz grpc://127.0.0.1:9191 with_request_body=8k;
    proxy_pass http://127.0.0.1:8080;
}
```

Mỗi request trong phạm vi gọi `Check` một lần, sau các kiểm tra truy cập có sẵn (`allow`/`deny`, `auth_basic`,
giới hạn, `auth_request`), trước phần nội dung. Câu trả lời:

| Câu trả lời | Kết quả |
|---|---|
| `status.code` 0 (OK) | Cho phép. `ok_response.headers` được đặt vào request gửi upstream (nối thêm khi `append` là true), `headers_to_remove` bị xoá, `response_headers_to_add` được thêm vào response gửi client. |
| `status.code` khác | Từ chối: `denied_response` được gửi cho client (`status` của nó, mặc định 403; `headers`; `body`). |
| `error_response`, lỗi kết nối, `timeout`, gRPC status khác OK, câu trả lời hỏng | 403 (hoặc status, header và body của `error_response`). Với `failure_mode_allow=on` request đi tiếp và upstream nhận `x-envoy-auth-failure-mode-allowed: true`. |

`with_request_body=<size>` đọc toàn bộ body của request trước (body lớn hơn bị trả 413, giống Envoy không bật
`allow_partial_message`) và gửi nó trong `body` (khi là UTF-8 hợp lệ) và `raw_body`, kèm header
`x-envoy-auth-partial-body: false`.

### Dịch vụ phân quyền qua HTTP

`ext_authz` cũng hỗ trợ biến thể HTTP của dịch vụ phân quyền Envoy: dùng địa chỉ `http://` hoặc `https://`, có thể
kèm tiền tố đường dẫn.

```
location /api/ {
    ext_authz http://127.0.0.1:9002/authz allowed_upstream_headers=x-user-id,x-user-roles timeout=300ms;
    proxy_pass http://127.0.0.1:8080;
}
```

Request được gửi lại tới `<prefix><request URI>` (ở đây `GET /api/orders?page=2` → `GET /authz/api/orders?page=2`)
với method và các header của client; header hop-by-hop bị bỏ, body chỉ được gửi khi có `with_request_body`. Câu
trả lời `200` cho phép request; các header của câu trả lời đó có tên trong `allowed_upstream_headers` (phân cách
bằng dấu phẩy, mặc định không có) được đặt vào request gửi upstream. Mọi mã khác là từ chối: mã, các header và body
của câu trả lời được gửi cho client. Lỗi kết nối hoặc quá `timeout` xử lý như trên (403, hoặc request đi tiếp với
`failure_mode_allow=on`). `ext_authz_context` chỉ dùng với dịch vụ gRPC. Cần điều khiển chi tiết hơn (lưu đệm quyết
định, chép header, chuyển hướng tới trang đăng nhập) thì dùng `forward_auth` trong [Xác thực](auth.md).

`include_peer_certificate=on` bị từ chối khi nạp cấu hình: module chưa truy cập được chứng chỉ của client.

## ext_proc

```
ext_proc grpc://127.0.0.1:50051 [timeout=200ms] [failure_mode_allow=off]
         [request_header_mode=send|skip] [response_header_mode=send|skip]
         [request_body_mode=none|buffered] [response_body_mode=none] [max_body=1m];
```

Ví dụ (bộ xử lý thêm header định danh và lọc response; body của request được gom để kiểm tra):

```
location / {
    ext_proc grpc://127.0.0.1:50051 request_body_mode=buffered max_body=256k;
    proxy_pass http://127.0.0.1:8080;
}
```

Mỗi request HTTP mở một stream `Process` (ở message đầu tiên) và gửi, theo cấu hình:

1. `request_headers` (mặc định `send`) sau các kiểm tra truy cập: các pseudo-header `:authority`, `:method`,
   `:path`, `:scheme` và các trường của request, `end_of_stream` là true khi request không có body. Message đầu
   tiên mang thêm `protocol_config` (các chế độ body).
2. `request_body` (`request_body_mode=buffered`): toàn bộ body, tối đa `max_body` (lớn hơn → 413), `end_of_stream`
   là true. `body_mutation` của câu trả lời thay thế (`body`) hoặc làm rỗng (`clear_body`) body gửi upstream;
   `Content-Length` được tính lại.
3. `response_headers` (mặc định `send`) cho response được proxy (`proxy_pass`, `grpc_pass`): `:status` và các
   trường của upstream, `end_of_stream` là true khi response không có body.

`header_mutation` của mọi câu trả lời được áp dụng (trường của request ở các pha request, trường của response ở
pha response). `immediate_response` ở bất kỳ pha nào trả lời client ngay với `status` (mặc định 200), `headers` và
`body` của nó; response của upstream (nếu có) bị bỏ.

`timeout` giới hạn từng bước (gửi một message, chờ câu trả lời). Lỗi stream, hết thời gian, câu trả lời cho pha khác
hoặc câu trả lời không hỗ trợ là lỗi: client nhận 500, hoặc — với `failure_mode_allow=on` — request đi tiếp không
đổi và stream bị bỏ cho phần còn lại của request.

**Đường proxy.** Với `response_header_mode=send`, location proxy qua đường đệm của edge (body của request được đọc
trước khi liên lạc upstream, như với `proxy_intercept_errors`); body của response vẫn được stream. Response do edge
tự tạo (file tĩnh, `return`, trang lỗi) và response lấy từ `proxy_cache` không được gửi tới bộ xử lý.

## Tương thích với Envoy

### Được gửi

| Trường | ext_authz | ext_proc |
|---|---|---|
| địa chỉ và cổng nguồn / đích | có (`source` sau các luật real IP) | — |
| `request.time` | có | — |
| `request.http.id` | `$request_id` | — |
| method, path (kèm query), host, scheme, protocol (`HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, `HTTP/3`) | có | trong header map |
| các trường header (chữ thường, pseudo-header, `host` thành `:authority`) | map `headers` (trường lặp nối bằng `,`) | `HeaderMap`, giá trị trong `raw_value` (mỗi trường một mục) |
| `request.http.size` | `Content-Length`, độ dài body, 0 khi không có body, -1 khi không biết | — |
| body của request | `body` + `raw_body` với `with_request_body` | `request_body` (buffered) |
| `context_extensions` | `ext_authz_context` | — |
| `tls_session.sni` | có (request TLS) | — |
| `protocol_config` | — | message đầu tiên |
| `query`, `fragment`, `header_map`, `metadata_context`, `route_metadata_context`, `principal` / `certificate` / `labels` của peer | không gửi | — |
| `attributes`, `metadata_context`, trailer, body dạng stream / từng phần, body của response | — | không gửi |

### Được áp dụng

| Trường | ext_authz | ext_proc |
|---|---|---|
| đặt / nối / xoá header của request | có (cờ `append`; mặc định đặt) | có (cờ `append`; mặc định đặt) |
| `response_headers_to_add` với `append_action` (`APPEND_IF_EXISTS_OR_ADD`, `ADD_IF_ABSENT`, `OVERWRITE_IF_EXISTS_OR_ADD`, `OVERWRITE_IF_EXISTS`) | có | — |
| thay đổi header của response | — | có |
| status, header, body của response từ chối / immediate | có | có |
| `error_response` | có | — |
| thay / xoá body (`body_mutation`) | — | body của request |
| `query_parameters_to_set` / `_remove` | **không áp dụng** (ghi cảnh báo một lần) | — |
| `CONTINUE_AND_REPLACE`, thay đổi trailer, body_mutation dạng stream, `streamed_immediate_response` | — | **từ chối**: coi là lỗi (áp dụng `failure_mode_allow`) |
| `mode_override`, `override_message_timeout`, `dynamic_metadata`, `clear_route_cache`, `request_drain` | bỏ qua | bỏ qua |
| `grpc_status` của immediate response | — | bỏ qua |

Thay đổi pseudo-header (`:path`, `:status`…) và `host` bị từ chối (như luật thay đổi header mặc định của Envoy), tên
và giá trị không hợp lệ cũng vậy; `hitechcloud_edge_ext_proc_rejected_mutations_total` đếm chúng. Trường request được
nối thêm sẽ ghép với giá trị cũ bằng `, `. Trường được đặt giá trị rỗng không được thêm.

### Không hỗ trợ (từ chối khi nạp cấu hình)

| Thiết lập | Lý do |
|---|---|
| `ext_authz … include_peer_certificate=on` | module chưa truy cập được chứng chỉ của client |
| `ext_proc … response_body_mode=buffered` (và mọi chế độ stream) | hook body của response là đồng bộ; chưa hỗ trợ |
| `ext_proc` bỏ qua mọi pha | sẽ không làm gì |

## Metric

| Metric | Ý nghĩa |
|---|---|
| `hitechcloud_edge_ext_authz_total{result="ok\|denied\|error\|failure_mode_allowed"}` | kết quả `Check` (`failure_mode_allowed` cũng được đếm là `error`) |
| `hitechcloud_edge_ext_authz_duration_seconds_sum` / `_count` | thời gian các lần gọi `Check` |
| `hitechcloud_edge_ext_proc_streams_total` | số stream `Process` đã mở |
| `hitechcloud_edge_ext_proc_messages_total{direction="sent\|received"}` | message trên các stream |
| `hitechcloud_edge_ext_proc_immediate_responses_total` | immediate response đã gửi cho client |
| `hitechcloud_edge_ext_proc_errors_total` | trao đổi thất bại (lỗi stream, hết thời gian, câu trả lời bị từ chối) |
| `hitechcloud_edge_ext_proc_failure_mode_allowed_total` | lỗi được cho qua nhờ `failure_mode_allow` |
| `hitechcloud_edge_ext_proc_rejected_mutations_total` | thay đổi header bị từ chối |

Lỗi được ghi log kèm địa chỉ dịch vụ (`ext_authz http://127.0.0.1:9191/…: timed out after 0.2s`).
