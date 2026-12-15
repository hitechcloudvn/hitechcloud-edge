# gRPC (`grpc_pass`, gRPC-Web)

> English: [../en/grpc.md](../en/grpc.md)

`grpc_pass` chuyển tiếp lời gọi gRPC tới upstream HTTP/2: không mã hoá với prior knowledge (`grpc://`) hoặc TLS với
ALPN `h2` (`grpcs://`). Lời gọi được stream hai chiều, không đệm, và trailers của upstream (`grpc-status`,
`grpc-message` cùng mọi trường khác) tới client nguyên vẹn. `grpc_web on` bật cầu nối cho client trình duyệt
(gRPC-Web, dạng nhị phân và văn bản base64) qua HTTP/1.1 hoặc HTTP/2.

## Ví dụ

```text
upstream greeter {
    server 10.0.0.21:50051 max_fails=2 fail_timeout=10s;
    server 10.0.0.22:50051;
    keepalive 32;
}

server {
    listen 443 ssl;
    http2 on;                      # client gRPC cần HTTP/2 tới edge
    server_name api.example.com;
    ssl_certificate     /etc/hitechcloud-edge/ssl/api.example.com.pem;
    ssl_certificate_key /etc/hitechcloud-edge/ssl/api.example.com.key;

    location /helloworld.Greeter/ {
        grpc_pass grpc://greeter;
        grpc_read_timeout 300s;            # stream dài từ server
        grpc_set_header X-Client-IP $remote_addr;
        grpc_hide_header x-internal-trace;
    }

    location /billing.Invoices/ {
        grpc_pass grpcs://billing.internal.example:8443;
        grpc_ssl_trusted_certificate /etc/hitechcloud-edge/ssl/internal-ca.pem;
        grpc_ssl_name billing.internal.example;
    }

    # client trình duyệt (grpc-web JS, Connect ở chế độ grpc-web)
    location /chat.Rooms/ {
        grpc_web on;
        grpc_pass grpc://10.0.0.30:9000;
    }
}
```

## Directive

| Directive | Ngữ cảnh | Mặc định | Ý nghĩa |
|---|---|---|---|
| `grpc_pass grpc://host:port \| grpcs://host:port \| host:port \| <upstream>` | location, if trong location | — | Chuyển request tới máy chủ gRPC. Không ghi scheme thì là `grpc://`. Tên nhóm upstream dùng bộ cân bằng tải của nhóm (mọi thuật toán, trọng số, `backup`, `max_conns`, `queue`, sticky, kiểm tra sức khoẻ). Không có phần URI: URI của request được chuyển nguyên. |
| `grpc_web on\|off` | http, server, location | `off` | Cầu nối gRPC-Web (xem bên dưới). |
| `grpc_connect_timeout <time>` | http, server, location | `60s` | Kết nối tới upstream (TCP + TLS). |
| `grpc_read_timeout <time>` | http, server, location | `60s` | Giữa hai lần đọc từ upstream (cả lúc chờ header phản hồi). Tăng lên cho stream dài. |
| `grpc_send_timeout <time>` | http, server, location | `60s` | Giữa hai lần ghi tới upstream. |
| `grpc_set_header <name> <value>` | http, server, location, if | — | Đặt header request gửi upstream (được dùng biến; giá trị rỗng thì bỏ trường). `:authority` mặc định là `$host`; `grpc_set_header Host …` để đổi. |
| `grpc_pass_request_headers on\|off` | http, server, location | `on` | Chuyển các header request của client. |
| `grpc_hide_header <name>` | http, server, location | — | Bỏ một header phản hồi của upstream. |
| `grpc_pass_header <name>` | http, server, location | — | Chuyển một header vốn bị ẩn mặc định (`Date`, `Server`, `X-Accel-*`). |
| `grpc_next_upstream`, `grpc_next_upstream_tries`, `grpc_next_upstream_timeout` | http, server, location | `error timeout`, số peer (tối đa 3), `grpc_read_timeout` | Như bản `proxy_`. Kết nối hỏng luôn chuyển sang peer kế; khi request đã gửi đi thì chỉ thử lại method idempotent (gRPC dùng `POST`, nên thực tế chỉ lỗi kết nối). |
| `grpc_ssl_verify on\|off` | http, server, location | `on` | Kiểm tra chuỗi chứng chỉ và tên của upstream `grpcs://`. |
| `grpc_ssl_trusted_certificate <file>` | http, server, location | kho tin cậy hệ thống | Chứng chỉ CA (PEM) dùng để kiểm tra. |
| `grpc_ssl_name <name>` | http, server, location | host của `grpc_pass` | Tên gửi làm SNI và được kiểm tra. |

Chấp nhận nhưng không có tác dụng (liệt kê bởi `hitechcloud-edge -t --stats`): `grpc_buffer_size`, `grpc_socket_keepalive`,
`grpc_ssl_session_reuse`, `grpc_ssl_server_name`, `grpc_ssl_protocols`, `grpc_ssl_ciphers`. Chưa cài đặt (cảnh báo
khi khởi động, directive không làm gì): `grpc_intercept_errors`, `grpc_bind`, `grpc_ssl_certificate`,
`grpc_ssl_certificate_key`.

Các directive `proxy_` không áp dụng cho location `grpc_pass` (trừ `proxy_ssl_sigalgs`,
`proxy_ssl_trusted_public_key` và `proxy_header_timeout`, dùng chung cho cả hai).

## Lỗi

Khi không tới được upstream hoặc upstream không trả lời trước khi phản hồi bắt đầu, client nhận HTTP 200 với
`content-type: application/grpc` và mã trạng thái trong trailers, đúng như client gRPC chờ đợi:

| Nguyên nhân | `grpc-status` | `grpc-message` |
|---|---|---|
| kết nối bị từ chối, không còn peer, lỗi TLS, mất kết nối | `14` (UNAVAILABLE) | `upstream unavailable` |
| hết `grpc_connect_timeout`, `grpc_read_timeout` hoặc `grpc_send_timeout` | `4` (DEADLINE_EXCEEDED) | `upstream timed out` |

`$upstream_status` trong access log vẫn là `502` / `504`. Khi phản hồi đã bắt đầu, lỗi upstream sẽ reset stream
HTTP/2 (client thấy `CANCELLED` / `INTERNAL` tuỳ thư viện). Request bị chặn trước khi proxy (`deny`, `limit_req`,
`auth_request`, WAF…) giữ nguyên mã HTTP.

## gRPC-Web

Với `grpc_web on`, request có `Content-Type: application/grpc-web[+proto]` hoặc
`application/grpc-web-text[+proto]` được gửi tới upstream dưới dạng `application/grpc[+proto]` qua HTTP/2:

- chế độ văn bản (`-text`): body request được giải mã base64, body phản hồi được mã hoá base64 theo từng chunk (mỗi
  chunk có padding riêng, nên message stream không bị giữ lại);
- content type phản hồi đổi thành `application/grpc-web[-text]` kèm hậu tố của upstream;
- trailers của upstream thành frame cuối của body (cờ `0x80`, các dòng `name:value\r\n`) như giao thức gRPC-Web
  yêu cầu; khi upstream lỗi, body chỉ gồm frame đó với `grpc-status` 14 hoặc 4;
- các request gRPC thường trong cùng location không bị đổi.

CORS cho trình duyệt ở origin khác cấu hình như mọi location (xem [Header](headers.md)); nhớ thêm
`Access-Control-Expose-Headers: grpc-status, grpc-message` cho client đọc chúng từ header.

## Metrics

`hitechcloud_edge_grpc_requests_total{status="<mã>"}` đếm các lời gọi `grpc_pass` đã kết thúc theo `grpc-status`
(trailers, header Trailers-Only hoặc câu trả lời của edge); `status="unknown"` khi không thấy mã nào (client huỷ,
stream bị reset). Mỗi mã chỉ xuất hiện sau khi đã xảy ra.

## Giới hạn

- Client tới edge bằng HTTP/2 qua TLS (ALPN `h2`); HTTP/2 không mã hoá (h2c) tới edge chưa được nhận. gRPC-Web chạy
  được cả qua HTTP/1.1.
- Kiểm tra body request của ModSecurity đọc hết body trước khi gửi upstream: lời gọi gRPC khi đó đi đường có đệm,
  đường này không chuyển trailers. Hãy tắt kiểm tra body request cho location gRPC.
- `proxy_cache`, `error_page` / `grpc_intercept_errors` và `sub_filter` không áp dụng cho gRPC.
- Không tạo trailers gRPC-Web nén (cờ `0x81`); message nén của upstream được chuyển nguyên.
