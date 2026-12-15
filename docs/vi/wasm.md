# Bộ lọc WebAssembly (proxy-wasm)

> English: [../en/wasm.md](../en/wasm.md)

Edge chạy bộ lọc HTTP biên dịch sang WebAssembly theo **ABI proxy-wasm 0.2.1**, ABI mà Envoy, Istio, Kong và APISIX
dùng. Bộ lọc viết bằng SDK proxy-wasm (Rust, Go/TinyGo, C++, AssemblyScript) chạy trong sandbox: không truy cập file,
mạng hay biến môi trường, có giới hạn bộ nhớ, ngân sách CPU và hạn chót cho mỗi lần gọi.

Phần host chỉ có khi build với Cargo feature `wasm` (wasmtime với Cranelift, khoảng +10 MB):

```sh
cargo build --release --features wasm
hitechcloud-edge list-modules | grep wasm     # http.middleware.wasm
```

Gói phát hành build không có feature này. Ở binary không có feature, `wasm_plugin` / `wasm_filter` bị từ chối
khi nạp cấu hình (thay vì bị bỏ qua).

## Cấu hình

```text
http {
    wasm_plugin hdr /etc/hitechcloud-edge/wasm/add_header.wasm
                sha256=3f1c…e9 memory=32m timeout=5ms fuel=100000000 instances=64
                http_calls=auth.example.internal:8080;

    server {
        location /api/ {
            wasm_filter hdr config='{"header":"X-Env"}' fail=closed vars=host,remote_user body=both body_limit=256k;
            proxy_pass http://app;
        }
        location /static/ {
            wasm_filter off;
        }
    }
}
```

`wasm_plugin <tên> <file> sha256=<hex> [memory=<cỡ>] [timeout=<ms|s>] [fuel=<n>] [vm_config=<chuỗi|file:đường dẫn>]
[instances=<n>] [http_calls=host:port,…]` (mức http):

- `sha256=` bắt buộc: file phải có đúng digest này (`sha256sum file.wasm`). File khác là lỗi cấu hình — plugin không
  bao giờ được nạp mà không ghim.
- `memory` (mặc định `64m`) giới hạn bộ nhớ tuyến tính mỗi instance; `timeout` (mặc định `10ms`) là hạn chót một lần
  callback; `fuel` (mặc định 100 000 000) là ngân sách lệnh cho một lần callback. Vượt bất kỳ giới hạn nào đều trap. Khởi động
  instance (khởi tạo, `_initialize`, cấu hình) được gấp 10 lần fuel và ít nhất một giây.
- `vm_config` là cấu hình VM plugin đọc được; `instances` (mặc định 64) là số instance rảnh giữ lại cho mỗi bộ lọc.
- `http_calls` là allow-list của `proxy_http_call`: các authority (`host:port`, đúng như plugin truyền làm tên
  cluster) plugin được gọi. Không có tham số này thì mọi lời gọi bị từ chối (`BadArgument`, có ghi log).
- Module được biên dịch một lần khi nạp cấu hình; `-t` cũng biên dịch (bắt file hỏng).

`wasm_filter <tên> [config=<chuỗi|file:đường dẫn>] [fail=closed|open] [vars=a,b] [body=off|request|response|both]
[body_limit=<cỡ>]` (http, server, location; lặp
được, áp theo thứ tự; mức trong cùng có `wasm_filter` liệt kê toàn bộ; `wasm_filter off` tắt kế thừa):

- `config` là cấu hình plugin (`proxy_on_configure`); mỗi dòng `wasm_filter` có instance riêng cấu hình theo nó.
  Plugin từ chối cấu hình làm hỏng lần nạp cấu hình, không phải request đầu tiên.
- `fail=closed` (mặc định): trap hoặc instance không khởi động được → trả 500. `fail=open`: request tiếp tục, bỏ qua
  bộ lọc.
- `vars` liệt kê biến edge đọc được qua property `edge.<tên>` (ví dụ `edge.host`, `edge.remote_user`).
- `body` (mặc định `off`) đưa body cho plugin, có đệm: `request` gọi `proxy_on_request_body` một lần với toàn bộ body
  request (end of stream = true) trước phần nội dung, `response` gọi `proxy_on_response_body` một lần với toàn bộ body
  response. Phải bật rõ vì SDK export mọi callback: đệm mọi response cho plugin chỉ xử lý header là tốn bộ nhớ và độ
  trễ vô ích.
- `body_limit` (mặc định `1m`, tối đa `64m`): body request lớn hơn bị trả 413; body response lớn hơn được gửi nguyên
  (stream kết thúc không gọi callback body, đếm ở `hitechcloud_edge_wasm_body_overflows_total`).
- Một dòng `wasm_filter` được nhiều location kế thừa là một bộ lọc: một pool instance và một instance gốc.

## Bộ lọc làm được gì

| Callback / host call | Hỗ trợ |
|---|---|
| `proxy_on_request_headers` | có — đọc, thêm, thay, xoá header request (áp trước phần nội dung: proxy, FastCGI…), `send_local_response` (trả lời thay cho location) |
| `proxy_on_request_body` (`body=request`) | có — một lần với toàn bộ body; `proxy_get_buffer_bytes` / `proxy_set_buffer_bytes` (buffer 0) đọc và sửa (gửi upstream với `Content-Length` mới), `send_local_response`, sửa header request |
| `proxy_on_response_headers` | có — đọc, thêm, thay, xoá header của mọi response của location: proxy, FastCGI, file tĩnh, cache, trang lỗi và, từ 1.5.1, `return` / `rewrite … redirect` |
| `proxy_on_response_body` (`body=response`) | có — một lần với toàn bộ body; buffer 1 đọc và sửa tại chỗ (response gửi đi không có `Content-Length`) |
| `proxy_http_call` → `proxy_on_http_call_response` | có, tới các authority trong `http_calls=`; xem dưới |
| `proxy_set_tick_period_milliseconds` → `proxy_on_tick` | có, trên instance gốc (chu kỳ tối thiểu 10 ms) |
| shared queue (`register` / `resolve` / `enqueue` / `dequeue`) → `proxy_on_queue_ready` | có, toàn tiến trình; thông báo gửi tới instance gốc của bộ lọc đã đăng ký queue |
| `proxy_on_log`, `proxy_on_done`, `proxy_on_delete` | gọi khi kết thúc stream (sau header response, hoặc sau body response khi `body=response`) |
| cấu hình plugin / VM, `proxy_log` (log daemon, target `wasm`) | có |
| property | `request.path`, `request.url_path`, `request.query`, `request.method`, `request.host`, `request.scheme`, `source.address`, `source.port`, `destination.address`, `connection.tls_version`, `plugin_name`, `plugin_root_id`, `response.code`, `edge.<biến>` (liệt kê ở `vars=`); `set_property edge.<tên>` đặt biến edge |
| shared data (`get/set_shared_data` có CAS) | có, theo plugin, toàn tiến trình; CAS khác 0 phải khớp phiên bản của khoá đã có, khoá mới được tạo bất kể CAS |
| metrics (`define/increment/record/get_metric`) | có → `hitechcloud_edge_wasm_metric{plugin,name}` |
| gọi/stream gRPC, trailer, body từng chunk (streaming) | không hỗ trợ |

Pseudo-header (`:method`, `:path`, `:authority`, `:scheme`, `:status`) đọc được; sửa chúng không có tác dụng. Local
response hay HTTP call ở các pha response bị bỏ qua (có ghi log). Thay đổi header của bộ lọc được bộ lọc và module phía sau, request
gửi upstream và biến `$http_…` nhìn thấy.

Location dùng `return` và `rewrite … redirect` cũng chạy bộ lọc (từ 1.5.1): callback header request (local response
thay cho `return`), rồi các callback response trên câu trả lời của `return`.

### HTTP call

`proxy_http_call(cluster, headers, body, trailers, timeout)` gửi request tới `cluster`, phải là một authority trong
`http_calls=`. Pseudo-header trong `headers` tạo dòng request: `:method` (mặc định `GET`), `:path` (mặc định `/`),
`:authority` (gửi làm `Host`, mặc định là cluster) và `:scheme` (`https` = TLS xác minh theo kho CA hệ thống; mặc định
`http`). Timeout tối đa 60 s; mỗi callback được tối đa 16 lời gọi đang chạy. Request chờ các lời gọi phát ra trong
`proxy_on_request_headers` / `proxy_on_request_body` (bất kể callback trả về gì): mỗi response được giao cho
`proxy_on_http_call_response(context, token, headers, body_size, trailers)` với header response ở map 6 (`:status`
đứng đầu), trailer ở map 7 và body ở buffer 4 (tối đa 1 MiB). Lời gọi lỗi (kết nối, timeout) được giao với 0 header.
Lời gọi phát từ callback response được giao ở vòng sau (tối đa 8 vòng); sau đó request tiếp tục — hoặc được trả lời
nếu một callback đã gọi `send_local_response`. Lời gọi phát ở các pha response bị bỏ (có ghi log).

### Instance gốc: timer và queue

Bộ lọc nào đặt chu kỳ tick hoặc đăng ký shared queue khi khởi động sẽ có một instance gốc chạy trên thread riêng
(context 1): `proxy_on_tick` chạy theo chu kỳ, `proxy_on_queue_ready` khi có phần tử vào queue nó đã đăng ký, và HTTP
call chúng phát ra được giao ở đó. Thread dừng khi cấu hình được thay. Queue dùng chung toàn tiến trình, đặt tên theo
`(tên plugin, tên queue)` (`proxy_resolve_shared_queue` với VM id rỗng tìm trong không gian tên của chính plugin),
chứa tối đa 10 000 phần tử, mỗi phần tử tối đa 1 MiB; trap ở instance gốc dừng timer và thông báo của nó (ghi log,
đếm là trap).

## Sandbox

- Không cấp quyền WASI: file, socket, biến môi trường và tham số đều rỗng hoặc bị từ chối; chỉ có `random_get`,
  `clock_time_get` và ghi stdout/stderr (→ log daemon) vì runtime của SDK cần.
- Import host không cung cấp sẽ trap khi được gọi (không phải lúc nạp), nên plugin build với SDK mới hơn vẫn nạp được
  nếu không dùng các hàm thiếu.
- Trap huỷ instance (request sau tạo instance mới) và áp `fail=`.

## Plugin mẫu

`examples/wasm/add-header` (Rust, proxy-wasm SDK 0.2.7):

```sh
rustup target add wasm32-wasip1     # hoặc gói rust-std wasm32-wasip1 của bản phân phối
cd examples/wasm/add-header && cargo build --release --target wasm32-wasip1
sha256sum target/wasm32-wasip1/release/edge_wasm_add_header.wasm
```

Plugin thêm `x-wasm-filter: <config>` vào request và response, `x-wasm-path` vào response, trả 403 cho request có
`x-wasm-block`, và đếm request vào metric `requests`. CI build plugin và chạy nó qua edge (`tests/wasm.rs`).

## Metrics

`hitechcloud_edge_wasm_calls_total`, `hitechcloud_edge_wasm_traps_total`, `hitechcloud_edge_wasm_local_responses_total`,
`hitechcloud_edge_wasm_http_calls_total`, `hitechcloud_edge_wasm_http_call_errors_total`,
`hitechcloud_edge_wasm_body_overflows_total`, `hitechcloud_edge_wasm_metric{plugin,name}`.
