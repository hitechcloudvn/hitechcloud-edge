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

Gói phát hành 1.5.0 build không có feature này. Ở binary không có feature, `wasm_plugin` / `wasm_filter` bị từ chối
khi nạp cấu hình (thay vì bị bỏ qua).

## Cấu hình

```text
http {
    wasm_plugin hdr /etc/hitechcloud-edge/wasm/add_header.wasm
                sha256=3f1c…e9 memory=32m timeout=5ms fuel=100000000 instances=64;

    server {
        location /api/ {
            wasm_filter hdr config='{"header":"X-Env"}' fail=closed vars=host,remote_user;
            proxy_pass http://app;
        }
        location /static/ {
            wasm_filter off;
        }
    }
}
```

`wasm_plugin <tên> <file> sha256=<hex> [memory=<cỡ>] [timeout=<ms|s>] [fuel=<n>] [vm_config=<chuỗi|file:đường dẫn>]
[instances=<n>]` (mức http):

- `sha256=` bắt buộc: file phải có đúng digest này (`sha256sum file.wasm`). File khác là lỗi cấu hình — plugin không
  bao giờ được nạp mà không ghim.
- `memory` (mặc định `64m`) giới hạn bộ nhớ tuyến tính mỗi instance; `timeout` (mặc định `10ms`) là hạn chót một lần
  callback; `fuel` (mặc định 100 000 000) là ngân sách lệnh cho một lần callback. Vượt bất kỳ giới hạn nào đều trap. Khởi động
  instance (khởi tạo, `_initialize`, cấu hình) được gấp 10 lần fuel và ít nhất một giây.
- `vm_config` là cấu hình VM plugin đọc được; `instances` (mặc định 64) là số instance rảnh giữ lại cho mỗi bộ lọc.
- Module được biên dịch một lần khi nạp cấu hình; `-t` cũng biên dịch (bắt file hỏng).

`wasm_filter <tên> [config=<chuỗi|file:đường dẫn>] [fail=closed|open] [vars=a,b]` (http, server, location; lặp
được, áp theo thứ tự; mức trong cùng có `wasm_filter` liệt kê toàn bộ; `wasm_filter off` tắt kế thừa):

- `config` là cấu hình plugin (`proxy_on_configure`); mỗi dòng `wasm_filter` có instance riêng cấu hình theo nó.
  Plugin từ chối cấu hình làm hỏng lần nạp cấu hình, không phải request đầu tiên.
- `fail=closed` (mặc định): trap hoặc instance không khởi động được → trả 500. `fail=open`: request tiếp tục, bỏ qua
  bộ lọc.
- `vars` liệt kê biến edge đọc được qua property `edge.<tên>` (ví dụ `edge.host`, `edge.remote_user`).

## Bộ lọc làm được gì (MVP)

| Callback / host call | Hỗ trợ |
|---|---|
| `proxy_on_request_headers` | có — đọc, thêm, thay, xoá header request (áp trước phần nội dung: proxy, FastCGI…), `send_local_response` (trả lời thay cho location) |
| `proxy_on_response_headers` | có — đọc, thêm, thay, xoá header response (response của request đã qua pha request: proxy, FastCGI, file tĩnh, cache, trang lỗi; không áp cho câu trả lời của `return` / `rewrite`, vốn xảy ra trước pha đó) |
| `proxy_on_log`, `proxy_on_done`, `proxy_on_delete` | gọi sau header response |
| cấu hình plugin / VM, `proxy_log` (log daemon, target `wasm`) | có |
| property | `request.path`, `request.url_path`, `request.query`, `request.method`, `request.host`, `request.scheme`, `source.address`, `source.port`, `destination.address`, `connection.tls_version`, `plugin_name`, `plugin_root_id`, `response.code`, `edge.<biến>` (liệt kê ở `vars=`); `set_property edge.<tên>` đặt biến edge |
| shared data (`get/set_shared_data` có CAS) | có, theo plugin, toàn tiến trình |
| metrics (`define/increment/record/get_metric`) | có → `hitechcloud_edge_wasm_metric{plugin,name}` |
| body request/response, `dispatch_http_call`, gọi gRPC, timer (`tick`), queue, pause/resume | chưa (dự kiến 1.6–1.7) |

Pseudo-header (`:method`, `:path`, `:authority`, `:scheme`, `:status`) đọc được; sửa chúng không có tác dụng. Local
response ở pha response bị bỏ qua (có ghi log). Thay đổi header của bộ lọc được bộ lọc và module phía sau, request
gửi upstream và biến `$http_…` nhìn thấy.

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
`hitechcloud_edge_wasm_metric{plugin,name}`.
