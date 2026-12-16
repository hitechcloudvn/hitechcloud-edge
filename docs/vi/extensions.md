# Module và bản build tuỳ biến

> English: [../en/extensions.md](../en/extensions.md)

Từ 1.5.0 hitechcloud-edge có hệ thống module: một **module** là một crate Rust được biên dịch vào binary, sở hữu
các directive cấu hình và chạy các **hook** trên request của những server và location có các directive đó. Mọi
directive trong cấu hình còn được đối chiếu với **sổ đăng ký directive** (directive registry), nên tên gõ sai
được báo ra thay vì bị bỏ qua. Trang này giải thích sổ đăng ký, API module (`edge-api`), công cụ build tuỳ biến
(`edge-build`) và cách theo dõi module.

Module được liên kết tĩnh. Không có nạp thư viện native (`.so`) lúc chạy: bộ module khác nghĩa là binary khác.
Plugin chạy trong sandbox (WebAssembly) và scripting được lên kế hoạch riêng (xem lộ trình trong ghi chú phát
hành).

## Sổ đăng ký directive

Mỗi lần nạp cấu hình (`-t`, `serve`, `run`, reload), từng directive được tra trong sổ đăng ký: bảng của lõi (mọi
directive trong [Tra cứu directive](directives.md) cùng các directive cổ điển được chấp nhận để tương thích) và các
directive của những module đã biên dịch vào.

| Phát hiện | Hành vi ở 1.5 |
|---|---|
| tên không biết | cảnh báo `unknown directive "proxy_read_timout" in edge.conf:12 (did you mean "proxy_read_timeout"?); ignored` |
| directive cổ điển có thay đổi hành vi nhưng chưa được triển khai (`proxy_store`, `secure_link`, `ssi`…) | cảnh báo `directive "…" is not implemented in …; ignored` |
| directive tinh chỉnh cổ điển không có tác dụng ở đây (`sendfile`, `proxy_buffers`, `worker_connections`, `ssl_session_cache`…) | chấp nhận im lặng; `-t --stats` liệt kê là `accepted without effect` |
| directive của lõi đặt ở cấp không được phép (`listen` trong `location`) | cảnh báo |
| directive của module đặt sai cấp hoặc sai số tham số | **lỗi** (cấu hình bị từ chối) |

Các khối dữ liệu của `map`, `geo`, `geoip2`, `types` và `split_clients` chứa các mục dữ liệu, không phải
directive, nên không bị kiểm.

Chính sách cho directive không biết và chưa triển khai:

```
unknown_directives warn;        # cấp main: warn (mặc định) | error | ignore
```

hoặc trên dòng lệnh, ưu tiên hơn directive: `hitechcloud-edge -t --unknown-directives error`. Dùng `error` trong CI
để giữ cấu hình sạch; `ignore` khôi phục hành vi của 1.4 (không có thông báo). Bộ giám sát `run` truyền
`--unknown-directives` cho các lần kiểm của nó.

> **Lưu ý — nâng cấp từ 1.4.x.** Cấu hình được chấp nhận y như trước; chỉ xuất hiện thêm cảnh báo. Trước khi nâng
> cấp, chạy binary mới với `-t` trên cấu hình production và xem lại các cảnh báo.

## Liệt kê module

```
$ hitechcloud-edge list-modules
edge-api 0.1
core	1.5.0	334 directives
http.middleware.headers	1.5.0	api 0.1	crate hitechcloud-edge	header, request_header, cors, security_headers	header request_header cors security_headers
http.auth.forward	1.5.0	api 0.1	crate hitechcloud-edge	forward_auth: access decided by an external HTTP service	forward_auth
http.auth.jwt	1.5.0	api 0.1	crate hitechcloud-edge	auth_jwt: JSON Web Token validation (HS/RS/PS/ES/EdDSA, JWKS)	auth_jwt auth_jwt_key_file …
http.middleware.hello	0.1.0	api 0.1	crate edge-mod-hello	example: response header, direct response	hello_header hello_respond hello_panic
```

Mỗi module một dòng: định danh, phiên bản, phiên bản `edge-api` lúc build, crate nguồn, mô tả và các directive của
nó. Binary phát hành chuẩn hiện chưa có module nào ngoài lõi (các tính năng của chính dự án sẽ dần chuyển thành
module).

## Module hoạt động thế nào

1. **Khai báo.** Module liệt kê các directive của nó (`DirectiveSpec`: tên, các cấp được phép, số tham số, loại
   khối). Hai module không thể sở hữu cùng một tên.
2. **Chuẩn bị (provisioning).** Lúc nạp cấu hình, module nhận các directive cấp main và `http` rồi trả về trạng thái
   đã biên dịch (`Instance`). Regex, template, kích thước và file được phân tích tại đây, một lần; lỗi sẽ khiến cấu
   hình bị từ chối, thông báo có kèm định danh module.
3. **Hook theo location.** Với mỗi server và mỗi location (kể cả location lồng nhau và location có tên), instance
   được hỏi các hook của nó, kèm các directive có hiệu lực tại đó (kế thừa kiểu cổ điển: cấp trong cùng có directive
   sẽ cung cấp mọi lần xuất hiện của directive đó). Location không có module nào trả về hook thì không có pipeline:
   request ở đó không tốn thêm gì.
4. **Request.** Các hook chạy theo thứ tự module:

| Hook | Khi nào | Có thể |
|---|---|---|
| `on_access` | sau khi chọn location và các kiểm tra sẵn có đã qua (`allow`/`deny`, `auth_basic`, `limit_req`/`limit_conn`, tường lửa, WAF), trước nội dung (proxy, FastCGI, file tĩnh, cache) | trả lời thay (`Flow::Respond`), thêm header cho response |
| `on_request_body` | sau `on_access`, chỉ khi một hook của phạm vi trả `Some(limit)` từ `request_body_limit`: toàn bộ body request (tối đa `limit` byte, lớn hơn thì trả 413) | sửa body tại chỗ (gửi upstream với `Content-Length` mới), trả lời thay |
| `on_response_headers` | bước cuối của mọi response trong phạm vi: proxy, cache, tĩnh, trang lỗi, `return` | đọc mã trạng thái, đặt/thêm/xoá header |
| `response_body` | ngay sau `on_response_headers` (`has_body` là false với `HEAD`, 1xx, 204, 304) | trả một `BodyFilter` nhận toàn bộ body response một lần (`on_body`, sửa tại chỗ) hoặc được báo body vượt `limit` (`on_overflow`, body gửi nguyên) |

`return` và `rewrite … redirect` trả lời ở pha rewrite, nơi `allow`/`deny` không áp dụng. Từ 1.5.1 hook module của
location vẫn chạy với chúng: `on_access` (có thể trả lời thay), rồi `on_response_headers` và `response_body`. Location
không có hook module giữ nguyên hành vi cũ. Mã lỗi không có body do `on_access` trả về đi qua `error_page` như mọi lỗi
khác.

Khi có bộ lọc body response, edge bỏ `Content-Length` (body gửi chunked với HTTP/1.1, theo frame với HTTP/2 và HTTP/3)
và đệm body tới giới hạn lớn nhất của các bộ lọc rồi mới chạy chúng, sau WAF và trước `sub_filter` và nén. Body đã
được upstream nén được đưa nguyên như vậy.

Hook nhìn request qua `Exchange`: phương thức, URI, query string, host, scheme, địa chỉ client (sau luật real IP),
header của request, mọi biến cấu hình (`var("cookie_session")`) và đánh giá template
(`eval("$scheme://$host$request_uri")`). Từ mốc M2, hook còn đổi được header của request (`set_request_header`: có
hiệu lực với biến, request tới upstream và FastCGI), và module có thể cung cấp nhà cung cấp DNS cho ACME DNS-01
(`Module::dns_provider`, trait `DnsProvider`; xem [ACME](acme.md)). Module header có sẵn (`header`, `request_header`,
`cors`, `security_headers`; xem [Header](headers.md)) được viết bằng chính API này và hiện trong `list-modules` với tên
`http.middleware.headers`; tương tự `forward_auth` (`http.auth.forward`) và `auth_jwt` (`http.auth.jwt`, xem
[Xác thực](auth.md)). Từ `edge-api` 0.1.1 hook còn có thể gán biến của request (`Exchange::set_var`, dùng cho
`auth_jwt_claim_set`); cài đặt mặc định không làm gì, nên module build với 0.1.0 vẫn chạy.

`edge-api` 0.1.2 (1.5.0) thêm, đều có cài đặt mặc định: `Instance::on_event` ([event bus](events.md)),
`Exchange::slot` (trạng thái theo request mà module giữ từ `on_access` tới `on_response_headers`),
`ResponseHeaders::all`, và các ngữ cảnh `STREAM`, `STREAM_SERVER`, `STREAM_UPSTREAM` cho directive trong khối
[`stream`](stream.md). Host proxy-wasm (`http.middleware.wasm`, feature `wasm`, xem [Bộ lọc WebAssembly](wasm.md))
là một module viết bằng API này.

`edge-api` 0.1.3 (1.5.1) thêm **hook stream**, cũng có cài đặt mặc định: `Instance::stream_hooks(scope)` được gọi một
lần cho mỗi khối `server` trong `stream` (scope = directive của server, rồi mức `stream`) và trả về một giá trị
`StreamHooks` gồm

| Hook | Khi nào | Làm được |
|---|---|---|
| `on_stream_connect` | TCP: sau `allow`/`deny`, `limit_conn` và `ssl_preread`, trước `return` / việc chọn upstream; UDP: khi datagram đầu tiên của client mở phiên | đọc phiên (`StreamSession`: địa chỉ client và cục bộ, `TCP`/`UDP`, tên server TLS, mọi biến stream), đặt biến (`set_var`, được `proxy_pass $biến`, `map`, log đọc), đóng phiên (`StreamFlow::Reject`, trạng thái 403) |
| `on_stream_close` | phiên đã kết thúc | đọc trạng thái và số byte (tính toán, kiểm toán) |

Module ví dụ minh hoạ cả hai (`hello_stream_set`, `hello_stream_reject`).

`edge-api` 0.1.3 (1.5.1) thêm các hook body, đều có cài đặt mặc định: `Hooks::request_body_limit`,
`Hooks::on_request_body`, `Hooks::response_body` và trait `BodyFilter` (`limit`, `on_body`, `on_overflow`).

`edge-api` 0.1.4 (1.7.0) thêm một hook bất đồng bộ trên response của upstream, có cài đặt mặc định:
`Hooks::upstream_response_hook` (true = chạy hook ở phạm vi này; location khi đó proxy qua đường đệm) và
`Hooks::on_upstream_response(x, resp)`, được gọi với header response của upstream của `proxy_pass` / `grpc_pass`
trước khi edge tự xử lý header. Hook có thể chờ (gọi ra ngoài), sửa các trường header, hoặc tự trả lời
(`Flow::Respond` bỏ response của upstream). Module `ext_proc` ([Dịch vụ ngoài](external-services.md)) dựng trên hook
này.

**Lỗi được khoanh vùng.** Panic trong hook bị bắt lại: request nhận 500 (`on_access`) hoặc giữ các header đã đặt
đến lúc đó (`on_response_headers`), log lỗi ghi tên module, và `hitechcloud_edge_module_panics_total` đếm lại. Tiến
trình và các request khác không bị ảnh hưởng. Hook không được chặn (block); việc chặn phải đưa vào
`tokio::task::spawn_blocking`.

## Viết một module

Crate module phụ thuộc `edge-api` và xuất một hàm khởi tạo:

```toml
[package]
name = "edge-mod-example"
version = "0.1.0"
edition = "2021"

[dependencies]
edge-api = "0.1"
```

```rust
pub fn module() -> Box<dyn edge_api::Module> {
    Box::new(Example)
}
```

Ví dụ đầy đủ trong `examples/modules/hello` thêm ba directive:

| Directive | Ngữ cảnh | Tác dụng |
|---|---|---|
| `hello_header <name> <value>;` | http, server, location | thêm một header vào response (cho phép biến) |
| `hello_respond <status> [<text>];` | location | trả lời `text/plain` thay cho nội dung |
| `hello_panic;` | location | hook access gây panic (minh hoạ cách cô lập panic) |

`edge-api` không lộ Pingora hay kiểu nội bộ của edge, nên module vẫn biên dịch được khi chúng thay đổi. Crate này
được đánh phiên bản riêng (semver); khi còn 0.x, một phiên bản minor có thể thay đổi API (liệt kê trong ghi chú
phát hành), 1.0 dự kiến cùng edge 2.0. Phương thức mới của trait luôn có cài đặt mặc định. Module build với phiên
bản major khác của `edge-api` bị từ chối khi dựng sổ đăng ký.

Danh sách kiểm cho module muốn chia sẻ: chỉ Rust an toàn (không `unsafe` ngoài FFI đã được duyệt), giấy phép tương
thích Apache-2.0 (`cargo deny check licenses`), có test, và tài liệu directive bằng tiếng Anh và tiếng Việt.

## Build tuỳ biến với `edge-build`

`edge-build` (crate `crates/edge-build`) build edge kèm các crate module bổ sung:

```sh
cargo install --git https://github.com/hitechcloudvn/hitechcloud-edge edge-build   # hoặc: cargo build -p edge-build
edge-build --version 1.5.0 \
  --with edge-mod-example@0.1 \
  --with edge-mod-local=path:../edge-mod-local \
  --with edge-mod-git=git:https://git.example.com/edge-mod-git#v0.2.0 \
  --no-default-features -o ./hitechcloud-edge
```

| Tuỳ chọn | Ý nghĩa |
|---|---|
| `--version X.Y.Z` | mã nguồn của tag phát hành `vX.Y.Z` từ kho chính thức |
| `--git URL [--ref REF]` / `--source DIR` | nguồn khác (bản fork, bản checkout cục bộ) |
| `--with crate` / `crate@version` / `crate=path:DIR` / `crate=git:URL[#REF]` | crate module từ crates.io, thư mục hoặc kho Git (lặp lại được) |
| `--no-default-features`, `--features LIST` | Cargo feature của edge (`--no-default-features` build không có ModSecurity) |
| `--target TRIPLE` | build chéo (bỏ qua bước kiểm `list-modules`) |
| `-o FILE` | binary đầu ra (mặc định `./hitechcloud-edge`) |
| `--work DIR`, `--keep`, `--dry-run` | thư mục làm việc, giữ lại thư mục đó, chỉ in manifest sinh ra |

Công cụ sao chép hoặc clone mã nguồn vào thư mục làm việc, thêm từng crate làm dependency, build với biến
`EDGE_MODULES` nêu tên chúng (build script sinh bảng module từ danh sách này), chép binary ra ngoài và kiểm bằng
`list-modules` rằng mọi module đều có mặt. Các crate module dùng chính `edge-api` của edge (qua
`[patch.crates-io]`), nên phải chấp nhận phiên bản đó. Việc build cần cùng công cụ như
[Build từ mã nguồn](building.md) (Rust, clang/header libbpf cho XDP trên Linux, libmodsecurity trừ khi dùng
`--no-default-features`).

Trong kho mã này, `cargo build --features example-module` biên dịch module ví dụ vào binary thường (dùng cho test).

## Metrics

| Metric | Nhãn | Ý nghĩa |
|---|---|---|
| `hitechcloud_edge_module_info` | `module`, `version`, `crate`, `api` | mỗi module đã biên dịch vào một chuỗi |
| `hitechcloud_edge_module_calls_total` | `module`, `phase` (`access`, `response_headers`, `stream_connect`, `request_body`) | số lần gọi hook |
| `hitechcloud_edge_module_stream_rejects_total` | `module` | số phiên stream bị `on_stream_connect` đóng |
| `hitechcloud_edge_module_responses_total` | `module` | số request được hook access trả lời |
| `hitechcloud_edge_module_panics_total` | `module` | số panic bị bắt trong hook |

## Giới hạn ở 1.5

- Hook: `on_access`, `on_request_body`, `on_response_headers`, `response_body`. Body được đệm nguyên, không xử lý
  từng chunk. Hook cho request/response upstream và tác vụ nền sẽ có sau (thêm vào kèm cài đặt mặc định).
- Chưa hỗ trợ directive của module bên trong khối `if` (bước kiểm báo là đặt sai cấp).
- Body do `on_access` trả về được gửi dạng văn bản (UTF-8 không hợp lệ bị thay thế).
- Hook stream thấy phiên lúc bắt đầu và kết thúc, không thấy dữ liệu (chưa có bộ lọc dữ liệu stream).
