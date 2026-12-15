# Tra cứu directive

> English: [../en/directives.md](../en/directives.md)

Toàn bộ directive mà hitechcloud-edge 1.4.0 hỗ trợ, nhóm theo chủ đề. Viết tắt cho **ngữ cảnh**: `main`, `http`,
`server`, `location` (`loc`), `if`, `upstream`. "—" ở cột Mặc định nghĩa là "không đặt". Quy ước cú pháp được
giải thích trong [hướng dẫn đọc tài liệu](README.md#quy-ước).

Các directive không có trong danh sách này được bộ phân tích cú pháp chấp nhận và **bỏ qua** (không báo lỗi, không có
tác dụng). Các directive ghi *chấp nhận, không có tác dụng* chỉ được nhận diện để tương thích.

## Lõi và dòng lệnh

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `include <file or glob>;` | mọi ngữ cảnh | — | Chèn file vào đúng vị trí lúc đọc cấu hình (đường dẫn tương đối tính từ thư mục cấu hình). |
| `log_timezone local \| utc;` | main | `local` | Múi giờ của log daemon / log lỗi. `--log-timezone` ghi đè giá trị này. Xem [Log](logging.md). |
| `events { }` | main | — | Chấp nhận, không có tác dụng. |
| `http { }` | main | — | Bắt buộc, đúng một lần. |
| `worker_processes`, `pid`, `error_log`, `load_module`, `user`… | main | — | Chấp nhận, không có tác dụng (dùng `--threads`, `--pid`, `--error-log`). |

## Server và socket lắng nghe

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `server { }` | http | — | Server (máy chủ ảo). |
| `listen <addr>[:port] [ssl] [http2] [quic] [default_server] [proxy_protocol];` | server | `*:80` | Socket lắng nghe. `proxy_protocol`: kết nối phải bắt đầu bằng header PROXY protocol v1/v2 (chỉ TCP). Các tham số khác được chấp nhận, không có tác dụng. Xem [Cấu hình](configuration.md#listen). |
| `server_name <name>…;` | server | `""` | Tên chính xác, `*.wildcard`, `.domain`, `prefix.*`, `~regex`. Tên đầu tiên là `$server_name`. |
| `http2 on \| off;` | http, server | `off` | Cung cấp HTTP/2 qua ALPN trên socket TLS. |
| `underscores_in_headers on \| off;` | http, server | `off` | Giữ các header của request có tên chứa `_`. |
| `ignore_invalid_headers on \| off;` | http, server | `on` | Với `off`, header chứa `_` cũng được giữ. |
| `client_max_body_size <size>;` | http, server, loc | `1m` | Kích thước body request tối đa (`0` = không giới hạn); lớn hơn → 413. |
| `client_body_timeout <time>;` | http, server | `60s` | Thời gian giữa hai lần đọc body request (HTTP/1.1, HTTP/2); → 408. Không áp dụng cho nâng cấp websocket. |
| `send_timeout <time>;` | http, server | `60s` | Thời gian giữa hai lần ghi response. |
| `client_header_timeout <time>;` | http | `60s` | Chỉ HTTP/3: thời gian nhận header của request. |
| `keepalive_timeout <time>;` | http | `75s` | Thời gian chờ rỗi của kết nối HTTP/2 (không còn stream mở) và kết nối QUIC (HTTP/3). |
| `keepalive_requests <n>;` | http | — | Số request tối đa trên một kết nối của client (không đặt thì không giới hạn). |
| `http2_initial_window_size <size>;` | http | `1m` | Cửa sổ nhận của stream HTTP/2. |
| `http2_connection_window_size <size>;` | http | `4m` | Cửa sổ nhận của kết nối HTTP/2 (ít nhất bằng cửa sổ stream). |
| `http2_max_window_size <size>;` | http | `16m` | Giới hạn trên của cửa sổ thích ứng. |
| `http2_adaptive_window on \| off;` | http | `on` | Nới cửa sổ HTTP/2 theo băng thông × RTT (đo bằng PING). |
| `early_hints <condition>;` | http, server, loc | chuyển tiếp | Chuyển response 1xx của upstream (103, 100) tới client khi giá trị khác rỗng và khác `0`. |

## Location và rewrite

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `location [= \| ^~ \| ~ \| ~*] <uri> { }` / `location @name { }` | server, loc | — | Xem [Cấu hình](configuration.md#location). |
| `internal;` | loc | — | Location chỉ truy cập được qua chuyển hướng nội bộ. |
| `rewrite <regex> <replacement> [last \| break \| redirect \| permanent];` | server, loc, if | — | Viết lại URI hoặc chuyển hướng. |
| `return <code> [<text or URL>];` / `return <URL>;` | server, loc, if | — | Trả lời ngay; `444` đóng kết nối. |
| `set $<var> <value>;` | server, loc, if | — | Gán giá trị cho biến. |
| `if (<condition>) { }` | server, loc | — | Khối điều kiện (`=`, `!=`, `~`, `~*`, `!~`, `!~*`, `-f`, `-d`, `-e`, `-x`). |
| `break;` | server, loc, if | — | Dừng xử lý các directive rewrite của cấp hiện tại. |
| `error_page <code>… [=[<code>]] <uri or @name>;` | http, server, loc, if | — | Chuyển hướng nội bộ khi gặp mã trạng thái lỗi. |
| `recursive_error_pages on \| off;` | http, server, loc | `off` | Cho phép `error_page` bên trong đích của trang lỗi. |
| `try_files <file>… <uri or =code>;` | loc | — | Phục vụ file đầu tiên tồn tại, nếu không thì dùng tham số cuối (chuyển hướng nội bộ hoặc `=code`). |

## Bảng biến

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `map <source> $<var> { [hostnames;] [volatile;] [default <v>;] <key> <value>; … }` | http | — | Tra giá trị; khoá regex `~` / `~*`. |
| `geo [<source>] $<var> { [default <v>;] <cidr> <value>; … }` | http | nguồn `$remote_addr` | Tra CIDR theo tiền tố dài nhất. `proxy`, `proxy_recursive`, `ranges`, `delete` bị từ chối. |
| `geoip2 <file.mmdb> { $<var> [default=<v>] <path>…; }` | http | — | Tra cơ sở dữ liệu MaxMind cho địa chỉ client. `source=` bị từ chối. |

## Kiểm soát truy cập

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `allow <cidr> \| all;` / `deny <cidr> \| all;` | http, server, loc, if | — | Luật khớp đầu tiên được áp dụng; dùng cấp trong cùng có luật; bị từ chối → 403. |
| `limit_except <method>… { allow …; deny …; }` | loc | — | Luật áp dụng cho các method không được liệt kê (`GET` bao gồm `HEAD`). |
| `auth_basic <realm> \| off;` | http, server, loc, if | `off` | Xác thực HTTP basic (kiểm tra sau `allow`/`deny`). |
| `auth_basic_user_file <file>;` | http, server, loc, if | — | File htpasswd: `$apr1$`, bcrypt `$2y$`/`$2b$`/`$2a$`, `{SHA}`, `{PLAIN}`. Được đọc lại khi file thay đổi. |

## IP thật của client

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `set_real_ip_from <cidr>;` | http, server | — | Địa chỉ proxy tin cậy (ngoài các danh sách IP CDN). |
| `real_ip_header <header> \| proxy_protocol;` | http, server | `X-Real-IP` | Header chứa địa chỉ client; `proxy_protocol` lấy địa chỉ trong header PROXY protocol (`listen … proxy_protocol`). |
| `real_ip_recursive on \| off;` | http, server | `off` | Bỏ qua các địa chỉ tin cậy tính từ bên phải của header. |

Ba directive này được đọc từ server nếu server có đặt, nếu không thì từ `http`.

## Proxy

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `proxy_pass http[s]://<host or upstream>[:port][/uri];` | loc, if | — | Chuyển tiếp tới một upstream. |
| `proxy_set_header <name> <value>;` | http, server, loc, if | `Host $proxy_host`, `Connection close` | Đặt hoặc thay một header của request (giá trị rỗng = không gửi). |
| `proxy_pass_request_headers on \| off;` | http, server, loc | `on` | Chuyển các header của client. |
| `proxy_hide_header <name>;` | http, server, loc | `Date Server X-Pad X-Accel-*` | Ẩn một header trong response của upstream. |
| `proxy_pass_header <name>;` | http, server, loc | — | Chuyển một header vốn bị ẩn mặc định. |
| `proxy_redirect default \| off \| <from> <to>;` | http, server, loc | `default` | Viết lại `Location` trong response của upstream. |
| `proxy_connect_timeout <time>;` | http, server, loc | `60s` | Thời gian chờ kết nối. |
| `proxy_read_timeout <time>;` | http, server, loc | `60s` | Thời gian giữa hai lần đọc từ upstream (cả body, SSE). |
| `proxy_send_timeout <time>;` | http, server, loc | `60s` | Thời gian giữa hai lần ghi tới upstream. |
| `proxy_header_timeout <time>;` | http, server, loc | — | Tổng thời gian nhận header response của upstream sau khi đã gửi request (upstream HTTP/1); → 504. |
| `proxy_intercept_errors on \| off;` | http, server, loc | `off` | Để `error_page` xử lý lỗi của upstream (đường proxy có đệm). |
| `proxy_buffering on \| off;` | http, server, loc | `on` | Chấp nhận, chưa có tác dụng (đường proxy có đệm được chọn do WAF, chặn lỗi hoặc cache). |
| `proxy_ssl_sigalgs <list>;` | http, server, loc | mặc định của backend | Thuật toán chữ ký đề xuất với upstream TLS, ví dụ `ed25519:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:mldsa65`. |
| `proxy_ssl_conf_command SignatureAlgorithms <list>;` | http, server, loc | — | Giống `proxy_ssl_sigalgs` (các lệnh khác bị từ chối). |
| `proxy_ssl_verify on \| off;` | http, server, loc | `on` | Xác minh chuỗi chứng chỉ và tên của upstream TLS (từ 1.4.0; trước đó không bao giờ xác minh). Xem [Cấu hình](configuration.md#xác-minh-tls-upstream). |
| `proxy_ssl_trusted_certificate <file.pem>;` | http, server, loc | kho tin cậy của hệ thống | Các chứng chỉ CA dùng để xác minh thay cho kho của hệ thống. |
| `proxy_ssl_name <name>;` | http, server, loc | host của `proxy_pass` | Tên gửi trong SNI và được xác minh. Không hỗ trợ biến. |
| `proxy_ssl_trusted_public_key <file.pem>…;` | http, server, loc | — | Chỉ chấp nhận các khoá công khai thô này (RFC 7250, TLS 1.3) từ upstream; thay cho việc xác minh chuỗi chứng chỉ. |
| `proxy_cache`, `proxy_cache_*`, `proxy_no_cache`, `proxy_ignore_headers` | | | Xem [Cache](#cache). |

Các directive `proxy_ssl_*` khác (`proxy_ssl_certificate`, `proxy_ssl_protocols`, `proxy_ssl_session_reuse`…) được
chấp nhận, không có tác dụng. Chính sách thử lại là cố định (lỗi kết nối hoặc hết thời gian chờ → peer tiếp theo);
`proxy_next_upstream*` được chấp nhận, không có tác dụng.

## Khối upstream

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `upstream <name> { }` | http | — | Nhóm peer. |
| `server <addr>[:port] [weight=N] [max_fails=N] [fail_timeout=T] [backup] [down] [resolve];` | upstream | `weight=1 max_fails=1 fail_timeout=10s` | Peer. `resolve` (chỉ với tên host) phân giải lại tên sau mỗi `resolver_interval`; mỗi địa chỉ thành một peer. Các tham số khác bị từ chối. |
| `least_conn;` | upstream | — | Ít request đang hoạt động nhất / trọng số; khi hoà thì luân phiên (round-robin có trọng số mượt). |
| `ip_hash;` | upstream | — | Băm địa chỉ client. |
| `resolver_interval <time>;` | http, upstream | `5s` | Chu kỳ tra lại tên của `server … resolve` (resolver của hệ thống). Xem [Cấu hình](configuration.md#phân-giải-lại-tên-host-resolve). |
| `keepalive <n>;` | upstream | `0` | Pool kết nối rỗi. |
| `keepalive_timeout <time>;` | upstream | `60s` | Thời gian rỗi của các kết nối trong pool. |
| `keepalive_requests`, `keepalive_time`, `zone` | upstream | — | Chấp nhận, không có tác dụng. Mọi directive khác trong `upstream` đều bị từ chối. |

## FastCGI

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `fastcgi_pass <host:port>;` | loc, if | — | Ứng dụng FastCGI (TCP). |
| `fastcgi_param <name> <value> [if_not_empty];` | http, server, loc | — | Tham số gửi tới ứng dụng. Header của request được gửi dưới dạng `HTTP_*`. |
| `fastcgi_index <file>;` | http, server, loc | — | Nối vào các URI kết thúc bằng `/` để tạo `$fastcgi_script_name`. |
| `fastcgi_split_path_info <regex>;` | http, server, loc | — | Đặt `$fastcgi_script_name` và `$fastcgi_path_info` từ hai nhóm bắt. |
| `fastcgi_hide_header <name>;` | http, server, loc | `Status X-Accel-*` | Ẩn một header của response. |
| `fastcgi_connect_timeout`, `fastcgi_read_timeout`, `fastcgi_send_timeout <time>;` | http, server, loc | `60s` | Thời gian chờ. |
| `fastcgi_cache`, `fastcgi_cache_*`, `fastcgi_no_cache`, `fastcgi_ignore_headers` | | | Xem [Cache](#cache). |

## File tĩnh

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `root <path>;` | http, server, loc, if | `/usr/share/hitechcloud-edge/html` | Thư mục gốc tài liệu. |
| `alias <path>;` | loc | — | Thay tiền tố của location bằng một đường dẫn. |
| `index <file>…;` | http, server, loc | `index.html` | Các file được thử cho URI kết thúc bằng `/`. |
| `default_type <mime>;` | http, server, loc | `text/plain` | Kiểu cho phần mở rộng không xác định. |
| `types { <mime> <ext>…; }` | http, loc | bảng dựng sẵn | Bảng phần mở rộng → kiểu MIME. |
| `expires off \| epoch \| max \| [-][modified ]<time>;` | http, server, loc, if | `off` | `Expires` và `Cache-Control` cho response 2xx/3xx. |
| `charset <name> \| off;` | http, server, loc, if | `off` | Thêm `; charset=` vào response thuộc `charset_types`. |
| `charset_types <mime>…;` | http, server, loc | `text/html text/xml text/plain text/vnd.wap.wml application/javascript application/rss+xml` | Các kiểu được thêm charset. |
| `stub_status;` | loc | — | Bộ đếm dạng văn bản thuần (kết nối đang hoạt động, kết nối đã nhận, request). |

Response tĩnh hỗ trợ `GET`, `HEAD` và `POST`, request `Range` một đoạn, `ETag`/`Last-Modified` và 304.

## Header response và bộ lọc body

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `add_header <name> <value> [always];` | http, server, loc, if | — | Thêm header response cho 200, 201, 204, 206, 301, 302, 303, 304, 307, 308 (mọi mã trạng thái nếu có `always`). Giá trị rỗng = không thêm. |
| `gzip on \| off;` | http, server, loc, if | `off` | Nén response (chỉ gzip) có mã trạng thái 200/403/404. |
| `gzip_types <mime>… \| *;` | http, server, loc | `text/html` | Các kiểu được nén (`text/html` luôn được bao gồm). |
| `gzip_comp_level <1-9>;` | http, server, loc | `1` | Mức nén. |
| `gzip_min_length <bytes>;` | http, server, loc | `20` | `Content-Length` tối thiểu. |
| `gzip_proxied off \| any …;` | http, server, loc | `off` | Request có `Via` chỉ được nén khi có `any`. |
| `gzip_vary on \| off;` | http, server, loc | `off` | Thêm `Vary: Accept-Encoding`. |
| `sub_filter <string> <replacement>;` | http, server, loc | — | Thay chuỗi nguyên văn, không phân biệt hoa thường, trong body response (chỉ body không nén). |
| `sub_filter_once on \| off;` | http, server, loc | `on` | Chỉ thay lần xuất hiện đầu tiên của mỗi chuỗi. |
| `sub_filter_types <mime>…;` | http, server, loc | `text/html` | Các kiểu được `sub_filter` xử lý. |
| `sub_filter_last_modified on \| off;` | http, server, loc | `off` | Giữ `Last-Modified` (nếu không thì bị xoá và `ETag` chuyển thành dạng yếu). |

Mọi response đều mang `Server: hitechcloud-edge` (không có phiên bản) và `Date`. File tĩnh đã nén gzip được giữ trong
cache bộ nhớ 64 MiB (mỗi biến thể tối đa 2 MiB) để mỗi file chỉ bị nén một lần cho mỗi lần sửa đổi.

## Cache

`<p>` là `proxy` hoặc `fastcgi`. Xem [Cache](caching.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `<p>_cache_path <path> keys_zone=<name>:<size> [levels=1:2] [max_size=<size>] [inactive=<time>];` | http | `levels=1:2 max_size=1g inactive=10m` | Khai báo một vùng cache. File được lưu trong `/var/cache/hitechcloud-edge/<name>/` bất kể `<path>` ghi gì. |
| `<p>_cache <zone> \| off;` | http, server, loc | `off` | Bật một vùng (cho phép dùng biến). |
| `<p>_cache_key <string>;` | http, server, loc | `$scheme$proxy_host$request_uri` | Khoá cache. |
| `<p>_cache_valid [<code>… \| any] <time>;` | http, server, loc | — | Thời hạn hiệu lực theo mã trạng thái; không ghi mã: 200, 301, 302. |
| `<p>_cache_methods <method>…;` | http, server, loc | `GET HEAD` | Các method được cache (`HEAD` dùng mục của `GET`). |
| `<p>_cache_bypass <string>…;` | http, server, loc | — | Không lấy response từ cache khi có giá trị khác rỗng và khác `0`. |
| `<p>_no_cache <string>…;` | http, server, loc | — | Không lưu response khi có giá trị khác rỗng và khác `0`. |
| `<p>_ignore_headers <name>…;` | http, server, loc | — | Bỏ qua `X-Accel-Expires`, `Cache-Control`, `Expires`, `Set-Cookie`, `Vary` từ upstream. |
| `<p>_cache_use_stale <cond>…;` | http, server, loc | `off` | Trả bản cũ khi gặp `error`, `timeout`, `invalid_header`, `updating`, `http_500`, `http_502`, `http_503`, `http_504`. |
| `<p>_cache_lock on \| off;` | http, server, loc | `off` | Một request điền mục còn thiếu, các request khác chờ. |
| `<p>_cache_lock_timeout <time>;` | http, server, loc | `5s` | Thời gian chờ khoá tối đa. |
| `<p>_cache_background_update on \| off;` | http, server, loc | `off` | Được `fastcgi_cache` dùng cùng `updating`; `proxy_cache` làm mới ngay trong request đã gặp bản cũ. |
| `<p>_cache_revalidate on \| off;` | http, server, loc | `off` | Chấp nhận, chưa có tác dụng. |

## Giới hạn tốc độ và kết nối

Xem [Giới hạn tốc độ](rate-limiting.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `limit_req_zone <key> zone=<name>:<size> rate=<n>r/s \| <n>r/m [sync];` | http | — | Vùng giới hạn tốc độ request (`sync` được chấp nhận, không có tác dụng). |
| `limit_req zone=<name> [burst=<n>] [nodelay \| delay=<n>];` | http, server, loc, if | — | Áp dụng giới hạn request. |
| `limit_req_status <code>;` | http, server, loc | `503` | Mã trạng thái cho request bị từ chối. |
| `limit_req_dry_run on \| off;` | http, server, loc | `off` | Chỉ đếm và ghi log. |
| `limit_conn_zone <key> zone=<name>:<size>;` | http | — | Vùng giới hạn request đồng thời. |
| `limit_conn <zone> <n>;` | http, server, loc, if | — | Áp dụng giới hạn đồng thời. |
| `limit_conn_status <code>;` | http, server, loc | `503` | Mã trạng thái cho request bị từ chối. |
| `limit_conn_dry_run on \| off;` | http, server, loc | `off` | Chỉ đếm và ghi log. |

## WAF

Xem [WAF và luật tường lửa](waf.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `modsecurity on \| off;` | http, server, loc, if | `off` | Kiểm tra request bằng ModSecurity v3. Bị `-t` từ chối ở bản build không có ModSecurity. |
| `modsecurity_rules_file <file>;` | http, server, loc | — | Nạp một file luật (ví dụ phần thiết lập OWASP CRS). |
| `modsecurity_rules '<rules>';` | http, server, loc | — | Luật viết trực tiếp. |
| `modsecurity_rules_remote` | — | — | Bị từ chối (không hỗ trợ). |

## Log

Xem [Log](logging.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `log_format <name> [escape=default \| json \| none] <string>…;` | http | `combined` định nghĩa sẵn | Định dạng access log. |
| `access_log <path> [<format>] [if=<condition>] \| off;` | http, server, loc, if | `/var/log/hitechcloud-edge/access.log combined` | File access log (cho phép biến trong đường dẫn); các tham số ghi đệm (`buffer=`, `flush=`, `gzip`) được chấp nhận, không có tác dụng. |

## TLS

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `ssl_certificate <file>;` | http, server | — | Chuỗi chứng chỉ PEM; có thể lặp lại (ghép cặp theo thứ tự với khoá). |
| `ssl_certificate_key <file>;` | http, server | — | Khoá riêng PEM. |
| `ssl_protocols <TLSv1.2 \| TLSv1.3>…;` | http, server | `TLSv1.2 TLSv1.3` | Các phiên bản được phép. |
| `ssl_verify_client off \| on \| optional;` | http, server | `off` | Kiểm tra chứng chỉ client (mọi giá trị khác `off` và `on` đều hoạt động như `optional`). |
| `ssl_client_certificate <file>;` | http, server | — | Chứng chỉ CA để kiểm tra client (bắt buộc khi dùng `ssl_verify_client`). |
| `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_prefer_server_ciphers`, `ssl_session_*`, `ssl_stapling*`, `ssl_dhparam` | — | — | Chấp nhận, không có tác dụng (chính sách hiện đại cố định, xem [Cấu hình](configuration.md#tls)). |
