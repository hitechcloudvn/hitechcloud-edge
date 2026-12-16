# Tra cứu directive

> English: [../en/directives.md](../en/directives.md)

Toàn bộ directive mà hitechcloud-edge 1.7.0 hỗ trợ, nhóm theo chủ đề. Viết tắt cho **ngữ cảnh**: `main`, `http`,
`server`, `location` (`loc`), `if`, `upstream`. "—" ở cột Mặc định nghĩa là "không đặt". Quy ước cú pháp được
giải thích trong [hướng dẫn đọc tài liệu](README.md#quy-ước).

Mọi directive được đối chiếu với sổ đăng ký directive ([Module](extensions.md#sổ-đăng-ký-directive)): tên không có
trong danh sách này và các directive cổ điển chưa được triển khai được báo bằng cảnh báo (hoặc lỗi khi đặt
`unknown_directives error;`) và bị bỏ qua. Các directive ghi *chấp nhận, không có tác dụng* chỉ được nhận diện để
tương thích (`-t --stats` liệt kê). Directive của các module đã biên dịch vào được `list-modules` liệt kê.

## Lõi và dòng lệnh

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `include <file or glob>;` | mọi ngữ cảnh | — | Chèn file vào đúng vị trí lúc đọc cấu hình (đường dẫn tương đối tính từ thư mục cấu hình). |
| `log_timezone local \| utc;` | main | `local` | Múi giờ của log daemon / log lỗi. `--log-timezone` ghi đè giá trị này. Xem [Log](logging.md). |
| `unknown_directives warn \| error \| ignore;` | main | `warn` | Cách báo directive không biết và chưa triển khai; `--unknown-directives` ghi đè giá trị này. Từ 1.5.0. Xem [Module](extensions.md#sổ-đăng-ký-directive). |
| `events { }` | main | — | Chấp nhận, không có tác dụng. |
| `http { }` | main | — | Bắt buộc, đúng một lần. |
| `worker_processes`, `pid`, `error_log`, `load_module`, `user`… | main | — | Chấp nhận, không có tác dụng (dùng `--threads`, `--pid`, `--error-log`). |

## Server và socket lắng nghe

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `server { }` | http | — | Server (máy chủ ảo). |
| `listen <addr>[:port] [ssl] [http2] [quic] [default_server] [proxy_protocol];` | server | `*:80` | Socket lắng nghe. `proxy_protocol`: kết nối phải bắt đầu bằng header PROXY protocol v1/v2 (chỉ TCP). Các tham số khác được chấp nhận, không có tác dụng. Xem [Cấu hình](configuration.md#listen). |
| `server_name <name>…;` | server | `""` | Tên chính xác, `*.wildcard`, `.domain`, `prefix.*`, `~regex`. Tên đầu tiên là `$server_name`. |
| `http2 on \| off;` | http, server | `off` | Cung cấp HTTP/2 qua ALPN trên socket TLS; trên socket không mã hoá (hoặc `listen … http2`), nhận HTTP/2 prior knowledge (h2c) bên cạnh HTTP/1.1 (từ 1.6.1). |
| `h2c_upgrade on \| off;` | http, server | `off` | Nhận thêm bắt tay HTTP/1.1 `Upgrade: h2c` trên socket không mã hoá có HTTP/2 (request đầu của kết nối, không có body). Từ 1.6.1. Xem [Cấu hình](configuration.md). |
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
| `split_clients <key> $<var> { <percent>% <value>; … * <value>; }` | http | — | Chia theo phần trăm bằng MurmurHash2 của key (cùng nhóm như server cổ điển); phát hành canary. Từ 1.6.0. Xem [Chia lưu lượng](traffic.md). |

## Kiểm soát truy cập

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `allow <cidr> \| all;` / `deny <cidr> \| all;` | http, server, loc, if | — | Luật khớp đầu tiên được áp dụng; dùng cấp trong cùng có luật; bị từ chối → 403. |
| `limit_except <method>… { allow …; deny …; }` | loc | — | Luật áp dụng cho các method không được liệt kê (`GET` bao gồm `HEAD`). |
| `auth_basic <realm> \| off;` | http, server, loc, if | `off` | Xác thực HTTP basic (kiểm tra sau `allow`/`deny`). |
| `auth_basic_user_file <file>;` | http, server, loc, if | — | File htpasswd: `$apr1$`, bcrypt `$2y$`/`$2b$`/`$2a$`, `{SHA}`, `{PLAIN}`. Được đọc lại khi file thay đổi. |
| `auth_request <uri> \| off;` | http, server, loc | — | Sub-request quyết định truy cập: 2xx cho phép, 401 (kèm `WWW-Authenticate` của nó) và 403 được chuyển tiếp, mọi mã khác 500. Từ 1.5.0. Xem [Xác thực](auth.md#auth_request). |
| `auth_request_set $<var> <value>;` | http, server, loc | — | Gán biến từ kết quả sub-request (`$upstream_http_*`, `$upstream_status`). Từ 1.5.0. |
| `forward_auth <url> [copy_headers=…] [cache=…] [cache_key=…] [timeout=…] \| off;` | http, server, loc | — | Dịch vụ xác thực bên ngoài; lần từ chối của nó (chuyển hướng, 401…) được gửi lại client. Module `http.auth.forward`, từ 1.5.0. Xem [Xác thực](auth.md#forward_auth-module-httpauthforward). |
| `auth_jwt <realm> [token=…] \| off;` và `auth_jwt_key_file`, `auth_jwt_key_url`, `auth_jwt_algorithms`, `auth_jwt_issuer`, `auth_jwt_audience`, `auth_jwt_leeway`, `auth_jwt_claim_set`, `auth_jwt_claim_header`, `auth_jwt_decrypt_key_file`, `auth_jwt_allow_unsigned_jwe` | http, server, loc | — | Kiểm tra JSON Web Token (HS/RS/PS/ES/EdDSA, JWKS có xoay khoá, claim vào biến/header). Module `http.auth.jwt`, từ 1.5.0. Xem [Xác thực](auth.md#jwt-module-httpauthjwt). |
| `ext_authz grpc://<host>:<port> \| grpcs://<host>[:port] \| http[s]://<host>[:port][/prefix] \| off [timeout=200ms] [failure_mode_allow=on\|off] [with_request_body=<size>] [include_peer_certificate=off] [allowed_upstream_headers=<name>,…];` | http, server, loc | — | Quyền truy cập do dịch vụ phân quyền gRPC tương thích Envoy quyết định (`envoy.service.auth.v3.Authorization/Check`). Module `http.auth.ext_authz`, từ 1.7.0. Xem [Dịch vụ ngoài](external-services.md#ext_authz). |
| `ext_authz_context <key> <template>;` | http, server, loc | — | Thêm một mục vào `context_extensions` của `CheckRequest` (dùng được biến; lặp được). Từ 1.7.0. |
| `ext_proc grpc://<host>:<port> \| grpcs://<host>[:port] \| off [timeout=200ms] [failure_mode_allow=on\|off] [request_header_mode=send\|skip] [response_header_mode=send\|skip] [request_body_mode=none\|buffered] [response_body_mode=none] [max_body=1m];` | http, server, loc | — | Request và response được thay đổi bởi bộ xử lý ngoài gRPC tương thích Envoy (`envoy.service.ext_proc.v3.ExternalProcessor/Process`). Module `http.ext_proc`, từ 1.7.0. Xem [Dịch vụ ngoài](external-services.md#ext_proc). |
| `oidc_provider <name> issuer=<url> client_id=<id> client_secret_file=<file> […];` | http | — | Một nhà cung cấp OpenID Connect (discovery, code flow + PKCE). Module `http.auth.oidc`, từ 1.7.0. Xem [Xác thực](auth.md#openid-connect-module-httpauthoidc). |
| `oidc_cookie_key_file <file>;` | http | ngẫu nhiên theo tiến trình (cảnh báo) | Khoá 32 byte của cookie phiên được mã hoá. Từ 1.7.0. |
| `auth_oidc <provider> \| off;` và `auth_oidc_claim_header <Header> <claim>;`, `auth_oidc_require <claim> <value>…;` | http, server, loc | — | Yêu cầu phiên OpenID Connect (trình duyệt được chuyển tới nhà cung cấp, client khác nhận 401); claim vào header request; giá trị claim bắt buộc (403). Từ 1.7.0. |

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
| `proxy_pass http[s]://<host or upstream>[:port][/uri];` / `proxy_pass http://unix:<path>:[/uri];` | loc, if | — | Chuyển tiếp tới một upstream; dạng `unix:` kết nối tới unix domain socket (từ 1.5.0). |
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
| `proxy_method <method>;` | http, server, loc | method của client | Method của request tới upstream (cho phép biến; rỗng = của client). Từ 1.6.1. |
| `proxy_set_body <value>;` | http, server, loc | — | Body gửi upstream thay cho body của client (cho phép biến; request đi đường có đệm). Từ 1.6.1. |
| `proxy_bind <address>[:port] [transparent] \| off;` | http, server, loc | — | Địa chỉ nguồn của kết nối tới upstream (cho phép biến; giá trị rỗng = không bind; `transparent` bind địa chỉ không thuộc máy, cần `CAP_NET_ADMIN`). Từ 1.6.1. |
| `proxy_ssl_certificate <file>;`, `proxy_ssl_certificate_key <file>;` | http, server, loc | — | Chứng chỉ client trình cho upstream HTTPS (chuỗi PEM và khoá, kiểm khớp khi nạp; cho phép biến). Từ 1.6.1. |
| `proxy_limit_rate <rate>;` | http, server, loc | `0` | Số byte/giây đọc từ upstream cho một response (`0` = không giới hạn). Từ 1.6.1. |
| `proxy_next_upstream error \| timeout \| invalid_header \| http_500 \| http_502 \| http_503 \| http_504 \| http_403 \| http_404 \| http_429 \| non_idempotent \| off …;` | http, server, loc | `error timeout` | Những lỗi chuyển request sang peer kế tiếp. `POST`/`PATCH`/`LOCK` đã gửi chỉ được thử lại khi có `non_idempotent`; bất kỳ `http_*` nào cũng khiến body request được đệm. Từ 1.4.0 (trước đó: cố định, không thử lại khi quá thời gian chờ). Xem [Cấu hình](configuration.md#thử-lại-proxy_next_upstream). |
| `proxy_next_upstream_tries <n>;` | http, server, loc | bằng số peer, tối đa `3` | Số lần thử tối đa, tính cả lần đầu (`0` = mỗi peer một lần; không bao giờ quá 16). Mặc định từ 1.5.0 (trước đó: không giới hạn). |
| `proxy_next_upstream_timeout <time>;` | http, server, loc | `proxy_read_timeout` | Không bắt đầu lần thử mới sau khoảng thời gian này kể từ lần thử đầu (`0` = không giới hạn). Mặc định từ 1.5.0 (trước đó: không giới hạn). |
| `proxy_buffering on \| off;` | http, server, loc | `on` | `on`: response có thể được đọc trước so với client chậm, tối đa `proxy_buffers`; `off` (hoặc upstream gửi `X-Accel-Buffering: no`): không giữ lại gì, nén flush từng chunk. Không bao giờ làm chậm byte đầu tiên. Từ 1.6.0 (trước đó: không tác dụng). Xem [Cấu hình](configuration.md). |
| `proxy_buffers <number> <size>;` | http, server, loc | 4 chunk | Lượng đọc trước mỗi response khi `proxy_buffering on` (`number × size`, tối đa 32 MiB; dưới 128 KiB thì giữ độ sâu mặc định). Từ 1.6.0. |
| `proxy_read_ahead_limit <size>;` | http, server, loc | `256m` | Tổng lượng đọc trước mà mọi response của tiến trình được giữ cùng lúc; response nào vượt thì giữ độ sâu mặc định (đếm ở `hitechcloud_edge_proxy_read_ahead_limited_total`; đang dùng: `hitechcloud_edge_proxy_read_ahead_bytes`). `0` = không đọc trước quá độ sâu mặc định. Từ 1.6.0. |
| `mirror <uri> \| off;` | http, server, loc | `off` | Gửi bản sao mỗi request chính tới một location nội bộ; câu trả lời bị bỏ. Từ 1.6.0. Xem [Chia lưu lượng](traffic.md). |
| `mirror_request_body on \| off;` | http, server, loc | `on` | Bản sao có kèm body request hay không (body được đọc trước khi request đi tiếp). Từ 1.6.0. |
| `proxy_ssl_sigalgs <list>;` | http, server, loc | mặc định của backend | Thuật toán chữ ký đề xuất với upstream TLS, ví dụ `ed25519:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:mldsa65`. |
| `proxy_ssl_conf_command SignatureAlgorithms <list>;` | http, server, loc | — | Giống `proxy_ssl_sigalgs` (các lệnh khác bị từ chối). |
| `proxy_ssl_verify on \| off;` | http, server, loc | `on` | Xác minh chuỗi chứng chỉ và tên của upstream TLS (từ 1.4.0; trước đó không bao giờ xác minh). Xem [Cấu hình](configuration.md#xác-minh-tls-upstream). |
| `proxy_ssl_trusted_certificate <file.pem>;` | http, server, loc | kho tin cậy của hệ thống | Các chứng chỉ CA dùng để xác minh thay cho kho của hệ thống. |
| `proxy_ssl_name <name>;` | http, server, loc | host của `proxy_pass` | Tên gửi trong SNI và được xác minh. Không hỗ trợ biến. |
| `proxy_ssl_trusted_public_key <file.pem>…;` | http, server, loc | — | Chỉ chấp nhận các khoá công khai thô này (RFC 7250, TLS 1.3) từ upstream; thay cho việc xác minh chuỗi chứng chỉ. |
| `proxy_cookie_domain off \| <domain> <replacement>;` | http, server, loc | — | Viết lại thuộc tính `Domain` của `Set-Cookie` từ upstream (không phân biệt hoa thường, bỏ qua dấu chấm đầu; `~regex` với `$1`…). Từ 1.5.0. |
| `proxy_cookie_path off \| <path> <replacement>;` | http, server, loc | — | Thay tiền tố `Path` (regex `~`/`~*` trên toàn giá trị). Từ 1.5.0. |
| `proxy_cookie_flags off \| <name \| ~regex \| ~> [secure] [httponly] [samesite=strict\|lax\|none] [nosecure] [nohttponly] [nosamesite];` | http, server, loc | — | Thêm, đổi hoặc bỏ cờ cookie; `~` đứng một mình khớp mọi cookie. Directive khớp đầu tiên được áp dụng; cấp không có dòng riêng thì thừa kế. Từ 1.5.0. |
| `proxy_cache`, `proxy_cache_*`, `proxy_no_cache`, `proxy_ignore_headers` | | | Xem [Cache](#cache). |

Các directive `proxy_ssl_*` khác (`proxy_ssl_protocols`, `proxy_ssl_session_reuse`…) được chấp nhận, không có tác
dụng. Vẫn chưa hiện thực (cảnh báo khi nạp): `proxy_store`.

## Khối upstream

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `upstream <name> { }` | http | — | Nhóm peer. |
| `server <addr>[:port] \| unix:<path> [weight=N] [max_fails=N] [fail_timeout=T] [max_conns=N] [slow_start=T] [route=id] [backup] [down] [resolve] [service=name];` | upstream | `weight=1 max_fails=1 fail_timeout=10s` | Peer. `weight` 1–10000; `max_conns` giới hạn số request đang hoạt động (`0` = không giới hạn); `slow_start` tăng dần trọng số sau khi peer quay lại; `route=` là mã của peer cho `sticky` (từ 1.5.1); `resolve` (chỉ với tên host) phân giải lại tên sau mỗi `resolver_interval`, mỗi địa chỉ thành một peer. Các tham số khác bị từ chối. `unix:/path` (hoặc `unix:@abstract`) là peer unix domain socket (từ 1.5.0; hiện là `unix:/path` trong `$upstream_addr`). Xem [Cấu hình](configuration.md#upstream-và-cân-bằng-tải). |
| (không đặt phương pháp) | upstream | round-robin có trọng số mượt | Phương pháp mặc định. Mỗi khối chỉ một phương pháp (`load balancing method redefined`). Xem [Cấu hình](configuration.md#các-phương-pháp-cân-bằng-tải). |
| `least_conn;` | upstream | — | Ít request đang hoạt động nhất / trọng số; khi hoà thì luân phiên (round-robin có trọng số mượt). |
| `ip_hash;` | upstream | — | Băm địa chỉ client (ba octet đầu của IPv4, toàn bộ địa chỉ IPv6). |
| `hash <key> [consistent];` | upstream | — | Băm một khoá có biến (`$request_uri`, `$cookie_…`); `consistent`: vòng ketama, thêm hoặc bớt một peer chỉ dịch chuyển khoảng 1/n số khoá. |
| `random [two [least_conn \| least_time=header \| least_time=last_byte]];` | upstream | — | Peer ngẫu nhiên theo trọng số; `two`: peer tốt hơn trong hai peer ngẫu nhiên (mặc định `least_conn`). |
| `least_time header \| last_byte [inflight];` | upstream | — | Trung bình trượt thấp nhất của thời gian tới header / byte cuối × (số đang hoạt động + 1) / trọng số. |
| `health_check [interval=5s] [timeout=2s] [fails=2] [passes=1] [uri=/path] [port=N] [status=200-399] [host=name] [body=text] [tls] [tls_verify=on\|off] [tls_name=name] [tls_trusted_certificate=file];` | upstream | kiểm tra TCP mỗi 5 s, `fails=2 passes=1` | Kiểm tra sức khoẻ chủ động: kết nối TCP, hoặc HTTP/1.1 `GET` khi có `uri=`; `tls` (từ 1.5.1) chạy qua TLS (mặc định có xác minh). `rise=`/`fall=` là tên khác. Xem [Cấu hình](configuration.md#kiểm-tra-sức-khoẻ). |
| `sticky cookie <name> [expires=T\|max] [domain=D] [path=P] [httponly] [secure] [samesite=strict\|lax\|none];` | upstream | — | Giữ phiên bằng cookie do edge đặt. Xem [Cấu hình](configuration.md#giữ-phiên-sticky). |
| `sticky route $biến …;` | upstream | — | Biến khác rỗng đầu tiên chỉ ra peer (theo `route=`). Từ 1.5.1. |
| `sticky learn create=$upstream_cookie_<tên> lookup=$cookie_<tên> zone=<tên>:<cỡ> [timeout=1h] [header] [sync];` | upstream | `timeout=1h` | Học phiên do upstream tạo và giữ phiên trên peer đã tạo. Từ 1.5.1. |
| `queue <n> [timeout=60s];` | upstream, s-upstream | — | Request chờ peer dưới `max_conns` thay vì 502. Từ 1.5.1. Xem [Cấu hình](configuration.md#hàng-đợi-queue). |
| `resolver_interval <time>;` | http, upstream | `5s` | Chu kỳ tra lại tên của `server … resolve` (resolver của hệ thống). Xem [Cấu hình](configuration.md#phân-giải-lại-tên-host-resolve). |
| `keepalive <n>;` | upstream | `0` | Quyết định kích thước pool kết nối rỗi dùng chung (tổng của các nhóm, tối thiểu 1024); kết nối luôn được đưa vào pool. |
| `keepalive_timeout <time>;` | upstream | `60s` | Thời gian rỗi của các kết nối trong pool. |
| `keepalive_requests <n>;` | upstream | `1000` | Số request trên một kết nối upstream; request cuối được gửi kèm `Connection: close` (`0` = không giới hạn). |
| `keepalive_time <time>;` | upstream | `1h` | Thời gian sống tối đa của một kết nối upstream. |
| `outlier_detection [consecutive_errors=5] [consecutive_gateway_errors=N] [error_rate=P%] [latency=T] [min_requests=20] [window=10s] [base_ejection=30s] [max_ejection=300s] [max_ejected=50%];` | upstream, s-upstream | tắt | Loại tạm peer lỗi, trả 5xx hoặc chậm; không bao giờ loại cả nhóm. Từ 1.6.0. Xem [Cấu hình](configuration.md). |
| `circuit_breaker [max_requests=N] [max_pending=N] [max_retries=N];` | upstream, s-upstream | tắt | `max_requests`: từ chối request mới bằng 503 (stream: đóng phiên) khi nhóm đang có N request (1.6.0); `max_pending`: tối đa N request chờ trong `queue` của nhóm, thêm nữa nhận 503; `max_retries`: tối đa N request của nhóm cùng lúc thử lại sang peer khác (1.6.1). Xem [Cấu hình](configuration.md). |
| `service=<name>` (tham số của `server … resolve`) | upstream | — | Khám phá peer từ bản ghi DNS SRV. Từ 1.6.0. |
| `zone` | upstream | — | Chấp nhận, không có tác dụng (trạng thái nằm trong từng tiến trình). Mọi directive khác trong `upstream` đều bị từ chối. |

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

## gRPC

Từ 1.6.0. Xem [gRPC](grpc.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `grpc_pass grpc://host:port \| grpcs://host:port \| host:port \| <upstream>;` | loc, if | — | Proxy tới server gRPC qua HTTP/2 (h2c hoặc TLS); nhóm upstream dùng cân tải của nhóm. |
| `grpc_web on \| off;` | http, server, loc | `off` | Cầu nối gRPC-Web cho trình duyệt. |
| `grpc_set_header`, `grpc_pass_request_headers`, `grpc_hide_header`, `grpc_pass_header` | http, server, loc | như `proxy_*` | Header request / response. |
| `grpc_connect_timeout`, `grpc_read_timeout`, `grpc_send_timeout <time>;` | http, server, loc | `60s` | Thời gian chờ. |
| `grpc_next_upstream`, `grpc_next_upstream_tries`, `grpc_next_upstream_timeout` | http, server, loc | như `proxy_*` | Thử lại (thực tế chỉ lỗi kết nối). |
| `grpc_ssl_verify`, `grpc_ssl_trusted_certificate`, `grpc_ssl_name` | http, server, loc | verify `on` | Xác minh upstream `grpcs://`. |

`grpc_buffer_size`, `grpc_socket_keepalive`, `grpc_ssl_session_reuse`, `grpc_ssl_server_name`, `grpc_ssl_protocols`,
`grpc_ssl_ciphers` được chấp nhận, không tác dụng.

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `grpc_ssl_certificate <file>;`, `grpc_ssl_certificate_key <file>;` | http, server, loc | — | Chứng chỉ client trình cho upstream `grpcs://`. Từ 1.6.1. |
| `grpc_bind <address>[:port] [transparent] \| off;` | http, server, loc | — | Địa chỉ nguồn của kết nối tới upstream, như `proxy_bind`. Từ 1.6.1. |
| `grpc_intercept_errors on \| off;` | http, server, loc | `off` | Response upstream có mã HTTP từ 300 trở lên đi qua `error_page`; body request được đọc trước khi gọi (không dùng cho stream hai chiều tương tác). Từ 1.6.1. |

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
| `autoindex on \| off;` | http, server, loc | `off` | Liệt kê thư mục khi không có file `index`. Từ 1.5.0. Xem [Nén và liệt kê](compression.md#liệt-kê-thư-mục-autoindex). |
| `autoindex_format html \| json;` | http, server, loc | `html` | Định dạng danh sách. |
| `autoindex_exact_size on \| off;` | http, server, loc | `on` | Kích thước theo byte hoặc làm tròn (`1.2K`). |
| `autoindex_localtime on \| off;` | http, server, loc | `off` | Ngày theo giờ địa phương thay vì UTC. |
| `precompressed off \| <br \| zstd \| gzip>…;` | http, server, loc | `off` | Phục vụ `<file>.br` / `.zst` / `.gz` khi client chấp nhận kiểu nén. Từ 1.5.0. Xem [Nén](compression.md#file-nén-sẵn). |
| `gzip_static`, `brotli_static`, `zstd_static on \| off \| always;` | http, server, loc | `off` | Dạng cổ điển của `precompressed` cho một kiểu nén. Từ 1.5.0. |

Response tĩnh hỗ trợ `GET`, `HEAD` và `POST`, request `Range` một đoạn, `ETag`/`Last-Modified`, 304,
`If-Match`/`If-Unmodified-Since` (412) và `If-Range` (từ 1.5.0).

## Header response và bộ lọc body

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `add_header <name> <value> [always];` | http, server, loc, if | — | Thêm header response cho 200, 201, 204, 206, 301, 302, 303, 304, 307, 308 (mọi mã trạng thái nếu có `always`). Giá trị rỗng = không thêm. |
| `header [+\|?\|-]<tên> [<giá trị>];` | http, server, loc | — | Header response cho mọi mã trạng thái: đặt, `+` thêm, `?` chỉ khi chưa có, `-` xoá. Từ 1.5.0. Xem [Header](headers.md). |
| `request_header [-]<tên> [<giá trị>];` | http, server, loc | — | Đặt hoặc xoá header của request (biến, request tới upstream, FastCGI). Từ 1.5.0. |
| `cors <origin>… [credentials] [methods=…] [headers=…] [expose=…] [max_age=…];` | http, server, loc | — | CORS: edge trả lời preflight, thêm `Access-Control-*` cho origin được phép. Từ 1.5.0. |
| `security_headers [strict] [hsts=<s>\|off] [hsts_subdomains] [hsts_preload];` | http, server, loc | — | `nosniff`, `Referrer-Policy`, `X-Frame-Options`, HSTS trên HTTPS (+ COOP, Permissions-Policy với `strict`). Từ 1.5.0. |
| `alt_svc auto \| off \| "<giá trị>";` | http, server, loc | `off` | Header `Alt-Svc` quảng bá HTTP/3 (`auto`: cổng của `listen … quic`). Từ 1.5.0. |
| `gzip`, `brotli`, `zstd on \| off;` | http, server, loc, if | `off` | Nén response có mã 200/403/404 (brotli và zstd từ 1.5.0); kiểu nén thương lượng theo `Accept-Encoding`. Xem [Nén](compression.md). |
| `gzip_types`, `brotli_types`, `zstd_types <mime>… \| *;` | http, server, loc | `text/html` | Các kiểu được nén (`text/html` luôn được bao gồm). |
| `gzip_comp_level <1-9>;`, `brotli_comp_level <0-11>;`, `zstd_comp_level <1-19>;` | http, server, loc | `1`, `6`, `3` | Mức nén. |
| `gzip_min_length`, `brotli_min_length`, `zstd_min_length <bytes>;` | http, server, loc | `20` | `Content-Length` tối thiểu. |
| `gzip_proxied off \| any …;` | http, server, loc | `off` | Request có `Via` chỉ được nén khi có `any` (mọi kiểu nén). |
| `gzip_vary on \| off;` | http, server, loc | `off` | Thêm `Vary: Accept-Encoding` (luôn thêm khi bật brotli hoặc zstd). |
| `sub_filter <string> <replacement>;` | http, server, loc | — | Thay chuỗi nguyên văn, không phân biệt hoa thường, trong body response (chỉ body không nén). |
| `sub_filter_once on \| off;` | http, server, loc | `on` | Chỉ thay lần xuất hiện đầu tiên của mỗi chuỗi. |
| `sub_filter_types <mime>…;` | http, server, loc | `text/html` | Các kiểu được `sub_filter` xử lý. |
| `sub_filter_last_modified on \| off;` | http, server, loc | `off` | Giữ `Last-Modified` (nếu không thì bị xoá và `ETag` chuyển thành dạng yếu). |

Mọi response đều mang `Server: hitechcloud-edge` (không có phiên bản) và `Date`. Biến thể đã nén của file tĩnh được giữ
trong cache bộ nhớ 64 MiB (mỗi biến thể tối đa 2 MiB) để mỗi file chỉ bị nén một lần cho mỗi lần sửa đổi.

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
| `<p>_cache_revalidate on \| off;` | http, server, loc | `off` | Entry hết hạn có `ETag` / `Last-Modified` được xác thực lại bằng request có điều kiện; `304` thì phục vụ lại entry (`REVALIDATED`). Từ 1.6.0 (trước đó: không tác dụng). |
| `<p>_cache_purge <condition>…;` | http, server, loc | — | Khi một điều kiện khác rỗng và khác `0`, request xoá chính key của nó (`*` ở cuối: theo tiền tố) — `204`/`404`. Từ 1.6.0. Xem [Cache](caching.md). |

## Giới hạn tốc độ và kết nối

Xem [Giới hạn tốc độ](rate-limiting.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `limit_req_zone <key> zone=<name>:<size> rate=<n>r/s \| <n>r/m [backend=redis://[user@]host[:port][/db]] [backend_password_file=<file>] [backend_timeout=<time>] [backend_prefix=<string>] [sync];` | http | — | Vùng giới hạn tốc độ request. `backend=` giữ trạng thái trong Valkey/Redis, dùng chung cho mọi edge (dự phòng bằng trạng thái cục bộ khi backend không trả lời); `sync` được chấp nhận, không có tác dụng (cảnh báo). Backend từ 1.7.0. Xem [Giới hạn tốc độ](rate-limiting.md#chia-sẻ-một-vùng-giữa-các-tiến-trình-và-máy-backend). |
| `limit_req zone=<name> [burst=<n>] [nodelay \| delay=<n>];` | http, server, loc, if | — | Áp dụng giới hạn request. |
| `limit_req_status <code>;` | http, server, loc | `503` | Mã trạng thái cho request bị từ chối. |
| `limit_req_dry_run on \| off;` | http, server, loc | `off` | Chỉ đếm và ghi log. |
| `limit_conn_zone <key> zone=<name>:<size>;` | http | — | Vùng giới hạn request đồng thời. |
| `limit_conn <zone> <n>;` | http, server, loc, if | — | Áp dụng giới hạn đồng thời. |
| `limit_conn_status <code>;` | http, server, loc | `503` | Mã trạng thái cho request bị từ chối. |
| `limit_conn_dry_run on \| off;` | http, server, loc | `off` | Chỉ đếm và ghi log. |
| `limit_rate <rate>;` | http, server, loc, if | `0` | Số byte/giây gửi cho client của một response (cho phép biến; `set $limit_rate …` và `X-Accel-Limit-Rate` của upstream được ưu tiên). Từ 1.6.1. Xem [Giới hạn tốc độ](rate-limiting.md). |
| `limit_rate_after <size>;` | http, server, loc, if | `0` | Số byte gửi tốc độ tối đa trước khi `limit_rate` áp dụng. Từ 1.6.1. |

## WAF

Xem [WAF và luật tường lửa](waf.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `modsecurity on \| off;` | http, server, loc, if | `off` | Kiểm tra request bằng ModSecurity v3. Bị `-t` từ chối ở bản build không có ModSecurity. |
| `modsecurity_rules_file <file>;` | http, server, loc | — | Nạp một file luật (ví dụ phần thiết lập OWASP CRS). |
| `modsecurity_rules '<rules>';` | http, server, loc | — | Luật viết trực tiếp. |
| `modsecurity_rules_remote` | — | — | Bị từ chối (không hỗ trợ). |
| `crowdsec_lapi <url> api_key_file=<file> [interval=10s] [timeout=5s] [failure_mode=open\|closed] [max_stale=<time>];` | http | — | CrowdSec Local API có luồng quyết định được kéo về. Module `http.security.crowdsec`, từ 1.7.0. Xem [Chống bot](bot-protection.md). |
| `crowdsec on \| off;` | http, server, loc | `off` | Kiểm tra địa chỉ client theo các quyết định CrowdSec. Từ 1.7.0. |
| `crowdsec_status <code>;` | http, server, loc | `403` | Mã trạng thái gửi cho client bị cấm. Từ 1.7.0. |
| `bot_challenge off \| js \| pow [difficulty=<bits>];` | http, server, loc, if | `off` | Thử thách JavaScript / proof-of-work với cookie thông hành được ký. Module `http.security.challenge`, từ 1.7.0. Xem [Chống bot](bot-protection.md). |
| `bot_challenge_status`, `bot_challenge_ttl`, `bot_challenge_secret_file` (http), `bot_challenge_exempt`, `bot_challenge_verified_ranges` | http, server, loc | `403`, `1h`, —, —, — | Mã trạng thái của thử thách, thời hạn cookie, khoá HMAC, miễn trừ, dải IP crawler đã xác minh. Từ 1.7.0. |
| `ja4 on \| off;` | http | `off` | Đọc TLS ClientHello cho trường firewall `tls.ja4` kể cả khi cấu hình không dùng `$ja4` / `$ja4_r`. Từ 1.7.0. Xem [Dấu vân tay client](fingerprints.md). |

## Log

Xem [Log](logging.md).

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `log_format <name> [escape=default \| json \| none] <string>…;` | http | `combined` định nghĩa sẵn | Định dạng access log. |
| `access_log <path> [<format>] [if=<condition>] \| off;` | http, server, loc, if | `/var/log/hitechcloud-edge/access.log combined` | File access log (cho phép biến trong đường dẫn); các tham số ghi đệm (`buffer=`, `flush=`, `gzip`) được chấp nhận, không có tác dụng. |

## OpenTelemetry

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `otel_exporter <url> [protocol=http\|grpc] [interval=…] [batch_size=…] [queue=…] [timeout=…] [header=…] [metrics=on] [metrics_interval=…];` | http | — | Exporter OTLP cho span (và metrics). Từ 1.5.0. Xem [OpenTelemetry](opentelemetry.md). |
| `otel_service_name <name>;` / `otel_resource_attr <key> <value>;` | http | `hitechcloud-edge` | Thuộc tính resource. |
| `otel_trace on \| off \| <template>;` | http, server, loc | `off` | Truy vết request của phạm vi này. |
| `otel_trace_context ignore \| extract \| inject \| propagate;` | http, server, loc | `ignore` | W3C `traceparent` từ client / tới upstream. |
| `otel_sample_ratio <0..1>;` | http, server, loc | `1` | Lấy mẫu trace mới (trace được tiếp tục theo cờ của client). |
| `otel_span_name <template>;` / `otel_span_attr <key> <template>;` | http, server, loc | `<METHOD> <location>` | Tên span và thuộc tính bổ sung. |

## TLS

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `ssl_certificate <file>;` | http, server | — | Chuỗi chứng chỉ PEM; có thể lặp lại (ghép cặp theo thứ tự với khoá). |
| `ssl_certificate_key <file>;` | http, server | — | Khoá riêng PEM. |
| `ssl_protocols <TLSv1.2 \| TLSv1.3>…;` | http, server | `TLSv1.2 TLSv1.3` | Các phiên bản được phép. |
| `ssl_verify_client off \| on \| optional;` | http, server | `off` | Kiểm tra chứng chỉ client (mọi giá trị khác `off` và `on` đều hoạt động như `optional`). |
| `ssl_client_certificate <file>;` | http, server | — | Chứng chỉ CA để kiểm tra client (bắt buộc khi dùng `ssl_verify_client`). |
| `ssl_reject_handshake on \| off;` | http, server | `off` | Từ chối bắt tay TLS cho server này (theo tên, hoặc là server mặc định cho tên lạ); server như vậy không cần chứng chỉ. Từ 1.6.1. |
| `ssl_session_tickets on \| off;` | http, server | `off` | Session ticket không trạng thái (khoá dùng chung giữa các tiến trình trên máy, xoay mỗi 12 giờ). Từ 1.6.0 (trước: chấp nhận, không tác dụng). Xem [Cấu hình](configuration.md). |
| `ssl_session_ticket_key <file>;` | http, server | khoá tự động | File khoá 48 hoặc 80 byte; file đầu mã hoá, mọi file đều giải mã. Từ 1.6.0. |
| `ssl_session_timeout <time>;` | http, server | `5m` | Thời hạn gợi ý của ticket. Từ 1.6.0. |
| `ssl_stapling on \| off;` | http, server | `off` | OCSP stapling, lấy nền. Từ 1.6.0. Xem [Cấu hình](configuration.md). |
| `ssl_stapling_verify on \| off;`, `ssl_trusted_certificate <file>;`, `ssl_stapling_responder <url>;`, `ssl_stapling_file <file>;` | http, server | `off`, —, theo chứng chỉ, — | Kiểm chữ ký response, chứng chỉ issuer, đổi responder, response từ file. Từ 1.6.0. |
| `acme_on_demand on \| off;` | server | `off` | Đặt chứng chỉ ngay trong lúc bắt tay cho tên chưa có; cần `acme_on_demand_allow` và/hoặc `acme_on_demand_ask`. Từ 1.6.0. Xem [ACME](acme.md). |
| `acme_on_demand_allow`, `acme_on_demand_ask`, `acme_on_demand_rate`, `acme_on_demand_timeout` | http, server | —, —, `10/m burst=10 max=1000`, `30s` | Ai được cấp chứng chỉ, tốc độ và trần, thời gian bắt tay chờ. Từ 1.6.0. |
| `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_prefer_server_ciphers`, `ssl_session_cache`, `ssl_dhparam` | — | — | Chấp nhận, không có tác dụng (chính sách hiện đại cố định, xem [Cấu hình](configuration.md#tls)). |
| `acme on \| off \| <tên>…;` | server | — | Chứng chỉ tự động cho các tên của server (thay `ssl_certificate`). Từ 1.5.0. Xem [ACME](acme.md). |
| `acme_ca <url> [root=…] [eab_kid=… eab_hmac_key=…];` | http | `letsencrypt` | CA ACME (lặp lại được, thử theo thứ tự). |
| `acme_email`, `acme_storage`, `acme_renew_before`, `acme_key_type`, `acme_hook` | http | xem [ACME](acme.md) | Liên hệ tài khoản, thư mục lưu trữ, khoảng gia hạn khi không có ARI, loại khoá, chương trình sự kiện. |
| `acme_challenge`, `acme_dns <provider> key=value…`, `acme_dns_propagation` | http, server | `http-01 tls-alpn-01` | Loại challenge, nhà cung cấp DNS cho `dns-01` (cpanel, cloudflare, rfc2136, exec), thời gian chờ lan truyền. |

## Điều khiển: admin API và sự kiện

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `admin_api unix:<đường dẫn> \| <địa chỉ loopback>:<cổng> token=file:<đường dẫn> \| token=env:<tên>;` | main | tắt | Admin API cục bộ. Từ 1.5.0. Xem [Admin API](admin-api.md). |
| `admin_audit_log <file>;` | main | `/var/log/hitechcloud-edge/admin-audit.log` | Mỗi thay đổi qua API một dòng JSON. |
| `admin_reload_command <chương trình> [tham số…];` | main | — | Lệnh `POST /reload` chạy (ví dụ lệnh reload của trình quản lý dịch vụ). |
| `event_sink log \| exec <chương trình> \| webhook <url> [events=…] [timeout=…] [retries=…] [header=N:V] [secret=…];` | main | — | Chuyển sự kiện, lặp được. Từ 1.5.0. Xem [Event bus](events.md). |

## WebAssembly (feature `wasm`)

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `wasm_plugin <tên> <file> sha256=<hex> [memory=] [timeout=] [fuel=] [vm_config=] [instances=] [http_calls=host:cổng,…];` | http | — | Nạp module proxy-wasm đã ghim; `http_calls=` cho phép đích của `proxy_http_call` (1.5.1). Từ 1.5.0. Xem [Bộ lọc WebAssembly](wasm.md). |
| `wasm_filter <tên> [config=] [fail=closed\|open] [vars=…] [body=off\|request\|response\|both] [body_limit=1m] \| off;` | http, server, loc | — | Chạy plugin trên request và response; lặp được. `body=`/`body_limit=` từ 1.5.1. |

## Stream (TCP/UDP)

Ngữ cảnh `stream` = khối `stream`, `s-server` = server trong đó, `s-upstream` = upstream trong đó. Directive đặt được ở
`stream` và `s-server` được kế thừa bởi server không tự đặt. Xem [Proxy TCP và UDP](stream.md). Từ 1.5.0.

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `stream { }` | main | — | Khối proxy TCP/UDP. |
| `server { }`, `upstream <tên> { }` | stream | — | Một dịch vụ lắng nghe; một nhóm peer. |
| `listen <địa chỉ> [udp] [ssl] [reuseport] [proxy_protocol];` | s-server | — | Socket lắng nghe (mỗi socket một server). |
| `proxy_pass <nhóm \| host:cổng \| unix:đường dẫn \| $biến>;` | s-server | — | Đích đến. |
| `return <chuỗi>;` | s-server | — | Gửi chuỗi rồi đóng. |
| `proxy_connect_timeout`, `proxy_timeout` | stream, s-server | `60s`, `10m` | Thời gian chờ kết nối; thời gian rảnh của phiên. |
| `proxy_next_upstream on \| off;`, `proxy_next_upstream_tries <n>;`, `proxy_next_upstream_timeout <thời gian>;` | stream, s-server | `on`, `0`, `0` | Thử peer kế tiếp khi kết nối lỗi. |
| `proxy_protocol on \| off;`, `proxy_protocol_version 1 \| 2;` | stream, s-server | `off`, `1` | Gửi header PROXY protocol tới upstream. |
| `proxy_responses <n>;` | stream, s-server | — | UDP: số câu trả lời rồi kết thúc phiên. |
| `ssl_preread on \| off;`, `preread_timeout <thời gian>;` | stream, s-server | `off`, `30s` | Đọc ClientHello TLS (`$ssl_preread_*`). |
| `limit_conn_zone <khoá> zone=<tên>:<cỡ>;`, `limit_conn <zone> <n>;` | stream; stream, s-server | — | Số phiên đồng thời mỗi khoá. |
| `allow`, `deny` | stream, s-server | — | Luật truy cập theo địa chỉ. |
| `log_format <tên> <chuỗi>…;`, `access_log <file> [định dạng] \| off;` | stream; stream, s-server | `basic`, không có | Access log của stream. |
| `map <nguồn> $<biến> { }` | stream | — | Ánh xạ cho biến stream (`hostnames`, wildcard, regex). |
| `geo [<nguồn>] $<biến> { }` | stream | nguồn `$remote_addr` | Giá trị theo mạng của client (tiền tố dài nhất). Từ 1.5.1. |
| `proxy_ssl on \| off;` | stream, s-server | `off` | TLS tới upstream (TCP). Từ 1.5.1. |
| `proxy_ssl_verify on \| off;`, `proxy_ssl_trusted_certificate <file>;`, `proxy_ssl_name <tên>;`, `proxy_ssl_server_name on \| off;` | stream, s-server | `on`, kho hệ thống, host của `proxy_pass`, `on` | Xác minh chứng chỉ upstream và tên gửi đi (SNI). Từ 1.5.1. |
| `proxy_ssl_certificate <file>;`, `proxy_ssl_certificate_key <file>;`, `proxy_ssl_protocols …;` | stream, s-server | —, —, `TLSv1.2 TLSv1.3` | Chứng chỉ client; phiên bản giao thức. Từ 1.5.1. |
| `proxy_upload_rate <tốc độ>;`, `proxy_download_rate <tốc độ>;` | stream, s-server | `0` (không giới hạn) | Byte mỗi giây cho mỗi phiên (hậu tố `k`/`m`, được dùng biến). Từ 1.5.1. |
| `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols` | stream, s-server | — | Kết thúc TLS cho `listen … ssl`. |
| `server <địa chỉ> [tham số]`, `hash <khoá> [consistent]`, `least_conn`, `random [two [least_conn]]`, `health_check`, `resolver_interval`, `queue` | s-upstream | — | Như upstream HTTP (`queue`: chỉ TCP). |
| `tcp_nodelay`, `proxy_buffer_size`, `preread_buffer_size`, `resolver`, `ssl_ciphers`, `ssl_session_*`, `proxy_ssl_ciphers`, `proxy_ssl_session_reuse`, `proxy_ssl_verify_depth`, `zone` | stream, s-server, s-upstream | — | Chấp nhận, không tác dụng. |
| `proxy_bind <address>[:port] [transparent] \| off;` | stream, s-server | — | Địa chỉ nguồn của kết nối tới upstream (TCP và UDP; cho phép biến). Từ 1.6.1. |
