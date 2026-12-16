# Biến

> English: [../en/variables.md](../en/variables.md)

Biến được viết `$name` hoặc `${name}` trong các tham số chấp nhận biến (`return`, `rewrite`, `set`, `if`,
nguồn của `map`/`geo`, `proxy_pass`, `proxy_set_header`, `add_header`, `log_format`, khoá cache, khoá giới hạn, …).
Biến không xác định hoặc chưa được đặt sẽ có giá trị là chuỗi rỗng. Các biến do `set`, `map`, `geo`, `geoip2` định nghĩa
và các nhóm bắt của regex (`$1`…`$9`, nhóm có tên) cũng dùng được.

## Request

| Biến | Giá trị |
|---|---|
| `$host` | Host trong request (chữ thường, không có cổng), nếu không có thì là tên server |
| `$hostname` | Tên máy |
| `$scheme` | `http` hoặc `https` |
| `$https` | `on` với request TLS, nếu không thì rỗng |
| `$request_method` | Method |
| `$request` | `METHOD URI PROTOCOL` như khi nhận được |
| `$edge_request_masked` | Giống `$request` nhưng giá trị của các tham số query nhạy cảm được thay bằng `***` (xem [Log](logging.md#che-dữ-liệu-nhạy-cảm)) |
| `$request_uri` | URI gốc kèm chuỗi query |
| `$uri`, `$document_uri` | URI hiện tại đã chuẩn hoá (sau rewrite), không có query |
| `$args`, `$query_string` | Chuỗi query |
| `$is_args` | `?` khi có chuỗi query, nếu không thì rỗng |
| `$arg_<name>` | Tham số query `<name>` |
| `$http_<name>` | Header của request (`-` → `_`, chữ thường); `Cookie` lặp lại được nối bằng `; `, `X-Forwarded-For` bằng `, ` |
| `$cookie_<name>` | Giá trị cookie |
| `$content_type`, `$content_length` | Header của request |
| `$server_protocol` | `HTTP/1.0`, `HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0` |
| `$http2` | `h2` với HTTP/2 qua TLS, `h2c` với dạng không mã hoá, nếu không thì rỗng |
| `$http3` | `h3` với HTTP/3, nếu không thì rỗng |
| `$protocol` | `TCP`, hoặc `UDP` với HTTP/3 |
| `$request_id` | Mã định danh ngẫu nhiên 32 chữ số hex |
| `$request_body` | Body request khi đã được đọc vào bộ nhớ (đường có đệm) |
| `$request_length`, `$bytes_received` | Số byte nhận được cho request |

## Kết nối và server

| Biến | Giá trị |
|---|---|
| `$remote_addr`, `$remote_port` | Địa chỉ/cổng của client (sau khi xử lý IP thật) |
| `$binary_remote_addr` | Địa chỉ client dạng nhị phân (4 hoặc 16 byte) — khoá gọn cho các vùng giới hạn |
| `$realip_remote_addr`, `$realip_remote_port` | Địa chỉ/cổng của đầu TCP bên kia trước khi xử lý IP thật |
| `$proxy_add_x_forwarded_for` | `X-Forwarded-For` của request cộng thêm `$remote_addr` |
| `$server_addr`, `$server_port` | Địa chỉ/cổng cục bộ |
| `$server_name` | `server_name` đầu tiên của server được chọn |
| `$connection` | Số thứ tự của kết nối |
| `$connection_requests` | Số request trên kết nối này |
| `$edge_cdn` | `1` khi đầu bên kia nằm trong một danh sách IP CDN, nếu không thì rỗng |
| `$edge_cdn_name` | Tên của danh sách đó (tên file bỏ `.list`) |
| `$edge_fw_rule` | Id của luật tường lửa tuỳ biến đã khớp (xem [WAF](waf.md#luật-tường-lửa-tuỳ-biến)) |
| `$proxy_protocol_addr`, `$proxy_protocol_port` | Địa chỉ/cổng của client trong header PROXY protocol (`listen … proxy_protocol`); rỗng khi không có header hoặc với `UNKNOWN`/`LOCAL` |
| `$proxy_protocol_server_addr`, `$proxy_protocol_server_port` | Địa chỉ/cổng đích trong header PROXY protocol |
| `$edge_version` | Phiên bản hitechcloud-edge (ví dụ `1.4.0`) |
| `$pid` | Id tiến trình |

## TLS

| Biến | Giá trị |
|---|---|
| `$ssl_protocol` | `TLSv1.2`, `TLSv1.3` |
| `$ssl_cipher` | Bộ mã đã thoả thuận |
| `$ssl_server_name` | Tên SNI |
| `$ssl_curve` | Nhóm trao đổi khoá, `X25519MLKEM768`, `X25519`, `prime256v1`, `secp384r1` |
| `$ssl_early_data` | `1` khi request đến dưới dạng TLS early data, nếu không thì rỗng |
| `$ssl_client_verify` | `SUCCESS`, `FAILED:…` hoặc `NONE` |
| `$ssl_client_s_dn` | Subject DN của chứng chỉ client |
| `$ja4`, `$ja4_r` | Dấu vân tay JA4 của ClientHello TLS (đã băm / dạng thô); rỗng trên kết nối không mã hoá và HTTP/3. Chỉ đọc khi được tham chiếu. Từ 1.7.0. Xem [Dấu vân tay client](fingerprints.md) |

## File và FastCGI

| Biến | Giá trị |
|---|---|
| `$document_root`, `$realpath_root` | Thư mục gốc của location hiện tại |
| `$request_filename` | Đường dẫn file của URI hiện tại (root/alias) |
| `$fastcgi_script_name`, `$fastcgi_path_info` | Lấy từ `fastcgi_split_path_info` / `fastcgi_index` |
| `$remote_user` | Người dùng đã xác thực qua `auth_basic` |

## Upstream và response (dùng cho log)

| Biến | Giá trị |
|---|---|
| `$status` | Mã trạng thái response |
| `$body_bytes_sent`, `$bytes_sent` | Số byte đã gửi (body / tổng) |
| `$request_time`, `$session_time` | Số giây, độ phân giải mili giây |
| `$msec` | Thời điểm hiện tại, tính bằng giây kèm mili giây |
| `$time_local` | `15/Dec/2026:13:05:42 +0700` (múi giờ của máy) |
| `$time_iso8601` | `2026-12-15T13:05:42+07:00` (múi giờ của máy) |
| `$upstream_addr` | Địa chỉ peer đã dùng (`unix:/path` với unix socket) |
| `$upstream_status` | Mã trạng thái của upstream (`502`/`504` khi lỗi) |
| `$upstream_connect_time`, `$upstream_header_time`, `$upstream_response_time` | Số giây |
| `$upstream_cache_status` | `HIT`, `MISS`, `EXPIRED`, `UPDATING`, `STALE`, `BYPASS` |
| `$upstream_http_<name>` | Header response của upstream |
| `$sent_http_<name>` | Header response gửi tới client |
| `$proxy_host`, `$proxy_port` | Host và cổng ghi trong `proxy_pass` (`localhost` và rỗng với unix socket) |

## Nén, xác thực, truy vết (từ 1.5.0)

| Biến | Giá trị |
|---|---|
| `$edge_accept_encoding` | Kiểu nén tốt nhất client chấp nhận: `br`, `zstd`, `gzip` hoặc rỗng (xem [Nén](compression.md#micro-cache-và-kiểu-nén)) |
| `$jwt_claim_<name>` | Claim cấp ngoài cùng của JWT đã xác minh; `$jwt_header_alg`, `$jwt_header_kid`, `$jwt_header_typ` (xem [Xác thực](auth.md#jwt-module-httpauthjwt)) |
| `$oidc_claim_<name>` | Claim của phiên OpenID Connect (`auth_oidc`; mảng nối bằng dấu phẩy). Từ 1.7.0. Xem [Xác thực](auth.md#openid-connect-module-httpauthoidc) |
| `$crowdsec_decision` | `ban` / `captcha` với client có quyết định CrowdSec, `unavailable` khi bị `failure_mode=closed` từ chối, ngược lại rỗng. Từ 1.7.0. Xem [Chống bot](bot-protection.md) |
| `$bot_challenge`, `$bot_verified` | Kết quả `bot_challenge` (`passed`, `challenged`, `exempt` hoặc rỗng); `1` với client trong `bot_challenge_verified_ranges`. Từ 1.7.0 |
| `$otel_trace_id`, `$otel_span_id`, `$otel_parent_id`, `$otel_parent_sampled` | Trace của request; rỗng khi không truy vết (xem [OpenTelemetry](opentelemetry.md)) |

Biến GeoIP có tên do bạn khai báo trong khối `geoip2` (ví dụ `$geoip2_data_country_code`).
