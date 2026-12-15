# Xử lý sự cố / Hỏi đáp

> English: [../en/troubleshooting.md](../en/troubleshooting.md)

## Các bước đầu tiên

1. `sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf` — cấu hình có nạp được không?
2. `systemctl status hitechcloud-edge` và `tail -n 100 /var/log/hitechcloud-edge/daemon.log` — lỗi khởi động, lỗi
   upstream, từ chối do giới hạn.
3. `curl -sv -o /dev/null --resolve example.com:443:127.0.0.1 https://example.com/` — thử host ngay trên máy, bỏ qua
   DNS và CDN.
4. `curl -s 127.0.0.1:9180/metrics | grep hitechcloud_edge_` — các bộ đếm (nếu có đặt `--metrics`).

Để xem chi tiết hơn tạm thời, chạy một instance thử với `RUST_LOG=info` (hoặc `debug`) và `--port-offset` (xem
[Vận hành](operations.md#chạy-instance-thử-song-song-với-production)).

## Thông báo khi kiểm tra cấu hình

| Thông báo | Nguyên nhân / cách khắc phục |
|---|---|
| `no "http" block` | file không có `http { }` |
| `"http" directive is duplicate` | có hai khối `http` (thường do `include`) |
| `invalid number of arguments in "…"` | sai số lượng đối số — xem [Tham chiếu directive](directives.md) |
| `host not found in upstream "…"` | tên host trong `server` hoặc `proxy_pass` không phân giải được lúc nạp cấu hình (với `server … resolve` đây chỉ là cảnh báo và nhóm bắt đầu rỗng) |
| `"resolve" needs a host name, not an address` | `resolve` trên dòng `server` có địa chỉ IP; hãy bỏ tham số này |
| `invalid resolver_interval` | `resolver_interval` phải là thời gian dương (`5s`, `1m`) |
| `invalid value in "proxy_ssl_verify" (on or off)` / `variables are not supported in "proxy_ssl_name"` | dùng `on`/`off`; viết tên trực tiếp, không dùng biến |
| `"…" is not supported in upstream` | một directive chưa được hỗ trợ trong `upstream` (ví dụ `queue`) |
| `load balancing method redefined` | hai phương pháp (`least_conn`, `hash`, `random`…) trong cùng một `upstream`; chỉ giữ một |
| `only "sticky cookie <name>" is supported` | `sticky route` / `sticky learn`; dùng `sticky cookie` |
| `invalid parameter "…"` | tham số không xác định trong `server` của upstream, `limit_req_zone`, cờ của `rewrite`… |
| `geo "ranges" is not supported` / `geoip2 source= is not supported` | tuỳ chọn không được hỗ trợ; hãy bỏ chúng |
| `modsecurity_rules_remote is not supported` | tải luật về và dùng `modsecurity_rules_file` |
| `"modsecurity on": this build of hitechcloud-edge has no ModSecurity support` | binary musl/macOS/FreeBSD hoặc bản build với `--no-default-features`; dùng gói glibc hoặc bỏ `modsecurity on` |
| `invalid value "…" in "log_timezone"` | chỉ nhận `local` và `utc` |
| `firewall rules: <file>:<line>: …` | lỗi cú pháp trong một file `.rules` |
| `[warn] unknown directive "…" (did you mean "…"?); ignored` | gõ sai tên hoặc edge không có directive đó: sửa tên hoặc bỏ đi; `unknown_directives error;` biến cảnh báo thành lỗi |
| `[warn] directive "…" is not implemented …; ignored` | directive cổ điển mà hành vi chưa có (ví dụ `mirror`): đạt mục tiêu bằng cách khác, hoặc xem [tham chiếu directive](directives.md) của phiên bản đang dùng |
| `"…" directive is not allowed in … context` | directive đặt sai cấp; với directive của module đây là lỗi |
| `acme: certificate_failed "…": … order is Invalid: …` | CA không xác minh được: tên không trỏ về máy này, cổng 80 (HTTP-01) hoặc 443 (TLS-ALPN-01) bị chặn, hoặc nhà cung cấp DNS lỗi; kiểm `acme_challenge`, tường lửa phía trước máy, hoặc dùng `dns-01`. Lần thử sau bị lùi (1 phút … 6 giờ) |
| trình duyệt cảnh báo chứng chỉ "hitechcloud-edge ACME placeholder" | chứng chỉ thật chưa được cấp (hoặc mọi đơn đều lỗi): đọc các dòng `acme:` trong log daemon và `hitechcloud_edge_acme_orders_total` |
| `pingora_proxy: custom was called on an empty on_custom` (warn) | ghi một lần mỗi lần CA xác minh TLS-ALPN-01; vô hại |

## Câu hỏi về hành vi

**Một directive dường như không có tác dụng.** Có thể đó là directive được chấp nhận nhưng bị bỏ qua (xem [Tham chiếu
directive](directives.md)), hoặc nó bị che do kế thừa: một `add_header`, `proxy_set_header` hoặc `error_page` ở cấp
trong sẽ thay thế toàn bộ các directive cùng loại ở cấp ngoài.

**502 Bad Gateway.** Không kết nối được tới peer nào (kết nối bị từ chối, DNS đổi sau khi khởi động — tên host được
phân giải lúc nạp cấu hình trừ khi dùng `server … resolve`, nên hãy nạp lại sau khi đổi địa chỉ backend). Kiểm tra các
dòng `upstream … failed` trong log daemon và `hitechcloud_edge_upstream_peer_healthy`. Với `resolve`, `no live
upstreams` và `hitechcloud_edge_upstream_peers` = 0 nghĩa là tên (chưa) phân giải được; cảnh báo `cannot resolve` cho
biết lỗi DNS.

**Một peer không bao giờ nhận lưu lượng.** Kiểm tra metric của nó: `hitechcloud_edge_upstream_peer_up` = 0 nghĩa là
lúc này peer không thể được chọn — `hitechcloud_edge_upstream_peer_healthy` = 0 (kiểm tra chủ động lỗi: xem
`hitechcloud_edge_upstream_peer_health_checks_total{result="failed"}`; `health_check uri=` trỏ vào cổng TLS hoặc
`status=`/`body=` không khớp câu trả lời), peer đang trong `fail_timeout` sau `max_fails` lần lỗi, hoặc đã chạm
`max_conns` (`hitechcloud_edge_upstream_peer_active`). Peer `backup` (`hitechcloud_edge_upstream_peer_backup` = 1)
chỉ nhận lưu lượng khi không còn peer chính nào hoạt động; peer `down` thì không bao giờ. Với `hash`, `ip_hash` hoặc
`sticky`, việc một số ít khoá hoặc client cùng rơi vào một peer là bình thường. Xem
[Cấu hình](configuration.md#kiểm-tra-sức-khoẻ).

**502 sau khi nâng cấp lên 1.4.0, upstream HTTPS.** Từ 1.4.0 chứng chỉ upstream được xác minh. Chứng chỉ tự ký hoặc
do CA nội bộ cấp, hoặc tên không khớp `proxy_pass` (với nhóm `upstream` thì tên nhóm được kiểm tra), làm handshake thất
bại. Cấu hình `proxy_ssl_trusted_certificate` và `proxy_ssl_name`, hoặc đặt `proxy_ssl_verify off;` (ở cấp http để có
hành vi như trước) — xem [Cấu hình](configuration.md#xác-minh-tls-upstream).

**Kết nối vào cổng `proxy_protocol` bị đóng ngay.** Mọi kết nối tới địa chỉ đó phải bắt đầu bằng header PROXY protocol
— kể cả health check và lệnh thử bằng `curl`. Bật header ở load balancer, hoặc thêm một `listen` riêng không có
`proxy_protocol` cho các client kết nối trực tiếp.

**504 Gateway Timeout.** Upstream không trả lời trong `proxy_read_timeout` / `proxy_header_timeout` (mặc định 60 s
cho việc đọc). Chỉ tăng thời gian chờ cho các endpoint chậm. Từ 1.4.0, quá thời gian chờ được chuyển sang peer kế
tiếp (mặc định `proxy_next_upstream error timeout`). Từ 1.5.0, mặc định giới hạn tối đa 3 peer và không bắt đầu lần
thử mới sau một lần `proxy_read_timeout`, nên một lần read timeout không bị chờ hai lần; điều chỉnh bằng
`proxy_next_upstream_tries` / `proxy_next_upstream_timeout`, hoặc đặt `proxy_next_upstream error;`.
`hitechcloud_edge_upstream_retries_total` cho biết việc này xảy ra thường xuyên đến đâu.

**413 Request Entity Too Large.** `client_max_body_size` (mặc định 1 MiB). Đặt nó trong server hoặc location.

**Header có dấu gạch dưới bị mất.** Đây là hành vi mặc định; đặt `underscores_in_headers on;` trong server.

**IP client trong log là IP của CDN.** Cấu hình `set_real_ip_from` + `real_ip_header` hoặc một danh sách CDN trong
`/etc/hitechcloud-edge/cdn-ips.d/` (xem [Cấu hình](configuration.md#ip-thật-của-client-và-danh-sách-cdn)).

**`X-Cache` luôn là MISS hoặc BYPASS.** Response có `Set-Cookie`, `Cache-Control: private/no-store` (dùng
`proxy_ignore_headers Cache-Control`), một biến bypass được đặt, method không phải GET/HEAD, hoặc không có thời hạn
lưu nào khớp (`proxy_cache_valid`). Xem [Cache](caching.md#những-gì-được-lưu).

**Trình duyệt không dùng HTTP/3.** Máy chủ không bao giờ tự thêm `Alt-Svc`; hãy thêm bằng `add_header … always`, mở
UDP 443 cả hai chiều, và bảo đảm server không có `ssl_verify_client`.

**Nạp lại đã có hiệu lực nhưng một số client vẫn thấy hành vi cũ.** Các kết nối dài ở lại tiến trình cũ cho tới khi
chúng kết thúc hoặc hết `--grace` (30 s).

**Cổng đã bị chiếm khi khởi động.** Một máy chủ khác đang gắn vào 80/443, hoặc một instance cũ vẫn đang chạy.
`ss -ltnp '( sport = :80 or sport = :443 )'`.

**Chạy `--help` trên máy chủ production có an toàn không?** Từ 1.3.2 trở đi, `--help` và `--version` chỉ in văn bản.
Với binary cũ hơn, chỉ dùng `-t` để kiểm tra một máy chủ.

## Nhận trợ giúp

Tìm trong các issue sẵn có trên GitHub, rồi mở issue mới kèm phiên bản (`hitechcloud-edge --version`), nền tảng, cấu
hình nhỏ nhất tái hiện được sự cố (dùng tên và địa chỉ ví dụ) và các dòng log liên quan. Vấn đề bảo mật: xem
[SECURITY.md](../../SECURITY.md) — không mở issue công khai.
