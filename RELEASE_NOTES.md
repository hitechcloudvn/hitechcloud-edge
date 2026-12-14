# hitechcloud-edge v1.2.1

- **Bỏ dashboard web** (giao diện + `/api/certs`, `/api/firewall`) và host công khai của nó; cổng quản trị chỉ còn `/metrics`, `/status`, `/xdp/top` trên 127.0.0.1.

# hitechcloud-edge v1.2.0

- **HTTP/3 (QUIC)** trên các socket `listen … quic` (quinn 0.11 + h3 0.0.9, rustls/aws-lc-rs dùng chung với TCP): chỉ TLS 1.3, ALPN `h3`, X25519MLKEM768 ưu tiên, chứng chỉ theo SNI như TCP, không 0-RTT. Mỗi request HTTP/3 đi qua đúng engine hiện có (phase/rewrite/WAF/firewall/proxy/FastCGI/static/log) dưới dạng phiên downstream của Pingora.
- Biến: `$server_protocol` = `HTTP/3.0`, `$http3` = `h3`, `$ssl_protocol`/`$ssl_cipher`/`$ssl_server_name`/`$ssl_curve` có giá trị như trên TCP.
- Alt-Svc **không** tự thêm: quảng bá h3 chỉ theo `add_header Alt-Svc …` trong cấu hình.
- Host yêu cầu chứng chỉ client (`ssl_verify_client`) không được phục vụ qua QUIC (client tự dùng TCP).
- Nâng cấp nóng: socket UDP được chuyển cho tiến trình mới qua bảng fd của Pingora (khoá `quic/<addr>`), cổng không bao giờ bị nhả. Kết nối QUIC đang mở bị đóng khi reload (client kết nối lại); TCP không ảnh hưởng.
- Metrics: `hitechcloud_edge_http3_{listeners,connections_total,connections_active,handshake_failures_total,retries_total,requests_total,stream_errors_total}`.
- Bảo vệ: Retry (xác thực địa chỉ) khi > 512 handshake đang dở; timeout handshake 10 s; idle = `keepalive_timeout`; header = `client_header_timeout`.
- Upstream: kết nối keepalive cũ bị upstream đóng được thử lại trên kết nối mới (method idempotent), không tính là peer lỗi.
- Công cụ: `examples/h3get.rs` (client HTTP/3 để kiểm tra), test tích hợp `tests/http3.rs`.

# hitechcloud-edge v1.1.0

- Thương hiệu riêng hoàn toàn: header `Server: hitechcloud-edge`, trang lỗi mang tên hitechcloud-edge, `SERVER_SOFTWARE` cho FastCGI qua biến `$edge_version`.
- Thư mục riêng: cấu hình `/etc/hitechcloud-edge/hitechcloud-edge.conf`; đường dẫn tương đối tính theo thư mục của file cấu hình; log trong `/var/log/hitechcloud-edge/`; log của tiến trình daemon là `daemon.log`.
- Dashboard: thanh điều hướng bên trái; chặn index (`robots.txt`, `X-Robots-Tag`); chỉ IP whitelist quản trị.
- Sửa lỗi: URI đã qua `rewrite` (kể cả `rewrite` ở cấp server) giờ vào được location `internal`, đúng ngữ nghĩa chuẩn. Lỗi này làm CORS preflight của IAM trả 404.
- Sửa lỗi: `add_header Content-Length` không còn tạo header trùng (trước đây làm hỏng HTTP/2); response 1xx/204/304 không gửi Content-Length.
- Upstream: khi mọi peer đều bị đánh dấu lỗi, edge vẫn thử một peer thay vì trả 502 ngay. Backend vừa khởi động lại sẽ được phục vụ lại liền, không phải chờ lượt health check kế tiếp.
- Sửa lỗi: cờ `recursive_error_pages` lấy theo location chạy `error_page` đầu tiên (đúng chuẩn), nên trang 404 có giao diện qua `error_page 418 = @named` hoạt động lại.
- Sửa lỗi: health check upstream, nạp chỉ mục cache và XDP giờ khởi động sau khi daemonize (bản 1.0.0 mất các thread này ở chế độ `-d`).

# v1.0.0

Bản đầu tiên chạy production trên 80/443: TLS hậu lượng tử X25519MLKEM768, ModSecurity v3, firewall wirefilter, XDP chỉ đếm, danh sách IP CDN, cache bản nén gzip (23,8k rps với file tĩnh), WAF keepalive 8k rps, Prometheus, log che tham số nhạy cảm và lưu MinIO WORM, nâng cấp nóng không rớt kết nối.
