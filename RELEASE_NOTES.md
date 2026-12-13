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
