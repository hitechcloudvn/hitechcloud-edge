# hitechcloud-edge v1.0.0

Bản phát hành đầu tiên, đang chạy production thay nginx trên 80/443 từ ngày 14/12/2026.

- Đọc cấu hình nginx hiện có. So với nginx trên 528 URL × HTTP/HTTPS: khớp 1056/1056 (status, Location, Content-Type).
- TLS hậu lượng tử X25519MLKEM768, chỉ AEAD, chọn chứng chỉ theo SNI, mTLS, HTTP/2.
- ModSecurity v3 (CRS), firewall wirefilter nạp nóng, lớp XDP chỉ đếm, danh sách IP CDN tin cậy.
- Cache bản nén gzip cho file tĩnh: 23,8k rps so với 4,1k của nginx. WAF keepalive: 8k rps so với 975.
- Dashboard tích hợp, Prometheus, theo dõi hạn chứng chỉ.
- Log che tham số nhạy cảm, ghi cổng nguồn, lưu lên MinIO WORM có khoá 400 ngày.
- Nâng cấp nóng không rớt kết nối; cutover/rollback tự động.

Cài đặt: giải nén, chạy `deploy/cutover.sh <thư mục>` (lần đầu) hoặc thay `/usr/local/sbin/hitechcloud-edge` rồi `systemctl reload hitechcloud-edge`. Kiểm tra checksum bằng file `.sha256`.
