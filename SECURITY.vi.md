# Chính sách bảo mật

> [English](SECURITY.md) | **Tiếng Việt**

## Phiên bản được hỗ trợ

Bản vá bảo mật được làm trên bản phát hành mới nhất. Nếu có thể, hãy nâng cấp lên phiên bản mới nhất trước khi báo
lỗi.

| Phiên bản | Được hỗ trợ |
|---|---|
| bản phát hành mới nhất (1.3.x) | có |
| các phiên bản cũ hơn | không |

## Báo cáo lỗ hổng

**Không mở issue công khai cho vấn đề bảo mật.**

Báo cáo riêng qua GitHub: mở tab **Security** của repository và chọn **Report a vulnerability**
(<https://github.com/hitechcloudvn/hitechcloud-edge/security/advisories/new>).

Vui lòng cung cấp:

- phiên bản bị ảnh hưởng (`hitechcloud-edge --version`) và nền tảng;
- mô tả vấn đề và mức độ ảnh hưởng;
- cấu hình và request tối thiểu để tái hiện (dùng `example.com` và dải địa chỉ dành cho tài liệu);
- vấn đề đã được công khai hay chưa.

Quy trình:

- xác nhận đã nhận trong vòng 3 ngày làm việc;
- đánh giá và, khi xác nhận là lỗ hổng, đưa ra kế hoạch sửa; ngày công bố được thống nhất với người báo cáo;
- ghi công trong advisory và ghi chú phát hành nếu người báo cáo muốn.

## Phạm vi

Trong phạm vi: binary hitechcloud-edge, các gói cài đặt, engine cấu hình, xử lý TLS/HTTP/HTTP/3, cache, giới hạn tốc
độ, tích hợp ModSecurity và engine luật tường lửa, các bản vá trong `vendor/`.

Lỗi của các dự án upstream (Pingora, rustls, ModSecurity, OWASP CRS…) không riêng hitechcloud-edge nên được báo cho
các dự án đó; hãy cho chúng tôi biết nếu hitechcloud-edge bị ảnh hưởng.

## Lưu ý tăng cường bảo mật

- Giữ cổng quản trị (`--metrics`) trên loopback; cổng này không có xác thực.
- Chứng chỉ TLS của upstream không được xác minh; chỉ dùng upstream HTTPS trong mạng tin cậy hoặc ghim khoá bằng
  `proxy_ssl_trusted_public_key`.
- Dùng `$edge_request_masked` thay cho `$request` trong access log để token và dữ liệu cá nhân không bị ghi vào log.
