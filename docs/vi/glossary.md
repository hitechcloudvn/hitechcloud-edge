# Bảng thuật ngữ

> English: [../en/glossary.md](../en/glossary.md)

Thuật ngữ dùng thống nhất trong tài liệu tiếng Việt (`docs/vi`) và thuật ngữ tiếng Anh tương ứng (`docs/en`). Tên
directive, biến, tuỳ chọn dòng lệnh và tên file **không dịch**. Thuật ngữ đã quen dùng trong ngành (directive, location,
upstream, cache, proxy, log…) giữ nguyên tiếng Anh, lần đầu xuất hiện trong một trang có thể kèm giải thích trong ngoặc.

| Tiếng Việt | English | Nghĩa |
|---|---|---|
| access log (log truy cập) | access log | mỗi request một dòng |
| ACME | ACME | giao thức (RFC 8555) lấy chứng chỉ tự động từ CA; xem `acme` |
| ARI (thông tin gia hạn ACME) | ARI (ACME Renewal Information) | cửa sổ gia hạn do CA đề xuất (RFC 9773) |
| challenge (thử thách ACME) | challenge (ACME) | bằng chứng kiểm soát một tên: `http-01`, `tls-alpn-01`, `dns-01` |
| chuẩn bị (provisioning) | provisioning | biến các directive của module thành trạng thái đã biên dịch khi nạp cấu hình |
| chứng chỉ tạm | placeholder certificate | chứng chỉ tự ký được phục vụ đến khi CA cấp chứng chỉ thật |
| CORS | CORS | chia sẻ tài nguyên khác nguồn: header `Access-Control-*`, request preflight `OPTIONS` |
| edge-api | edge-api | crate mà module cài đặt: định danh, directive, provisioning, hook |
| edge-build | edge-build | công cụ build edge kèm các crate module bổ sung |
| hook (điểm móc) | hook | hàm của module được gọi tại một điểm cố định khi xử lý request (`on_access`, `on_response_headers`) |
| kiểm tra sức khoẻ chủ động | active health check | định kỳ thử kết nối TCP tới từng peer của upstream |
| cổng quản trị | admin listener | địa chỉ `--metrics`, phục vụ `/metrics`, `/status`, `/xdp/top` |
| khối | block | `tên { … }` trong file cấu hình |
| module | module | crate biên dịch vào binary, sở hữu directive và chạy hook |
| nhà cung cấp DNS | DNS provider | mã tạo bản ghi TXT `_acme-challenge` cho `dns-01` (`acme_dns`) |
| sổ đăng ký directive | directive registry | bảng mọi directive đã biết (lõi và module), dùng để kiểm cấu hình |
| đường proxy có đệm | buffered proxy path | đọc hết body request trước khi chuyển tiếp (WAF, cache, chặn lỗi upstream) |
| burst (độ vượt) | burst | số request được phép vượt tốc độ trong `limit_req` |
| khoá cache | cache key | chuỗi xác định một mục cache |
| vùng cache | cache zone | cache có tên, khai báo bằng `*_cache_path` |
| danh sách IP CDN | CDN address list | `/etc/hitechcloud-edge/cdn-ips.d/*.list` |
| ngữ cảnh | context | nơi được phép đặt directive (`main`, `http`, `server`, `location`, `if`, `upstream`) |
| log daemon / log lỗi | daemon log / error log | thông báo vận hành của tiến trình |
| directive | directive | một câu lệnh cấu hình |
| chạy thử (dry run) | dry run | chỉ đếm và ghi log, không thực thi |
| luật tường lửa | firewall rule | biểu thức wirefilter trong `rules.d/*.rules` |
| dừng êm | graceful shutdown | ngừng nhận kết nối mới, xử lý nốt request đang chạy |
| nạp lại nóng / nâng cấp nóng | hot reload / hot upgrade | tiến trình mới nhận socket lắng nghe, không rớt kết nối |
| include (nhúng file) | include | chèn file khác vào lúc đọc cấu hình |
| kế thừa | inheritance | cấp trong dùng giá trị của cấp ngoài nếu không tự đặt |
| trao đổi khoá | key exchange | bước TLS thống nhất khoá (ví dụ X25519MLKEM768) |
| thùng rò (leaky bucket) | leaky bucket | thuật toán của `limit_req` |
| socket lắng nghe | listener / listening socket | địa chỉ và cổng máy chủ nhận kết nối |
| location | location | một vùng URI trong server |
| micro-cache | micro-cache | cache rất ngắn cho trang công khai |
| TLS hai chiều (mTLS) | mutual TLS | client xác thực bằng chứng chỉ |
| location có tên | named location | `location @tên`, chỉ dùng cho chuyển hướng nội bộ |
| kiểm tra sức khoẻ thụ động | passive health check | đánh dấu peer hỏng sau các request lỗi |
| peer (máy chủ upstream) | peer | một máy chủ trong nhóm upstream |
| hậu lượng tử | post-quantum | chống được máy tính lượng tử (ML-KEM) |
| giới hạn tốc độ | rate limiting | giới hạn số request theo khoá và thời gian |
| IP thật của client | real client address | địa chỉ khôi phục từ header tin cậy |
| bản phát hành | release | phiên bản gắn tag, kèm gói cài đặt |
| reverse proxy (proxy ngược) | reverse proxy | máy chủ chuyển request của client tới ứng dụng |
| rewrite (viết lại URI) | rewrite | đổi URI hoặc chuyển hướng |
| quay lui (rollback) | rollback | trở về binary trước |
| bộ luật | rule set | luật ModSecurity (ví dụ OWASP CRS) |
| server (máy chủ ảo) | server (virtual host) | khối `server { }` cho một nhóm tên miền |
| bản cũ | stale entry | mục cache đã hết hạn nhưng vẫn có thể trả |
| upstream | upstream | nhóm máy chủ ứng dụng |
| biến | variable | giá trị `$tên` tính cho từng request |
| WAF (tường lửa ứng dụng web) | WAF | web application firewall (ModSecurity) |
| trọng số | weight | tỉ lệ lưu lượng của một peer |
| vùng (zone) | zone | trạng thái dùng chung có tên của cache hoặc limit |

Quy ước viết khác:

- "request", "response", "header", "body" giữ nguyên tiếng Anh (thuật ngữ HTTP).
- "máy chủ" = server nói chung; "khối `server`" = khối cấu hình.
- Số thập phân viết theo kiểu Việt Nam trong văn bản (1,5 giây), nhưng giữ nguyên trong cấu hình và lệnh (`1.5`).
- Đơn vị: KiB/MiB/GiB cho kích thước; giây (s), phút (m), giờ (h) cho thời gian.
