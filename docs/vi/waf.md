# WAF và luật tường lửa

> English: [../en/waf.md](../en/waf.md)

hitechcloud-edge có hai lớp lọc độc lập:

| | ModSecurity v3 | Luật tường lửa tuỳ biến |
|---|---|---|
| Engine | libmodsecurity v3 qua FFI | Cloudflare **wirefilter** (ngôn ngữ của Cloudflare Firewall Rules) |
| Nội dung điển hình | OWASP Core Rule Set (CRS) và các ngoại lệ | Biểu thức allow/block/log ngắn theo địa chỉ, quốc gia, host, đường dẫn, user agent, TLS… |
| Cấu hình ở | file cấu hình (các directive `modsecurity*`) | `/etc/hitechcloud-edge/rules.d/*.rules` |
| Áp dụng | theo từng server/location có `modsecurity on` | mọi request, trước ModSecurity |
| Thay đổi có hiệu lực | khi nạp lại | tự động trong vòng 5 giây |
| Có trong | gói Linux glibc (và bản build có feature `modsecurity`) | mọi bản build |

## ModSecurity

```
http {
    modsecurity on;
    modsecurity_rules_file /etc/hitechcloud-edge/modsec/main.conf;

    server {
        server_name example.com;
        location /static/ {
            modsecurity off;              # bỏ qua kiểm tra cho file tĩnh
        }
        location /api/upload {
            modsecurity_rules 'SecRuleRemoveById 200002';   # ngoại lệ riêng cho cấp này
            proxy_pass http://app;
        }
    }
}
```

`main.conf` thường nhúng các thiết lập khuyến nghị của ModSecurity, phần thiết lập CRS và các luật:

```
Include /etc/hitechcloud-edge/modsec/modsecurity.conf
Include /etc/hitechcloud-edge/modsec/crs/crs-setup.conf
Include /etc/hitechcloud-edge/modsec/crs/rules/*.conf
```

Hành vi:

- `modsecurity on|off` được kế thừa như mọi directive. Một cấp có khai báo luật
  (`modsecurity_rules_file`, `modsecurity_rules`) có bộ luật riêng: luật của cấp đó gộp với luật của cấp cha.
- Các pha của request: kết nối → URI → header → body. **Body được đọc hết** trước khi upstream nhận được bất cứ thứ
  gì, nên một can thiệp (chặn, chuyển hướng) xảy ra trước khi request được chuyển tiếp. Request HTTP/2 và HTTP/3
  đưa authority của chúng ra dưới dạng `Host`.
- Các pha của response: header (pha 3) vẫn có thể chặn; body (pha 4) được kiểm tra và ghi log nhưng không thể chặn
  khi header đã được gửi.
- Audit log được ghi khi request kết thúc, vào đường dẫn do `SecAuditLog` trong bộ luật chỉ định. Biến môi trường
  `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` ghi đè đường dẫn này (hữu ích cho instance thứ hai chạy song song).
- Các location có `modsecurity on` dùng đường proxy có đệm.
- `modsecurity_rules_remote` bị từ chối. File luật được nạp bởi `-t`, nên lỗi cú pháp trong luật được báo ngay khi
  kiểm tra cấu hình.
- ModSecurity liên kết tĩnh trong các gói phát hành không có bộ xử lý body XML, không có `SecRemoteRules`, không hỗ
  trợ LMDB/ssdeep/GeoIP. Các bản build không có feature `modsecurity` (musl, macOS, FreeBSD) từ chối
  `modsecurity on` ngay ở `-t` thay vì chạy mà không có bảo vệ.

Metrics: `hitechcloud_edge_waf_transactions_total{result="inspected|blocked"}`.

## Luật tường lửa tuỳ biến

Luật nằm trong `/etc/hitechcloud-edge/rules.d/*.rules` (thư mục có thể ghi đè bằng `HITECHCLOUD_EDGE_RULES_DIR`).
Mỗi dòng một luật: một hành động, khoảng trắng, một biểu thức. Dòng trống và dòng bắt đầu bằng `#` bị bỏ qua.

```
# /etc/hitechcloud-edge/rules.d/10-basics.rules
allow      ip.src in {192.0.2.10 2001:db8::10}
block=444  http.request.uri.path matches "^/(wp-login|xmlrpc)\.php"
block      ip.src in {203.0.113.0/24} and http.host eq "admin.example.com"
log        ip.src.country in {"XX" "YY"} and http.request.uri.path contains "/admin"
block=429  http.user_agent contains "BadBot"
```

### Hành động

| Hành động | Tác dụng |
|---|---|
| `block` | trả 403 |
| `block=<code>` | trả `<code>` (400–599); `block=444` đóng kết nối mà không trả lời |
| `log` | chỉ đếm và ghi log — dùng để thử một luật trước khi chặn |
| `allow` | dừng đánh giá các luật tiếp theo cho request này (request vẫn đi qua ModSecurity) |

Luật được đánh giá một lần cho mỗi request, theo thứ tự tên file rồi thứ tự dòng; `block` hoặc `allow` khớp đầu tiên
quyết định. Id của một luật là `<file>:<line>`; luật khớp có sẵn trong biến `$edge_fw_rule` để ghi log.

### Trường

| Trường | Kiểu | Giá trị |
|---|---|---|
| `ip.src` | IP | địa chỉ client (sau khi xử lý IP thật) |
| `ip.src.country` | string | mã quốc gia ISO từ biến `geoip2` tên `$geoip2_data_country_code` (rỗng nếu không có biến này) |
| `ip.src.cdn` | string | tên danh sách CDN khi peer nằm trong một danh sách IP CDN, ngược lại rỗng |
| `http.host` | string | host |
| `http.request.method` | string | method |
| `http.request.uri` | string | đường dẫn và query như khi nhận |
| `http.request.uri.path` | string | đường dẫn |
| `http.request.uri.query` | string | chuỗi query |
| `http.request.version` | string | `HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0`… |
| `http.user_agent`, `http.referer`, `http.cookie`, `http.x_forwarded_for` | string | header của request |
| `ssl` | bool | request TLS |
| `tls.version` | string | `TLSv1.2`, `TLSv1.3` |
| `tls.post_quantum` | bool | đã thống nhất trao đổi khoá hậu lượng tử (ML-KEM) |
| `tls.ja4` | bytes | dấu vân tay JA4 của ClientHello (rỗng trừ khi dùng `$ja4` hoặc `ja4 on;`; từ 1.7.0) |
| `edge.server_port` | int | cổng cục bộ |

Toán tử: `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `contains`, `matches` (biểu thức chính quy), `in { … }` (tập địa chỉ,
dải mạng hoặc chuỗi), `and`, `or`, `not`, dấu ngoặc đơn.

### Nạp lại và kiểm tra

- File được đọc lại khi thời điểm sửa đổi của nó thay đổi (kiểm tra tối đa 5 giây một lần); không cần nạp lại.
- File có lỗi cú pháp bị từ chối **toàn bộ** và các luật trước đó của file vẫn có hiệu lực; lỗi được ghi log và
  đếm trong `hitechcloud_edge_firewall_reload_errors_total`.
- `hitechcloud-edge -t` kiểm tra mọi file luật và in `firewall rules ok (N rules)`.

Metrics: `hitechcloud_edge_firewall_evaluated_total`, `hitechcloud_edge_firewall_rule_hits_total{rule, action}`.

## Các kiểm soát truy cập khác

`allow`/`deny`, `limit_except` và `auth_basic` được mô tả trong [Tham chiếu directive](directives.md#kiểm-soát-truy-cập);
giới hạn tốc độ trong [Giới hạn tốc độ](rate-limiting.md).
