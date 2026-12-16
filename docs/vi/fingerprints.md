# Dấu vân tay client (JA4)

> English: [../en/fingerprints.md](../en/fingerprints.md)

Từ 1.7.0. Dấu vân tay **JA4** tóm tắt ClientHello TLS của một client: phiên bản TLS, có gửi tên máy chủ hay không,
số bộ mã hoá (cipher suite) và số phần mở rộng (extension) được đề nghị, giao thức ALPN đầu tiên, và giá trị băm của
các cipher suite, extension và thuật toán chữ ký. Trình duyệt, thư viện HTTP và bot đều cho ra giá trị ổn định của
riêng chúng, bất kể địa chỉ hay `User-Agent` khai báo gì — hữu ích để nhận ra client tự động, giới hạn tốc độ chúng
như một lớp, hoặc đơn giản là ghi log.

| Biến | Giá trị |
|---|---|
| `$ja4` | JA4 của ClientHello TLS của client, ví dụ `t13d1516h2_8daaf6152771_e5627efa2ab1`; rỗng trên kết nối không mã hoá và qua HTTP/3 |
| `$ja4_r` | Cùng dấu vân tay đó trước khi băm ("raw"): cipher suite đã sắp xếp, extension đã sắp xếp và thuật toán chữ ký, ví dụ `t13d1516h2_002f,0035,…_0005,000a,…_0403,0804,…` |

Các biến dùng được ở mọi chỗ nhận biến: `log_format`, `map`, `if`, khoá của `limit_req_zone`, `proxy_set_header`,
`return`…

```
http {
    log_format fp '$remote_addr "$request" $status ja4=$ja4';

    # công cụ tự động đã biết (giá trị ví dụ) dùng chung một ngân sách nhỏ
    map $ja4 $fp_bot_key {
        default                                 "";
        t13d190900_9dc949149365_97f8aa674fd9    "scripted";
    }
    limit_req_zone $fp_bot_key zone=fpbots:1m rate=2r/s;

    server {
        listen 443 ssl;
        server_name example.com;
        ssl_certificate     /etc/hitechcloud-edge/ssl/example.com.pem;
        ssl_certificate_key /etc/hitechcloud-edge/ssl/example.com.key;
        access_log /var/log/hitechcloud-edge/fp.log fp;

        location / {
            limit_req zone=fpbots burst=10 nodelay;
            proxy_set_header X-JA4 $ja4;
            proxy_pass http://app;
        }
    }
}
```

## Luật firewall

Luật firewall tuỳ biến ([WAF và luật firewall](waf.md)) có trường `tls.ja4`. File luật được đọc ngoài cấu hình, nên
khi cấu hình không tham chiếu `$ja4` thì bật việc đọc ClientHello bằng `ja4 on;` trong `http`:

```
http {
    ja4 on;
    …
}
```

```
# /etc/hitechcloud-edge/rules.d/50-fingerprints.rules
block=429  tls.ja4 eq "t13d190900_9dc949149365_97f8aa674fd9" and http.request.uri.path contains "/search"
log        tls.ja4 eq "" and ssl
```

Luật chạy ở pha access: location trả lời bằng `return` không được kiểm tra.

## Cách tính

Định dạng theo đặc tả JA4 (`technical_details/JA4.md` của github.com/FoxIO-LLC/ja4):

```
t 13 d 15 16 h2 _ 8daaf6152771 _ e5627efa2ab1
│ │  │ │  │  │    │              └ SHA-256 (12 hex) của extension đã sắp xếp, bỏ SNI/ALPN, "_" thuật toán chữ ký
│ │  │ │  │  │    └ SHA-256 (12 hex) của cipher suite đã sắp xếp
│ │  │ │  │  └ ký tự đầu và cuối của giá trị ALPN đầu tiên (00 = không có)
│ │  │ │  └ số extension (tối đa 99)
│ │  │ └ số cipher suite (tối đa 99)
│ │  └ d = có gửi tên máy chủ (SNI), i = không
│ └ phiên bản cao nhất trong supported_versions (nếu không có: phiên bản của hello): 13, 12, 11, 10, s3…
└ t = TLS trên TCP
```

Giá trị GREASE luôn bị bỏ qua; danh sách rỗng cho giá trị băm `000000000000`.

- ClientHello được đọc ngay trước bắt tay TLS của listener TCP (`listen … ssl`), rồi chuyển nguyên vẹn cho bắt tay
  (sau header PROXY protocol khi có `listen … proxy_protocol`). Nó có thể trải trên nhiều bản ghi TLS; ClientHello
  lớn hơn 16 KiB, hoặc không tới trong 10 s, thì không có dấu vân tay (bản thân bắt tay không bị ảnh hưởng).
- **Không tốn gì khi không dùng**: ClientHello chỉ được đọc khi cấu hình có tham chiếu `$ja4` hoặc `$ja4_r` ở đâu
  đó, hoặc có `ja4 on;` ở cấp http (cho luật firewall trên trường `tls.ja4`, thứ mà bước quét cấu hình không thấy). Dấu vân tay được tính một lần cho mỗi kết nối và dùng chung cho mọi request của nó (keep-alive HTTP/1.1, các
  stream HTTP/2).
- **HTTP/3**: ClientHello nằm trong các gói QUIC đã mã hoá mà edge không thấy ở dạng rõ, nên `$ja4` rỗng với request
  HTTP/3. Client thường gửi request đầu tiên qua TCP; dùng `$server_protocol` để phân biệt.
- Sau CDN hoặc bộ cân bằng tải kết thúc TLS, dấu vân tay là của thiết bị trung gian đó, không phải của client.
- Module `stream` (proxy TCP, `ssl_preread`) không cung cấp `$ja4`.

## Không cung cấp JA4H

JA4 được công bố theo giấy phép BSD 3-Clause. Các thành viên khác của họ này (JA4H cho request HTTP, JA4S, JA4X,
JA4T…, gọi chung là "JA4+") theo FoxIO License 1.1, không phải giấy phép mã nguồn mở (hạn chế sử dụng thương mại và
các phương pháp đang chờ cấp bằng sáng chế), nên chúng không có trong hitechcloud-edge. Cấu hình tham chiếu `$ja4h`
nhận cảnh báo khi nạp và biến này luôn rỗng. Việc phân loại theo thứ tự header vẫn viết được bằng `map` trên các biến
`$http_*`.

## Thông báo giấy phép

Thuật toán JA4 được FoxIO, LLC mô tả theo giấy phép BSD 3-Clause (Copyright (c) FoxIO). Bản hiện thực này được
viết từ mô tả đó; không chứa mã nguồn nào của FoxIO.
