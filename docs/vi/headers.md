# Header, CORS và header bảo mật

> English: [../en/headers.md](../en/headers.md)

Từ 1.5.0, module có sẵn `http.middleware.headers` (viết bằng [API module](extensions.md), luôn được biên dịch vào)
thêm quy tắc header áp dụng cho mọi mã trạng thái, bộ xử lý CORS và một bộ header bảo mật. `add_header` và
`proxy_set_header` kiểu cổ điển vẫn chạy như cũ.

Cả bốn directive dùng được ở `http`, `server` và `location`. Giống `add_header`, cấp nào có dòng `header` (hoặc
`request_header`) riêng thì không kế thừa các dòng của cấp ngoài; `cors` và `security_headers` lấy từ cấp trong cùng
có khai báo.

## header

```
header <tên> <giá trị>;     # đặt (thay giá trị từ upstream hoặc file)
header +<tên> <giá trị>;    # thêm một trường nữa
header ?<tên> <giá trị>;    # chỉ đặt khi response chưa có trường đó
header -<tên>;              # xoá
```

Giá trị có thể chứa biến (`header X-Served-By "$hostname";`); kết quả rỗng thì không thêm gì. Khác `add_header`,
`header` áp dụng cho mọi mã trạng thái (không cần `always`) và có thể xoá hoặc thay trường của response upstream.

## request_header

```
request_header <tên> <giá trị>;   # đặt trường của request
request_header -<tên>;            # xoá
```

Thay đổi có hiệu lực với mọi bước sau pha access: biến (`$http_<tên>`), request mà `proxy_pass` gửi đi (ưu tiên hơn
trường của client và `proxy_set_header`) và tham số FastCGI. `Host`, `Content-Length` và các trường hop-by-hop của
request tới upstream không bị đổi.

## cors

```
cors <origin>… [credentials] [methods=<danh sách>] [headers=<danh sách>|*] [expose=<danh sách>] [max_age=<giây>];
```

- Origin: `*`, origin chính xác (`https://app.example.com`, có cổng nếu không phải cổng mặc định) hoặc wildcard
  (`https://*.example.com`, mọi độ sâu subdomain, không gồm chính `example.com`).
- Request preflight (`OPTIONS` có `Access-Control-Request-Method`) do edge trả lời `204`, không tới upstream. Origin
  được phép nhận `Access-Control-Allow-Origin`, `-Methods` (mặc định `GET, POST, PUT, PATCH, DELETE, OPTIONS`),
  `-Headers` (lặp lại các header được yêu cầu nếu không có `headers=`), và `-Credentials` / `-Max-Age` khi được cấu
  hình; origin khác nhận `204` không có header CORS.
- Request khác có `Origin` được phép nhận `Access-Control-Allow-Origin` (và `-Credentials`, `-Expose-Headers`) nếu
  upstream chưa đặt. Thêm `Vary: Origin` trừ khi trả lời là `*` thuần.
- Có `credentials` thì origin được lặp lại kể cả với `*` (trình duyệt từ chối `*` khi có credentials).

```
location /api/ {
    cors https://app.example.com https://*.example.org credentials max_age=600 expose=X-Total-Count;
    proxy_pass http://api;
}
```

## security_headers

```
security_headers [strict] [hsts=<giây>|off] [hsts_subdomains] [hsts_preload];
```

Thêm, khi response chưa có: `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`,
`X-Frame-Options: SAMEORIGIN` (`DENY` với `strict`) và, chỉ trên HTTPS, `Strict-Transport-Security: max-age=31536000`
(đổi bằng `hsts=`, `hsts_subdomains`, `hsts_preload`). `strict` thêm `Cross-Origin-Opener-Policy: same-origin` và
`Permissions-Policy` tắt camera, micro, vị trí, thanh toán và USB. Content-Security-Policy tuỳ từng site: đặt bằng
`header`.

## alt_svc

```
alt_svc auto | off | "<giá trị>";      # http, server, location; mặc định off
```

Directive lõi: quảng bá HTTP/3 cho client. `auto` gửi `h3=":<cổng>"; ma=86400` với cổng của `listen … quic` của
server; giá trị trong ngoặc kép được gửi nguyên văn. Không thêm gì khi response đã có `Alt-Svc`.
