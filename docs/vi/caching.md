# Cache

> English: [../en/caching.md](../en/caching.md)

hitechcloud-edge cache response của `proxy_pass` (**proxy_cache**) và `fastcgi_pass` (**fastcgi_cache**). Cách dùng
điển hình là **micro-cache**: HTML công khai được giữ vài giây để hấp thụ các đợt lưu lượng tăng vọt, trong khi khách
truy cập vẫn thấy nội dung mới.

## Cách hoạt động

- Một **vùng (zone)** được khai báo bằng `proxy_cache_path` hoặc `fastcgi_cache_path` và được bật trong một location
  bằng `proxy_cache <zone>` / `fastcgi_cache <zone>`.
- Các mục cache là file trong `/var/cache/hitechcloud-edge/<zone>/` (cấp thư mục theo `levels=`, mặc định
  `1:2`). Tham số đường dẫn của `*_cache_path` bị **bỏ qua**: cache không bao giờ ghi vào thư mục cache của một máy
  chủ khác.
- Một chỉ mục trong bộ nhớ dùng **TinyUFO** của Cloudflare (nhận vào theo TinyLFU + loại bỏ theo S3-FIFO), có trọng số
  theo kích thước mục, bị giới hạn bởi `max_size` (mặc định `1g`). Mục bị loại bỏ sẽ bị xoá file. Chỉ mục được dựng lại
  từ đĩa ở chế độ nền khi khởi động, nên cache vẫn còn sau khi khởi động lại và nạp lại.
- Khoá là `*_cache_key` (mặc định `$scheme$proxy_host$request_uri`), được băm bằng MD5.

### Những gì được lưu

Một response được lưu khi thoả mãn tất cả các điều kiện sau:

- method nằm trong `*_cache_methods` (mặc định `GET HEAD`; `HEAD` dùng mục của `GET`) và request không có body;
- không có giá trị `*_no_cache` nào khác rỗng/khác không;
- response không có `Set-Cookie` (trừ khi bị bỏ qua bằng `*_ignore_headers`);
- `Vary` không phải `*`, và `Cache-Control` không có `no-cache`, `no-store` hay `private` (trừ khi bị bỏ qua);
- tìm được thời hạn sống, theo thứ tự: `X-Accel-Expires` (số giây hoặc `@timestamp`), `Cache-Control: s-maxage/max-age`,
  `Expires`, rồi đến `*_cache_valid` khớp đầu tiên;
- với `proxy_cache`: body tối đa 8 MiB và `error_page` không làm thay đổi mã trạng thái.

`proxy_cache` không bao giờ lưu response có `Set-Cookie`, bất kể `proxy_ignore_headers` ghi gì.

### Phục vụ

| `X-Cache` / `$upstream_cache_status` | Ý nghĩa |
|---|---|
| `HIT` | phục vụ từ cache |
| `MISS` | không có trong cache; được lấy về và có thể được lưu |
| `EXPIRED` | mục đã quá cũ; được lấy lại |
| `UPDATING` | mục đã quá cũ, một request khác đang làm mới nó, bản cũ được trả (`*_cache_use_stale updating`) |
| `STALE` | upstream lỗi (error, timeout, 5xx theo `*_cache_use_stale`), bản cũ được trả |
| `BYPASS` | `*_cache_bypass` khớp; lấy về mà không dùng cache |

`proxy_cache` tự động thêm header response `X-Cache`. `$upstream_cache_status` có thể ghi log trong cả hai trường hợp.

- `*_cache_lock on`: khi nhiều request cùng không tìm thấy một khoá, một request đi lấy và các request khác chờ (tối đa
  `*_cache_lock_timeout`, mặc định 5 giây) rồi đọc từ cache.
- `*_cache_use_stale updating`: với `proxy_cache`, request đầu tiên gặp mục đã hết hạn sẽ làm mới nó ngay
  trong request đó; các request đồng thời nhận `UPDATING`. Không dùng tác vụ nền.
- Location có `proxy_cache` luôn dùng đường proxy có đệm (response của upstream được đọc hết trước khi
  được gửi đi).

## Ví dụ micro-cache

```
http {
    proxy_cache_path /var/cache/hitechcloud-edge/pages keys_zone=PAGES:50m max_size=2g inactive=10m;

    # Không dùng cache cho người dùng đã đăng nhập hoặc request riêng tư.
    map $http_cookie $skip_cache_cookie {
        default                 0;
        ~*(session|auth|token)= 1;
    }
    map $request_method $skip_cache_method {
        default 1;
        GET     0;
        HEAD    0;
    }

    server {
        listen 443 ssl;
        server_name example.com;
        …

        location / {
            proxy_pass http://app;
            proxy_set_header Host $host;

            proxy_cache PAGES;
            proxy_cache_key "$scheme|$host|$request_uri|$edge_accept_encoding";
            proxy_cache_valid 200 15s;
            proxy_cache_lock on;
            proxy_cache_use_stale updating error timeout http_500 http_502 http_503 http_504;
            proxy_cache_bypass $skip_cache_cookie $skip_cache_method $http_authorization;
            proxy_no_cache     $skip_cache_cookie $skip_cache_method $http_authorization;
            proxy_ignore_headers Cache-Control Expires;   # ứng dụng gửi "private, no-store"
        }
    }
}
```

Nguyên tắc thiết kế một micro-cache an toàn:

1. **Đưa mọi thứ làm thay đổi trang vào khoá** — host, URI, cookie hoặc header ngôn ngữ, loại thiết bị,
   kiểu nén (`$edge_accept_encoding`, kiểu nén đã thương lượng, từ 1.5.0 — ít biến thể hơn `Accept-Encoding` thô).
   Cache không bao giờ trả kiểu nén mà client không chấp nhận.
2. **Bỏ qua cache cho mọi thứ mang tính cá nhân** — cookie phiên, `Authorization`, method khác GET, tham số
   xem trước/bản nháp. Nên dùng danh sách cho phép các cookie vô hại (phân tích, đồng ý) và bỏ qua cache khi có bất kỳ
   cookie nào khác.
3. Giữ thời hạn sống ngắn (5–30 giây) cho HTML; thời hạn dài hơn nên đặt trong `Cache-Control` của chính ứng dụng.
4. Lưu ý rằng một `HIT` không đi tới ứng dụng: bộ đếm request, các kiểm tra bảo mật theo từng request và việc
   cá nhân hoá trong ứng dụng không chạy với response lấy từ cache.

## Ví dụ cache FastCGI

```
fastcgi_cache_path /var/cache/hitechcloud-edge/php keys_zone=PHP:20m max_size=512m;

location ~ \.php$ {
    fastcgi_pass 127.0.0.1:9000;
    include fastcgi_params.conf;
    fastcgi_cache PHP;
    fastcgi_cache_key "$scheme$request_method$host$request_uri";
    fastcgi_cache_valid 200 301 302 10s;
    fastcgi_cache_use_stale updating error timeout;
    fastcgi_cache_background_update on;
    add_header X-Cache $upstream_cache_status;
}
```

## Giám sát

Metrics Prometheus (xem [Vận hành](operations.md#metrics-và-trạng-thái)):

- `hitechcloud_edge_cache_requests_total{zone, result="hit|miss"}`
- `hitechcloud_edge_cache_stores_total{zone}`
- `hitechcloud_edge_cache_bytes{zone}`

## Xoá cache

Không có directive xoá cache (purge). Để làm trống một vùng, hãy ngừng dùng vùng đó hoặc chấp nhận thời hạn sống ngắn; để
xoá toàn bộ, dừng dịch vụ, xoá `/var/cache/hitechcloud-edge/<zone>/` rồi khởi động lại.

## Hạn chế (1.4.0)

- `*_cache_revalidate` được chấp nhận nhưng chưa triển khai xác thực lại có điều kiện (`If-Modified-Since`).
- `proxy_cache_background_update` không có tác dụng (việc làm mới diễn ra trong request).
- Body lớn hơn 8 MiB không được `proxy_cache` lưu.
