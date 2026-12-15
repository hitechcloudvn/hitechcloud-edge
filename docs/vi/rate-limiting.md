# Giới hạn tốc độ

> English: [../en/rate-limiting.md](../en/rate-limiting.md)

Hai cơ chế bảo vệ ứng dụng trước các đợt tăng đột biến và client lạm dụng:

- **`limit_req`** — giới hạn **tốc độ** request theo khoá (thùng rò – leaky bucket);
- **`limit_conn`** — giới hạn số request **đồng thời** theo khoá.

Khoá là chuỗi bất kỳ ghép từ các biến, thường là `$binary_remote_addr` (mỗi địa chỉ client một thùng), nhưng
cũng có thể là kết quả của một `map` để phân loại lưu lượng. **Khoá rỗng thì không bị giới hạn**, đây là cách chuẩn để
miễn trừ các client tin cậy.

## limit_req

```
http {
    limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;

    server {
        location /login {
            limit_req zone=perip burst=20 nodelay;
            limit_req_status 429;
            proxy_pass http://app;
        }
    }
}
```

- `rate=` có dạng `<n>r/s` hoặc `<n>r/m`. Bên trong, thùng đếm theo mili-request: mỗi request cộng thêm 1, thùng
  rò ra với tốc độ `rate`.
- `burst=<n>` là mức một client được phép vượt quá tốc độ. Request nào làm vượt `burst` sẽ bị từ chối với
  `limit_req_status` (mặc định 503; khuyến nghị 429).
- Không có `nodelay`, các request được chấp nhận nhưng vượt tốc độ sẽ bị **trì hoãn** để chúng đi ra đúng tốc độ đã
  cấu hình. Có `nodelay` thì chúng đi qua ngay; `delay=<n>` cho `<n>` request vượt đầu tiên đi qua ngay và trì hoãn
  phần còn lại.
- Nhiều directive `limit_req` ở cùng một cấp đều được kiểm tra; một request chỉ được tính khi vượt qua
  tất cả.
- Giới hạn được kiểm tra một lần cho mỗi request, trước bộ xử lý nội dung (sau `rewrite` và `return` của location
  được chọn). Request được trả lời bằng `return` trước khi tới location có `limit_req` thì không bị tính.
- Kích thước vùng giới hạn số lượng khoá (khoảng 128 byte mỗi khoá; `10m` ≈ 80.000 khoá). Khi vùng đầy,
  các khoá đã rò hết được loại bỏ trước.
- `limit_req_dry_run on` ghi log và đếm các lần từ chối mà không thực sự từ chối — dùng để tinh chỉnh một giới hạn mới.

## limit_conn

```
http {
    limit_conn_zone $binary_remote_addr zone=connperip:10m;

    server {
        location /download/ {
            limit_conn connperip 4;
            limit_conn_status 429;
        }
    }
}
```

Bộ đếm là số request đang xử lý của khoá (một kết nối HTTP/2 có nhiều stream thì mỗi stream được tính
riêng). Bộ đếm được giải phóng khi request kết thúc. `limit_conn_dry_run on` chỉ ghi log.

## Miễn trừ client tin cậy

```
geo $limit_exempt {
    default         0;
    192.0.2.0/24    1;    # văn phòng
    2001:db8::/32   1;
}

map $limit_exempt $limit_key {
    0 $binary_remote_addr;
    1 "";                 # khoá rỗng: không bị giới hạn
}

limit_req_zone $limit_key zone=perip:10m rate=5r/s;
```

`$edge_cdn` (đầu bên kia nằm trong một danh sách IP CDN) và một `map` trên `$http_user_agent` có thể kết hợp theo cùng
cách. Lưu ý rằng khi đứng sau CDN, `$remote_addr` chỉ là client nếu thiết lập IP thật của client đúng (xem
[Cấu hình](configuration.md#ip-thật-của-client-và-danh-sách-cdn)).

## Ngân sách chung theo lớp lưu lượng

Khoá không nhất thiết phải theo từng client. Một khoá hằng cho một ngân sách duy nhất cho cả một lớp lưu lượng, giúp
chống lại các crawler phân tán chỉ gửi một request từ mỗi địa chỉ:

```
map $http_user_agent $ua_class {
    default                         browser;
    ~*(bot|crawler|spider|scrapy)   bot;
}

map $ua_class $bot_budget_key {
    default "";
    bot     "all-bots";
}

limit_req_zone $bot_budget_key zone=bots:1m rate=3r/s;

location / {
    limit_req zone=bots burst=60 nodelay;
    limit_req_status 429;
    …
}
```

Kết hợp với một trang lỗi trả về body nhỏ và `Retry-After`:

```
error_page 429 @rate_limited;
location @rate_limited {
    add_header Retry-After 20 always;
    return 429 "Too many requests\n";
}
```

## Băng thông response (limit_rate)

Từ 1.6.1. `limit_rate` giới hạn tốc độ gửi một response cho client, `limit_rate_after` cho các byte đầu đi tốc độ
tối đa:

```
location /downloads/ {
    limit_rate_after 1m;
    limit_rate 512k;          # byte mỗi giây, cho mỗi response
}
```

Tốc độ lấy theo thứ tự: `set $limit_rate …` trong request, header `X-Accel-Limit-Rate` của upstream (trừ khi
`proxy_ignore_headers X-Accel-Limit-Rate`; `off` = không giới hạn) và directive `limit_rate` (cho phép biến). `0` là
không giới hạn. Áp dụng cho response proxy, file tĩnh và FastCGI; response phục vụ nguyên từ micro-cache được gửi
một lần. `proxy_limit_rate <rate>` giới hạn tốc độ đọc một response từ upstream (giới hạn chậm hơn thắng). Giới hạn
tính theo từng response: client mở nhiều kết nối được tốc độ đó trên mỗi kết nối — kết hợp với `limit_conn`.

## Log và metrics

Các lần từ chối được ghi vào log daemon / log lỗi ở mức `warn`:

```
limiting requests, excess: 20.500 by zone "perip", client: 192.0.2.7, server: example.com, request: "GET /login"
```

Metrics: `hitechcloud_edge_limit_req_total{zone, result="passed|delayed|rejected"}` và
`hitechcloud_edge_limit_conn_rejected_total{zone}`.

## Thay đổi một vùng

Các vùng được dựng lại khi nạp lại. Để đổi khoá hoặc kích thước của một vùng đang được dùng, hãy đặt cho nó một
**tên mới** và chuyển các directive `limit_req` sang tên đó; bộ đếm bắt đầu lại từ không.
