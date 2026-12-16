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

## Chia sẻ một vùng giữa các tiến trình và máy (backend)

Từ 1.7.0. Mặc định một vùng `limit_req` nằm trong bộ nhớ của một tiến trình edge: hai edge sau một bộ cân bằng tải
mỗi bên đều cho phép trọn tốc độ. Với `backend=`, trạng thái của mọi khoá trong vùng được giữ trong Valkey hoặc Redis,
nên mọi edge dùng cùng backend (và cùng tên vùng) áp dụng **một** giới hạn chung:

```
limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m
               backend=redis://edge@127.0.0.1:6379/2
               backend_password_file=/etc/hitechcloud-edge/valkey.pass
               backend_timeout=50ms;

location /login {
    limit_req zone=login burst=10 nodelay;
    limit_req_status 429;
}
```

| Tham số | Mặc định | Ý nghĩa |
|---|---|---|
| `backend=redis://[user@]host[:port][/db]` | — (vùng cục bộ) | Máy chủ Valkey/Redis (chấp nhận cả `valkey://`). Mặc định cổng 6379, database 0. Một máy chủ đơn hoặc primary: không hỗ trợ Redis Cluster / Sentinel. |
| `backend_password_file=<file>` | — | File chứa mật khẩu (một dòng; tương đối theo thư mục cấu hình). Gửi bằng `AUTH` (`AUTH user password` khi URL có user). Mật khẩu trong URL bị từ chối, để nó không bao giờ xuất hiện trong cấu hình. |
| `backend_timeout=<time>` | `50ms` | Hạn chót của một lần gọi backend (1ms … 10s). |
| `backend_prefix=<string>` | `hitechcloud-edge:lr:` | Tiền tố của các khoá; khoá của một client là `<prefix><zone>:<key>`. |

Cách hoạt động:

- Thuật toán giống hệt bản cục bộ (rate, `burst`, `nodelay`, `delay=N`, dry run): một script Lua chạy bằng
  `EVALSHA` (nạp bằng `EVAL` khi máy chủ trả `NOSCRIPT`) tính phần vượt theo đồng hồ **của máy chủ**, nên các edge có
  đồng hồ lệch nhau một chút vẫn thống nhất. Độ trễ (delay) do edge áp dụng, như với vùng cục bộ.
- Mọi giới hạn dùng chung của một request trên cùng một backend được kiểm tra và ghi nhận trong một lần gọi (một
  lượt khứ hồi). Vùng cục bộ được kiểm tra trước; request bị vùng cục bộ từ chối không đi tới backend. Khi một
  request dùng nhiều backend, backend sau có thể từ chối một request mà backend trước đã đếm.
- Mỗi khoá là một hash nhỏ tự hết hạn khi thùng đã rò hết (`PEXPIRE`), nên client không hoạt động không tốn gì. Kích
  thước vùng (`:10m`) vẫn giới hạn trạng thái dự phòng cục bộ; bộ nhớ của backend do `maxmemory` của nó giới hạn.
- Kết nối: một pool nhỏ cho mỗi backend (tối đa 32 kết nối), dùng lại giữa các request; chỉ TCP — `rediss://` (TLS)
  bị từ chối khi nạp cấu hình: đặt máy chủ trên cùng host hoặc mạng riêng, hoặc dùng một đường hầm TLS cục bộ.
- **Dự phòng cục bộ (fail to local)**: khi backend không trả lời trong `backend_timeout` (bị từ chối kết nối, quá
  hạn, trả lỗi), request được quyết định bằng trạng thái của vùng trong tiến trình này, nên client vẫn bị giới hạn
  (theo từng tiến trình) trong lúc backend ngừng. Sau một lần kết nối hỏng, các lần kết nối mới chờ một khoảng lùi
  (100 ms, gấp đôi tới 5 s) và trong lúc đó request được quyết định cục bộ ngay. Cảnh báo được ghi tối đa 10 s một
  lần cho mỗi backend:

  ```
  limit_req backend redis://127.0.0.1:6379/2: connection refused; zone "login" is limited by this process only until it answers again
  ```

- Tham số `sync` cũ không có tác dụng (có cảnh báo): `backend=` là cách chia sẻ một vùng.
- Vùng `limit_conn` luôn cục bộ trong một tiến trình (không có backend).

Metrics của vùng dùng chung (theo vùng): `hitechcloud_edge_limit_req_backend_errors_total` (lần gọi hỏng),
`hitechcloud_edge_limit_req_backend_fallback_total` (request được quyết định cục bộ vì backend hỏng) và summary
`hitechcloud_edge_limit_req_backend_latency_seconds_sum` / `_count`. `hitechcloud_edge_limit_req_total` đếm cả quyết
định dùng chung lẫn cục bộ.

Gợi ý cho Valkey/Redis: cấp cho edge một user riêng chỉ được dùng tiền tố và các lệnh cần thiết
(`ACL SETUSER edge on >… ~hitechcloud-edge:lr:* +evalsha +eval +hmget +hset +pexpire +time +select +ping`), tắt lưu
trữ bền vững cho database chỉ dùng cho giới hạn, và đặt máy chủ ở gần (hạn chót mặc định là 50 ms).

## Log và metrics

Các lần từ chối được ghi vào log daemon / log lỗi ở mức `warn`:

```
limiting requests, excess: 20.500 by zone "perip", client: 192.0.2.7, server: example.com, request: "GET /login"
```

Metrics: `hitechcloud_edge_limit_req_total{zone, result="passed|delayed|rejected"}` và
`hitechcloud_edge_limit_conn_rejected_total{zone}`.

## Thay đổi một vùng

Các vùng được dựng lại khi nạp lại. Để đổi khoá hoặc kích thước của một vùng đang được dùng, hãy đặt cho nó một
**tên mới** và chuyển các directive `limit_req` sang tên đó; bộ đếm bắt đầu lại từ không. Vùng dùng chung
(`backend=`) giữ trạng thái trong backend qua các lần nạp lại và khởi động lại.
