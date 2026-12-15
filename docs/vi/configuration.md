# Cấu hình

> English: [../en/configuration.md](../en/configuration.md)

Trang này mô tả ngôn ngữ cấu hình và đường đi của một request qua cấu hình. Mọi directive được liệt kê kèm ngữ cảnh
và giá trị mặc định trong [Tra cứu directive](directives.md); các biến nằm trong [Biến](variables.md).

## Tệp cấu hình và dòng lệnh

File mặc định là `/etc/hitechcloud-edge/hitechcloud-edge.conf`; chọn file khác bằng `-c FILE`.
**Đường dẫn tương đối** ở bất kỳ đâu trong cấu hình (`include`, `ssl_certificate`, `auth_basic_user_file`,
`modsecurity_rules_file`, file access log…) được tính từ thư mục chứa file chính.

Luôn kiểm tra một thay đổi trước khi áp dụng:

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
```

`-t` phân tích toàn bộ cây cấu hình, dựng mọi bảng (upstream, map, geo, vùng cache và vùng limit, luật ModSecurity,
cơ sở dữ liệu GeoIP) và kiểm tra các luật tường lửa tuỳ biến. Lệnh in `… syntax is ok` và thoát với mã 0, hoặc in một
dòng `[emerg]` kèm tên file và số dòng rồi thoát với mã 1.

> **Lưu ý** Các directive mà chương trình không biết được **chấp nhận và bỏ qua**, nên lỗi gõ sai tên directive sẽ
> không được báo. Hãy dùng [Tra cứu directive](directives.md) và, khi chuyển đổi cấu hình, danh sách `--stats` mô tả
> trong [Chuyển đổi cấu hình](migration.md).

## Cú pháp

```
# chú thích
name arg1 arg2;             # directive đơn
name arg1 {                 # directive dạng khối
    child value;
}
```

- Các từ cách nhau bởi khoảng trắng; `;` kết thúc một directive; `{ … }` mở một khối; `#` bắt đầu chú thích khi
  nằm ngoài dấu nháy.
- `"…"` và `'…'` bao một từ có chứa khoảng trắng, `;`, `{` hoặc `}`. Trong dấu nháy, dấu gạch chéo ngược thoát
  `"`, `'` và `\`; mọi ký tự khác được thoát vẫn giữ dấu gạch chéo ngược (nhờ vậy biểu thức chính quy như `"\d+"`
  hoạt động).
- `$name` và `${name}` chèn một biến vào đối số có nhận biến (cần `${name}` khi theo sau là một chữ cái:
  `${host}abc`).

### include

```
include conf.d/*.conf;
include snippets/security-headers.conf;
```

`include` nhận một tên file hoặc một mẫu glob (tương đối với thư mục cấu hình) và được triển khai tại chỗ khi đọc
file, nên dùng được trong mọi ngữ cảnh — ở cấp cao nhất, trong các khối `http`, `server`, `location`, `upstream`,
`map`, `geo` và `types`. Các file khớp với glob được nhúng theo thứ tự bảng chữ cái; glob không khớp file nào không bị
coi là lỗi.

### Ngữ cảnh

```
log_timezone local;           # ngữ cảnh main: bên ngoài http
events {}                     # chấp nhận để tương thích, bị bỏ qua

http {
    # ngữ cảnh http: các bảng dùng chung và giá trị mặc định
    upstream app { … }
    map $http_upgrade $connection_upgrade { … }
    limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;

    server {
        # ngữ cảnh server: một máy chủ ảo
        listen 443 ssl;
        server_name example.com;

        location /api/ {
            # ngữ cảnh location: một vùng URI
            if ($request_method = OPTIONS) { return 204; }   # ngữ cảnh if
            proxy_pass http://app;
        }
    }
}
```

Bắt buộc có đúng một khối `http`. Các directive ngữ cảnh main khác ngoài `log_timezone` (ví dụ `worker_processes`,
`pid`, `error_log`, `load_module`) được chấp nhận và bỏ qua: thiết lập tương đương là các tuỳ chọn dòng lệnh
(`--threads`, `--pid`, `--error-log`; xem [Vận hành](operations.md#dòng-lệnh)).

### Kế thừa

Directive viết ở cấp ngoài áp dụng cho các cấp trong, trừ khi cấp trong tự đặt lại. Thứ tự tra cứu cho một request
là: khối `if` đã khớp (nếu có) → location được chọn → các location cha của nó → server → `http`.

Các directive có thể lặp lại (`add_header`, `proxy_set_header`, `fastcgi_param`, `error_page`, `limit_req`,
`limit_conn`, `access_log`, `sub_filter`, `allow`/`deny`, `proxy_cache_valid`…) được lấy **theo nhóm từ cấp trong
cùng có ít nhất một directive loại đó**; các cấp ngoài không được gộp vào. Ví dụ, chỉ một `add_header` trong một
location sẽ che mọi `add_header` của server.

## Máy chủ ảo

### listen

```
listen 80;
listen [::]:80;
listen 443 ssl;
listen [::]:443 ssl http2 default_server;
listen 443 quic;              # HTTP/3 (UDP)
listen 127.0.0.1:8080;
```

| Tham số | Ý nghĩa |
|---|---|
| `ssl` | TLS trên socket này |
| `http2` | cung cấp HTTP/2 qua ALPN (giống `http2 on;` trong server) |
| `quic` | HTTP/3 trên một socket UDP cùng địa chỉ |
| `default_server` (hoặc `default`) | server được dùng khi không có `server_name` nào khớp trên socket này |
| `proxy_protocol` | mọi kết nối phải bắt đầu bằng header PROXY protocol (v1 dạng text hoặc v2 dạng nhị phân); xem [PROXY protocol](#proxy-protocol) |
| các tham số khác (`reuseport`, `backlog=`, `ipv6only=`, `fastopen=`…) | được chấp nhận và bỏ qua; socket IPv6 luôn chỉ nhận IPv6 và TCP Fast Open luôn bật |

Chỉ ghi cổng (`listen 80`) hoặc `*:80` chỉ gắn vào mọi địa chỉ IPv4; thêm `listen [::]:80` cho IPv6. Server không có
`listen` sẽ lắng nghe trên `*:80`.

### PROXY protocol

Load balancer hoạt động ở tầng TCP (L4) che mất địa chỉ của client. Với PROXY protocol, nó gửi một header ngắn chứa
các địa chỉ gốc trước dữ liệu của client:

```
set_real_ip_from 10.0.0.0/8;          # địa chỉ của load balancer
real_ip_header proxy_protocol;         # $remote_addr = địa chỉ trong header

server {
    listen 80 proxy_protocol;
    listen 443 ssl proxy_protocol;
    …
}
```

- Nhận diện phiên bản 1 (text) và 2 (nhị phân), với TCP trên IPv4 hoặc IPv6. `UNKNOWN` (v1) và `LOCAL` (v2, ví dụ
  health check của load balancer) được chấp nhận mà không có địa chỉ: kết nối giữ địa chỉ peer của nó.
- Hỗ trợ trên listener TCP, cả cleartext lẫn TLS (header đi trước TLS handshake); không hỗ trợ trên `quic`.
- Tham số áp dụng cho cả socket: nếu một server đặt nó trên một địa chỉ thì mọi kết nối tới địa chỉ đó phải bắt đầu
  bằng header. Kết nối không có header hợp lệ, hoặc header không tới trong vòng 5 giây, sẽ bị đóng.
- Giá trị nằm trong `$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr` và
  `$proxy_protocol_server_port` (xem [Biến](variables.md)). `$remote_addr` vẫn là địa chỉ của load balancer trừ khi
  đặt `real_ip_header proxy_protocol;` và peer khớp `set_real_ip_from` (hoặc một danh sách CDN).
- Bật header ở cả load balancer, và chỉ nhận nó từ load balancer: ai kết nối thẳng được vào cổng `proxy_protocol`
  cũng có thể khai một địa chỉ bất kỳ.

### server_name và chọn server

```
server_name example.com www.example.com;     # tên chính xác
server_name *.example.com;                   # wildcard ở đầu
server_name .example.com;                    # example.com và mọi tên miền con
server_name www.example.*;                   # wildcard ở cuối
server_name ~^(?<sub>[a-z0-9-]+)\.example\.net$;   # biểu thức chính quy (luôn không phân biệt hoa thường)
```

Với mỗi socket lắng nghe, header `Host` (hoặc tên SNI của TLS khi chọn chứng chỉ) được so khớp theo thứ tự: tên chính
xác → wildcard ở đầu dài nhất → wildcard ở cuối dài nhất → biểu thức chính quy khớp đầu tiên theo thứ tự trong file.
Nếu không khớp, `default_server` của socket đó được dùng, hoặc server đầu tiên khai báo trên socket đó. Các nhóm bắt
có tên của regex trong `server_name` trở thành biến.

## Location

```
location = /healthz        { return 200 "ok\n"; }        # chính xác
location ^~ /static/       { root /srv/www; }            # tiền tố, dừng tìm regex
location ~ \.php$          { fastcgi_pass 127.0.0.1:9000; } # regex, phân biệt hoa thường
location ~* \.(png|jpe?g)$ { expires 30d; }              # regex, không phân biệt hoa thường
location /                 { proxy_pass http://app; }    # tiền tố
location @fallback         { proxy_pass http://legacy; } # có tên, chỉ cho chuyển hướng nội bộ
```

Cách chọn cho một URI (đã chuẩn hoá):

1. Khớp chính xác `=` kết thúc việc tìm kiếm.
2. Nếu không, tiền tố khớp dài nhất được ghi nhớ; nếu nó có location lồng bên trong thì các location đó được tìm
   theo cùng cách.
3. Trừ khi tiền tố đó là `^~`, các location biểu thức chính quy được thử theo thứ tự trong file và location khớp đầu
   tiên được chọn.
4. Nếu không, tiền tố đã ghi nhớ được dùng.

Location có thể lồng trong location tiền tố và location regex. Location có tên (`@name`) không thể lồng vào location
khác hay chứa location; nó chỉ được đến qua đích của `try_files`, `error_page` hoặc `rewrite … last`. `internal;`
khiến một location chỉ đến được qua chuyển hướng nội bộ (request trực tiếp nhận 404).

## Rewrite và điều kiện

Các directive rewrite `set`, `rewrite`, `return`, `if` và `break` chạy theo thứ tự, trước tiên ở cấp server, sau đó
trong location được chọn.

```
rewrite ^/old/(.*)$ /new/$1 permanent;   # 301
rewrite ^/a$ /b last;                     # tìm lại location với /b
return 301 https://$host$request_uri;
return 444;                               # đóng kết nối mà không gửi response

if ($http_user_agent ~* (curl|wget)) { return 403; }
if (!-f $request_filename) { rewrite ^ /index.php last; }
```

- Cờ của `rewrite`: `last` (tìm lại location với URI mới), `break` (dừng rewrite, ở lại location hiện tại),
  `redirect` (302), `permanent` (301). Giá trị thay thế bắt đầu bằng `http://` hoặc `https://` sẽ chuyển hướng.
- `return <code> [text|URL]`; với 301, 302, 303, 307 và 308, đối số thứ hai là `Location`. Giá trị `Location`
  tương đối được chuyển thành tuyệt đối bằng scheme và host của request.
- Điều kiện của `if`: `$var` (đúng trừ khi rỗng hoặc `0`), `=`, `!=`, `~`, `~*`, `!~`, `!~*`, và các phép kiểm tra
  file `-f`, `-d`, `-e`, `-x` (mỗi phép đều có dạng `!`). Các nhóm bắt của regex (`$1`, nhóm có tên) dùng được sau
  khi khớp.
- Được phép trong `if`: các directive rewrite cùng các directive nội dung và header như `proxy_pass`,
  `fastcgi_pass`, `add_header`, `allow`/`deny`, `limit_req`.

## map, geo và geoip2

```
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

map $host $site {
    hostnames;
    default        main;
    example.com    main;
    *.example.net  partner;
    ~^api\d+\.     api;
}

geo $trusted {
    default        0;
    192.0.2.0/24   1;
    2001:db8::/32  1;
}

geoip2 /usr/share/GeoIP/GeoLite2-Country.mmdb {
    $geoip2_data_country_code default=ZZ country iso_code;
}
```

- `map` (ngữ cảnh http) tính một biến từ một giá trị khác: chuỗi chính xác, biểu thức chính quy `~`/`~*` (dùng được
  nhóm bắt có tên trong kết quả), `hostnames` (mẫu host có wildcard), `default`, `volatile`. Với khoá trùng, định
  nghĩa đầu tiên được dùng.
- `geo [$source] $var` (ngữ cảnh http) ánh xạ một địa chỉ (mặc định `$remote_addr`) sang một giá trị theo CIDR khớp
  dài nhất; địa chỉ IPv6 ánh xạ IPv4 khớp với mạng IPv4. `proxy`, `proxy_recursive`, `ranges` và `delete` bị từ
  chối.
- `geoip2 <file.mmdb> { $var [default=<v>] <path…>; }` (ngữ cảnh http) đọc cơ sở dữ liệu định dạng MaxMind cho địa
  chỉ client. Không hỗ trợ `source=`. Cơ sở dữ liệu được nạp khi khởi động và khi chạy `-t`.

## Upstream và cân bằng tải

```
upstream app {
    least_conn;                          # hoặc ip_hash; mặc định: round-robin có trọng số
    server 192.0.2.10:8080 weight=3;
    server 192.0.2.11:8080 max_fails=3 fail_timeout=30s;
    server 192.0.2.12:8080 backup;
    server 192.0.2.13:8080 down;
    keepalive 64;
    keepalive_timeout 60s;
}
```

- `server <address>[:port] [weight=N] [max_fails=N] [fail_timeout=T] [backup] [down]`; mặc định `weight=1`,
  `max_fails=1`, `fail_timeout=10s`, cổng 80. Tên host được phân giải một lần khi nạp cấu hình, trừ khi có tham số
  `resolve` (xem bên dưới).
- Các phương pháp:
  - **round-robin có trọng số** (mặc định) — phân phối đều theo trọng số;
  - **`ip_hash`** — ba octet đầu của client IPv4 (hoặc toàn bộ địa chỉ IPv6) quyết định peer;
  - **`least_conn`** — peer có ít request đang hoạt động nhất so với trọng số của nó; khi hoà (ví dụ các peer đều
    rảnh lúc lưu lượng thấp) thì phân xử bằng round-robin có trọng số mượt, nên các peer rảnh lần lượt được chọn.
- Peer `backup` chỉ được dùng khi không còn peer chính nào dùng được; peer `down` không bao giờ được dùng.
- **Kiểm tra sức khoẻ thụ động**: `max_fails` lần lỗi (lỗi kết nối hoặc quá thời gian chờ) trong khoảng
  `fail_timeout` đánh dấu peer không khả dụng trong `fail_timeout` (`max_fails=0` tắt cơ chế này).
- **Kiểm tra sức khoẻ chủ động** luôn bật: cứ 5 giây mỗi peer nhận một lần thử kết nối TCP (thời gian chờ 2 s); hai
  lần lỗi liên tiếp đánh dấu peer không khoẻ, một lần thành công đánh dấu lại là khoẻ.
- Nếu mọi peer đều bị đánh dấu lỗi, vẫn thử một peer thay vì trả 502 ngay, nên một backend vừa khởi động lại được dùng
  lại ngay lập tức.
- Lỗi kết nối hoặc quá thời gian chờ sẽ chuyển request sang peer kế tiếp; một kết nối keepalive dùng lại mà peer đã
  đóng từ trước sẽ được thử lại trong suốt với client đối với các phương thức idempotent.
- `keepalive N` bật pool kết nối rảnh (`keepalive_timeout`, mặc định 60 s). `keepalive_requests`,
  `keepalive_time` và `zone` bên trong `upstream` được chấp nhận và bỏ qua; `hash`, `random` và các phương pháp khác
  bị từ chối.
- `proxy_pass http://192.0.2.10:8080` không có khối `upstream` sẽ tạo một nhóm ngầm định với pool keepalive 32 kết
  nối.

### Phân giải lại tên host (`resolve`)

```
http {
    resolver_interval 5s;                                        # mặc định 5s; cũng được đặt trong upstream
    upstream app {
        least_conn;
        server app.internal.example.com:8080 resolve max_fails=2;
        keepalive 32;
    }
}
```

- `server <name>:<port> resolve` giữ nguyên tên và tra lại sau mỗi `resolver_interval` qua resolver của hệ thống
  (`/etc/hosts`, `/etc/resolv.conf`). Mỗi địa chỉ trả về trở thành một peer với các tham số của dòng đó, nên một tên
  có nhiều địa chỉ (ví dụ headless Service của Kubernetes, mỗi pod sẵn sàng một địa chỉ) sẽ chia tải cho tất cả.
  `resolve` đi kèm địa chỉ IP bị bước kiểm tra cấu hình từ chối.
- Peer có địa chỉ vẫn còn được trả về giữ nguyên bộ đếm và trạng thái sức khoẻ; địa chỉ mới được thêm, địa chỉ biến
  mất được gỡ mà không cần nạp lại.
- Lần tra cứu lỗi giữ nguyên các địa chỉ trước đó. Tên không phân giải được lúc khởi động cho nhóm rỗng (bước kiểm
  tra in cảnh báo, không phải lỗi); request nhận 502 (`no live upstreams` trong log lỗi) cho tới khi tên phân giải
  được.
- Số peer hiện tại nằm trong metric `hitechcloud_edge_upstream_peers{upstream="…"}`
  ([Vận hành](operations.md#metrics-và-trạng-thái)).

## Proxy

```
location /api/ {
    proxy_pass http://app/v2/;          # /api/x → /v2/x
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;          # websocket
    proxy_set_header Connection $connection_upgrade;
    proxy_read_timeout 300s;
}
```

- Khi `proxy_pass` có phần URI, tiền tố location đã khớp được thay bằng phần đó; khi không có, URI gốc của request
  được gửi đi (hoặc URI đã viết lại sau `rewrite`). Khi `proxy_pass` có biến, phần URI được gửi đúng như đã viết.
- Header của request: header của client được chuyển tiếp (trừ các header hop-by-hop và, từ 1.4.0, các trường mà
  client liệt kê trong header `Connection` của nó, ngoại trừ `upgrade`), `proxy_set_header` thêm hoặc thay thế;
  mặc định là `Host: $proxy_host` và `Connection: close`. Header được đặt giá trị rỗng sẽ không được gửi. Nhiều trường `Cookie` từ client HTTP/2 và HTTP/3 được gộp thành một header.
- Các header response `Date`, `Server`, `X-Pad` và `X-Accel-*` từ upstream bị ẩn (xem `proxy_hide_header`,
  `proxy_pass_header`); `Location` được viết lại bởi `proxy_redirect default`.
- **Upstream HTTPS** (`proxy_pass https://…`) gửi SNI và, từ 1.4.0, **xác minh chứng chỉ của upstream** (chuỗi chứng
  chỉ và tên) theo kho tin cậy của hệ thống — xem [Xác minh TLS upstream](#xác-minh-tls-upstream).
- `proxy_intercept_errors on` cho phép `error_page` thay thế response lỗi của upstream; các location như vậy, cùng
  các location có ModSecurity hoặc `proxy_cache`, dùng đường proxy có đệm (body request được đọc hết trước khi gửi
  đi).

### Xác minh TLS upstream

```
location / {
    proxy_pass https://backend.internal.example.com;
    proxy_ssl_verify on;                                           # mặc định từ 1.4.0
    proxy_ssl_trusted_certificate /etc/hitechcloud-edge/ssl/internal-ca.pem;   # thay cho kho của hệ thống
    proxy_ssl_name backend.internal.example.com;                   # SNI và tên được kiểm tra
}
```

- `proxy_ssl_verify on | off` (http, server, location; mặc định `on`): chứng chỉ của upstream phải nối được tới một
  CA tin cậy và khớp tên; nếu không, kết nối thất bại và client nhận 502.
- `proxy_ssl_trusted_certificate <file.pem>`: các chứng chỉ CA được dùng **thay cho** kho tin cậy của hệ thống.
- `proxy_ssl_name <name>`: tên gửi trong SNI và được xác minh; mặc định là host của `proxy_pass` (với nhóm
  `upstream` là tên nhóm). Không hỗ trợ biến.
- `proxy_ssl_trusted_public_key <file>` (khoá công khai thô RFC 7250) ghim đúng khoá và thay cho việc xác minh chuỗi
  chứng chỉ khi được đặt.

> **Lưu ý — nâng cấp từ 1.3.x.** Trước 1.4.0 chứng chỉ upstream không bao giờ được xác minh. Upstream dùng chứng chỉ
> tự ký hoặc CA nội bộ giờ sẽ lỗi 502 cho tới khi bạn cấu hình `proxy_ssl_trusted_certificate` (hoặc ghim khoá), hoặc
> tắt xác minh. `proxy_ssl_verify off;` ở cấp http khôi phục hành vi cũ cho toàn bộ cấu hình.

FastCGI (`fastcgi_pass`, `fastcgi_param`, `fastcgi_split_path_info`, `fastcgi_index`, `fastcgi_cache`) và file
tĩnh (`root`, `alias`, `index`, `try_files`, `expires`, request `Range` đơn, `ETag`/`Last-Modified`/304) theo cùng
mô hình; xem [Tra cứu directive](directives.md).

## TLS

```
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name example.com;

    ssl_certificate     ssl/example.com.ecdsa.crt;
    ssl_certificate_key ssl/example.com.ecdsa.key;
    ssl_certificate     ssl/example.com.rsa.crt;      # nhiều cặp: chọn theo thuật toán của client
    ssl_certificate_key ssl/example.com.rsa.key;
    ssl_protocols TLSv1.2 TLSv1.3;
}
```

- TLS do rustls cung cấp với bộ cung cấp mật mã aws-lc-rs (không có OpenSSL trên đường dữ liệu).
- Các nhóm trao đổi khoá, theo thứ tự ưu tiên: **X25519MLKEM768** (hậu lượng tử lai), X25519, P-256, P-384.
- Bộ mã chỉ gồm AEAD: TLS 1.3 AES-GCM và ChaCha20-Poly1305; TLS 1.2 ECDHE với AES-GCM hoặc ChaCha20-Poly1305.
  `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_prefer_server_ciphers` được chấp nhận và bỏ qua.
- `ssl_protocols` thu hẹp các phiên bản (`TLSv1.2`, `TLSv1.3`; mặc định cả hai). Không cấp session ticket.
- Chứng chỉ được chọn theo server sau ClientHello (SNI), với cùng quy tắc tên như `server_name`; mỗi server được phép
  có nhiều cặp `ssl_certificate`/`ssl_certificate_key` (ví dụ ECDSA + RSA). File PEM phải chứa đầy đủ chuỗi chứng
  chỉ.
- **TLS hai chiều (mTLS)**: `ssl_verify_client on | optional` cùng `ssl_client_certificate <CA file>`; kết quả nằm
  trong `$ssl_client_verify` và `$ssl_client_s_dn`. Chỉ các host yêu cầu chứng chỉ client mới gửi yêu cầu này.
- ALPN chỉ cung cấp `h2` khi server có `http2 on;` hoặc `listen … http2`.

## HTTP/2

Điều khiển luồng HTTP/2 được tinh chỉnh ở cấp http: `http2_initial_window_size` (mặc định `1m`),
`http2_connection_window_size` (`4m`), `http2_max_window_size` (`16m`) và `http2_adaptive_window on|off` (`on`;
cửa sổ tăng theo băng thông đo được × thời gian khứ hồi, giúp upload lớn nhanh). `early_hints` quyết định có chuyển
tiếp 103 Early Hints và các response 1xx khác từ upstream hay không.

Kết nối HTTP/2 không còn stream nào mở sẽ bị đóng sau `keepalive_timeout` (cấp http, mặc định 75 s; trước 1.4.0 nó
mở mãi tới khi client đóng). `keepalive_requests <n>` ở cấp http giới hạn số request phục vụ trên một kết nối của
client (mặc định không giới hạn).

## HTTP/3

```
server {
    listen 443 ssl;
    listen 443 quic;
    http2 on;
    server_name example.com;
    ssl_certificate     ssl/example.com.crt;
    ssl_certificate_key ssl/example.com.key;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;
}
```

- `listen … quic` mở một socket UDP; HTTP/3 dùng QUIC chỉ với TLS 1.3, ALPN `h3`, cùng thứ tự ưu tiên trao đổi khoá
  và chứng chỉ theo SNI như TCP. Không chấp nhận 0-RTT.
- Mọi request HTTP/3 đi qua cùng bộ xử lý (rewrite, WAF, luật tường lửa, proxy, FastCGI, file tĩnh, log).
  `$server_protocol` là `HTTP/3.0` và `$http3` là `h3`.
- Trình duyệt chỉ dùng HTTP/3 sau khi được quảng bá: máy chủ **không** tự thêm `Alt-Svc`. Hãy thêm bằng
  `add_header` như trên khi cổng UDP truy cập được.
- Server có `ssl_verify_client` không được cung cấp qua QUIC (client quay về TCP).
- Request có header `Host` khác `:authority`, có nhiều header `Host`, có userinfo trong authority hoặc thiếu
  authority bị từ chối (RFC 9114 §4.3.1), để máy chủ ảo, WAF và upstream luôn thấy cùng một host.
- Bảo vệ: xác thực địa chỉ (Retry) khi có hơn 512 lượt bắt tay đang diễn ra, thời gian chờ bắt tay 10 s; thời gian
  chờ khi rảnh là `keepalive_timeout` (mặc định 75 s) và thời gian chờ header là `client_header_timeout` (mặc định
  60 s), cả hai đọc từ cấp http.
- Khi nạp lại, socket UDP được chuyển giao cho tiến trình mới, nhưng các kết nối QUIC đang mở bị đóng (client kết nối
  lại, có thể qua TCP).
- Kiểm thử bằng client đi kèm: `cargo run --release --example h3get -- -I https://example.com/`.

## IP thật của client và danh sách CDN

Khi request đến qua CDN, WAF hoặc bộ cân bằng tải, địa chỉ peer là địa chỉ của proxy. Có hai cơ chế khôi phục địa
chỉ client vào `$remote_addr`:

```
set_real_ip_from 192.0.2.0/24;          # các proxy tin cậy
real_ip_header X-Forwarded-For;         # mặc định X-Real-IP
real_ip_recursive on;                   # bỏ qua các địa chỉ tin cậy từ bên phải
```

và **danh sách IP CDN**: các file `/etc/hitechcloud-edge/cdn-ips.d/<name>.list` mỗi dòng một CIDR (chú thích bằng
`#`). Peer thuộc bất kỳ danh sách nào được tin cậy như `set_real_ip_from`, và `$edge_cdn` (`1` hoặc rỗng) cùng
`$edge_cdn_name` (tên danh sách) cho biết request có đi qua một nút như vậy hay không. Các file được đọc lại trong vòng
10 giây sau khi thay đổi — không cần nạp lại. Có thể đổi thư mục bằng `HITECHCLOUD_EDGE_CDN_DIR`. Không có danh sách
nhà cung cấp nào được tích hợp sẵn; chỉ các file bạn cài mới được tin cậy.

`$realip_remote_addr` giữ địa chỉ peer gốc. Các directive IP thật được đọc từ server, hoặc từ `http` khi server không
có.

## Header của request

- Header có tên chứa `_` bị loại bỏ (không thấy trong `$http_*`, không được proxy) trừ khi đặt
  `underscores_in_headers on`; `ignore_invalid_headers off` cũng giữ lại chúng.
- `client_max_body_size` (mặc định `1m`, `0` = không giới hạn) trả 413 cho body lớn hơn.
- `client_body_timeout` và `send_timeout` (mặc định 60 s, ở cấp server hoặc http) giới hạn thời gian giữa hai lần
  đọc body request và giữa hai lần ghi response, trên HTTP/1.1 và HTTP/2; quá thời gian chờ khi đọc body sẽ trả 408.

## Trang lỗi

```
error_page 404 /404.html;
error_page 500 502 503 504 /50x.html;
error_page 418 = @backend;        # uỷ quyền nội bộ: response của @backend được trả nguyên trạng
error_page 403 =200 /blocked.json;
recursive_error_pages on;
```

Trang lỗi dựng sẵn là các tài liệu HTML nhỏ, ghi tên hitechcloud-edge mà không kèm phiên bản.
