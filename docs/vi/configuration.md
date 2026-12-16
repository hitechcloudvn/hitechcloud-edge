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

> **Lưu ý** Từ 1.5.0 mọi directive được đối chiếu với sổ đăng ký directive: tên không biết (gõ sai) hoặc directive
> cổ điển chưa được triển khai sẽ sinh một dòng `[warn]` nêu file, số dòng và directive gần đúng nhất; cấu hình vẫn
> được chấp nhận trừ khi đặt `unknown_directives error;` (hoặc `--unknown-directives error`). Xem
> [Module và bản build tuỳ biến](extensions.md#sổ-đăng-ký-directive).

**Dạng JSON.** Từ 1.5.0, file có tên kết thúc `.json` (file chính hoặc `include`) được đọc như dạng JSON của cùng cây
directive, và `hitechcloud-edge adapt --from conf --to json` / `--from json --to conf` chuyển đổi qua lại mà không đổi
cây. Xem [Admin API và cấu hình JSON](admin-api.md#cấu-hình-json). Proxy TCP/UDP (`stream { }`) mô tả ở
[Proxy TCP và UDP](stream.md).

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
    least_conn;                          # mỗi khối một phương pháp; mặc định: round-robin có trọng số
    server 192.0.2.10:8080 weight=3;
    server 192.0.2.11:8080 max_fails=3 fail_timeout=30s;
    server 192.0.2.12:8080 backup;
    server 192.0.2.13:8080 down;
    keepalive 64;
    keepalive_timeout 60s;
}
```

- `server <address>[:port] [weight=N] [max_fails=N] [fail_timeout=T] [max_conns=N] [slow_start=T] [route=id] [backup]
  [down] [resolve]`; mặc định `weight=1`, `max_fails=1`, `fail_timeout=10s`, cổng 80. Tên host được phân giải một lần khi
  nạp cấu hình, trừ khi có tham số `resolve` (xem [Phân giải lại tên host](#phân-giải-lại-tên-host-resolve)). Các
  tham số khác bị từ chối.
- `server unix:/run/app.sock;` (từ 1.5.0) là peer lắng nghe trên unix domain socket (`unix:@name` cho namespace
  trừu tượng của Linux); nhận cùng các tham số trừ `resolve`, health check hoạt động với nó, và hiện là
  `unix:/run/app.sock` trong `$upstream_addr`, log và metrics. Một socket đơn lẻ cũng viết thẳng được:
  `proxy_pass http://unix:/run/app.sock:/prefix/;` (dấu hai chấm kết thúc đường dẫn).

| Tham số | Ý nghĩa |
|---|---|
| `weight=N` | trọng số tương đối, từ 1 đến 10000 |
| `max_fails=N` | số lần lỗi trong `fail_timeout` để đánh dấu peer không khả dụng trong `fail_timeout` (mặc định 1; `0` = không đếm lỗi thụ động) |
| `fail_timeout=T` | cửa sổ đếm lỗi và thời gian giữ trạng thái lỗi thụ động (mặc định `10s`) |
| `max_conns=N` | giới hạn số request đang hoạt động của peer (`0` = không giới hạn); peer đã chạm giới hạn bị bỏ qua, và khi mọi peer đều chạm giới hạn thì request nhận 502 — hoặc chờ trong `queue` của nhóm (từ 1.5.1) |
| `slow_start=T` | sau khi peer quay lại (hết `fail_timeout`, hoặc vượt qua kiểm tra sức khoẻ trở lại) trọng số của nó tăng tuyến tính từ 1 lên `weight` trong khoảng `T`; không áp dụng lúc khởi động |
| `backup` | chỉ dùng khi không còn peer chính nào dùng được |
| `down` | không bao giờ được dùng (và không được kiểm tra sức khoẻ) |
| `resolve` | giữ nguyên tên host và tra lại sau mỗi `resolver_interval` |
| `service=<tên>` | cùng `resolve`: lấy danh sách peer từ bản ghi DNS SRV (từ 1.6.0, xem bên dưới) |
| `route=id` | mã route của peer cho `sticky` (chữ, số, `_-.`, tối đa 64 ký tự; mặc định: giá trị băm của địa chỉ). Từ 1.5.1 |

### Các phương pháp cân bằng tải

Mỗi khối `upstream` chỉ có một phương pháp; phương pháp thứ hai bị từ chối với thông báo
`load balancing method redefined`.

| Phương pháp | Cách chọn peer |
|---|---|
| (không đặt) | **round-robin có trọng số mượt** |
| `least_conn;` | ít request đang hoạt động nhất so với trọng số; khi hoà (ví dụ các peer đều rảnh lúc lưu lượng thấp) thì luân phiên theo round-robin có trọng số |
| `ip_hash;` | ba octet đầu của client IPv4 (hoặc toàn bộ địa chỉ IPv6) quyết định peer |
| `hash <key>;` | khoá — văn bản bất kỳ có biến, ví dụ `$request_uri`, `$arg_user`, `$cookie_session` — chọn peer bằng phép chia lấy dư trên danh sách peer đã nhân theo trọng số; khi peer đó không dùng được thì khoá được băm lại sang peer khác |
| `hash <key> consistent;` | băm nhất quán (vòng ketama, 160 điểm cho mỗi đơn vị trọng số): thêm hoặc bớt một peer chỉ làm dịch chuyển khoảng 1/n số khoá |
| `random;` | một peer ngẫu nhiên, theo tỷ lệ trọng số |
| `random two [least_conn \| least_time=header \| least_time=last_byte];` | "power of two choices": lấy ngẫu nhiên hai peer, peer tốt hơn theo tiêu chí đã cho được chọn (mặc định `least_conn`) |
| `least_time header \| last_byte [inflight];` | trung bình trượt thấp nhất của thời gian tới header response (`header`) hoặc tới byte cuối (`last_byte`), nhân với (số request đang hoạt động + 1), chia theo trọng số; peer chưa từng được đo được thử trước. `inflight` được chấp nhận (request đang hoạt động luôn được tính) |

- Các trung bình trượt mà `least_time` (và `random two least_time=…`) dùng là trung bình mũ (mỗi mẫu mới chiếm
  trọng số 1/4); chúng được xuất thành metric (xem [Vận hành](operations.md#metrics-và-trạng-thái)).
- Peer `backup` được dùng, theo round-robin có trọng số, khi không còn peer chính nào dùng được — với mọi phương pháp.
- **Kiểm tra sức khoẻ thụ động**: `max_fails` lần lỗi (lỗi kết nối, quá thời gian chờ, hoặc một mã trạng thái trong
  `http_500`/`502`/`503`/`504`/`429` được liệt kê ở `proxy_next_upstream`) trong khoảng `fail_timeout` đánh dấu peer
  không khả dụng trong `fail_timeout`.
- Nếu mọi peer đều bị đánh dấu lỗi, vẫn thử một peer (peer có ít request đang hoạt động nhất, không bao giờ vượt
  `max_conns` của nó) thay vì trả 502 ngay, nên một backend vừa khởi động lại được dùng lại ngay lập tức.
- `proxy_pass http://192.0.2.10:8080` không có khối `upstream` sẽ tạo một nhóm ngầm định gồm một peer (kèm kiểm
  tra sức khoẻ TCP mặc định).

### Kiểm tra sức khoẻ

```
upstream app {
    server 192.0.2.10:8080;
    server 192.0.2.11:8080;
    health_check interval=5s timeout=2s fails=2 passes=1 uri=/healthz status=200-399 host=app.example.com body=ok;
}
```

`health_check [interval=5s] [timeout=2s] [fails=2] [passes=1] [uri=/path] [port=N] [status=200-399] [host=name]
[body=text] [tls] [tls_verify=on|off] [tls_name=name] [tls_trusted_certificate=file];` bên trong `upstream` đặt kiểm tra chủ động cho nhóm (`rise=`/`fall=` là tên khác của
`passes=`/`fails=`):

- Không có `uri=`: kiểm tra bằng kết nối TCP. Có `uri=`: một request HTTP/1.1 `GET` dạng văn bản thường
  (`Connection: close`, `User-Agent: hitechcloud-edge-health-check`, `Host` = `host=` hoặc địa chỉ peer). Peer khoẻ
  khi mã trạng thái nằm trong `status=` (một mã, một khoảng hoặc một danh sách: `200`, `200-399`, `200,204,301-302`)
  và, nếu có `body=`, 64 KiB đầu của body chứa đoạn văn bản đó. `host=` và `body=` cần có `uri=`.
- `port=` kiểm tra một cổng khác của peer (ví dụ một cổng health riêng, không TLS).
- `fails` lần kiểm tra lỗi liên tiếp đánh dấu peer không khoẻ, `passes` lần thành công liên tiếp đánh dấu lại là khoẻ.
- `tls` (từ 1.5.1) chạy kiểm tra qua TLS: `GET` HTTPS khi có `uri=`, nếu không thì chỉ bắt tay TLS. Chứng chỉ được
  xác minh theo kho tin cậy của hệ thống (hoặc `tls_trusted_certificate=`, file PEM đọc khi nạp cấu hình) và tên
  `tls_name=` (mặc định: `host=`, nếu không có thì địa chỉ peer), trừ khi `tls_verify=off`. Các tham số `tls_*` cần
  có `tls`. Ví dụ với peer chỉ nói HTTPS: `health_check uri=/healthz tls tls_name=app.example.com;`.
- Không có directive này, mọi nhóm — kể cả các nhóm ngầm định của `proxy_pass host:port` — được kiểm tra TCP mỗi 5 s
  (thời gian chờ 2 s, `fails=2`, `passes=1`), như trước 1.4.0.
- Các peer của một nhóm được kiểm tra đồng thời; peer đánh dấu `down` không được kiểm tra.

### Giữ phiên (`sticky`)

```
upstream app {
    server 192.0.2.10:8080;
    server 192.0.2.11:8080;
    sticky cookie srv_id expires=1h path=/ httponly secure samesite=lax;
}
```

`sticky cookie <name> [expires=T|max] [domain=D] [path=/] [httponly] [secure] [samesite=strict|lax|none];` gắn một
client với một peer:

- Response nhận `Set-Cookie: <name>=<route>` khi request chưa mang cookie ứng với peer được chọn. Route gồm 16 ký tự
  hệ mười sáu, là giá trị băm của địa chỉ peer — ổn định qua các lần nạp lại và giữa các instance. Không có
  `expires=` thì đó là cookie phiên.
- Request có cookie được chuyển tới peer đó khi peer còn dùng được; nếu không, phương pháp thông thường chọn peer và
  một cookie mới được đặt.

`sticky route $biến …;` (từ 1.5.1): biến đầu tiên khác rỗng là mã route của peer — tham số `route=` trên dòng
`server` của nó. Ứng dụng (hoặc một `map`) quyết định route, ví dụ từ phần đuôi của cookie:

```
map $cookie_jsessionid $route_cookie { ~.+\.(?P<r>\w+)$ $r; }
upstream app {
    sticky route $route_cookie $arg_route;
    server 192.0.2.10:8080 route=a;
    server 192.0.2.11:8080 route=b;
}
```

`sticky learn create=$upstream_cookie_<tên> lookup=$cookie_<tên> zone=<tên>:<cỡ> [timeout=1h] [header] [sync];`
(từ 1.5.1): edge học các phiên do ứng dụng tạo. Khi response của một peer đặt cookie có tên trong `create=` (được
khai báo nhiều `create=`), giá trị đó được ghi nhớ cho peer ấy; request sau có giá trị `lookup=` (giá trị khác rỗng
đầu tiên) đã biết sẽ tới đúng peer đó khi peer còn dùng được.

- Bảng chứa khoảng `<cỡ> / 128` phiên (tối thiểu 64); mục không dùng trong `timeout` bị quên, và khi bảng đầy thì
  các mục lâu không dùng nhất bị bỏ trước. Mỗi tiến trình phục vụ có bảng riêng (`sync` không có tác dụng và ghi
  cảnh báo); `header` được chấp nhận (phiên luôn được học từ header của response).
- Số phiên đang biết là metric `hitechcloud_edge_upstream_sticky_sessions{upstream,zone}`.

Mỗi nhóm một dòng `sticky`. Request gắn với một peer không dùng được (down, lỗi, chạm `max_conns`) được cân bằng
bình thường.

### Hàng đợi (`queue`)

```
upstream app {
    server 192.0.2.10:8080 max_conns=100;
    server 192.0.2.11:8080 max_conns=100;
    queue 500 timeout=30s;
}
```

`queue <n> [timeout=60s];` (từ 1.5.1): khi mọi peer dùng được đều chạm `max_conns`, tối đa `n` request chờ một chỗ
trống thay vì nhận 502 ngay. Request đang chờ được đánh thức khi một request của nhóm kết thúc; nó nhận 502 khi hàng
đợi đã đầy hoặc không có chỗ trống trong `timeout`. Thời gian chờ không tính vào `proxy_next_upstream_timeout`.
Hàng đợi cũng áp dụng cho nhóm stream TCP (phiên chờ một chỗ kết nối); phiên UDP không xếp hàng.

Metric: `hitechcloud_edge_upstream_queue_waiting{upstream}` và
`hitechcloud_edge_upstream_queue_rejected_total{upstream,reason="full"|"timeout"}`.

### Phát hiện peer bất thường (`outlier_detection`)

```
upstream app {
    server 192.0.2.10:8080 slow_start=30s;
    server 192.0.2.11:8080 slow_start=30s;
    server 192.0.2.12:8080 slow_start=30s;
    outlier_detection consecutive_errors=5 consecutive_gateway_errors=3 error_rate=50% min_requests=20 window=10s
                      latency=800ms base_ejection=30s max_ejection=300s max_ejected=34%;
}
```

`outlier_detection [tham số];` (từ 1.6.0) theo dõi kết quả của từng lần thử trên từng peer — mã trạng thái phản hồi,
hoặc lỗi cục bộ (kết nối bị từ chối, hết thời gian, phản hồi hỏng) — và **loại tạm** (eject) peer hoạt động bất
thường: peer không được chọn cho đến khi hết thời gian loại, giống như peer trượt health check. Tiêu chí (mỗi tiêu
chí dùng riêng được; phải bật ít nhất một):

| Tham số | Mặc định | Loại peer khi… |
|---|---|---|
| `consecutive_errors=N` | `5` (`0` = tắt) | N lần thử liên tiếp là lỗi hoặc phản hồi 5xx |
| `consecutive_gateway_errors=N` | tắt | N lần thử liên tiếp là lỗi hoặc 502/503/504 |
| `error_rate=P%` | tắt | trong `window`, có ít nhất `min_requests` lần thử và P phần trăm trong số đó lỗi |
| `latency=T` | tắt | sau `min_requests` lần thử trong cửa sổ, trung bình trượt thời gian nhận header phản hồi vượt T |

Tham số khác: `min_requests=20`, `window=10s` (cửa sổ tính tỉ lệ), `base_ejection=30s`, `max_ejection=300s`,
`max_ejected=50%`.

- Lần loại thứ n của một peer kéo dài `base_ejection × n`, tối đa `max_ejection`. Hệ số bắt đầu lại khi peer đã phục
  vụ liên tục `max_ejection`.
- Cùng lúc chỉ loại tối đa `max_ejected` phần trăm nhóm (ít nhất một peer), và **không bao giờ loại toàn bộ peer
  của nhóm**: nhóm mà mọi peer đều lỗi vẫn giữ một peer ngoài diện loại thay vì trả 502 (peer đang down vì
  `max_fails` hoặc trượt health check không được tính đến).
- Khi hết thời gian loại, peer được `slow_start` lại (trọng số tăng dần).
- Phát hiện bất thường độc lập với `max_fails`/`fail_timeout` và health check; dùng chung được. Phản hồi 5xx vẫn
  được tính cho phát hiện bất thường kể cả khi `proxy_next_upstream` không thử lại chúng.
- Bản sao `mirror` được tính là lần thử trên peer của nhóm nhận bản sao.
- Áp dụng cả cho nhóm stream: kết nối thất bại là lỗi, kết nối thành công là thành công.

Sự kiện: `upstream.peer_down` và `upstream.peer_up` với `"reason": "outlier"` (sự kiện down có thêm `ejection_s`).
Metric: `hitechcloud_edge_upstream_peer_ejections_total{upstream,peer}` và
`hitechcloud_edge_upstream_peer_ejected{upstream,peer}` (nhóm stream: `hitechcloud_edge_stream_upstream_peer_*`).

### Ngắt mạch (`circuit_breaker`)

```
upstream app {
    server 192.0.2.10:8080;
    circuit_breaker max_requests=2000;
}
```

`circuit_breaker max_requests=N;` (từ 1.6.0): khi nhóm đã có N request đang xử lý (cộng trên mọi peer), request mới bị
từ chối ngay với **503** thay vì dồn thêm tải lên backend đang quá tải. Khác `queue`, không có gì phải chờ. Với nhóm
stream, giới hạn tính theo phiên TCP (phiên bị từ chối bị đóng). Số lần từ chối ở
`hitechcloud_edge_upstream_circuit_breaker_rejected_total{upstream}`. Giới hạn theo từng peer dùng `max_conns`.

Từ 1.6.1 có thêm hai giới hạn (dùng riêng hoặc cùng nhau):

```
upstream app {
    server 192.0.2.10:8080 max_conns=200;
    server 192.0.2.11:8080 max_conns=200;
    queue 500 timeout=10s;
    circuit_breaker max_requests=2000 max_pending=100 max_retries=20;
}
```

- `max_pending=N`: tối đa N request cùng chờ trong `queue` của nhóm; request thêm bị từ chối ngay với **503** (bản
  thân `queue` đầy trả 502). Cần có `queue` trong nhóm. Đếm ở
  `hitechcloud_edge_upstream_circuit_breaker_pending_rejected_total{upstream}`.
- `max_retries=N`: tối đa N request của nhóm cùng lúc đang thử lại sang peer khác (request giữ một suất từ lần thử
  lại đầu tới khi kết thúc). Khi hết suất, lỗi được trả về thay vì thử lại — nhóm đang lỗi không bị nhân tải vì thử
  lại. Đếm ở `hitechcloud_edge_upstream_circuit_breaker_retries_rejected_total{upstream}` và
  `hitechcloud_edge_upstream_retries_limited_total{upstream,limit="circuit_breaker"}`; suất đang dùng:
  `hitechcloud_edge_upstream_circuit_breaker_retries_active{upstream}`. Nhóm stream áp dụng cho việc thử kết nối lại.

### Thử lại (`proxy_next_upstream`)

```
location / {
    proxy_pass http://app;
    proxy_next_upstream error timeout http_502 http_503;
    proxy_next_upstream_tries 3;
    proxy_next_upstream_timeout 10s;
}
```

- `proxy_next_upstream error | timeout | invalid_header | http_500 | http_502 | http_503 | http_504 | http_403 |
  http_404 | http_429 | non_idempotent | off …;` (http, server, location; mặc định `error timeout`) chọn những lỗi
  nào chuyển request sang peer kế tiếp.
- `proxy_next_upstream_tries N` giới hạn số lần thử, tính cả lần đầu; `0` = mỗi peer một lần. **Mặc định (từ
  1.5.0): bằng số peer, tối đa 3** — request không bao giờ được gửi tới quá ba peer trừ khi nâng giới hạn, nên một
  nhóm đang lỗi không bị nhân tải lên.
- `proxy_next_upstream_timeout T` giới hạn thời gian dành cho việc thử lại: không bắt đầu lần thử mới khi đã qua `T`
  kể từ lần thử đầu; `0` = không giới hạn. **Mặc định (từ 1.5.0): `proxy_read_timeout` của location** (60 s nếu
  không đặt). Lỗi nhanh (kết nối bị từ chối hoặc reset, quá thời gian kết nối, mã trạng thái được liệt kê) vẫn được
  thử lại, nhưng request đã chờ trọn một lần read timeout sẽ nhận 504 thay vì chờ thêm một lần nữa ở peer kế tiếp.
- Một request không bao giờ được gửi hai lần tới cùng một peer, và trong mọi trường hợp được thử tối đa 16 lần.
- Lỗi kết nối luôn được thử lại (request chưa được gửi). Sau khi request đã gửi, `POST`, `PATCH` và `LOCK` chỉ được
  thử lại khi có `non_idempotent`.
- `http_500`, `http_502`, `http_503`, `http_504` và `http_429` cũng được tính là một lần lỗi thụ động của peer
  (`max_fails`); `http_403` và `http_404` thì không.
- Liệt kê bất kỳ `http_*` nào khiến location đệm body của request, vì phải thấy mã trạng thái trước khi trả lời (trừ
  request upgrade/websocket). Ở chế độ streaming, lỗi xảy ra sau khi response đã bắt đầu không bao giờ được thử lại;
  body request lớn hơn 64 KiB không được gửi lại.
- Một kết nối keepalive dùng lại mà peer đã đóng từ trước được thử lại trong suốt với client đối với các phương thức
  idempotent (trên cùng peer, không tính là một lần thử).
- Metrics: `hitechcloud_edge_upstream_retries_total{upstream,reason}` đếm số lần thử lại theo lý do (`error`,
  `timeout`, `invalid_header`, `status`, `stale_connection`); `hitechcloud_edge_upstream_retries_limited_total{upstream,limit}`
  đếm các lỗi lẽ ra được thử lại nhưng bị chặn bởi `tries`, `timeout` hoặc `peers` (đã thử hết peer). Nếu
  `limited{limit="tries"}` tăng trong khi các peer khoẻ thì thường là nhóm upstream chậm hoặc lỗi, không phải lý do để
  nâng giới hạn.

> **Lưu ý — nâng cấp từ 1.4.x.** Trước 1.5.0, `proxy_next_upstream_tries` và `proxy_next_upstream_timeout` không có
> giới hạn mặc định: một request có thể được thử trên mọi peer, chờ trọn một lần timeout ở mỗi peer. Đặt
> `proxy_next_upstream_tries 0; proxy_next_upstream_timeout 0;` để giữ hành vi cũ.

> **Lưu ý — nâng cấp từ 1.3.x.** Trước 1.4.0, quá thời gian chờ không được thử lại (trả 504 ngay) và
> `proxy_next_upstream*` không có tác dụng. Lớp `timeout` mặc định nay chuyển các lần quá thời gian chờ sang peer kế
> tiếp, giống máy chủ cổ điển; đặt `proxy_next_upstream error;` để giữ hành vi cũ.

### Dùng lại kết nối upstream

- Kết nối tới các peer luôn được đưa vào pool, dù có đặt `keepalive` hay không. `keepalive N` quyết định kích thước
  pool kết nối rảnh dùng chung: tổng của mọi nhóm, tối thiểu 1024.
- `keepalive_timeout T` (mặc định `60s`): thời gian rảnh của một kết nối trong pool.
- `keepalive_requests N` (mặc định `1000`, `0` = không giới hạn): request thứ N trên một kết nối upstream được gửi
  kèm `Connection: close`.
- `keepalive_time T` (mặc định `1h`): thời gian sống tối đa của một kết nối upstream (cùng cơ chế).
- `zone` được chấp nhận và không có tác dụng: trạng thái nằm trong từng tiến trình, không cần bộ nhớ chia sẻ. Chưa
  có `queue`.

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

#### Khám phá qua DNS SRV (`service=`, từ 1.6.0)

```
upstream app {
    server app.service.example.com service=http resolve max_fails=2;    # SRV _http._tcp.app.service.example.com
    server db.example.com service=_pg._tcp resolve;                      # SRV _pg._tcp.db.example.com
    resolver_interval 10s;
}
```

- Tên ghi không kèm cổng. `service=http` tra `_http._tcp.<tên>`; giá trị bắt đầu bằng `_` (`_svc._proto`) được dùng
  nguyên văn.
- Mỗi `resolver_interval`, edge hỏi các nameserver trong `/etc/resolv.conf` bản ghi SRV (UDP, chuyển TCP khi trả lời bị
  cắt; không áp dụng search domain, hãy ghi tên đầy đủ). Target của từng bản ghi được phân giải ra địa chỉ qua resolver
  hệ thống và mỗi địa chỉ thành một peer trên cổng của bản ghi.
- Weight = weight của bản ghi (tối thiểu 1, tối đa 100). Các bản ghi có priority thấp nhất hiện có là peer chính; bản
  ghi priority cao hơn thành peer `backup` (chỉ dùng khi mọi peer chính đều down). Các tham số khác của dòng
  (`max_fails`, `max_conns`, `slow_start`…) áp dụng cho mọi peer.
- Như `resolve`: peer không đổi giữ nguyên trạng thái; truy vấn lỗi (timeout, NXDOMAIN, lỗi server) giữ peer cũ; trả lời
  rỗng làm nhóm rỗng; target `.` ("dịch vụ không có") không tạo peer.

### Ví dụ đầy đủ

```
upstream app {
    hash $cookie_session consistent;
    server 192.0.2.10:8080 weight=2 max_conns=200 slow_start=30s;
    server 192.0.2.11:8080 max_conns=200 slow_start=30s;
    server 198.51.100.10:8080 backup;
    health_check interval=3s fails=3 passes=2 uri=/healthz status=200 body=ok;
    sticky cookie srv_id path=/ httponly secure samesite=lax;
    keepalive 64;
    keepalive_requests 1000;
    keepalive_time 1h;
}

server {
    listen 443 ssl;
    server_name example.com;
    location / {
        proxy_pass http://app;
        proxy_set_header Host $host;
        proxy_next_upstream error timeout http_502 http_503;
        proxy_next_upstream_tries 2;
    }
}
```

Request có cookie `srv_id` ở lại peer của nó; các request khác được chia theo cookie phiên trên một vòng băm nhất
quán. Peer kiểm tra sức khoẻ lỗi (hoặc trả 502/503 đủ `max_fails` lần) bị bỏ qua trên vòng và, khi quay lại, nhận lưu
lượng dần dần trong 30 s. Bộ đếm theo từng peer nằm trong các metric `hitechcloud_edge_upstream_peer_*`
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

### Đệm response (`proxy_buffering`, từ 1.6.0)

Edge không bao giờ chờ response của upstream hoàn tất rồi mới gửi: mỗi đoạn được chuyển tiếp ngay khi client nhận được,
nên `proxy_buffering` không làm thay đổi thời gian tới byte đầu tiên.

- `proxy_buffering on` (mặc định): response của upstream được **đọc trước** so với client chậm, tối đa
  `proxy_buffers <số> <cỡ>` byte (ví dụ `proxy_buffers 128 32k` = 4 MiB, tối đa 32 MiB) mỗi response trong bộ nhớ, để
  kết nối upstream được giải phóng sớm hơn. Không có `proxy_buffers` (hoặc nhỏ hơn 128 KiB) thì độ sâu đọc trước giữ ở
  mức có sẵn 4 đoạn — như các phiên bản trước. Không ghi gì ra đĩa (`proxy_max_temp_file_size`, `proxy_temp_path` không
  có tác dụng).
- `proxy_buffering off`, hoặc header `X-Accel-Buffering: no` từ upstream (chỉ cho response đó; header không được chuyển
  cho client): không giữ lại gì ở đâu cả — đặc biệt nén gzip / brotli / zstd flush sau mỗi đoạn thay vì gom thành khối.
  Response kiểu `text/event-stream` (server-sent events) luôn được xử lý như vậy, bất kể `proxy_buffering`.
- `proxy_read_ahead_limit <cỡ>` (mặc định `256m`): ngân sách đọc trước chung cho cả tiến trình. Mỗi response đọc trước
  vượt độ sâu có sẵn lấy `(độ sâu − 4) × 32 KiB` từ ngân sách cho tới khi kết thúc; khi ngân sách đã hết, response mới
  giữ độ sâu có sẵn (vẫn được phục vụ, chỉ giữ kết nối upstream lâu hơn chút). Nhờ vậy bộ nhớ mà một loạt client chậm có
  thể khiến edge giữ luôn có trần. Metric: `hitechcloud_edge_proxy_read_ahead_bytes` (đang cấp) và
  `hitechcloud_edge_proxy_read_ahead_limited_total`. `0` tắt đọc trước ở mọi nơi áp dụng.
- `proxy_buffer_size`, `proxy_busy_buffers_size` được chấp nhận và không có tác dụng.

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


**Chứng chỉ client và địa chỉ nguồn** (từ 1.6.1): `proxy_ssl_certificate` + `proxy_ssl_certificate_key` trình chứng
chỉ client cho upstream HTTPS yêu cầu (mutual TLS); khoá được kiểm khớp với chứng chỉ khi nạp cấu hình.
`proxy_bind <address>[:port] [transparent]` đặt địa chỉ nguồn của kết nối tới upstream (`proxy_bind $remote_addr
transparent;` giữ địa chỉ của client, cần `CAP_NET_ADMIN` và định tuyến phù hợp); `proxy_bind off;` huỷ giá trị thừa
kế. Kết nối khác chứng chỉ client hay khác địa chỉ nguồn không bao giờ dùng chung trong pool. Dạng `grpc_` hoạt động y
hệt cho `grpc_pass`.

**Method và body** (từ 1.6.1): `proxy_method POST;` đổi method gửi upstream, `proxy_set_body "…";` thay body của
request (cả hai cho phép biến).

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
- `ssl_protocols` thu hẹp các phiên bản (`TLSv1.2`, `TLSv1.3`; mặc định cả hai). Chỉ cấp session ticket khi có
  `ssl_session_tickets on` (xem [Session ticket](#session-ticket)).
- Chứng chỉ được chọn theo server sau ClientHello (SNI), với cùng quy tắc tên như `server_name`; mỗi server được phép
  có nhiều cặp `ssl_certificate`/`ssl_certificate_key` (ví dụ ECDSA + RSA). File PEM phải chứa đầy đủ chuỗi chứng
  chỉ.
- **TLS hai chiều (mTLS)**: `ssl_verify_client on | optional` cùng `ssl_client_certificate <CA file>`; kết quả nằm
  trong `$ssl_client_verify` và `$ssl_client_s_dn`. Chỉ các host yêu cầu chứng chỉ client mới gửi yêu cầu này.
- ALPN chỉ cung cấp `h2` khi server có `http2 on;` hoặc `listen … http2`.
- Chứng chỉ cũng có thể được cấp tự động, kể cả cấp theo yêu cầu cho tên chưa biết trước: xem [ACME](acme.md).

### Session ticket

Session ticket không trạng thái (RFC 5077, RFC 8446 §4.6.1) giúp client quay lại bỏ qua handshake đầy đủ, kể cả khi
rơi vào worker hoặc process khác. Tính năng **tắt theo mặc định** (khác server cổ điển, nơi mặc định bật): khi tắt,
việc nối lại phiên dùng bộ nhớ đệm phiên trong bộ nhớ của từng process.

```
server {
    listen 443 ssl;
    ssl_session_tickets on;
    ssl_session_timeout 1h;                          # thời hạn gợi ý của ticket (mặc định 5m)
    # ssl_session_ticket_key keys/current.key;       # tuỳ chọn: file khoá 48 hoặc 80 byte
    # ssl_session_ticket_key keys/previous.key;      # các file sau chỉ dùng để giải mã (xoay khoá thủ công)
}
```

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `ssl_session_tickets on \| off;` | http, server | `off` | Cấp và nhận session ticket. |
| `ssl_session_ticket_key <file>;` | http, server | — | File khoá (48 hoặc 80 byte ngẫu nhiên, định dạng cổ điển). File đầu tiên dùng để mã hoá, mọi file đều dùng để giải mã. Không có thì khoá được tạo tự động. Không có tác dụng nếu thiếu `ssl_session_tickets on` (có cảnh báo). |
| `ssl_session_timeout <time>;` | http, server | `5m` | Thời hạn gửi kèm mỗi ticket (tối đa bằng chu kỳ xoay 12 giờ của khoá tự động). |

Khoá tự động được tạo khi cấp ticket đầu tiên và lưu trong một file dùng chung cho mọi process trên máy,
`/run/hitechcloud-edge/ticket-keys` (quyền 0600; biến môi trường `HITECHCLOUD_EDGE_TICKET_KEYS` đặt đường dẫn
khác). Cứ 12 giờ một khoá mới được tạo dưới khoá độc quyền (flock) và khoá trước được giữ lại để giải mã, nên
ticket vẫn dùng được sau khi nâng cấp không gián đoạn và giữa các process. Nếu không ghi được thư mục, khoá nằm trong
bộ nhớ từng process và có cảnh báo trong log. Ticket được niêm phong bằng AES-256-GCM; khoá ticket nhạy cảm như khoá
chứng chỉ — chỉ cho server đọc file khoá. Ticket áp dụng cho listener TCP; HTTP/3 vẫn nối lại phiên theo process.

### OCSP stapling

Với `ssl_stapling on`, edge hỏi OCSP responder của từng chứng chỉ ở nền và gửi kèm ("staple") câu trả lời hiện
hành trong handshake, để client không phải tự hỏi CA.

```
server {
    listen 443 ssl;
    ssl_certificate     ssl/example.com.crt;         # chuỗi: leaf + intermediate
    ssl_certificate_key ssl/example.com.key;
    ssl_stapling on;
    ssl_stapling_verify on;
    # ssl_trusted_certificate ssl/issuer.pem;        # issuer khi chuỗi không chứa nó
}
```

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `ssl_stapling on \| off;` | http, server | `off` | Staple phản hồi OCSP cho các chứng chỉ của server (cả chứng chỉ `acme on`). |
| `ssl_stapling_verify on \| off;` | http, server | `off` | Kiểm tra chữ ký phản hồi: do issuer ký, hoặc do chứng chỉ OCSP responder được uỷ quyền (do issuer ký). |
| `ssl_trusted_certificate <file>;` | http, server | — | Các chứng chỉ PEM dùng để tìm issuer khi chuỗi phục vụ không chứa nó. |
| `ssl_stapling_responder <url>;` | http, server | lấy từ chứng chỉ | URL responder (`http://` hoặc `https://`) thay cho URL trong chứng chỉ (Authority Information Access). |
| `ssl_stapling_file <file>;` | http, server | — | Staple phản hồi DER trong file này thay vì hỏi responder (đọc lại khi file thay đổi). |

- Chỉ staple phản hồi thành công, đúng chứng chỉ này, trạng thái `good` và còn hiệu lực (`thisUpdate` không ở tương
  lai, chưa qua `nextUpdate`). Phản hồi được làm mới ở nửa đường tới `nextUpdate`; làm mới lỗi thì thử lại mỗi 5 phút
  và phản hồi cũ vẫn được staple tới khi hết hạn.
- Một chứng chỉ dùng ở nhiều server chỉ có một nguồn OCSP: `ssl_stapling_file` của một server nếu có, nếu không
  thì responder của chứng chỉ.
- Chứng chỉ không có OCSP responder được bỏ qua im lặng (Let's Encrypt và nhiều CA đã ngừng OCSP năm 2025). Chứng chỉ
  có phần mở rộng "must-staple" (RFC 7633) mà không có responder sẽ có cảnh báo.
- Metric: `hitechcloud_edge_ocsp_response_expiry_timestamp_seconds{certificate}` (`nextUpdate` của phản hồi đang
  staple, 0 nếu không có).

## HTTP/2

Điều khiển luồng HTTP/2 được tinh chỉnh ở cấp http: `http2_initial_window_size` (mặc định `1m`),
`http2_connection_window_size` (`4m`), `http2_max_window_size` (`16m`) và `http2_adaptive_window on|off` (`on`;
cửa sổ tăng theo băng thông đo được × thời gian khứ hồi, giúp upload lớn nhanh). `early_hints` quyết định có chuyển
tiếp 103 Early Hints và các response 1xx khác từ upstream hay không.

Kết nối HTTP/2 không còn stream nào mở sẽ bị đóng sau `keepalive_timeout` (cấp http, mặc định 75 s; trước 1.4.0 nó
mở mãi tới khi client đóng). `keepalive_requests <n>` ở cấp http giới hạn số request phục vụ trên một kết nối của
client (mặc định không giới hạn).

### HTTP/2 không mã hoá (h2c)

Từ 1.6.1, socket không mã hoá có server bật `http2 on` (hoặc `listen … http2`) nhận thêm HTTP/2 prior knowledge: kết
nối mở đầu bằng preface HTTP/2 được phục vụ bằng HTTP/2, còn lại là HTTP/1.1 (phân biệt ngay từ byte đầu nên client
HTTP/1.1 không bị trễ). `$http2` là `h2c` với các request này.

`h2c_upgrade on` (cấp http hoặc server) nhận thêm bắt tay nâng cấp của HTTP/1.1 (`Connection: Upgrade,
HTTP2-Settings`, `Upgrade: h2c`, một trường `HTTP2-Settings`): request đầu của kết nối, nếu không có body, được trả
`101 Switching Protocols` và response quay về dưới dạng stream 1 của HTTP/2; các request sau dùng HTTP/2. Request có
body và request sau trên kết nối HTTP/1.1 vẫn phục vụ bằng HTTP/1.1, như giao thức cho phép. RFC 9113 đã coi bắt tay
này là lỗi thời nên mặc định tắt. `Upgrade: h2c` và `HTTP2-Settings` không bao giờ được gửi tới upstream.

```
server {
    listen 8080;
    http2 on;           # prior knowledge, ví dụ client gRPC không TLS
    h2c_upgrade on;     # thêm `curl --http2 http://…`
}
```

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
