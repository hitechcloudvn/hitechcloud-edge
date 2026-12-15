# Chứng chỉ tự động (ACME)

> English: [../en/acme.md](../en/acme.md)

Từ 1.5.0, edge tự lấy và tự gia hạn chứng chỉ từ bất kỳ CA ACME nào (RFC 8555): Let's Encrypt, ZeroSSL (external
account binding), CA nội bộ (step-ca, Pebble…). Không cần client ngoài, không cron, không reload.

```
http {
    acme_email ops@example.com;                    # địa chỉ liên hệ của tài khoản ACME (tuỳ chọn)

    server {
        listen 80;
        server_name example.com www.example.com;
        return 301 https://$host$request_uri;        # yêu cầu xác minh HTTP-01 được trả lời trước lệnh này
    }
    server {
        listen 443 ssl;
        http2 on;
        server_name example.com www.example.com;
        acme on;                                     # thay cho ssl_certificate / ssl_certificate_key
        location / { proxy_pass http://app; }
    }
}
```

`hitechcloud-edge -t` kiểm tra các directive ACME mà không liên hệ CA nào. Khi server khởi động, một chứng chỉ tự ký
tạm thời được phục vụ cho các tên đến khi CA cấp chứng chỉ thật (thường vài giây), nên listener chạy ngay cả trên
máy mới.

## Directive

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `acme on \| off \| <tên>…;` | server | — | Quản lý chứng chỉ của server này. `on`: các `server_name` dạng chữ và wildcard (bỏ qua tên regex); hoặc danh sách tên. Không dùng chung với `ssl_certificate` trong cùng server. Các server cùng tập tên dùng chung một chứng chỉ. |
| `acme_ca <url> [root=<pem>] [eab_kid=<id> eab_hmac_key=<b64url>];` | http | `letsencrypt` | URL directory ACME, hoặc `letsencrypt` / `letsencrypt_staging`. Lặp lại được: khi một đơn lỗi, thử lần lượt các CA. `root=`: PEM root của endpoint HTTPS của chính CA (CA nội bộ). `eab_*`: external account binding (ZeroSSL, CA thương mại). |
| `acme_email <địa chỉ>;` | http | — | Địa chỉ liên hệ của tài khoản. |
| `acme_storage <thư mục>;` | http | `/var/lib/hitechcloud-edge/acme` | Tài khoản, chứng chỉ, khoá, challenge đang chờ. Dùng chung cho mọi process trên máy (xem [Lưu trữ](#lưu-trữ-và-nhiều-process)). |
| `acme_challenge http-01 \| tls-alpn-01 \| dns-01 …;` | http, server | `http-01 tls-alpn-01` | Các loại challenge được dùng, theo thứ tự ưu tiên. Tên wildcard luôn dùng `dns-01`. |
| `acme_dns <provider> key=value…;` | http, server | — | Nhà cung cấp DNS cho `dns-01` (bắt buộc với tên wildcard). Xem [Nhà cung cấp DNS](#nhà-cung-cấp-dns). |
| `acme_dns_propagation <thời gian>;` | http, server | mặc định của provider | Thời gian chờ giữa lúc tạo bản ghi TXT và lúc yêu cầu CA xác minh. |
| `acme_renew_before <thời gian>;` | http | `30d` | Gia hạn trước khi hết hạn bấy lâu khi CA không đưa cửa sổ gia hạn (ARI); với chứng chỉ ngắn hạn tối đa một phần ba thời hạn. |
| `acme_key_type ecdsa_p256 \| ecdsa_p384;` | http | `ecdsa_p256` | Loại khoá của chứng chỉ. |
| `acme_hook <chương trình>;` | http | — | Chương trình chạy ở mỗi sự kiện (xem [Sự kiện](#sự-kiện)). |

Mọi tham số `key=value` của `acme_ca` và `acme_dns` có thể đọc giá trị từ biến môi trường hoặc file để secret không
nằm trong cấu hình: `token=env:CPANEL_TOKEN`, `api_token=file:/etc/hitechcloud-edge/secrets/cf.token` (đường dẫn
tương đối tính từ thư mục cấu hình).

## Chứng chỉ theo yêu cầu (on-demand)

Từ 1.6.0 một server có thể xin chứng chỉ cho những tên không biết trước — ví dụ tên miền của khách hàng trỏ về edge.
Handshake TLS đầu tiên cho một tên mới sẽ khởi động đơn cấp và chờ nó; các handshake sau nhận chứng chỉ ngay.

```
http {
    acme_email ops@example.com;

    server {
        listen 80 default_server;                    # xác thực HTTP-01
        return 301 https://$host$request_uri;
    }
    server {
        listen 443 ssl default_server;
        server_name _;
        acme_on_demand on;
        acme_on_demand_ask http://127.0.0.1:9000/allowed?domain=;   # ứng dụng của bạn quyết định
        acme_on_demand_allow *.customers.example.net .example.org;   # và/hoặc danh sách cố định
        acme_on_demand_rate 10/m burst=20 max=500;
        location / { proxy_pass http://app; }
    }
}
```

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `acme_on_demand on \| off;` | server | `off` | Xin chứng chỉ khi client hỏi một tên (SNI) chưa có chứng chỉ. Không dùng chung với `acme` hoặc `ssl_certificate` trong cùng server. Bắt buộc có `acme_on_demand_allow` hoặc `acme_on_demand_ask`. |
| `acme_on_demand_allow <mẫu>…;` | http, server | — | Tên được cấp chứng chỉ: `a.example.com` (chính xác), `*.example.com` (mọi tên bên dưới), `.example.com` (chính tên đó và mọi tên bên dưới), `~regex` (không phân biệt hoa thường). |
| `acme_on_demand_ask <url>;` | http, server | — | Gọi `GET` trước mỗi tên mới; HTTP 200 là cho phép, mọi kết quả khác (hoặc không trả lời trong 5 s) là từ chối. Tên được nối vào cuối khi URL kết thúc bằng `=`, nếu không thì thêm `?domain=<tên>`. |
| `acme_on_demand_rate <N/s\|N/m\|N/h> [burst=<n>] [max=<n>];` | http, server | `10/m burst=10 max=1000` | Số đơn cấp mỗi process (token bucket) và số chứng chỉ on-demand tối đa. |
| `acme_on_demand_timeout <time>;` | http, server | `30s` | Thời gian một handshake chờ đơn cấp; quá thời gian thì nhận chứng chỉ tạm (đơn cấp vẫn tiếp tục). |

- Tên mới được kiểm tra theo thứ tự: tên DNS hợp lệ (không wildcard, không địa chỉ IP) → allow-list → endpoint hỏi
  phép → giới hạn tốc độ và trần. Tên ngoài allow-list không bao giờ tới endpoint hỏi phép. Lần từ chối được nhớ một
  phút, đơn cấp lỗi được nhớ năm phút, nên client thử lại liên tục không chạm tới CA nữa.
- Các handshake đồng thời cho cùng một tên dùng chung một đơn cấp; các process dùng chung `acme_storage` cũng vậy
  (file khoá theo tên trong `on-demand/`), và chứng chỉ do process khác lưu được dùng ngay.
- Chứng chỉ dùng `http-01` hoặc `tls-alpn-01` (`acme_challenge`; on-demand không có `dns-01`) và được lưu trong
  `certificates/<tên>/` như các chứng chỉ khác; process giữ khoá thư mục lưu trữ sẽ gia hạn chúng.
- Không có tên server (SNI) thì phục vụ chứng chỉ tạm. HTTP/3 phục vụ các chứng chỉ đã có nhưng không khởi động đơn cấp.
- Đừng bật chứng chỉ on-demand khi không có allow-list hoặc endpoint hỏi phép chỉ chấp nhận tên miền của bạn: mỗi tên
  được chấp nhận tốn một đơn cấp ở CA và tính vào giới hạn của CA.

## Challenge

| Challenge | Cần | Ghi chú |
|---|---|---|
| `http-01` | tên trỏ về máy này, cổng 80 truy cập được | Trả lời trên mọi listener HTTP thường cho `/.well-known/acme-challenge/<token>`, trước rewrite, `return`, chuyển hướng và luật tường lửa của server. |
| `tls-alpn-01` | tên trỏ về máy này, cổng 443 truy cập được | Trả lời trên mọi listener TLS khi client chỉ đề nghị giao thức `acme-tls/1` (RFC 8737). Dùng được khi cổng 80 đóng. |
| `dns-01` | một nhà cung cấp DNS (`acme_dns`) | Cách duy nhất để lấy chứng chỉ wildcard; CA không cần truy cập được máy. |

## Nhà cung cấp DNS

| Provider | Tham số | Ghi chú |
|---|---|---|
| `cpanel` | `url=https://host:2083 user=<tài khoản> token=<API token> [zone=<zone>] [ttl=60] [propagation=60s]` | cPanel UAPI (`DNS::parse_zone`, `DNS::mass_edit_zone`). Tạo token ở cPanel → Security → Manage API Tokens. Không có `zone=` thì zone được tìm bằng cách thử các tên miền cha của bản ghi. |
| `cloudflare` | `api_token=<token> [zone_id=<id>] [propagation=20s]` | API token có quyền *Zone → DNS → Edit* trên zone. |
| `rfc2136` | `server=<địa chỉ[:cổng]> zone=<zone> [key_name=<tên> key_secret=<base64> key_algorithm=hmac-sha256\|hmac-sha512] [ttl=60] [propagation=5s]` | Cập nhật DNS động (RFC 2136) qua TCP, ký TSIG (RFC 8945). Dùng với BIND, Knot, PowerDNS… |
| `exec` | `program=<đường dẫn> [propagation=0s]` | Chạy `<program> present <bản ghi> <giá trị>` rồi `<program> cleanup <bản ghi> <giá trị>` (mỗi lần tối đa 120 s). Bỏ qua mọi thứ `present` in ra. |

Module có thể thêm provider (`edge_api::Module::dns_provider`, xem [Module](extensions.md)).

Ví dụ wildcard với cPanel, token để trong file chỉ dịch vụ đọc được:

```
http {
    acme_email ops@example.com;
    server {
        listen 443 ssl;
        server_name example.com *.example.com;
        acme on;
        acme_dns cpanel url=https://cpanel.example.net:2083 user=example token=file:secrets/cpanel.token;
        location / { proxy_pass http://app; }
    }
}
```

## Gia hạn

- Mỗi phút edge so chứng chỉ đã lưu với chứng chỉ đang phục vụ và quyết định cái nào cần gia hạn.
- Khi CA hỗ trợ ACME Renewal Information (ARI, RFC 9773; Let's Encrypt có), edge lấy cửa sổ gia hạn CA đề xuất (mỗi
  6 giờ hoặc theo yêu cầu của CA) và gia hạn tại một thời điểm cố định trong cửa sổ đó. Đơn gia hạn ghi rõ chứng chỉ
  nó thay thế.
- Nếu không, chứng chỉ được gia hạn trước khi hết hạn `acme_renew_before`.
- Danh sách tên thay đổi (sửa cấu hình, reload) thì đặt chứng chỉ mới ngay.
- Sau một lần lỗi, lần thử sau chờ 1 phút, 5 phút, 30 phút, 1 giờ, rồi cứ 6 giờ. Có nhiều `acme_ca` thì thử lần lượt.
- Process đang chạy phục vụ chứng chỉ mới mà không cần reload hay khởi động lại.

## Lưu trữ và nhiều process

```
<acme_storage>/
  lock                          chỉ process giữ khoá này mới làm việc với CA
  accounts/<ca>.json            khoá và URL tài khoản (0600)
  certificates/<tên>/cert.pem   chuỗi chứng chỉ (tên đầu tiên; "*" ghi thành "_wildcard")
  certificates/<tên>/key.pem    khoá riêng (0600)
  challenges/                   token HTTP-01 và chứng chỉ TLS-ALPN-01 đang chờ (xoá sau mỗi đơn)
```

Khi reload/nâng cấp nóng, hoặc khi nhiều instance chạy trên một máy với cùng thư mục, một process giữ khoá và đặt
đơn; các process khác nạp chứng chỉ nó ghi trong vòng một phút. Instance trên các máy khác nhau thì dùng thư mục
riêng, hoặc chỉ dùng `dns-01` (yêu cầu HTTP-01 / TLS-ALPN-01 của CA có thể tới bất kỳ máy nào). Trong container, đặt `acme_storage` trên volume bền vững, ghi được (image chạy non-root, hệ thống file gốc chỉ đọc). Sao lưu thư mục như
mọi khoá riêng: mất nó chỉ dẫn đến đặt đơn mới (lưu ý giới hạn tần suất của CA).

## Sự kiện

Mỗi sự kiện được ghi vào log daemon (`acme: certificate_obtained "example.com" from <CA> (expires …)`) và, với
`acme_hook`, chạy `<program> <sự kiện> <chứng chỉ> <các tên>` kèm biến `EDGE_ACME_EVENT`, `EDGE_ACME_CERTIFICATE`,
`EDGE_ACME_NAMES` (cách nhau bởi dấu phẩy), `EDGE_ACME_DIR`, `EDGE_ACME_CA` và `EDGE_ACME_ERROR` (tối đa 60 s):

| Sự kiện | Khi nào |
|---|---|
| `certificate_obtained` | chứng chỉ đầu tiên cho các tên |
| `certificate_renewed` | gia hạn (cửa sổ ARI, sắp hết hạn, đổi tên) |
| `certificate_failed` | một đơn lỗi ở mọi CA (`EDGE_ACME_ERROR` cho biết lý do) |

Dùng để chép chứng chỉ sang dịch vụ khác hoặc gửi cảnh báo.

## Metrics

| Metric | Ý nghĩa |
|---|---|
| `hitechcloud_edge_acme_certificate_expiry_timestamp_seconds{certificate}` | thời điểm hết hạn (Unix) của chứng chỉ đang phục vụ; 0 khi còn chứng chỉ tạm |
| `hitechcloud_edge_acme_orders_total{certificate,result="success\|failure"}` | số đơn của process này |
| `hitechcloud_edge_acme_issuer` | 1 khi process này giữ khoá thư mục lưu trữ |
| `hitechcloud_edge_acme_on_demand_total{result="issued\|denied\|rate_limited\|failed"}` | quyết định on-demand của process này (chỉ khi có `acme_on_demand on`) |

Cảnh báo khi `hitechcloud_edge_acme_certificate_expiry_timestamp_seconds - time() < 14 * 86400`.

## Thử nghiệm

Dùng `acme_ca letsencrypt_staging;` khi thử cấu hình: CA staging có giới hạn tần suất cao và cấp chứng chỉ không
được tin cậy. CI kiểm tra mọi loại challenge với Pebble (xem [CI/CD](ci-release.md)).
