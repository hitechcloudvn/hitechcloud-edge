# Chống bot: bouncer CrowdSec và thử thách trình duyệt

> English: [../en/bot-protection.md](../en/bot-protection.md)

Từ 1.7.0 có hai module chính chủ để bảo vệ site trước client lạm dụng. Cả hai **mặc định tắt**; cấu hình không
dùng directive của chúng chạy y hệt trước.

- `http.security.crowdsec` — một **bouncer** CrowdSec: lấy các quyết định (decision) từ CrowdSec Local API (LAPI)
  và từ chối client bị cấm.
- `http.security.challenge` — **thử thách bot**: client phải chạy một đoạn JavaScript chứng minh (tuỳ chọn kèm
  bằng chứng công việc — proof of work) một lần, sau đó mang cookie thông hành (clearance) có chữ ký.

Chúng chạy như hook truy cập của module: sau `allow`/`deny`, `auth_basic`, các giới hạn, tường lửa và WAF, trước
phần nội dung (xem [Module](extensions.md#how-a-module-works)). Bouncer chạy trước thử thách.

**Địa chỉ client.** Cả hai dùng địa chỉ client sau quy tắc real IP (`set_real_ip_from`, `real_ip_header`, danh
sách CDN), tức `$remote_addr` — không phải địa chỉ của kết nối (`$realip_remote_addr`). Sau load balancer hay CDN,
hãy cấu hình real IP trước, nếu không mọi client đều trông như chính proxy.

## Bouncer CrowdSec (module `http.security.crowdsec`)

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `crowdsec_lapi <url> api_key_file=<file> [interval=<time>] [timeout=<time>] [failure_mode=open\|closed] [max_stale=<time>];` | http | — | Local API (`http://` hoặc `https://`) và file chứa khoá bouncer. `interval`: thời gian giữa hai lần kéo (mặc định `10s`); `timeout`: giới hạn một lần kéo (mặc định `5s`); `failure_mode`: xử lý khi không làm mới được quyết định (mặc định `open`, xem dưới); `max_stale` (chỉ với `failure_mode=closed`): tuổi của lần kéo thành công gần nhất mà quá thì request bị từ chối (mặc định ba lần `interval`, tối thiểu `30s`). |
| `crowdsec on \| off;` | http, server, location | `off` | Kiểm tra địa chỉ client của mọi request. Cần `crowdsec_lapi`. |
| `crowdsec_status <code>;` | http, server, location | `403` | Mã trạng thái trả cho client bị cấm (400–599, trừ 444). Phản hồi không có body nên `error_page` áp dụng. |

### Thiết lập

Trên máy CrowdSec, đăng ký edge làm bouncer và lưu khoá được in ra vào một file chỉ edge đọc được:

```sh
cscli bouncers add hitechcloud-edge            # in ra API key
install -m 600 -o root /dev/null /etc/hitechcloud-edge/crowdsec.key
echo 'khoa-vua-in-ra' > /etc/hitechcloud-edge/crowdsec.key
```

```
http {
    crowdsec_lapi http://127.0.0.1:8080 api_key_file=crowdsec.key interval=10s;

    # sau load balancer: lấy địa chỉ client thật trước
    set_real_ip_from 192.0.2.0/24;
    real_ip_header X-Forwarded-For;

    server {
        listen 443 ssl;
        server_name www.example.com;
        crowdsec on;
        error_page 403 /blocked.html;
        location = /blocked.html { crowdsec off; root /srv/www; }
        location / { proxy_pass http://app; }
    }
}
```

`api_key_file` tương đối được đọc từ thư mục của file cấu hình chính. Khoá được gửi trong header `X-Api-Key`, kèm
`User-Agent: hitechcloud-edge/<phiên bản>`.

### Cách áp dụng quyết định

- Mỗi process phục vụ chạy một tác vụ nền. Khi khởi động nó gọi `GET <url>/v1/decisions/stream?startup=true` (toàn
  bộ), sau đó `?startup=false` (chỉ thay đổi) mỗi `interval`. `-t` không liên hệ LAPI.
- Áp dụng quyết định scope `Ip` và `Range` (không phân biệt hoa thường), IPv4 và IPv6; địa chỉ IPv6 ánh xạ IPv4
  (`::ffff:192.0.2.1`) được tính là IPv4. Scope khác (`Country`, `AS`…) bị bỏ qua và đếm trong
  `hitechcloud_edge_crowdsec_ignored_decisions_total{reason="scope"}`.
- Loại `ban` → request nhận `crowdsec_status`. Loại `captcha` → client được chuyển sang thử thách bot khi
  `bot_challenge` bật ở scope đó (phải vượt qua kể cả khi có miễn trừ); **không có `bot_challenge` thì quyết định
  `captcha` được xử lý như ban**. Mọi loại khác được xử lý như ban.
- Quyết định hết hiệu lực theo `duration` của nó (cú pháp Go, `3h59m58.5s`), kể cả khi lệnh xoá không bao giờ tới.
- Mỗi lần tra cứu tốn một lần dò bảng băm cho mỗi độ dài prefix đang dùng, bất kể số quyết định. Giữ tối đa
  1.000.000 quyết định; phần vượt bị bỏ, có cảnh báo và được đếm (`reason="limit"`).
- **Fail open (lỗi thì cho qua, mặc định).** Khi không tới được LAPI, quá thời gian, LAPI trả lỗi hoặc JSON hỏng,
  edge giữ bộ quyết định gần nhất, ghi log lỗi (tối đa mỗi phút một lần) và thử lại ở lần kế tiếp. Lần lấy thành
  công đầu tiên sau lỗi là đồng bộ lại toàn bộ (`startup=true`). Process chưa từng tới được LAPI thì không chặn ai.
- **Fail closed (`failure_mode=closed`).** Cho site mà phục vụ nhầm client bị cấm còn tệ hơn tạm từ chối mọi người:
  khi lần kéo thành công gần nhất cũ hơn `max_stale` — và trước lần đầu tiên, ngay sau khi khởi động hoặc reload —
  mọi request của scope `crowdsec on` nhận `503` kèm `Retry-After` (đếm trong
  `hitechcloud_edge_crowdsec_stale_refused_total`, `$crowdsec_decision` = `unavailable`). Để các location
  health-check và trạng thái ở `crowdsec off`.
- Body phản hồi giới hạn 64 MiB.

Biến `$crowdsec_decision`: `ban` hoặc `captcha` với client có quyết định, `unavailable` với request bị
`failure_mode=closed` từ chối, ngược lại rỗng (dùng trong `log_format`
hoặc `add_header`).

## Thử thách bot (module `http.security.challenge`)

| Directive | Ngữ cảnh | Mặc định | Mô tả |
|---|---|---|---|
| `bot_challenge off \| js \| pow [difficulty=<bits>];` | http, server, location, if | `off` | Yêu cầu thông hành. `js`: trang chỉ chứng minh JavaScript chạy được. `pow`: trang còn tìm bằng chứng công việc `difficulty` bit (1–24, mặc định 16). |
| `bot_challenge_status <code>;` | http, server, location | `403` | Mã của trang thử thách và của request bị từ chối (400–599, trừ 444). |
| `bot_challenge_ttl <time>;` | http, server, location | `1h` | Thời hạn của cookie thông hành. |
| `bot_challenge_secret_file <file>;` | http | ngẫu nhiên | Khoá HMAC (tối thiểu 32 byte) ký thử thách và cookie. |
| `bot_challenge_exempt <template>…;` | http, server, location | — | Không thử thách khi một giá trị khác rỗng và khác `0` (như các directive `*_bypass` cổ điển). Lặp lại được. |
| `bot_challenge_verified_ranges <file>…;` | http, server, location | — | Dải IP của crawler đã xác minh: được miễn, `$bot_verified` = `1`. |

### Client thấy gì

1. Request không có cookie thông hành hợp lệ nhận mã trạng thái (mặc định `403`) với `Cache-Control: no-store`.
   Request `GET`/`HEAD` có `Accept` chứa `text/html` (trình duyệt mở trang) nhận một trang HTML nhỏ có script nội
   tuyến; phương thức khác và `Accept` khác nhận một dòng chữ ngắn — chúng không chạy được script.
2. Script tính bằng chứng (`pow`: nonce sao cho SHA-256(token ‖ nonce) bắt đầu bằng `difficulty` bit 0; dùng
   `crypto.subtle` trên https và SHA-256 viết sẵn trên http thường) rồi mở
   `/.well-known/hitechcloud-edge/challenge?t=…&n=…&r=<đường dẫn gốc>`.
3. Request đó được kiểm tra; nếu đúng, edge đặt cookie `hitechcloud_edge_clearance` (`HttpOnly`, `SameSite=Lax`,
   `Path=/`, `Max-Age` = ttl, `Secure` khi request đến qua https) và chuyển hướng (303) về đường dẫn gốc. Đường dẫn
   trả về phải là đường dẫn nội bộ: `//host`, `https://…`, dấu gạch ngược và ký tự điều khiển bị từ chối với 400
   (không có open redirect). Bằng chứng sai hoặc hết hạn nhận 403.

**Đường dẫn xác minh** `/.well-known/hitechcloud-edge/challenge` được xử lý ở mọi scope bật `bot_challenge`. Khi
bật ở cấp server thì tự động. Khi chỉ bật ở vài location, hãy cho đường dẫn đó rơi vào một scope có thử thách:

```
location = /.well-known/hitechcloud-edge/challenge { bot_challenge js; }
```

(việc xác minh theo chế độ và độ khó ghi trong thử thách đã ký, không theo location đó).

### Cookie thông hành

Cookie chứa thời điểm hết hạn, mức đã giải (0 cho `js`, độ khó cho `pow`) và HMAC-SHA256 trên các giá trị đó,
mạng /24 (IPv4) hoặc /64 (IPv6) của client, băm của User-Agent và host. Cookie bị chép sang mạng khác, trình duyệt
khác hay site khác bị từ chối; cookie giả hoặc bị sửa bị từ chối và được đếm là `failed`. Scope `pow` nhận cookie
có mức tối thiểu bằng độ khó của nó, nên thông hành `js` không qua được location `pow`; thông hành `pow` qua được
location `js`.

`bot_challenge_secret_file` phải dùng chung cho mọi process và máy cần chấp nhận cùng thông hành (cụm máy sau một
tên miền). Không có nó, mỗi process tự sinh khoá ngẫu nhiên và `-t` cảnh báo: thông hành khi đó không còn sau khi
khởi động lại hay reload (reload khởi chạy process mới) và chỉ có hiệu lực trong một process. Tạo khoá bằng
`openssl rand -base64 48 > /etc/hitechcloud-edge/challenge.key`.

### Miễn trừ và máy tìm kiếm

```
map $http_authorization $api_client { default 0; "~^Bearer " 1; }

server {
    bot_challenge pow difficulty=16;
    bot_challenge_exempt $api_client $cookie_session;
    bot_challenge_verified_ranges /etc/hitechcloud-edge/crawlers/googlebot.json /etc/hitechcloud-edge/crawlers/bingbot.json;
    location /static/ { bot_challenge off; root /srv/www; }
    location /search {
        if ($arg_q) { bot_challenge pow difficulty=18; }    # khó hơn chỉ cho truy vấn tìm kiếm
        proxy_pass http://app;
    }
}
```

File dải IP nhận JSON do các crawler lớn công bố (`{"prefixes":[{"ipv4Prefix":"…"},{"ipv6Prefix":"…"}]}`) hoặc
mỗi dòng một CIDR (`#` mở đầu chú thích). File được đọc lúc nạp cấu hình (tải về bằng timer rồi reload).
**Không bao giờ tin User-Agent đơn thuần**: request tự xưng là máy tìm kiếm nhưng đến từ địa chỉ khác bị thử thách
như mọi request khác.

`bot_challenge` cũng được phép trong khối `if` của location (từ 1.7.0 directive của module trong khối `if` của
location hoạt động nói chung). Trong `if` ở cấp server nó không có tác dụng và `-t` cảnh báo.

### Biến

| Biến | Giá trị |
|---|---|
| `$bot_challenge` | `passed` (cookie hợp lệ), `challenged` (request bị trả về thử thách), `exempt`, hoặc rỗng (scope không có thử thách) |
| `$bot_verified` | `1` khi địa chỉ client nằm trong `bot_challenge_verified_ranges`, ngược lại rỗng |
| `$crowdsec_decision` | `ban`, `captcha` hoặc rỗng |

## Metric

| Metric | Loại | Ý nghĩa |
|---|---|---|
| `hitechcloud_edge_crowdsec_decisions{type="ban"\|"captcha"}` | gauge | số quyết định đang giữ |
| `hitechcloud_edge_crowdsec_blocked_total` | counter | request bị trả `crowdsec_status` |
| `hitechcloud_edge_crowdsec_challenged_total` | counter | request có quyết định `captcha` được chuyển sang thử thách |
| `hitechcloud_edge_crowdsec_stale_refused_total` | counter | request bị từ chối 503 vì quyết định đã cũ (`failure_mode=closed`) |
| `hitechcloud_edge_crowdsec_pulls_total`, `hitechcloud_edge_crowdsec_pull_errors_total` | counter | số lần gọi decisions stream, số lần lỗi |
| `hitechcloud_edge_crowdsec_last_sync_timestamp_seconds` | gauge | thời điểm Unix của lần lấy thành công gần nhất (0 = chưa bao giờ) |
| `hitechcloud_edge_crowdsec_ignored_decisions_total{reason="scope"\|"invalid"\|"limit"}` | counter | quyết định không được áp dụng |
| `hitechcloud_edge_bot_challenge_total{result="issued"\|"solved"\|"failed"\|"exempt"}` | counter | thử thách đã gửi, bằng chứng được chấp nhận, bằng chứng / đường dẫn trả về / cookie sai, request được miễn |

Cảnh báo khi `time() - hitechcloud_edge_crowdsec_last_sync_timestamp_seconds > 300`: bouncer đang chạy với quyết
định cũ.

## Giới hạn

- Không có CAPTCHA hình ảnh hay câu đố: thử thách chặn script đơn giản và làm request hàng loạt tốn kém, nó không
  chứng minh có người thật. Trình duyệt headless vượt qua được.
- Cần JavaScript. Client không có JavaScript (một số công cụ trợ năng, trình duyệt văn bản, client API, công cụ
  kiểm tra uptime, xem trước liên kết) bị từ chối: hãy miễn cho chúng (`bot_challenge_exempt`, `bot_challenge off`
  ở location API) hoặc chỉ bật thử thách ở trang cần thiết. Trang dùng script nội tuyến: header
  `Content-Security-Policy` do edge thêm ở scope đó phải cho phép script nội tuyến.
- **Chi phí proof of work.** Số lần băm trung bình là 2^difficulty: 16 bit ≈ 65.000 lần băm, dưới một giây trên
  điện thoại; mỗi bit thêm làm gấp đôi thời gian (20 bit ≈ 1 triệu lần băm, vài giây trên điện thoại chậm). Dùng
  14–18 cho trang người dùng truy cập, cao hơn chỉ cho endpoint đang bị tấn công (đăng nhập, tìm kiếm). Máy chủ
  kiểm tra bằng chứng chỉ với một lần băm.
- Một thử thách đã giải có thể dùng lại trong 5 phút của nó, chỉ từ cùng mạng /24 hoặc /64 với cùng User-Agent và
  host.
- Quyết định CrowdSec có scope khác `Ip` / `Range` bị bỏ qua. Chỉ dùng chế độ stream (không có chế độ live).
