# Proxy TCP và UDP (`stream`)

> English: [../en/stream.md](../en/stream.md)

Khối `stream { }` chuyển tiếp kết nối TCP và gói UDP (tầng 4): cơ sở dữ liệu, mail, DNS, MQTT, TLS passthrough theo
tên máy chủ, hay bất cứ thứ gì không phải HTTP. Nó dùng chung bộ cân bằng tải với `http` (thuật toán, trọng số, peer
dự phòng, kiểm tra sức khoẻ thụ động và chủ động, phân giải lại DNS), cùng admin API và metrics.

## Ví dụ

```text
stream {
    log_format l4 '$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time "$upstream_addr"';
    access_log /var/log/hitechcloud-edge/stream.log l4;

    limit_conn_zone $binary_remote_addr zone=per_ip:10m;

    upstream postgres {
        hash $remote_addr consistent;
        server 10.0.0.11:5432 max_fails=2 fail_timeout=10s;
        server 10.0.0.12:5432;
        server 10.0.0.13:5432 backup;
        health_check interval=5s fails=2 passes=1;      # kiểm tra bằng kết nối TCP
    }

    upstream web_tls { least_conn; server 10.0.1.10:443; server 10.0.1.11:443; }
    upstream mail_tls { server 10.0.2.10:443; }

    # TLS passthrough: định tuyến theo tên máy chủ trong ClientHello, không giải mã TLS
    map $ssl_preread_server_name $tls_backend {
        hostnames;
        mail.example.com  mail_tls;
        .example.com      web_tls;
        default           web_tls;
    }

    server {
        listen 5432;
        proxy_pass postgres;
        proxy_connect_timeout 3s;
        proxy_timeout 30m;
        limit_conn per_ip 50;
        deny 192.0.2.0/24;
        allow all;
    }

    server {
        listen 443 reuseport;
        ssl_preread on;
        proxy_pass $tls_backend;
        proxy_protocol on;            # backend thấy địa chỉ client (PROXY protocol v1)
        proxy_protocol_version 2;     # hoặc bản nhị phân v2
    }

    server {
        listen 853 ssl;               # kết thúc TLS: upstream nhận TCP thường
        ssl_certificate     /etc/hitechcloud-edge/ssl/dot.pem;
        ssl_certificate_key /etc/hitechcloud-edge/ssl/dot.key;
        proxy_pass 127.0.0.1:53;
    }

    server {
        listen 53 udp reuseport;
        proxy_pass 10.0.3.53:53;
        proxy_responses 1;            # mỗi truy vấn một câu trả lời: phiên kết thúc ngay
        proxy_timeout 5s;
    }
}
```

## Lắng nghe

`listen <địa chỉ>:<cổng> | <cổng> [udp] [ssl] [reuseport] [proxy_protocol]` trong một `server` của stream.

- Mỗi socket lắng nghe một server: tầng 4 không có virtual host theo tên. Dùng `ssl_preread` + `map` để định tuyến
  TLS theo tên máy chủ, hoặc mỗi dịch vụ một cổng.
- `ssl` kết thúc TLS bằng `ssl_certificate` / `ssl_certificate_key` (nhiều cặp: chọn cặp đầu tiên có khoá hợp thuật
  toán chữ ký của client) và `ssl_protocols` (mặc định TLS 1.2 và 1.3; trao đổi khoá hậu lượng tử X25519MLKEM768 ưu
  tiên như HTTP). Có `$ssl_server_name`, `$ssl_protocol`, `$ssl_cipher`.
- `proxy_protocol` chờ header PROXY protocol v1/v2 từ bộ cân bằng tải phía trước; `$remote_addr` khi đó là địa chỉ nó
  báo (`$proxy_protocol_addr` / `_port` cũng chứa giá trị này). Chỉ TCP.
- `reuseport` bật SO_REUSEPORT cho socket TCP. Socket UDP luôn bật (xem "Reload").
- Không kết hợp `udp` với `ssl` / `proxy_protocol`.

## Directive

Directive đặt ở khối `stream` (mặc định cho mọi server) hoặc trong `server` (ghi đè).

| Directive | Mặc định | Ý nghĩa |
|---|---|---|
| `proxy_pass <nhóm> \| <host>:<cổng> \| unix:<đường dẫn> \| $biến` | — | nơi gửi phiên; biến được tính theo từng phiên (`map`) |
| `return <chuỗi>` | — | gửi chuỗi (được dùng biến) rồi đóng; thay cho `proxy_pass` |
| `proxy_connect_timeout <thời gian>` | `60s` | thời gian kết nối tới một peer |
| `proxy_timeout <thời gian>` | `10m` | thời gian rảnh (không byte nào theo cả hai chiều) trước khi đóng phiên; với UDP là thời gian rảnh của phiên client |
| `proxy_next_upstream on \| off` | `on` | thử peer kế tiếp khi kết nối lỗi |
| `proxy_next_upstream_tries <n>` | `0` (mỗi peer một lần) | số lần thử mỗi phiên |
| `proxy_next_upstream_timeout <thời gian>` | `0` (không giới hạn) | quá thời gian này thì không thử thêm |
| `proxy_protocol on \| off` | `off` | gửi header PROXY protocol tới upstream (địa chỉ client và địa chỉ cục bộ) |
| `proxy_protocol_version 1 \| 2` | `1` | header dạng chữ v1 hay nhị phân v2 (mở rộng của edge) |
| `proxy_responses <n>` | — | UDP: kết thúc phiên sau `n` câu trả lời (DNS: `1`) |
| `ssl_preread on \| off` | `off` | đọc ClientHello: `$ssl_preread_server_name`, `$ssl_preread_alpn_protocols`, `$ssl_preread_protocol` |
| `preread_timeout <thời gian>` | `30s` | thời gian tối đa để nhận ClientHello |
| `limit_conn_zone <khoá> zone=<tên>:<cỡ>` | — | (mức stream) bộ đếm kết nối theo `<khoá>` |
| `limit_conn <zone> <n>` | — | tối đa `n` phiên đồng thời mỗi khoá; vượt thì trạng thái 503 và đóng |
| `allow` / `deny <địa chỉ>/<độ dài> \| all` | — | luật khớp đầu tiên thắng; phiên bị từ chối có trạng thái 403 |
| `log_format <tên> <chuỗi>…` | `basic` | (mức stream) định dạng access log |
| `access_log <đường dẫn> [<định dạng>] \| off` | không có | access log của stream (không ghi nếu không khai báo) |
| `map <nguồn> $<biến> { … }` | — | (mức stream) `hostnames`, khớp chính xác, `.đuôi` / `*.đuôi`, `đầu.*`, `~regex`, `~*regex`, `default` |
| `geo [<nguồn>] $<biến> { … }` | — | (mức stream) giá trị của mạng dài nhất chứa địa chỉ nguồn (mặc định `$remote_addr`); `default`; CIDR hoặc địa chỉ đơn. Từ 1.5.1 |
| `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols` | — | kết thúc TLS (`listen … ssl`) |
| `proxy_ssl on \| off` | `off` | TLS tới upstream (chỉ TCP). Từ 1.5.1 |
| `proxy_ssl_verify on \| off` | `on` | xác minh chứng chỉ upstream (chuỗi và tên) |
| `proxy_ssl_trusted_certificate <file>` | kho tin cậy hệ thống | file PEM các chứng chỉ CA tin cậy |
| `proxy_ssl_name <tên>` | host của `proxy_pass` | tên được xác minh và gửi làm SNI (được dùng biến) |
| `proxy_ssl_server_name on \| off` | `on` | gửi tên làm SNI |
| `proxy_ssl_certificate <file>`, `proxy_ssl_certificate_key <file>` | — | chứng chỉ client trình cho upstream |
| `proxy_ssl_protocols <TLSv1.2> <TLSv1.3>` | cả hai | phiên bản giao thức đề nghị |
| `proxy_upload_rate <tốc độ>` | `0` | client → upstream, byte mỗi giây cho mỗi phiên (hậu tố `k`/`m`, hoặc một biến). Từ 1.5.1 |
| `proxy_download_rate <tốc độ>` | `0` | upstream → client, byte mỗi giây cho mỗi phiên. Từ 1.5.1 |

Chấp nhận nhưng không có tác dụng (edge làm cách khác): `tcp_nodelay` (luôn bật), `proxy_buffer_size`,
`preread_buffer_size`, `resolver`, `ssl_ciphers`, `ssl_session_*`, `proxy_ssl_ciphers`, `proxy_ssl_session_reuse`,
`proxy_ssl_verify_depth`, các cỡ bảng băm.

`proxy_bind <address>[:port] [transparent] | off` (từ 1.6.1, stream và stream server): địa chỉ nguồn của kết nối (TCP)
và datagram (UDP) tới upstream; cho phép biến (`proxy_bind $remote_addr transparent;` giữ địa chỉ client, cần
`CAP_NET_ADMIN` và định tuyến phù hợp); giá trị rỗng = không bind.

### TLS tới upstream (`proxy_ssl`)

```
stream {
    upstream db_tls { server 192.0.2.20:5433; server 192.0.2.21:5433; }
    server {
        listen 5432;
        proxy_pass db_tls;
        proxy_ssl on;
        proxy_ssl_name db.internal.example;
        proxy_ssl_trusted_certificate /etc/hitechcloud-edge/ssl/internal-ca.pem;
    }
}
```

- Chứng chỉ mặc định được xác minh — giống `proxy_ssl_verify` của proxy HTTP từ 1.4.0 — theo kho tin cậy hệ thống
  hoặc `proxy_ssl_trusted_certificate`, và tên `proxy_ssl_name` (mặc định: phần host của `proxy_pass`, tức tên nhóm
  hoặc địa chỉ). Upstream dùng chứng chỉ tự ký cần đưa chứng chỉ vào `proxy_ssl_trusted_certificate` hoặc đặt
  `proxy_ssl_verify off`.
- Bắt tay TLS là một phần của lần thử kết nối: bắt tay lỗi tính là peer lỗi và peer kế tiếp được thử
  (`proxy_next_upstream`), trong giới hạn `proxy_connect_timeout`.
- Với `proxy_protocol on`, header PROXY được gửi dạng rõ trước khi bắt tay TLS.
- Với `ssl_preread`, ClientHello của client đọc để định tuyến được chuyển tiếp bên trong phiên TLS mới — chỉ hợp lý
  khi client nói giao thức khác TLS với edge; để mã hoá lại TLS, hãy kết thúc TLS bằng `listen … ssl` trước.
- Không dùng được `proxy_ssl` trong server UDP (không có DTLS).

### Giới hạn băng thông

`proxy_upload_rate` và `proxy_download_rate` giới hạn từng phiên riêng (token bucket mỗi chiều, cho phép dồn một
giây). Với TCP, edge ngừng đọc từ bên gửi cho tới khi tốc độ cho phép, nên bên gửi bị chậm lại nhờ kiểm soát luồng
của TCP. Với UDP, câu trả lời của upstream được giãn nhịp; datagram của client vượt `proxy_upload_rate` bị bỏ. Giá trị
có biến được tính một lần khi phiên bắt đầu (ví dụ kết quả `map` hoặc `geo`: `proxy_download_rate $rate;`).

## Nhóm upstream

`upstream <tên> { … }` trong `stream` nhận `server <địa chỉ> [weight= max_fails= fail_timeout= max_conns=
slow_start= backup down resolve]`, `hash <khoá> [consistent]` (khoá dùng biến stream, ví dụ `$remote_addr`),
`least_conn`, `random [two [least_conn]]`, `health_check` (TCP, HTTP hoặc — với `tls` — kiểm tra TLS / HTTPS),
`resolver_interval`, `queue` (phiên TCP chờ peer dưới `max_conns`), `zone` (chấp nhận). Chi tiết từng
thuật toán ở [Cấu hình](configuration.md#upstream-và-cân-bằng-tải).

- Kiểm tra thụ động: kết nối lỗi được tính vào `max_fails` trong `fail_timeout`; lỗi socket UDP (ICMP port
  unreachable) cũng vậy.
- Kiểm tra chủ động chỉ chạy cho nhóm có dòng `health_check` (kết nối TCP, hoặc HTTP khi có `uri=`). Nhóm UDP nên
  dựa vào kiểm tra thụ động.
- Admin API có thể drain, tắt, bật peer hoặc đổi trọng số khi đang chạy
  (`PATCH /upstreams/<tên>/peers?context=stream`, xem [Admin API](admin-api.md)).

## Biến

`$remote_addr`, `$remote_port`, `$binary_remote_addr`, `$server_addr`, `$server_port`, `$protocol` (`TCP`/`UDP`),
`$status`, `$bytes_sent` (tới client), `$bytes_received` (từ client), `$session_time` (giây, có mili giây),
`$connection`, `$hostname`, `$pid`, `$time_local`, `$time_iso8601`, `$msec`, `$ssl_preread_server_name`,
`$ssl_preread_alpn_protocols`, `$ssl_preread_protocol`, `$ssl_server_name`, `$ssl_protocol`, `$ssl_cipher`,
`$upstream_addr`, `$upstream_connect_time`, `$upstream_bytes_sent`, `$upstream_bytes_received`,
`$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr`, `$proxy_protocol_server_port`, các
biến `map` và `geo` của khối stream, và biến do module đặt (`StreamSession::set_var`, xem
[Mở rộng](extensions.md)).

Mã trạng thái phiên: `200` kết thúc bình thường, `400` preread hỏng (không nhận được ClientHello đúng hạn), `403` bị
`allow`/`deny` từ chối, `500` lỗi nội bộ, `502` không kết nối được peer nào, `503` bị `limit_conn` từ chối.

## Metrics

`hitechcloud_edge_stream_connections_total{server}`, `_stream_active{server}`, `_stream_received_bytes_total`,
`_stream_sent_bytes_total`, `_stream_sessions_total{server,status}`, `_stream_limit_conn_rejected_total{zone}`, và
theo peer `hitechcloud_edge_stream_upstream_peer_sessions_total`, `_errors_total`, `_active`, `_up`
(`{upstream,peer}`). `server` là `listen` đầu tiên của server (thêm `/udp` với UDP).

## Reload

Socket TCP được bàn giao cho tiến trình mới như socket HTTP: phiên đang mở tiếp tục chạy trong tiến trình cũ tới khi
kết thúc hoặc hết thời gian ân hạn (`--grace`, mặc định 30 giây; phiên dài như kết nối cơ sở dữ liệu sẽ bị đóng khi đó
và client kết nối lại). Socket UDP mở với SO_REUSEPORT nên tiến trình mới bind song song với tiến trình cũ; kernel chia
gói mới cho cả hai tới khi tiến trình cũ thoát, tiến trình cũ vẫn trả lời các phiên nó đang giữ.

## Giới hạn của phiên bản này

- Không có DTLS (`proxy_ssl` chỉ cho TCP).
- PROXY protocol chỉ gửi cho TCP.
- Mỗi socket một server; một cổng không dùng chung được giữa server stream và server HTTP.
