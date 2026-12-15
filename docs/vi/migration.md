# Chuyển đổi

> English: [../en/migration.md](../en/migration.md)

hitechcloud-edge đọc kiểu cấu hình khối/directive quen thuộc (`http { server { location … } }`), nên phần lớn cấu hình
sẵn có theo kiểu đó có thể chuyển sang với ít thay đổi. Trang này giải thích cách chuyển đổi an toàn.

## 1. Sao chép cấu hình

Đặt cấu hình trong `/etc/hitechcloud-edge/` với file chính tên là `hitechcloud-edge.conf`:

```sh
sudo mkdir -p /etc/hitechcloud-edge
sudo cp -a /path/to/old/config/. /etc/hitechcloud-edge/
sudo mv /etc/hitechcloud-edge/<old-main-file>.conf /etc/hitechcloud-edge/hitechcloud-edge.conf
```

Đường dẫn tương đối (`include conf.d/*.conf`, `ssl/…`) được tính từ `/etc/hitechcloud-edge/`. Tìm trong các file
những đường dẫn tuyệt đối trỏ tới vị trí cũ (include, chứng chỉ, file mật khẩu, file log, MIME type, file tham số
FastCGI) và cập nhật chúng.

## 2. Kiểm kê các directive

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf --stats
```

`--stats` in số lần xuất hiện của từng directive. Đối chiếu danh sách với
[Tham chiếu directive](directives.md):

- các directive **được liệt kê** ở đó hoạt động như mô tả;
- các directive ghi là **được chấp nhận, không có tác dụng** không cần sửa, nhưng hành vi chúng cấu hình hoặc đã được
  tích hợp sẵn (chính sách TLS) hoặc không có;
- các directive **không được liệt kê** được `-t` báo ra (`unknown directive …` hoặc `… is not implemented`) và bị bỏ
  qua — hãy quyết định với từng directive xem hành vi của nó có quan trọng không; `--stats` còn in các directive được
  chấp nhận nhưng không có tác dụng. Khi đã xử lý hết cảnh báo, `unknown_directives error;` chặn các directive lạ mới.

Những điểm cần đặc biệt lưu ý:

| Thiết lập cũ | Trong hitechcloud-edge |
|---|---|
| `worker_processes`, `worker_connections`, `pid`, `error_log` | tuỳ chọn dòng lệnh `--threads`, `--pid`, `--error-log`; `RUST_LOG` cho mức log |
| `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_session_cache` | chính sách hiện đại cố định (chỉ AEAD, ưu tiên trao đổi khoá hậu lượng tử) |
| `ssl_session_tickets`, `ssl_session_ticket_key`, `ssl_session_timeout` | hỗ trợ từ 1.6.0, nhưng ticket **tắt trừ khi có `ssl_session_tickets on`** (mặc định cổ điển là bật); khoá tự động dùng chung giữa các process trên máy — xem [Cấu hình](configuration.md#session-ticket) |
| `ssl_stapling`, `ssl_stapling_verify`, `ssl_stapling_file`, `ssl_stapling_responder`, `ssl_trusted_certificate` | hỗ trợ từ 1.6.0 — xem [Cấu hình](configuration.md#ocsp-stapling) |
| `proxy_ssl_verify`, `proxy_ssl_trusted_certificate`, `proxy_ssl_name` | được hỗ trợ; việc xác minh **bật mặc định** (cấu hình cũ thường dựa vào việc nó tắt): thêm `proxy_ssl_verify off;` hoặc một CA bằng `proxy_ssl_trusted_certificate` ở nơi upstream dùng chứng chỉ tự ký hoặc chứng chỉ nội bộ |
| `proxy_next_upstream …`, `proxy_next_upstream_tries`, `proxy_next_upstream_timeout` | được hỗ trợ (mặc định `error timeout`, giống máy chủ cổ điển); các lớp `http_*` khiến body request được đệm — xem [Cấu hình](configuration.md#thử-lại-proxy_next_upstream) |
| `proxy_buffering`, `proxy_buffer_size`, `proxy_buffers` | `proxy_buffering on` đọc trước tối đa `proxy_buffers` (chỉ bộ nhớ); `off` / `X-Accel-Buffering: no` / SSE: không giữ gì, nén flush từng đoạn; `proxy_buffer_size` không có tác dụng |
| `hash` (cả `consistent`), `random` (cả `two`), `least_time` trong `upstream` | được hỗ trợ — xem [Cấu hình](configuration.md#các-phương-pháp-cân-bằng-tải) |
| `health_check` trong `upstream`; `server … max_conns= slow_start=` | được hỗ trợ, cả qua TLS (`tls`, từ 1.5.1) — xem [Cấu hình](configuration.md#kiểm-tra-sức-khoẻ) |
| `sticky cookie` | được hỗ trợ, cả `sticky route` và `sticky learn` (từ 1.5.1) — xem [Cấu hình](configuration.md#giữ-phiên-sticky) |
| `keepalive_requests`, `keepalive_time`, `zone`, `queue` trong `upstream` | `keepalive_requests`/`keepalive_time` được hỗ trợ; `zone` được chấp nhận, không có tác dụng (trạng thái nằm trong từng tiến trình); `queue` được hỗ trợ từ 1.5.1 |
| `server … resolve`, `resolver` | `resolve` được hỗ trợ và dùng resolver của hệ thống; directive `resolver` bị bỏ qua — đặt chu kỳ bằng `resolver_interval` |
| `geo` với `ranges`/`proxy`, `geoip2 … source=` | bị từ chối |
| `listen … proxy_protocol`, `real_ip_header proxy_protocol` | được hỗ trợ (PROXY protocol v1/v2 trên listener TCP) |
| `http2_push`, `brotli`, `sendfile`, `aio`, `open_file_cache` | không áp dụng hoặc không có |
| `proxy_cache_path /some/dir …` | file luôn được ghi vào `/var/cache/hitechcloud-edge/<zone>/` |
| `access_log … buffer= flush=` | các dòng luôn được gom theo lô và đẩy ra đĩa mỗi giây |
| tín hiệu mở lại log trong `postrotate` | không cần: file được mở lại khi inode của nó thay đổi |
| token tên/phiên bản máy chủ tích hợp sẵn | `Server: hitechcloud-edge` không kèm phiên bản; `$edge_version` chứa phiên bản |

## 3. Kiểm tra và chạy song song

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
sudo hitechcloud-edge serve -c /etc/hitechcloud-edge/hitechcloud-edge.conf --port-offset 10000 \
     --pid /run/hitechcloud-edge-test.pid --upgrade-sock /run/hitechcloud-edge-test.sock --metrics 127.0.0.1:19180
```

Với `--port-offset 10000`, mọi socket lắng nghe đều dịch cổng (80 → 10080, 443 → 10443) để máy chủ mới chạy cạnh máy
chủ cũ. So sánh response theo từng host:

```sh
for h in example.com www.example.com api.example.com; do
  for p in / /robots.txt /missing-page; do
    a=$(curl -sk -o /dev/null -w '%{http_code} %{size_download}' --resolve $h:443:127.0.0.1 https://$h$p)
    b=$(curl -sk -o /dev/null -w '%{http_code} %{size_download}' --resolve $h:10443:127.0.0.1 https://$h:10443$p)
    [ "$a" = "$b" ] || echo "DIFF $h$p: old=$a new=$b"
  done
done
```

So sánh thêm header (`curl -skI`), chuyển hướng, trang lỗi, xác thực, giới hạn tốc độ (bật `*_dry_run on` trước) và
log.

## 4. Chuyển sang

1. Dừng và vô hiệu hoá máy chủ cũ (cổng 80/443 phải trống).
2. `sudo systemctl enable --now hitechcloud-edge`.
3. Theo dõi `daemon.log`, các access log và `/metrics`.

Thời gian gián đoạn là khoảng từ lúc dừng máy chủ cũ tới lúc máy chủ mới bắt đầu lắng nghe (vài giây; lâu hơn nếu
nạp bộ luật ModSecurity lớn). Giữ máy chủ cũ đã cài cho tới khi bạn chắc chắn, để việc quay về chỉ là "dừng
hitechcloud-edge, khởi động máy chủ cũ".

## 5. Cập nhật công cụ

Các script từng gọi lệnh kiểm tra hoặc nạp lại của máy chủ cũ phải chuyển sang dùng
`hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf` và `systemctl reload hitechcloud-edge`.
Các luật `logrotate` không còn cần tín hiệu `postrotate`. Hệ thống giám sát nên đọc `/metrics`.
