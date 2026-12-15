# Ghi log

> English: [../en/logging.md](../en/logging.md)

hitechcloud-edge ghi hai loại log:

| Log | Nội dung | Vị trí |
|---|---|---|
| **Access log (log truy cập)** | mỗi request một dòng, định dạng chọn bằng `log_format` | các file do `access_log` chỉ định (mặc định `/var/log/hitechcloud-edge/access.log`) |
| **Log daemon / log lỗi** | khởi động, cảnh báo, lỗi upstream, từ chối do giới hạn, lỗi WAF và lỗi luật | `/var/log/hitechcloud-edge/daemon.log` khi chạy với `-d` (đường dẫn: `--error-log`), ngược lại là standard error (journald khi chạy dưới systemd không có `-d`) |

Audit log của ModSecurity là file thứ ba, riêng biệt, cấu hình bằng `SecAuditLog` (xem [WAF](waf.md#modsecurity)).

## Access log

```
http {
    log_format main '$remote_addr - $remote_user [$time_local] "$edge_request_masked" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" $request_time $upstream_response_time "$upstream_cache_status"';

    log_format json escape=json '{"time":"$time_iso8601","ip":"$remote_addr","host":"$host",'
                                '"req":"$edge_request_masked","status":$status,"rt":$request_time}';

    access_log /var/log/hitechcloud-edge/access.log main;

    map $status $loggable { ~^[23] 0; default 1; }

    server {
        server_name example.com;
        access_log /var/log/hitechcloud-edge/vhosts/example.com.log main;
        access_log /var/log/hitechcloud-edge/vhosts/example.com-errors.log json if=$loggable;
        location = /healthz { access_log off; return 200; }
    }
}
```

- `log_format <name> [escape=default|json|none] <string>…` (cấp http). Các chuỗi được nối lại với nhau. Một định dạng
  tên `combined` được định nghĩa sẵn:
  `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`.
- Thoát ký tự: `default` ghi `"`, `\` và các byte ngoài ASCII in được dưới dạng `\xHH`, giá trị rỗng ghi là `-`;
  `json` thoát ký tự theo chuỗi JSON và ghi giá trị rỗng là không có gì; `none` ghi giá trị nguyên trạng.
- `access_log <path> [format] [if=<condition>]` có thể xuất hiện nhiều lần; cấp trong cùng có `access_log` được
  áp dụng (`off` để tắt). Đường dẫn có thể chứa biến. Với `if=`, dòng chỉ được ghi khi điều kiện khác rỗng và
  khác `0`.
- Các dòng được ghi bởi một luồng nền: gom theo lô, đẩy ra đĩa mỗi giây. Các tham số `buffer=`, `flush=` và `gzip`
  được chấp nhận nhưng bị bỏ qua.
- **Xoay vòng log không cần tín hiệu**: khi file log bị di chuyển hoặc xoá (inode của nó thay đổi), dòng tiếp theo
  sẽ mở file mới. Một luật `logrotate` tiêu chuẩn với `create` (và tuỳ chọn `delaycompress`) là đủ, không cần lệnh
  `postrotate`.

### Múi giờ trong access log

`$time_local` (`15/Dec/2026:13:05:42 +0700`) và `$time_iso8601` (`2026-12-15T13:05:42+07:00`) dùng múi giờ của máy
chủ (`TZ` hoặc `/etc/localtime`).

### Che dữ liệu nhạy cảm

`$edge_request_masked` là `$request` với **giá trị** của các tham số query nhạy cảm được thay bằng `***`. Tên tham số
được so sánh không phân biệt hoa thường (và bỏ hậu tố `[]` nếu có): `code`, `token`, `access_token`, `id_token`,
`refresh_token`, `sig`, `signature`, `otp`, `password`, `pass`, `passwd`, `secret`, `key`, `api_key`, `apikey`,
`email`, `phone`, `cccd`, `session`, `sid`, `auth`, `ticket`, `hash`. Hãy dùng biến này thay cho `$request` để giữ
bí mật và dữ liệu cá nhân ngoài log.

## Log daemon / log lỗi

Định dạng:

```
[2026-12-15T12:01:28.855+07:00 WARN  pingora_proxy] upstream 192.0.2.10:8080 failed: …
```

- Mức log đặt bằng `RUST_LOG` (mặc định `warn`; unit systemd đặt `RUST_LOG=warn`). Ví dụ:
  `RUST_LOG=info`, `RUST_LOG=warn,hitechcloud_edge=debug`.
- **Múi giờ**: giờ địa phương của máy chủ kèm độ lệch tường minh và mili giây (mặc định), hoặc UTC (`…Z`):

  ```
  log_timezone utc;          # ngữ cảnh main, bên ngoài http
  ```

  hoặc `serve --log-timezone utc` (tuỳ chọn dòng lệnh được ưu tiên hơn directive). `-t` từ chối các giá trị khác
  `local` và `utc`.
- Khi không có `-d`, log được ghi ra standard error, nên dưới systemd log nằm trong journal
  (`journalctl -u hitechcloud-edge`); unit đóng gói sẵn dùng `-d`, nên log nằm trong `daemon.log`.
- **JSON** (từ 1.4.0, cho các bộ thu thập log của container): `--log-format json` hoặc biến môi trường
  `EDGE_LOG_FORMAT=json` ghi mỗi dòng một đối tượng JSON thay cho định dạng text (tuỳ chọn được ưu tiên; mặc định
  `text`). Mốc thời gian theo cùng quy tắc múi giờ:

  ```
  {"time":"2026-12-15T05:01:28.855Z","level":"WARN","target":"pingora_proxy","msg":"upstream 192.0.2.10:8080 failed: …"}
  ```

## Chuyển log đi nơi khác

Kho mã có các script tuỳ chọn trong `deploy/logs/` mà nhóm bảo trì dùng để chuyển log tới kho lưu trữ chỉ ghi một
lần (object-lock) và đọc lại. Đây là ví dụ, không thuộc các gói cài đặt.
