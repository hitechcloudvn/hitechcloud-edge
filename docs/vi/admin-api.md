# Admin API và cấu hình JSON

> English: [../en/admin-api.md](../en/admin-api.md)

Admin API thay đổi edge đang chạy mà không cần sửa file hay reload: drain hoặc tắt peer upstream, đổi trọng số, xoá
cache, kiểm tra cấu hình, khởi động reload, xem chứng chỉ, sự kiện và metrics. Mặc định **tắt**. Không có giao diện
web: API dành cho script, CI/CD và người vận hành (`curl`).

## Bật

```text
# mức main (ngoài http/stream)
admin_api unix:/run/hitechcloud-edge/admin.sock token=file:/etc/hitechcloud-edge/admin.token;
# hoặc địa chỉ loopback (127.0.0.0/8, ::1):
# admin_api 127.0.0.1:2019 token=env:EDGE_ADMIN_TOKEN;
admin_audit_log /var/log/hitechcloud-edge/admin-audit.log;     # mặc định
# admin_reload_command /usr/bin/systemctl reload hitechcloud-edge;  # xem POST /reload
```

- Chỉ chấp nhận unix socket (tạo với quyền 0600) hoặc địa chỉ loopback; địa chỉ khác là lỗi cấu hình.
- Token bắt buộc, tối thiểu 16 ký tự, đọc từ file (`file:`) hoặc biến môi trường (`env:`) — không bao giờ ghi thẳng
  trong cấu hình. Tạo bằng `openssl rand -hex 32 > /etc/hitechcloud-edge/admin.token` rồi `chmod 600`.
- Mọi request cần `Authorization: Bearer <token>`; so sánh thời gian hằng. Thiếu hoặc sai token → `401` và ghi audit
  log.

```sh
T=$(cat /etc/hitechcloud-edge/admin.token)
curl -s --unix-socket /run/hitechcloud-edge/admin.sock -H "Authorization: Bearer $T" http://edge/upstreams
```

## Endpoint

| Phương thức và đường dẫn | Trả về |
|---|---|
| `GET /config` | cấu hình đang chạy dạng JSON (`?source=disk`: file trên đĩa lúc này) |
| `POST /config/validate` | kiểm tra body như `hitechcloud-edge -t`: JSON (`Content-Type: application/json` hoặc body bắt đầu bằng `{`/`[`), ngược lại là cú pháp cổ điển. `200 {"valid":true,"warnings":[…]}` hoặc `422 {"valid":false,"error":"…"}` |
| `POST /reload` | kiểm tra file cấu hình rồi khởi động reload không gián đoạn: `202 {"reloading":true,"method":…}`; `422` (kèm sự kiện `config.failed`) khi không hợp lệ |
| `GET /upstreams` | mọi nhóm (HTTP rồi stream) cùng peer |
| `GET /upstreams/<tên>` hoặc `/upstreams/<tên>/peers` | một nhóm (`?context=http` hoặc `?context=stream` khi cả hai loại trùng tên) |
| `PATCH /upstreams/<tên>/peers` | `{"peer":"10.0.0.1:8080","state":"drain\|down\|up\|config","weight":5}` |
| `POST /cache/purge` | `{"zone":"z","key":"<khoá cache>"}`, `{"prefix":"<tiền tố khoá>"}` hoặc `{"all":true}`; không có `zone`: mọi zone |
| `GET /acme` | chứng chỉ được quản lý (tên, hạn, đơn cấp) |
| `GET /events` | 256 sự kiện gần nhất của [event bus](events.md) |
| `GET /metrics` | văn bản Prometheus (giống `--metrics`) |

Lỗi trả JSON `{"error":"…"}` với `400` (body sai), `401`, `404` (đường dẫn, nhóm, peer hoặc zone không có), `405`,
`413` (body quá 4 MiB), `422`, `500`.

### Peer

- `state`: `drain` — không nhận request/phiên mới, trừ request gắn với peer qua cookie `sticky`; request đang chạy
  được hoàn tất. `down` — ngừng phục vụ. `up` — phục vụ kể cả khi cấu hình ghi `down`. `config` — về trạng thái theo
  cấu hình.
- `weight`: 1–10000 thay trọng số cấu hình (`0` = trở lại trọng số cấu hình). Băm nhất quán giữ vòng băm theo trọng
  số cấu hình.
- Thay đổi làm peer được chọn hoặc không được chọn sẽ phát `upstream.peer_up` / `upstream.peer_down` (reason
  `admin`).
- Thay đổi chỉ sống trong tiến trình đang chạy: reload (hoặc DNS của peer `resolve` đổi) bắt đầu lại từ cấu hình. Thay
  đổi lâu dài phải ghi vào file cấu hình.

Câu trả lời liệt kê peer với `state` (`up`, `drain`, `down`, `unhealthy`), `weight`, `configured_weight`,
`effective_weight` (tính `slow_start`), `active`, `requests`, `errors`, `healthy`.

### Xoá cache

`key` xoá ngay một mục (khoá cache theo `proxy_cache_key` / `fastcgi_cache_key`). `prefix` và `all` làm mọi mục khớp
đã lưu tới thời điểm đó biến mất ngay và xoá file ở nền, nên reload không làm chúng sống lại. Hai kiểu này trả `202`.

### Reload

`POST /reload` chạy cùng phép kiểm tra như `-t` trên file cấu hình, rồi theo thứ tự ưu tiên:

1. chạy dưới `hitechcloud-edge run` (container): nhờ tiến trình giám sát (SIGHUP);
2. có `admin_reload_command`: chạy lệnh đó tách rời (khuyên dùng với systemd:
   `admin_reload_command /usr/bin/systemctl reload hitechcloud-edge;`, để trình quản lý dịch vụ theo dõi tiến trình
   mới);
3. còn lại: tự chạy `serve … -u` và bàn giao socket (các bước như script reload trong gói).

## Audit log

Mỗi dòng một đối tượng JSON cho mọi request thay đổi (`POST`, `PATCH`) và mọi token bị từ chối:

```json
{"time":"2026-12-15T21:04:05.120+07:00","peer":"unix","method":"PATCH","path":"/upstreams/app/peers","status":200,"pid":1234,
 "detail":{"request":{"peer":"10.0.0.1:8080","state":"drain"},"result":{…}}}
```

Token không bao giờ được ghi. File được mở lại sau khi xoay log như access log.

## Cấu hình JSON

Cấu hình có thể viết bằng JSON — cây directive sau khi mở `include`:

```json
{"format": "hitechcloud-edge-config", "version": 1, "config": [
  {"directive": "http", "block": [
    {"directive": "server", "block": [
      {"directive": "listen", "args": ["8080"]},
      {"directive": "location", "args": ["/"], "block": [{"directive": "return", "args": ["200", "ok"]}]}
    ]}
  ]}
]}
```

- `args` bỏ qua khi rỗng; `block` chỉ có ở directive dạng khối (có thể rỗng). Mảng directive trần cũng được chấp nhận.
- File có tên kết thúc bằng `.json` được đọc như JSON ở mọi chỗ đọc file: `-c edge.json`, `include` file `.json` (và
  file JSON được `include` file cổ điển).
- Chuyển đổi: `hitechcloud-edge adapt --from conf --to json -c edge.conf -o edge.json`, chiều ngược lại
  `--from json --to conf -i edge.json`. Hai chiều giữ nguyên cây (tên, tham số, lồng nhau, thứ tự); không giữ chú thích
  và cách trình bày, `include` được mở ra.

### Cấu hình YAML (từ 1.6.0)

Cùng cây đó có thể viết bằng YAML. File kết thúc bằng `.yaml` hoặc `.yml` được đọc như YAML ở mọi chỗ đọc file
(`-c edge.yaml`, `include conf.d/*.yml`), và `adapt` chuyển đổi mọi chiều (`--from conf|json|yaml --to conf|json|yaml`):

```yaml
format: hitechcloud-edge-config
version: 1
config:
  - directive: http
    block:
      - directive: server
        block:
          - directive: listen
            args: [8080]
          - directive: gzip
            args: [on]
          - directive: location
            args: [/]
            block:
              - directive: return
                args: [200, ok]
```

- Tham số được lấy dạng văn bản đúng như đã viết: `8080`, `on`, `off`, `yes`, `1.0`, `~` không cần nháy. Hãy đặt trong
  nháy giá trị mà YAML sẽ hiểu thành thứ khác (`'#x'`, `'{x}'`, `': '`, `*` hoặc `&` ở đầu).
- Trường lạ bị từ chối; dãy directive trần được chấp nhận. Bộ phân tích giới hạn độ lồng, alias và kích thước, nên file
  độc hại không thể làm cạn bộ nhớ.

## Lưu ý bảo mật

- Đặt socket trong thư mục chỉ root (hoặc user của dịch vụ) vào được; ưu tiên unix socket hơn TCP.
- Đổi token bằng cách thay file rồi reload.
- API cố ý không có giới hạn tốc độ và không truy cập từ xa: chỉ đưa ra công cụ từ xa qua đường hầm có xác thực (SSH)
  hoặc control plane.
