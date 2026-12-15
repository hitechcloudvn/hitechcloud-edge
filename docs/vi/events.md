# Event bus

> English: [../en/events.md](../en/events.md)

Edge phát các thay đổi của chứng chỉ, peer upstream và cấu hình lên một bus nội bộ. Sink chuyển sự kiện tới một
chương trình, một endpoint HTTP hoặc log daemon; module biên dịch kèm nhận sự kiện qua `edge-api`; admin API giữ 256
sự kiện gần nhất (`GET /events`).

## Sự kiện

| Loại | Khi nào | `data` |
|---|---|---|
| `cert.issued` | lần đầu lấy được chứng chỉ ACME | `certificate`, `names`, `ca`, `not_after` |
| `cert.renewed` | chứng chỉ ACME được gia hạn | như trên |
| `cert.failed` | đơn ACME thất bại (thử lại có giãn cách) | `certificate`, `names`, `error`, `retry_in_s` |
| `upstream.peer_down` | peer không còn được chọn: health check lỗi, đạt `max_fails`, admin API | `upstream`, `peer`, `reason` (`health_check`, `max_fails`, `admin`)… |
| `upstream.peer_up` | peer được chọn lại: health check đạt, hết `fail_timeout`, admin API | `upstream`, `peer`, `reason` |
| `config.reloaded` | tiến trình mới đã tiếp quản (reload, nâng cấp) | `version`, `servers`, `upstreams` |
| `config.failed` | reload qua admin API bị từ chối (cấu hình không hợp lệ) | `error`, `source` |

Mỗi sự kiện là một đối tượng JSON:

```json
{"id": 42, "type": "upstream.peer_down", "time": "2026-12-15T21:04:05.120+07:00", "pid": 1234,
 "data": {"upstream": "app", "peer": "10.0.0.1:8080", "reason": "health_check", "fails": 2}}
```

`id` tăng dần trong một tiến trình. `config.reloaded` do tiến trình mới phát khi đã phục vụ.

## Sink

Các dòng `event_sink` ở mức main (lặp được):

```text
event_sink log;                                                    # log daemon, target "event"
event_sink exec /usr/local/sbin/edge-event-hook events=cert.*,upstream.peer_down timeout=30s;
event_sink webhook https://hooks.example.com/edge events=* retries=5 timeout=5s
           header=Authorization:file:/etc/hitechcloud-edge/hook.auth secret=file:/etc/hitechcloud-edge/hook.key;
```

- `events=` — danh sách loại cách nhau dấu phẩy hoặc tiền tố kết thúc bằng `*` (`cert.*`, `upstream.*`, `*`); mặc
  định: mọi sự kiện. Loại không tồn tại là lỗi cấu hình.
- `exec CHƯƠNG_TRÌNH` — chạy chương trình với tham số duy nhất là loại sự kiện, JSON ở standard input và trong
  `EDGE_EVENT_JSON`, kèm `EDGE_EVENT_TYPE` và `EDGE_EVENT_ID`; chờ tối đa `timeout` (mặc định 10 giây) rồi kill. Đầu ra
  bị bỏ; mã thoát khác 0 được ghi log.
- `webhook URL` — `POST` JSON (`Content-Type: application/json`, `X-Edge-Event`, `X-Edge-Event-Id`).
  `header=Tên:Giá_trị` thêm header (giá trị có thể là `file:`/`env:`); `secret=file:…|env:…` thêm
  `X-Edge-Signature: sha256=<hex HMAC-SHA256 của body>`. Trả 2xx là thành công; lỗi mạng, `408`, `425`, `429` và `5xx`
  được thử lại `retries` lần (mặc định 5) với giãn cách lũy thừa từ 1 giây (tối đa 5 phút giữa hai lần); mã khác không
  thử lại.
- Tối đa 32 chương trình hoặc lượt gửi webhook chạy cùng lúc; sự kiện chờ trong hàng đợi 1024, vượt quá thì sự kiện cũ
  nhất bị bỏ (có đếm).

Kiểm chữ ký webhook (phía nhận):

```sh
printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$(cat hook.key)" | sed 's/^.* /sha256=/'
```

## Module

Module nhận mọi sự kiện theo thứ tự qua `edge_api::Instance::on_event(&Event)` (edge-api 0.1.2): `kind`, `id` và
toàn bộ sự kiện dạng JSON. Hàm không được chặn (hãy spawn công việc); panic được bắt và đếm ở
`hitechcloud_edge_module_panics_total`.

## Metrics

`hitechcloud_edge_events_total{type}` (đã phát) và `hitechcloud_edge_event_deliveries_total{result}` (`ok`,
`failed`, `dropped`).

## Cam kết

Giao nhận theo kiểu cố gắng tối đa và theo từng tiến trình: sự kiện không được lưu bền; sự kiện phát ra khi sink chậm
có thể bị bỏ (đếm vào `dropped`); reload bắt đầu một bus mới (tiến trình cũ vẫn gửi nốt những gì còn trong lúc thoát).
Dùng sự kiện cho thông báo và tự động hoá, dùng metrics để cảnh báo theo trạng thái.
