# Vận hành

> English: [../en/operations.md](../en/operations.md)

## Dòng lệnh

```
hitechcloud-edge -t [-c FILE]                 kiểm tra cấu hình và luật tường lửa
hitechcloud-edge serve [-c FILE] [OPTIONS]    chạy máy chủ
hitechcloud-edge run [-c FILE] [OPTIONS]      chạy máy chủ dưới một tiến trình giám sát tự nạp lại khi file thay đổi
hitechcloud-edge -v | --version
hitechcloud-edge -h | --help
```

`FILE` mặc định là `/etc/hitechcloud-edge/hitechcloud-edge.conf`. Mọi đối số đầu tiên khác `serve`, `run`, `--version`
hoặc `--help` đều chạy bước kiểm tra (theo quy ước dùng `-t`).

| Tuỳ chọn của `serve` | Mặc định | Ý nghĩa |
|---|---|---|
| `-d`, `--daemon` | tắt | chạy nền (systemd `Type=forking`) |
| `-u`, `--upgrade` | tắt | nhận các socket lắng nghe của tiến trình đang chạy (nâng cấp nóng) |
| `--threads N` | số CPU | số luồng xử lý cho mỗi dịch vụ lắng nghe |
| `--metrics ADDR` | tắt | cổng quản trị, ví dụ `127.0.0.1:9180` (chỉ nên để trên loopback) |
| `--xdp IFACE` | tắt | gắn chương trình XDP chỉ-đếm vào `IFACE` (Linux) |
| `--pid FILE` | `/run/hitechcloud-edge.pid` | file PID |
| `--upgrade-sock FILE` | `/run/hitechcloud-edge-upgrade.sock` | socket dùng để bàn giao các socket lắng nghe |
| `--error-log FILE` | `/var/log/hitechcloud-edge/daemon.log` | log daemon khi chạy `-d` |
| `--log-timezone local\|utc` | `local` | múi giờ của log daemon |
| `--log-format text\|json` | `text` | định dạng log daemon; `json` ghi mỗi dòng một đối tượng (hoặc `EDGE_LOG_FORMAT=json`, xem [Log](logging.md#log-daemon--log-lỗi)) |
| `--grace S` | `30` | số giây tiến trình cũ tiếp tục phục vụ sau tín hiệu nâng cấp/dừng |
| `--shutdown-timeout S` | `30` | số giây tối đa cho dừng êm |
| `--port-offset N` | `0` | cộng `N` vào mọi cổng lắng nghe (chạy instance thứ hai cạnh production để thử nghiệm) |

Tuỳ chọn chẩn đoán cho `-t`: `--sockets` in các socket lắng nghe và số server trên mỗi socket; `--stats` in các bộ
đếm (map, geo, GeoIP), số lần xuất hiện của từng directive và các directive được chấp nhận nhưng không có tác dụng;
`--unknown-directives warn|error|ignore` quy định cách báo directive không biết (xem [Module](extensions.md)).
`hitechcloud-edge list-modules` liệt kê các module đã biên dịch vào binary. `--plain-tls` (dùng với `serve`) phục vụ các socket
lắng nghe TLS dưới dạng HTTP thường và chỉ dành cho thử nghiệm.

Biến môi trường:

| Biến | Ý nghĩa |
|---|---|
| `RUST_LOG` | mức log daemon (mặc định `warn`) |
| `HITECHCLOUD_EDGE_RULES_DIR` | thư mục luật tường lửa (mặc định `/etc/hitechcloud-edge/rules.d`) |
| `HITECHCLOUD_EDGE_CDN_DIR` | thư mục danh sách IP CDN (mặc định `/etc/hitechcloud-edge/cdn-ips.d`) |
| `HITECHCLOUD_EDGE_CACHE_DIR` | gốc của các vùng cache (mặc định `/var/cache/hitechcloud-edge`; mỗi vùng ở `<gốc>/<vùng>`). Từ 1.5.0 |
| `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` | ghi đè đường dẫn `SecAuditLog` của ModSecurity |
| `EDGE_LOG_FORMAT` | `json` = giống `--log-format json` (tuỳ chọn được ưu tiên) |

## Tiến trình giám sát (`run`)

`hitechcloud-edge run` dành cho container (chạy làm PID 1) và các môi trường không có trình quản lý dịch vụ. Lệnh nhận
mọi tuỳ chọn của `serve` cùng với:

| Tuỳ chọn của `run` | Mặc định | Ý nghĩa |
|---|---|---|
| `--watch-interval S` | `2` | chu kỳ quét tính bằng giây (0.1 đến 3600) |
| `--watch PATH` | — | thêm một file hoặc thư mục cần theo dõi (lặp lại được) |

Cách hoạt động:

- Lệnh khởi động `serve` như tiến trình con và quét đệ quy thư mục chứa file cấu hình (đi theo symlink, nên thấy được
  các lần cập nhật ConfigMap và Secret của Kubernetes) cùng mọi đường dẫn `--watch`. Socket, `*.log`, `*.pid`,
  `*.sock` và các file `--pid`/`--upgrade-sock` được bỏ qua.
- Khi tập file thay đổi rồi đứng yên thêm một chu kỳ, cấu hình mới được kiểm tra như `-t`. Nếu hợp lệ, một tiến trình
  `serve -u` mới nhận các socket lắng nghe và tiến trình cũ xả kết nối — đúng cơ chế bàn giao không gián đoạn như
  `systemctl reload`. Nếu không hợp lệ, lỗi được ghi log và máy chủ đang chạy tiếp tục phục vụ.
- `SIGHUP` buộc nạp lại. `SIGTERM` và `SIGINT` được chuyển tiếp cho máy chủ; `run` thoát với mã thoát của máy chủ.
  Nếu tiến trình giám sát chết, các máy chủ của nó nhận `SIGTERM`.
- Khi không có `--pid` / `--upgrade-sock`, cả hai file được đặt trong thư mục tạm (`$TMPDIR`, thường là `/tmp`).
- Trong lúc bàn giao, tiến trình cũ có thể vẫn nhận kết nối trên socket dùng chung trong vài giây, nên cả hai phiên bản
  có thể cùng trả lời trong thời gian ngắn.

```sh
hitechcloud-edge run -c /etc/hitechcloud-edge/hitechcloud-edge.conf --metrics 0.0.0.0:9180 --watch /etc/ssl/example
```

Image container dùng `run` làm entrypoint; xem [Kubernetes](kubernetes.md).

## Kiểm tra cấu hình

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
```

Chạy lệnh này sau mỗi thay đổi. Lệnh nạp mọi thứ mà một lần khởi động sẽ nạp (upstream, map, vùng, luật ModSecurity,
cơ sở dữ liệu GeoIP, luật tường lửa) **trừ** socket lắng nghe và chứng chỉ/khoá TLS, vốn chỉ được đọc khi máy chủ
khởi động. Hãy kiểm tra các file chứng chỉ mới trước khi nạp lại, ví dụ bằng
`openssl x509 -noout -subject -enddate -in ssl/example.com.crt`, và xem `systemctl status hitechcloud-edge` cùng log
daemon sau khi nạp lại.

## Nạp lại và nâng cấp

`systemctl reload hitechcloud-edge` chạy `hitechcloud-edge-reload`, script này:

1. kiểm tra cấu hình bằng `-t` (dừng nếu có lỗi, không có gì thay đổi);
2. khởi động tiến trình mới với `serve … -d -u`; tiến trình này nhận các socket lắng nghe (TCP và UDP) từ tiến trình
   đang chạy qua socket nâng cấp;
3. gửi `SIGQUIT` tới tiến trình cũ; tiến trình cũ ngừng nhận kết nối, xử lý nốt các request đang chạy (tối đa
   `--grace`) rồi thoát;
4. chờ tới khi file PID ghi tiến trình mới (tối đa 30 s), nếu không thì báo thất bại.

Không socket lắng nghe nào bị đóng, nên client không bao giờ gặp kết nối bị từ chối. Các kết nối dài (websocket, SSE)
ở lại tiến trình cũ cho tới khi chúng kết thúc hoặc hết thời gian ân hạn. Các kết nối QUIC (HTTP/3) đang mở bị đóng
và client kết nối lại.

Cùng cơ chế này dùng để thay **binary**: cài binary mới rồi nạp lại.

Tránh nạp lại khi máy chủ đang chạy các tác vụ định kỳ nặng (sao lưu, dump cơ sở dữ liệu): tiến trình cũ và mới cùng
tồn tại trong một thời gian ngắn và cần bộ nhớ cho cả hai.

## Nâng cấp và quay lui

```sh
sudo cp /usr/sbin/hitechcloud-edge /usr/sbin/hitechcloud-edge.prev     # giữ lại phiên bản đang chạy
sudo dnf install ./hitechcloud-edge-<new>-1.x86_64.rpm                  # hoặc apt install ./….deb
sudo hitechcloud-edge -t && sudo systemctl reload hitechcloud-edge
hitechcloud-edge --version
```

Quay lui:

```sh
sudo cp /usr/sbin/hitechcloud-edge.prev /usr/sbin/hitechcloud-edge
sudo systemctl reload hitechcloud-edge
```

Đọc [RELEASE_NOTES.md](../../RELEASE_NOTES.md) trước khi nâng cấp: các thay đổi cấu hình, nếu có, được liệt kê ở đó.

## Tín hiệu

| Tín hiệu | Tác dụng |
|---|---|
| `SIGQUIT` | nâng cấp êm: bàn giao các socket lắng nghe cho tiến trình khởi động với `-u`, xử lý nốt, thoát |
| `SIGTERM` | dừng êm: mọi listener (kể cả cổng quản trị) ngừng nhận kết nối ngay, nên kết nối mới bị từ chối; các request đang xử lý được hoàn tất trong `--grace` + `--shutdown-timeout` |
| `SIGINT` | dừng nhanh (unit systemd dùng để dừng) |
| `SIGHUP` | chỉ với `run`: kiểm tra cấu hình và nạp lại ngay |

## Metrics và trạng thái

Với `--metrics 127.0.0.1:9180`, cổng quản trị phục vụ:

| Đường dẫn | Nội dung |
|---|---|
| `/metrics` | định dạng văn bản Prometheus |
| `/healthz` (hoặc `/livez`) | `200 ok` khi tiến trình còn chạy (liveness) |
| `/readyz` | `200 ready` khi máy chủ đang nhận traffic; `503` khi bắt đầu dừng êm (`SIGTERM`) hoặc bàn giao cho tiến trình mới (readiness) |
| `/status` | số request đang xử lý, tổng số request, độ trễ p50/p99 (ms) |
| `/xdp/top` | JSON: các địa chỉ nguồn có lưu lượng lớn nhất mà XDP ghi nhận (khi dùng `--xdp`) |

Cổng quản trị không có xác thực: chỉ gắn nó vào loopback hoặc một địa chỉ nội bộ.

Các metric chính (tiền tố `hitechcloud_edge_`):

| Metric | Nhãn | Ý nghĩa |
|---|---|---|
| `ready` | | `1` khi máy chủ đang nhận traffic mới (giống `/readyz`) |
| `build_info` | `version` | luôn bằng `1`; nhãn chứa phiên bản |
| `requests_total` | | số request đã hoàn tất |
| `responses_total` | `class` (`1xx`…`5xx`) | response theo nhóm mã trạng thái |
| `request_duration_seconds` | `le` | histogram độ trễ |
| `request_duration_p99_seconds` | | ước lượng p99 |
| `requests_in_flight` | | số request đang được xử lý |
| `bytes_sent_total` | | số byte đã gửi |
| `tls_requests_total` | `kx` (`post-quantum`, `classical`) | request TLS theo kiểu trao đổi khoá |
| `upstream_errors_total` | | số lỗi upstream |
| `upstream_info` | `upstream`, `method` | luôn bằng `1`; `method` là `round_robin`, `least_conn`, `ip_hash`, `hash`, `hash_consistent`, `random`, `random_two` hoặc `least_time` |
| `upstream_peers` | `upstream` | số peer hiện tại của một upstream có tên (thay đổi theo `server … resolve`) |
| `upstream_peer_requests_total`, `upstream_peer_errors_total` | `upstream`, `peer` | số request và số lỗi theo từng peer của các upstream có tên |
| `upstream_peer_active` | `upstream`, `peer` | số request đang hoạt động của peer |
| `upstream_peer_healthy` | `upstream`, `peer` | `1` khi peer vượt qua kiểm tra sức khoẻ chủ động |
| `upstream_peer_up` | `upstream`, `peer` | `1` khi peer có thể được chọn ngay lúc này: không `down`, khoẻ, ngoài `fail_timeout`, dưới `max_conns` |
| `upstream_peer_backup` | `upstream`, `peer` | `1` với peer `backup` |
| `upstream_peer_weight` | `upstream`, `peer` | trọng số hiệu dụng (thấp hơn trong `slow_start`) |
| `upstream_peer_max_conns` | `upstream`, `peer` | `max_conns` đã cấu hình (`0` = không giới hạn) |
| `upstream_peer_health_checks_total` | `upstream`, `peer`, `result` (`ok`, `failed`) | số lần kiểm tra sức khoẻ chủ động |
| `upstream_peer_header_seconds_sum` / `upstream_peer_header_seconds_count` | `upstream`, `peer` | thời gian tới header response |
| `upstream_peer_header_seconds_avg`, `upstream_peer_response_seconds_avg` | `upstream`, `peer` | trung bình trượt của thời gian tới header / tới byte cuối (`least_time` dùng) |
| `upstream_retries_total` | `upstream`, `reason` | số lần thử lại (`proxy_next_upstream`) theo lý do: `error`, `timeout`, `invalid_header`, `status`, `stale_connection` |
| `upstream_retries_limited_total` | `upstream`, `limit` | lỗi lẽ ra được thử lại nhưng bị chặn bởi `tries`, `timeout` hoặc `peers` |
| `cache_requests_total` / `cache_stores_total` / `cache_bytes` | `zone`, `result` | cache |
| `limit_req_total` | `zone`, `result` (`passed`, `delayed`, `rejected`) | giới hạn request |
| `limit_conn_rejected_total` | `zone` | giới hạn kết nối |
| `waf_transactions_total` | `result` (`inspected`, `blocked`) | ModSecurity |
| `firewall_evaluated_total`, `firewall_reload_errors_total`, `firewall_rule_hits_total` | `rule`, `action` | luật tường lửa tuỳ biến |
| `gzip_variant_total` | `result` (`hit`, `miss`) | biến thể đã nén (mọi kiểu nén) được cache của file tĩnh |
| `compressed_responses_total` | `coding` (`br`, `zstd`, `gzip`) | response do edge nén (xem [Nén](compression.md)) |
| `auth_requests_total`, `jwt_total`, `jwks_fetches_total` | `result` | kiểm tra `auth_request` và JWT (xem [Xác thực](auth.md)) |
| `otel_spans_total`, `otel_export_failures_total` | `result` | xuất OpenTelemetry (xem [OpenTelemetry](opentelemetry.md)) |
| `http3_listeners`, `http3_connections_total`, `http3_connections_active`, `http3_handshake_failures_total`, `http3_retries_total`, `http3_requests_total`, `http3_stream_errors_total` | | HTTP/3 |
| `module_info`, `module_calls_total`, `module_responses_total`, `module_panics_total` | `module`, … | module được biên dịch vào và các hook (xem [Module](extensions.md#metrics)) |
| `acme_certificate_expiry_timestamp_seconds`, `acme_orders_total`, `acme_issuer` | `certificate`, `result` | chứng chỉ tự động (xem [ACME](acme.md#metrics)) |
| `xdp_packets_total`, `xdp_bytes_total` | `class` | bộ đếm XDP |

Có kèm các metric tiến trình tiêu chuẩn: `process_cpu_seconds_total`, `process_resident_memory_bytes`,
`process_open_fds`.

`stub_status;` trong một location phục vụ bản tóm tắt dạng văn bản thuần ngắn trên các socket lắng nghe công khai nếu
bạn cần ở đó (bảo vệ nó bằng `allow`/`deny`).

## XDP

`serve --xdp eth0` gắn một chương trình eBPF nhỏ ở **chế độ generic (SKB)**. Chương trình chỉ **đếm** gói tin và byte
(IPv4/IPv6, TCP/UDP/ICMP, SYN, phân mảnh) và các địa chỉ nguồn hàng đầu; nó luôn cho gói tin đi qua (`XDP_PASS`), nên
không thể loại bỏ lưu lượng, và chế độ generic không bao giờ khởi động lại card mạng. Chương trình được tự động gỡ khi
tiến trình thoát. Tập capability của unit systemd đã gồm những gì XDP cần (`CAP_BPF`, `CAP_NET_ADMIN`,
`CAP_PERFMON`). Trên hệ thống không phải Linux, tuỳ chọn này ghi một cảnh báo và bị bỏ qua.

## Chạy instance thử song song với production

```sh
sudo hitechcloud-edge serve -c /etc/hitechcloud-edge/hitechcloud-edge.conf --port-offset 10000 \
     --pid /run/hitechcloud-edge-test.pid --upgrade-sock /run/hitechcloud-edge-test.sock --metrics 127.0.0.1:19180
curl -k --resolve example.com:10443:127.0.0.1 https://example.com:10443/
```

Dùng file PID và socket nâng cấp riêng để instance thử không bao giờ ảnh hưởng tới instance production, và đặt
`HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG` sang một file khác nếu bật ModSecurity.
