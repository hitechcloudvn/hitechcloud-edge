> [English](RELEASE_NOTES.md) | **Tiếng Việt**

# hitechcloud-edge v1.7.0

Bảo mật và định danh. Mọi tính năng mới **mặc định tắt**: cấu hình hiện có giữ nguyên hành vi.

- **Bouncer CrowdSec** (module `http.security.crowdsec`): `crowdsec_lapi <url> api_key_file=…` kéo luồng quyết định
  của CrowdSec Local API (toàn bộ khi khởi động, sau đó phần thay đổi mỗi `interval`), `crowdsec on` kiểm tra địa chỉ
  client sau luật real IP — nên dùng được sau CDN hoặc WAF, khác với bouncer tường lửa — theo quyết định `Ip` và
  `Range` (IPv4/IPv6, tối đa 1.000.000), `crowdsec_status` (mặc định 403). Quyết định `captcha` được chuyển sang thử
  thách bot khi bật. `failure_mode=open` (mặc định) giữ quyết định gần nhất khi không tới được LAPI;
  `failure_mode=closed` trả 503 khi chúng cũ hơn `max_stale`. `$crowdsec_decision`, metric `hitechcloud_edge_crowdsec_*`.
- **Thử thách bot** (module `http.security.challenge`): `bot_challenge js | pow [difficulty=N]` trả một trang nhỏ
  chứng minh JavaScript chạy (hoặc giải proof of work SHA-256), rồi đặt cookie thông hành ký HMAC gắn với mạng của
  client, User-Agent và host (`bot_challenge_secret_file`, `bot_challenge_ttl`); miễn trừ (`bot_challenge_exempt`)
  và dải IP crawler đã xác minh (`bot_challenge_verified_ranges`, JSON do máy tìm kiếm công bố hoặc danh sách CIDR).
  `$bot_challenge`, `$bot_verified`, `hitechcloud_edge_bot_challenge_total{result}`.
- **Giới hạn tốc độ phân tán**: `limit_req_zone … backend=redis://[user@]host[:port][/db]` (kèm
  `backend_password_file`, `backend_timeout` mặc định 50 ms, `backend_prefix`) giữ zone trong Valkey/Redis, dùng
  chung cho mọi process và máy cùng backend: cùng thuật toán leaky bucket như zone cục bộ, chạy bằng một script Lua
  cho mỗi request và backend, theo đồng hồ của máy chủ. Khi backend không trả lời kịp, trạng thái cục bộ của zone quyết
  định (request vẫn bị giới hạn). Metric `hitechcloud_edge_limit_req_backend_*`.
- **Dấu vân tay TLS JA4**: `$ja4` và `$ja4_r` (dạng thô), tính từ ClientHello của listener TLS TCP (cả sau PROXY
  protocol), chỉ khi cấu hình tham chiếu tới chúng hoặc có `ja4 on;`; dùng được trong `log_format`, `map`, `if`, khoá
  giới hạn, header, và trường firewall `tls.ja4`. JA4H và các phương pháp JA4+ khác theo giấy phép không phải mã nguồn
  mở nên không được cung cấp (`$ja4h` cảnh báo khi nạp cấu hình).
- **OpenID Connect** (module `http.auth.oidc`): `oidc_provider` (discovery, `client_secret_basic|post`) và
  `auth_oidc <provider>`: authorization code flow với PKCE, `state` và `nonce`, kiểm tra ID token (JWKS có xoay khoá,
  hoặc client secret với HS*), cookie phiên mã hoá (JWE `dir`/`A256GCM`, `oidc_cookie_key_file`),
  `auth_oidc_claim_header`, `auth_oidc_require` (403), `$oidc_claim_*`, đăng xuất qua `end_session_endpoint` của nhà
  cung cấp. Request không phải trình duyệt nhận 401. Metric `hitechcloud_edge_oidc_*`. Giải mã JWE (`dir`,
  `A128KW`/`A256KW`, `RSA-OAEP(-256)`, `ECDH-ES(+A*KW)` với GCM và CBC-HMAC) cũng được module JWT dùng cho token mã hoá.
- **Dịch vụ ngoài tương thích Envoy**: `ext_authz grpc://… | grpcs://…` (Check của `envoy.service.auth.v3`: thay đổi
  header, response từ chối, `with_request_body`, `ext_authz_context`, `failure_mode_allow`) và biến thể HTTP
  `ext_authz http[s]://host[/prefix]` (request được gửi lại cho dịch vụ; 200 là cho phép, `allowed_upstream_headers`;
  câu trả lời khác được gửi cho client); `ext_proc grpc://…` (stream `envoy.service.ext_proc.v3`: header request, body
  request có đệm, header response của upstream, response tức thời). Metric `hitechcloud_edge_ext_authz_*`,
  `hitechcloud_edge_ext_proc_*`.
- **API module**: `edge-api` 0.1.4 thêm `Hooks::upstream_response_hook` / `on_upstream_response` (hook bất đồng bộ trên
  header response của upstream).

Thay đổi hành vi: không có với cấu hình hiện có. `limit_req_zone … sync` vẫn không có tác dụng nhưng nay ghi cảnh báo
chỉ sang `backend=`.

Giới hạn: chưa hỗ trợ backend Valkey qua TLS (`rediss://`) (dùng endpoint cục bộ hoặc đường hầm TLS); phiên OIDC không
được gia hạn (đăng nhập lại sau `session_ttl`) và không thu hồi được phía máy chủ trước đó; `ext_proc` không stream
body và không xử lý body response; không có CAPTCHA hình ảnh (thử thách chặn script, không chặn trình duyệt headless).

# hitechcloud-edge v1.6.1

Lấp các khoảng trống còn lại của 1.5.x–1.6.0: các directive trước đây cảnh báo "not implemented" nay đã hoạt động.
Cấu hình hiện có không đổi, trừ điểm đầu ở mục **Thay đổi hành vi**.

- **HTTP/2 không mã hoá từ client (h2c)**: socket không mã hoá có `http2 on` (hoặc `listen … http2`) nhận HTTP/2 prior
  knowledge bên cạnh HTTP/1.1 (nhận ra preface ngay từ byte đầu khác nhau, client HTTP/1.1 không bị trễ);
  `h2c_upgrade on` (mặc định tắt) nhận thêm bắt tay HTTP/1.1 `Upgrade: h2c` (request đầu của kết nối, không có body;
  response trả về trên stream 1 của HTTP/2). `Upgrade: h2c` và `HTTP2-Settings` không bao giờ được gửi tới upstream.
- **gRPC**: `grpc_intercept_errors` (lỗi HTTP của upstream đi qua `error_page`; body request được đọc trước),
  `grpc_bind`, `grpc_ssl_certificate` / `grpc_ssl_certificate_key`. Đường gRPC có đệm (cũng dùng khi WAF đọc body
  request) nay chuyển trailers, làm cầu nối gRPC-Web và trả lỗi upstream dưới dạng status gRPC — trước đây các lời gọi
  này mất `grpc-status`.
- **Kết nối tới upstream**: `proxy_ssl_certificate` / `proxy_ssl_certificate_key` (chứng chỉ client cho upstream
  HTTPS, kiểm khớp khoá khi nạp), `proxy_bind <address>[:port] [transparent] | off` cho upstream HTTP và stream (TCP
  và UDP). Kết nối khác chứng chỉ client hay địa chỉ nguồn không bao giờ dùng chung trong pool.
- **Viết lại request**: `proxy_method`, `proxy_set_body` (cho phép biến).
- **Băng thông**: `limit_rate`, `limit_rate_after`, `$limit_rate` (`set`), `X-Accel-Limit-Rate` của upstream và
  `proxy_limit_rate` — cho response proxy, file tĩnh và FastCGI.
- **Ngắt mạch**: `circuit_breaker max_pending=N` (số request chờ trong `queue` của nhóm; thêm nữa nhận 503) và
  `max_retries=N` (số request của nhóm cùng lúc đang thử lại; vượt thì trả lỗi), cho nhóm HTTP và stream. Metric
  `hitechcloud_edge_upstream_circuit_breaker_pending_rejected_total`, `_retries_rejected_total`, `_retries_active`;
  `hitechcloud_edge_upstream_retries_limited_total{limit="circuit_breaker"}`.
- **TLS**: `ssl_reject_handshake on` từ chối bắt tay cho một server (thường là server mặc định, cho tên lạ); server
  như vậy không cần chứng chỉ.
- **HTTP/3**: GET (hoặc HEAD, OPTIONS, DELETE, TRACE) không có `Content-Length` mà tín hiệu kết thúc stream đến ở gói
  sau phần header không còn bị chuyển lên upstream với body chunked rỗng (edge chờ tối đa 200 ms cho phần kết thúc
  của các request này).
- **Queue**: request không còn chờ hết thời gian queue cho peer đang ở `max_conns` nhưng đã lỗi, không khoẻ hay bị
  loại tạm; nó được trả lời ngay.

Thay đổi hành vi:

- Socket không mã hoá có server bật `http2 on` nay nhận thêm HTTP/2 prior knowledge (như server cổ điển). Request
  HTTP/1.1 không bị ảnh hưởng.

Vẫn chưa hiện thực (cảnh báo khi nạp): `ssi`, `add_trailer`, `proxy_store`, `secure_link`.

# hitechcloud-edge v1.6.0

Cân tải, gRPC, cache và TLS. Cấu hình hiện có giữ nguyên hành vi, trừ ba điểm ở mục **Thay đổi hành vi**.

- **Phát hiện peer bất thường** (`outlier_detection` trong `upstream`, nhóm HTTP và stream): loại tạm peer sau chuỗi
  lỗi hoặc lỗi gateway, theo tỉ lệ lỗi hoặc thời gian tới header chậm; thời gian loại tăng theo số lần lặp, tối đa
  `max_ejected` của nhóm và không bao giờ loại mọi peer; `slow_start` lại sau khi hết loại. Sự kiện
  `upstream.peer_down|peer_up` với `"reason": "outlier"`, metric `hitechcloud_edge_upstream_peer_ejections_total`,
  `hitechcloud_edge_upstream_peer_ejected`.
- **Circuit breaker** (`circuit_breaker max_requests=N`): từ chối request mới bằng 503 (stream: đóng phiên) khi nhóm
  đang có N request; `hitechcloud_edge_upstream_circuit_breaker_rejected_total`.
- **Chia lưu lượng**: `split_clients` (MurmurHash2, cùng nhóm như server cổ điển) cho phát hành canary.
- **Nhân bản request**: `mirror <uri>` / `mirror_request_body` gửi nền một bản sao mỗi request tới location bóng (tối đa
  512 bản đang chạy, body tối đa 8 MiB); `hitechcloud_edge_mirror_requests_total{result}`.
- **gRPC**: `grpc_pass grpc://|grpcs://|<upstream>` qua HTTP/2 (h2c hoặc TLS, mặc định xác minh), gọi unary và streaming,
  `grpc_set_header` / `_hide_header` / `_pass_header`, thời gian chờ, `grpc_next_upstream*`; lỗi của edge được trả
  dưới dạng trạng thái gRPC (`grpc-status` 14 / 4 …); `grpc_web on` làm cầu nối gRPC-Web (nhị phân và text) cho trình
  duyệt; `hitechcloud_edge_grpc_requests_total{status}`.
- **Xác thực lại cache**: `proxy_cache_revalidate on` / `fastcgi_cache_revalidate on` nay có tác dụng — entry hết hạn có
  `ETag` / `Last-Modified` được xác thực lại bằng validator của entry (header điều kiện của client không được chuyển đi);
  `304` làm mới entry và phục vụ với `X-Cache: REVALIDATED`; `hitechcloud_edge_cache_revalidated_total{zone}`.
- **Xoá cache**: `proxy_cache_purge` / `fastcgi_cache_purge <điều kiện>` (theo key hoặc `tiền tố*`, 204/404) và admin
  API `POST /cache/purge`; `hitechcloud_edge_cache_purged_total{zone}`.
- **Đệm response**: `proxy_buffering on` + `proxy_buffers <n> <cỡ>` đọc trước response của upstream so với client chậm
  (tối đa `n × cỡ`, không quá 32 MiB mỗi response) mà không làm chậm byte đầu; `proxy_buffering off`,
  `X-Accel-Buffering: no` và response `text/event-stream` được chuyển ngay, nén từng đoạn. **`proxy_read_ahead_limit`**
  (mặc định `256m`) đặt trần đọc trước cho cả tiến trình: response vượt trần giữ độ sâu mặc định
  (`hitechcloud_edge_proxy_read_ahead_bytes`, `hitechcloud_edge_proxy_read_ahead_limited_total`).
- **TLS**: chứng chỉ theo yêu cầu (`acme_on_demand` với `acme_on_demand_allow` / `acme_on_demand_ask`, giới hạn tốc độ và
  trần; bắt tay chờ đơn tối đa `acme_on_demand_timeout`; `hitechcloud_edge_acme_on_demand_total`), OCSP stapling
  (`ssl_stapling`, `ssl_stapling_verify`, `ssl_trusted_certificate`, `ssl_stapling_responder`, `ssl_stapling_file`;
  `hitechcloud_edge_ocsp_response_expiry_timestamp_seconds`) và session ticket (`ssl_session_tickets`, mặc định **tắt**,
  khoá dùng chung giữa các tiến trình trên máy, xoay mỗi 12 giờ, `ssl_session_ticket_key`, `ssl_session_timeout`). Các
  directive này trước đây được chấp nhận nhưng không tác dụng; tất cả đều tắt nếu không cấu hình.
- **Cấu hình YAML**: file `.yaml` / `.yml` được đọc ở mọi chỗ đọc file (`-c`, `include`); `adapt` chuyển đổi giữa
  `conf`, `json` và `yaml`.
- **Khám phá DNS SRV**: `server <tên> service=<svc> resolve` dựng peer từ bản ghi SRV (trọng số, ưu tiên thấp hơn làm
  `backup`), làm mới mỗi `resolver_interval`.

Thay đổi hành vi:

- Với `proxy_cache_revalidate on` (trước đây không có tác dụng), entry hết hạn có validator được xác thực lại:
  `X-Cache` / `$upstream_cache_status` là `REVALIDATED` thay vì `EXPIRED` khi upstream trả 304. Entry không có `ETag` /
  `Last-Modified` giữ nguyên như cũ.
- Với `proxy_buffering on` và `proxy_buffers` lớn, mỗi response có thể giữ trong bộ nhớ tới chừng đó byte cho client
  chậm (trước: tối đa 4 đoạn), trong ngân sách `proxy_read_ahead_limit`.
- `proxy_buffering off` / `X-Accel-Buffering: no` / server-sent events: response nén được flush sau mỗi đoạn (độ trễ tốt
  hơn, dữ liệu ra lớn hơn chút).

Test đầu-cuối (`tests/prod_profile.rs`) chạy một cấu hình dạng production — micro-cache HTML có lock,
`use_stale updating`, cập nhật nền và `proxy_cache_revalidate on`, `proxy_buffers` lớn, gzip, micro-cache FastCGI — và,
khi đặt `EDGE_BASELINE_BIN`, so từng bước với một binary cũ hơn.

# hitechcloud-edge v1.5.1

Hoàn thiện các phần còn hở của 1.5. Cấu hình hiện có không đổi hành vi trừ khi dùng directive hoặc tham số mới.

- **Hàng đợi upstream** (`queue <n> [timeout=60s]`): khi mọi peer dùng được đều chạm `max_conns`, tối đa `n` request
  chờ chỗ trống thay vì nhận 502 ngay (502 khi hàng đợi đầy hoặc chờ quá hạn). Cho nhóm HTTP và nhóm stream TCP.
  Metric `hitechcloud_edge_upstream_queue_waiting{upstream}`, `hitechcloud_edge_upstream_queue_rejected_total{upstream,reason}`.
  Request đi đường có đệm (cache, `proxy_intercept_errors`, `proxy_next_upstream http_*`) nay cũng tính vào
  `max_conns`.
- **Giữ phiên**: `sticky route $biến …` (biến khác rỗng đầu tiên chỉ ra peer qua tham số mới `server … route=<id>`)
  và `sticky learn create=$upstream_cookie_<tên> lookup=$cookie_<tên> zone=<tên>:<cỡ> [timeout=]` (phiên do upstream
  tạo được giữ trên peer đã tạo; bảng có giới hạn, metric `hitechcloud_edge_upstream_sticky_sessions`). Trước đây cả
  hai bị từ chối.
- **Kiểm tra sức khoẻ HTTPS**: `health_check … tls [tls_verify=on|off] [tls_name=] [tls_trusted_certificate=]` —
  `GET` HTTPS khi có `uri=`, nếu không thì kiểm tra bắt tay TLS; mặc định xác minh theo kho tin cậy hệ thống.
- **Proxy stream**: `proxy_ssl on` (TLS tới upstream: `proxy_ssl_verify` (mặc định bật), `proxy_ssl_trusted_certificate`,
  `proxy_ssl_name`, `proxy_ssl_server_name`, `proxy_ssl_certificate`/`_key`, `proxy_ssl_protocols`; header PROXY
  gửi trước khi bắt tay; bắt tay lỗi thì thử peer kế), giới hạn băng thông `proxy_upload_rate` /
  `proxy_download_rate` (theo phiên, được dùng biến; UDP: giãn nhịp câu trả lời, bỏ datagram client vượt mức), `geo`
  trong khối `stream`. Trước đây các directive này chỉ được chấp nhận kèm cảnh báo "chưa hỗ trợ".
- **Hook stream cho module** (`edge-api` 0.1.3): `Instance::stream_hooks` → `StreamHooks::on_stream_connect` (đọc
  phiên, đặt biến, từ chối) và `on_stream_close`; metric `hitechcloud_edge_module_calls_total{phase="stream_connect"}`,
  `hitechcloud_edge_module_stream_rejects_total`. Module ví dụ có thêm `hello_stream_set` / `hello_stream_reject`.
  Trong server stream TCP, `return` nay chạy sau `ssl_preread` và hook module.
- **proxy-wasm** (feature `wasm`): body request và response (`wasm_filter … body=request|response|both
  body_limit=1m`: `proxy_on_request_body` / `proxy_on_response_body` một lần với toàn bộ body đã đệm, đọc/ghi buffer,
  trả lời cục bộ trong pha body; body request lớn hơn nhận 413, body response lớn hơn đi qua nguyên vẹn),
  `proxy_http_call` tới các authority được phép bởi `wasm_plugin … http_calls=` (không khai báo = từ chối) cùng
  `proxy_on_http_call_response`, timer (`proxy_on_tick`) và shared queue (`proxy_on_queue_ready`) trên một root VM
  cho mỗi filter, sửa CAS của shared data. Metric cho HTTP call, lỗi call và body vượt giới hạn.
- **Hook module cho `return`**: hook access (và bộ lọc wasm) nay chạy cả với location trả lời bằng `return` hoặc
  `rewrite … redirect`. `edge-api` 0.1.3 thêm hook body `Hooks::request_body_limit`, `on_request_body`,
  `response_body` / `BodyFilter` (phương thức mặc định; body chỉ được đệm ở nơi có hook yêu cầu).

# hitechcloud-edge v1.5.0

Các mốc M1–M4 của 1.5: module, ACME, header, nén, xác thực, OpenTelemetry (M1–M3, đã có từ v1.5.0-alpha.1) và, mới
trong bản này, proxy TCP/UDP, admin API, cấu hình JSON, event bus và bộ lọc proxy-wasm (M4).

**Lưu ý nâng cấp:** việc thử lại sang peer kế tiếp có giới hạn mặc định từ 1.5.0-alpha.1 — xem "Thử lại". Phần M4
không bật gì nếu không cấu hình (không có directive `stream`, `admin_api`, `event_sink`, `wasm_*` = hành vi
1.5.0-alpha.1).

- **Proxy TCP/UDP** (`stream { }`, [docs/vi/stream.md](docs/vi/stream.md)): `listen … [udp] [ssl] [reuseport]
  [proxy_protocol]`, `proxy_pass` tới nhóm, địa chỉ, unix socket hoặc biến `map`, `return`; nhóm upstream dùng bộ cân
  bằng tải của HTTP (`hash $remote_addr [consistent]`, `least_conn`, `random`, trọng số, backup, `max_fails`,
  `health_check` TCP/HTTP, `resolve`); `ssl_preread` (`$ssl_preread_server_name`, ALPN, phiên bản) cùng `map`
  (`hostnames`, wildcard, regex) để TLS passthrough theo tên; kết thúc TLS; nhận và gửi PROXY protocol (v1, hoặc v2
  với `proxy_protocol_version 2`); `proxy_connect_timeout`, `proxy_timeout`, thử lại, `proxy_responses`;
  `limit_conn`, `allow`/`deny`; access log stream với biến riêng; metrics `hitechcloud_edge_stream_*`. Socket TCP
  được bàn giao khi reload như HTTP; UDP dùng SO_REUSEPORT.
- **Admin API** ([docs/vi/admin-api.md](docs/vi/admin-api.md)), mặc định tắt: `admin_api unix:… | 127.0.0.1:…
  token=file:…|env:…` (chỉ loopback hoặc unix socket, bắt buộc token). `GET /config`, `POST /config/validate`,
  `POST /reload`, `GET /upstreams`, `PATCH /upstreams/<tên>/peers` (drain, down, up, weight), `POST /cache/purge`
  (key, prefix, all), `GET /acme`, `GET /events`, `GET /metrics`. Mọi thay đổi và token bị từ chối được ghi audit log
  (`admin_audit_log`, dòng JSON, không bao giờ có token).
- **Cấu hình JSON**: file kết thúc `.json` (file chính hoặc `include`) được đọc như dạng JSON của cây directive;
  `hitechcloud-edge adapt --from conf --to json` và chiều ngược lại chuyển đổi không đổi cây (có test khứ hồi).
- **Event bus** ([docs/vi/events.md](docs/vi/events.md)): `cert.issued`, `cert.renewed`, `cert.failed`,
  `upstream.peer_up`, `upstream.peer_down`, `config.reloaded`, `config.failed`; sink `event_sink log`,
  `exec CHƯƠNG_TRÌNH` (JSON qua stdin) và `webhook URL` (POST JSON, thử lại có giãn cách, chữ ký HMAC-SHA256
  `X-Edge-Signature` tuỳ chọn); module nhận sự kiện qua `edge-api`; metrics `hitechcloud_edge_events_total`,
  `_event_deliveries_total`.
- **Bộ lọc proxy-wasm** ([docs/vi/wasm.md](docs/vi/wasm.md)), Cargo feature `wasm` (không có trong gói phát hành):
  ABI proxy-wasm 0.2.1 trên wasmtime — header request và response, local response, cấu hình plugin/VM, property,
  shared data, metrics; `wasm_plugin` bắt buộc ghim `sha256=` và đặt giới hạn bộ nhớ, fuel, hạn chót mỗi lần gọi;
  `wasm_filter … fail=closed|open`. Plugin mẫu bằng Rust: `examples/wasm/add-header`. Không có feature thì
  `wasm_plugin`/`wasm_filter` bị từ chối khi nạp.
- **Peer upstream**: trạng thái lúc chạy (drain/down/up, ghi đè trọng số) cho admin API; phục hồi sau `fail_timeout`,
  health check và `max_fails` nay phát sự kiện peer.
- **Cache**: xoá theo key, prefix hoặc toàn bộ (admin API); metric `hitechcloud_edge_cache_purged_total{zone}`.
- **edge-api 0.1.2**: `Instance::on_event`, `Exchange::slot`, `ResponseHeaders::all`, ngữ cảnh `STREAM`,
  `STREAM_SERVER`, `STREAM_UPSTREAM` (đều có cài đặt mặc định; module build với 0.1.x vẫn chạy).

- **Giấy phép chương trình XDP**: `xdp/hitechcloud_xdp.c` nay theo giấy phép kép MIT hoặc GPL-2.0
  (`SPDX: GPL-2.0 OR MIT`, section license `Dual MIT/GPL`, kernel coi là tương thích GPL); có test kiểm tra section
  và, nơi được phép nạp eBPF, kiểm tra verifier của kernel vẫn chấp nhận chương trình. Xem `NOTICE`.
- **Giấy phép**: hitechcloud-edge nay phát hành theo Apache License 2.0 (`LICENSE`, `NOTICE` liệt kê thành phần bên
  thứ ba). Các gói cài cả hai file; metadata rpm ghi `Apache-2.0` thay cho `NOASSERTION`. CI kiểm giấy phép của mọi
  dependency (`cargo deny check licenses`, danh sách cho phép trong `deny.toml`).
- **Thử lại** (`proxy_next_upstream`): lớp mặc định vẫn là `error timeout` và `POST`/`PATCH`/`LOCK` vẫn không gửi lại
  sau khi đã gửi, nhưng việc thử lại không còn nhân tải và độ trễ không giới hạn:
  - không đặt `proxy_next_upstream_tries` = bằng số peer, **tối đa 3** (trước đây: mọi peer);
  - không đặt `proxy_next_upstream_timeout` = **`proxy_read_timeout`** của location (trước đây: không giới hạn):
    không bắt đầu lần thử mới sau một lần read timeout, nên nhóm upstream chậm nhận 504 thay vì bị chờ lần lượt từng
    peer;
  - `0` giữ nguyên nghĩa (không giới hạn); `proxy_next_upstream_tries 0; proxy_next_upstream_timeout 0;` khôi phục
    hành vi 1.4;
  - metrics `hitechcloud_edge_upstream_retries_total{upstream,reason}` (`error`, `timeout`, `invalid_header`,
    `status`, `stale_connection`) và `hitechcloud_edge_upstream_retries_limited_total{upstream,limit}` (`tries`,
    `timeout`, `peers`).
- **Module và sổ đăng ký directive** (mốc M1 của lộ trình 1.5; [docs/vi/extensions.md](docs/vi/extensions.md)):
  - Mọi directive nay được đối chiếu với sổ đăng ký (bảng của lõi cùng directive của các module đã biên dịch vào).
    Tên không biết sinh `[warn] unknown directive "…" in file:line (did you mean "…"?); ignored`; directive cổ điển
    có thay đổi hành vi nhưng chưa triển khai (`proxy_cookie_flags`, `auth_request`, `mirror`…) sinh
    `[warn] directive "…" is not implemented`; directive tinh chỉnh không có tác dụng (`sendfile`, `proxy_buffers`…)
    được chấp nhận im lặng và `-t --stats` liệt kê. Chính sách: `unknown_directives warn|error|ignore;` (cấp main)
    hoặc `--unknown-directives` (mặc định `warn`; `ignore` = hành vi 1.4). Cấu hình vẫn được chấp nhận như trước.
  - Crate API module `edge-api` 0.1 (`crates/edge-api`, Apache-2.0, không lộ kiểu Pingora): định danh module, đặc tả
    directive (cấp, tham số, loại khối), provisioning thành trạng thái có kiểu lúc nạp cấu hình, hook `on_access`
    (có thể trả lời thay) và `on_response_headers`, góc nhìn request có biến và đánh giá template. Hook được biên
    dịch theo từng location lúc nạp; location không có hook của module không tốn thêm gì. Panic trong hook bị bắt
    (request đó nhận 500, tiến trình vẫn chạy).
  - `hitechcloud-edge list-modules`; metrics `hitechcloud_edge_module_info`, `_module_calls_total{phase}`,
    `_module_responses_total`, `_module_panics_total`.
  - `edge-build` (`crates/edge-build`): build binary tuỳ biến kèm crate module bổ sung (`--with crate[@version]`,
    `crate=path:DIR`, `crate=git:URL[#REF]`; mã nguồn từ tag phát hành, URL Git hoặc thư mục).
  - Module ví dụ `examples/modules/hello` (`--features example-module`); kho mã nay là một Cargo workspace.
- **Chứng chỉ tự động (ACME)** (mốc M2; [docs/vi/acme.md](docs/vi/acme.md)): `acme on;` trong server thay cho
  `ssl_certificate`. HTTP-01 (trả lời trên mọi listener HTTP thường, trước rewrite và chuyển hướng), TLS-ALPN-01
  (RFC 8737) và DNS-01 (wildcard) với các nhà cung cấp DNS `cpanel` (UAPI), `cloudflare`, `rfc2136` (TSIG) và
  `exec`, cùng provider từ module. Gia hạn theo ACME Renewal Information (RFC 9773) khi CA hỗ trợ, nếu không thì
  theo `acme_renew_before` (30 ngày); nhiều CA theo thứ tự (`acme_ca`, external account binding); thư mục lưu trữ
  dùng chung cho mọi process trên máy có khoá (một process đặt đơn, mọi process nạp file mới không cần khởi động
  lại); chứng chỉ tự ký tạm đến khi có chứng chỉ đầu tiên; sự kiện trong log và qua `acme_hook`; metrics
  `hitechcloud_edge_acme_*`. Secret trong tham số đọc được bằng `env:TÊN` / `file:ĐƯỜNG_DẪN`. Được kiểm trong CI với
  Pebble.
- **Header, CORS, header bảo mật** ([docs/vi/headers.md](docs/vi/headers.md)), dưới dạng module có sẵn
  `http.middleware.headers` viết bằng `edge-api`: `header [+|?|-]tên giá_trị` cho mọi mã trạng thái (đặt, thêm,
  mặc định, xoá), `request_header` (biến, request tới upstream, FastCGI), `cors` (edge trả lời preflight, origin
  chính xác và wildcard, credentials), `security_headers [strict]` (nosniff, Referrer-Policy, X-Frame-Options, HSTS
  trên HTTPS, COOP và Permissions-Policy với `strict`). Directive lõi `alt_svc auto|off|"…"`.
- `edge-api` 0.1 có thêm (kèm cài đặt mặc định, tương thích): `Exchange::set_request_header`, `Module::dns_provider`
  và trait `DnsProvider`.
- **Nén** (mốc M3; [docs/vi/compression.md](docs/vi/compression.md)): `brotli` và `zstd` bên cạnh `gzip`, mỗi loại có
  `*_types`, `*_comp_level`, `*_min_length`; kiểu nén được thương lượng theo `Accept-Encoding` có q-value (bằng nhau:
  br, zstd, gzip). Response upstream đã nén, `Cache-Control: no-transform`, `HEAD` và HTTP/1.0 không bao giờ bị nén;
  `Vary: Accept-Encoding` được đặt trên mọi response có thể nén (kể cả bản không nén); response đã nén bỏ
  `Accept-Ranges` và `ETag` mạnh chuyển thành yếu. File nén sẵn: `precompressed br zstd gzip;` (hoặc `gzip_static`,
  `brotli_static`, `zstd_static`). Micro-cache không bao giờ trả kiểu nén mà client không chấp nhận;
  `$edge_accept_encoding` cho kiểu nén đã thương lượng để dùng trong khoá cache. Sửa bộ nén brotli vendored vốn không
  kết thúc luồng (bộ giải nén chặt chẽ từ chối body). Metric `hitechcloud_edge_compressed_responses_total{coding}`.
- **Liệt kê thư mục**: `autoindex on;` với `autoindex_format html|json`, `autoindex_exact_size`,
  `autoindex_localtime` (tên được escape, ẩn file bắt đầu bằng dấu chấm, tối đa 10 000 mục).
- **File tĩnh**: `If-Match` / `If-Unmodified-Since` (412) và `If-Range` (chỉ trả range khi validator còn khớp).
- **Upstream qua unix socket**: `server unix:/path;` trong `upstream` (có health check) và
  `proxy_pass http://unix:/path:/uri;`.
- **Cookie của response proxy**: `proxy_cookie_flags` (`secure`, `httponly`, `samesite=…` và dạng `no…`; `~` khớp
  mọi cookie), `proxy_cookie_path`, `proxy_cookie_domain`. Trước đây các directive này bị báo chưa triển khai và bị bỏ
  qua — cấu hình dựa vào `proxy_cookie_flags ~ secure;` nay nhận được cờ.
- **Xác thực** ([docs/vi/auth.md](docs/vi/auth.md)): `auth_request` + `auth_request_set` (sub-request tới một
  location: 2xx cho phép, 401 kèm challenge, 403, còn lại 500); module `http.auth.forward` — `forward_auth <url>`
  (dịch vụ ngoài, header được chép mà client không giả mạo được, lần từ chối như chuyển hướng đăng nhập được chuyển
  nguyên, cache tuỳ chọn cho câu trả lời cho phép); module `http.auth.jwt` — `auth_jwt` (HS/RS/PS/ES/EdDSA, khoá từ
  file hoặc URL JWKS có làm mới và xoay khoá, `iss`/`aud`/`exp`/`nbf` có độ lệch cho phép, claim vào biến và header
  upstream, `$jwt_claim_*`). `edge-api` 0.1.1: `Exchange::set_var`.
- **OpenTelemetry** ([docs/vi/opentelemetry.md](docs/vi/opentelemetry.md)): `otel_trace`, nhận và chèn W3C Trace
  Context (`otel_trace_context`), lấy mẫu theo tỉ lệ dựa trên cha, span server và upstream theo quy ước ngữ nghĩa
  HTTP, xuất qua OTLP/HTTP hoặc OTLP/gRPC (`otel_exporter`, gom lô, hàng đợi có giới hạn), metrics OTLP tuỳ chọn,
  `$otel_trace_id` cho log.
- `HITECHCLOUD_EDGE_CACHE_DIR` đổi gốc của các vùng cache (mặc định `/var/cache/hitechcloud-edge`), cho lúc chạy
  không có quyền root.
- Test: test supervisor Kubernetes chờ theo điều kiện thay vì độ trễ cố định (từng lỗi trên runner bận).

# hitechcloud-edge v1.4.1

Sửa quy trình phát hành; mã nguồn giống hệt v1.4.0. Release v1.4.0 được đăng thủ công sau khi job publish lỗi (không giải nén được artifact bản ghi build image), nên các gói của v1.4.0 không có attestation nguồn gốc build. v1.4.1 là bản phát hành đầy đủ: gói kèm SHA256SUMS và attestation, image container có ký và attestation, Helm chart. Hãy dùng v1.4.1 thay cho v1.4.0. Ghi chú của v1.4.0 ở bên dưới.

- **Quy trình phát hành**: job publish chỉ tải các artifact gói; bước build image không còn tải lên bản ghi build.

# hitechcloud-edge v1.4.0 (phát hành cùng v1.4.1)

Bản vá bảo mật, hỗ trợ Kubernetes, xác minh TLS upstream và cân bằng tải. **Lưu ý khi nâng cấp:** upstream HTTPS nay được xác minh mặc định — đọc mục "Xác minh TLS upstream" bên dưới trước khi nâng cấp; quá thời gian chờ ở upstream nay được thử lại trên peer kế tiếp — xem mục "Cân bằng tải".

- **Bảo mật**:
  - HTTP/3: request có `Host` khác `:authority`, có nhiều header `Host`, có userinfo hoặc thiếu authority bị từ chối (RFC 9114 §4.3.1; advisory upstream GHSA-mgg9-6xw2-jfgp). Trước đây máy chủ ảo được chọn theo `Host` trong khi WAF và upstream thấy `:authority`.
  - Khi proxy, các trường request mà client liệt kê trong header `Connection` bị bỏ (RFC 9110 §7.6.1; GHSA-vx4q-2c55-cvmg), trừ `upgrade` (websocket vẫn hoạt động), tối đa 32 tuỳ chọn.
  - CI chạy `cargo audit` trên mọi pull request; crate vendored được đối chiếu thủ công. Rà soát mọi advisory, PR, issue và discussion của Pingora upstream: [docs/vi/upstream-pingora.md](docs/vi/upstream-pingora.md) và [docs/vi/upstream-pingora-review-20261215.md](docs/vi/upstream-pingora-review-20261215.md).
- **Kubernetes và container** ([docs/vi/kubernetes.md](docs/vi/kubernetes.md)):
  - `hitechcloud-edge run [-c FILE] [tuỳ chọn serve] [--watch-interval S] [--watch PATH]…`: tiến trình giám sát cho container (PID 1). Lệnh theo dõi đệ quy thư mục chứa file cấu hình (đi theo symlink, nên thấy được cập nhật ConfigMap/Secret) và các đường dẫn `--watch`; thay đổi đã ổn định được kiểm tra bằng `-t`, rồi một tiến trình mới nhận các socket và tiến trình cũ xả kết nối (đúng cơ chế bàn giao không gián đoạn như `systemctl reload`). Cấu hình sai thì giữ cấu hình đang chạy. `SIGHUP` buộc nạp lại; `SIGTERM`/`SIGINT` được chuyển tiếp.
  - Cổng quản trị (`--metrics`): `/healthz` (hoặc `/livez`) và `/readyz` (503 khi bắt đầu dừng hoặc bàn giao); metric `hitechcloud_edge_ready`, `hitechcloud_edge_build_info{version}`, `hitechcloud_edge_upstream_peers{upstream}`.
  - `--log-format text|json` (hoặc `EDGE_LOG_FORMAT=json`): log daemon/log lỗi dạng mỗi dòng một đối tượng JSON `{"time","level","target","msg"}`.
  - **PROXY protocol** v1 và v2 trên listener TCP (cleartext và TLS): `listen … proxy_protocol` nay đọc header (trước đây: được chấp nhận, không có tác dụng). Listener như vậy bắt buộc có header (nếu không thì đóng kết nối; header phải tới trong 5 s); `UNKNOWN`/`LOCAL` được chấp nhận mà không có địa chỉ. Biến `$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr`, `$proxy_protocol_server_port`; `real_ip_header proxy_protocol;` cùng `set_real_ip_from` đưa địa chỉ đó vào `$remote_addr`.
  - **Phân giải lại DNS của upstream**: `server name:port resolve;` trong `upstream` tra lại tên sau mỗi `resolver_interval` (cấp http hoặc upstream, mặc định `5s`) qua resolver của hệ thống — ví dụ một headless Service, mỗi pod một peer. Peer còn lại giữ bộ đếm và trạng thái sức khoẻ; lần tra lỗi giữ các địa chỉ trước đó; tên chưa phân giải được lúc khởi động cho nhóm rỗng (502) tới khi DNS trả lời (cảnh báo, không phải lỗi).
  - Image container `ghcr.io/hitechcloudvn/hitechcloud-edge:<version>` (linux/amd64 + arm64, distroless, không chạy root uid 65532, entrypoint `run`, cổng 8080/8443 (+UDP)/9180; chữ ký cosign keyless, chứng thực nguồn gốc build và SBOM). Helm chart `charts/hitechcloud-edge` (file đính kèm bản phát hành và `oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge`), manifest Kustomize trong `deploy/kubernetes/`.
  - Ingress controller MVP `hitechcloud-edge-ingress` (sidecar, [ingress/README.md](ingress/README.md)): IngressClass `hitechcloud-edge`, controller `hitechcloud-edge.io/ingress-controller`, luật host/path, TLS từ Secret, annotation `hitechcloud-edge.io/*`. Backend HTTPS nhận `proxy_ssl_verify off` trừ khi có `hitechcloud-edge.io/proxy-ssl-verify: "on"`.
- **Xác minh TLS upstream**: `proxy_ssl_verify on|off` (http/server/location, **mặc định `on`**) xác minh chuỗi chứng chỉ và tên của upstream HTTPS theo kho tin cậy của hệ thống; `proxy_ssl_trusted_certificate <file.pem>` dùng các chứng chỉ CA này thay thế; `proxy_ssl_name <name>` đặt SNI và tên được xác minh (mặc định: host của `proxy_pass`). `proxy_ssl_trusted_public_key` vẫn ghim khoá thô và thay cho việc kiểm tra chuỗi. **Lưu ý khi nâng cấp:** upstream dùng chứng chỉ tự ký hoặc CA nội bộ sẽ lỗi 502 sau khi nâng cấp cho tới khi cấu hình CA hoặc tắt xác minh; `proxy_ssl_verify off;` ở cấp http khôi phục hành vi cũ.
- **Cân bằng tải** ([docs/vi/configuration.md](docs/vi/configuration.md#upstream-và-cân-bằng-tải)):
  - Phương pháp mới (mỗi khối `upstream` một phương pháp; phương pháp thứ hai là lỗi `load balancing method redefined`): `hash <key> [consistent];` (khoá là biến bất kỳ, ví dụ `$request_uri`, `$cookie_session`; không có `consistent` thì chia lấy dư trên danh sách peer nhân theo trọng số, băm lại khi peer không dùng được; `consistent` = vòng ketama, 160 điểm cho mỗi đơn vị trọng số, thêm hoặc bớt một peer chỉ dịch chuyển khoảng 1/n số khoá), `random;` (theo trọng số) và `random two [least_conn|least_time=header|least_time=last_byte];` (power of two choices, mặc định `least_conn`), `least_time header|last_byte [inflight];` (trung bình trượt thấp nhất của thời gian tới header hoặc byte cuối × (số đang hoạt động + 1), chia theo trọng số; peer chưa từng được đo được thử trước).
  - `least_conn`: khi hoà (ví dụ các peer đều rảnh lúc lưu lượng thấp) thì phân xử bằng round-robin có trọng số mượt; trước đây peer đầu tiên luôn được chọn.
  - Peer `backup` hoạt động với mọi phương pháp. Nếu mọi peer đều bị đánh dấu lỗi, peer có ít request đang hoạt động nhất vẫn được thử (không bao giờ vượt `max_conns`).
  - Tham số `server` `max_conns=N` (giới hạn số request đang hoạt động; mọi peer chạm giới hạn → 502) và `slow_start=T` (sau khi peer quay lại, trọng số tăng tuyến tính từ 1 lên `weight` trong khoảng `T`). `weight` giới hạn 1–10000.
  - `health_check [interval=5s] [timeout=2s] [fails=2] [passes=1] [uri=/path] [port=N] [status=200-399] [host=name] [body=text];` (tên khác `rise=`/`fall=`): kiểm tra bằng kết nối TCP, hoặc HTTP/1.1 `GET` văn bản thường khi có `uri=`, kiểm tra mã trạng thái và 64 KiB đầu của body. Không có directive này, mọi nhóm vẫn được kiểm tra TCP mỗi 5 s. Chưa có kiểm tra HTTPS.
  - `sticky cookie <name> [expires=T|max] [domain=D] [path=P] [httponly] [secure] [samesite=strict|lax|none];`: giữ phiên; route là giá trị băm của địa chỉ peer, ổn định qua các lần nạp lại và giữa các instance. Chưa có `sticky route`/`sticky learn`.
  - `proxy_next_upstream error|timeout|invalid_header|http_500|http_502|http_503|http_504|http_403|http_404|http_429|non_idempotent|off`, `proxy_next_upstream_tries`, `proxy_next_upstream_timeout` nay có tác dụng (trước đây: chấp nhận, không có tác dụng). Lỗi kết nối luôn được thử lại; `POST`/`PATCH`/`LOCK` đã gửi chỉ khi có `non_idempotent`; `http_500/502/503/504/429` cũng được tính là lỗi thụ động; bất kỳ `http_*` nào cũng khiến body request được đệm; tối đa 16 lần thử. **Lưu ý khi nâng cấp:** trước đây quá thời gian chờ được trả 504 ngay; mặc định `error timeout` (như mặc định của máy chủ cổ điển) nay chuyển sang peer kế tiếp — đặt `proxy_next_upstream error;` để giữ hành vi cũ.
  - Kết nối upstream: `keepalive_requests N` (mặc định 1000) và `keepalive_time T` (mặc định 1h) nay có tác dụng; `keepalive N` quyết định kích thước pool rảnh dùng chung (tổng của các nhóm, tối thiểu 1024). `zone` vẫn được chấp nhận, không có tác dụng.
  - Metric theo nhóm `hitechcloud_edge_upstream_info{upstream,method}` và theo peer `hitechcloud_edge_upstream_peer_up`, `_peer_backup`, `_peer_weight`, `_peer_max_conns`, `_peer_health_checks_total{result}`, `_peer_header_seconds_sum`/`_count`, `_peer_header_seconds_avg`, `_peer_response_seconds_avg` ([docs/vi/operations.md](docs/vi/operations.md#metrics-và-trạng-thái)).
- **Keepalive HTTP/2**: kết nối HTTP/2 rảnh bị đóng sau `keepalive_timeout` (cấp http, mặc định 75 s; trước đây chỉ khi client đóng). `keepalive_requests <n>` ở cấp http giới hạn số request trên một kết nối của client (mặc định không giới hạn).
- **Backport Pingora** (vẫn trên nền Pingora 0.9.1, bản phát hành mới nhất): #1209 (request line bị chia qua nhiều gói và có khoảng trắng chưa escape không còn trả 400), 10a8345 (chunk rỗng không bị ghi thành chunk kết thúc), phần lõi của #1003 (callback pre-TLS trên listener cleartext, dùng cho PROXY protocol).
- **CI**: job `audit` (`cargo audit`); workflow mới `kubernetes.yml`: kiểm tra manifest (`helm lint`/`template`, `kustomize build`, kubeconform), build image cho amd64 và arm64, kiểm thử end-to-end trên kind (nạp nóng ConfigMap không khởi động lại pod); workflow phát hành đăng image container và Helm chart.

# hitechcloud-edge v1.3.2

Bản phát hành đầu tiên có gói cài đặt đa nền tảng; gồm cả thay đổi của v1.3.1 (micro-cache `proxy_cache`, trước đây chưa phát hành).

- **Giờ trong daemon/error log theo múi giờ của máy** với offset rõ ràng: `[2026-12-15T12:01:28.855+07:00 WARN  pingora_proxy] …` (trước đây luôn UTC `…Z`, không có mili giây). Mặc định theo `TZ`/`/etc/localtime` của hệ thống — không cố định +07:00. Chọn bằng directive cấp main `log_timezone local|utc;` hoặc tuỳ chọn `--log-timezone local|utc` (ưu tiên hơn directive); `-t` từ chối giá trị khác. Access log (`$time_local`, `$time_iso8601`) vẫn như cũ (giờ địa phương).
- `hitechcloud-edge --version` / `-v` in phiên bản; `--help` / `-h` in cách dùng (trước đây `--help` không được nhận diện).
- **Gói cài đặt** (GitHub Actions, khi đẩy tag `v*`):
  - Linux x86_64 + aarch64, glibc ≥ 2.28 (build trên AlmaLinux 8): `.deb` (Debian 10+/Ubuntu 20.04+), `.rpm` (RHEL/AlmaLinux/Rocky 8+, Fedora), `.tar.gz`. ModSecurity v3.0.17 liên kết tĩnh (PCRE2 + YAJL); binary chỉ cần glibc và libstdc++.
  - Linux x86_64 + aarch64 musl: binary tĩnh hoàn toàn (`.tar.gz`), không có ModSecurity — chạy trên mọi bản phân phối Linux.
  - macOS arm64 + x86_64, FreeBSD x86_64 (`.tar.gz`): không có ModSecurity và XDP.
  - Windows: không hỗ trợ (Pingora chỉ chạy trên Unix).
  - Kèm unit systemd, script reload, cấu hình mẫu, `SHA256SUMS` và chứng thực nguồn gốc build (GitHub artifact attestation).
- Cargo feature `modsecurity` (mặc định bật). Bản build không có feature này từ chối `modsecurity on` khi kiểm tra cấu hình (không âm thầm bỏ WAF). `MODSECURITY_STATIC=1` liên kết libmodsecurity tĩnh (xem `build.rs`). XDP chỉ build trên Linux; hệ điều hành khác bỏ qua `--xdp` kèm cảnh báo.
- CI: `cargo fmt --check`, clippy `-D warnings` (có và không có ModSecurity), test, smoke test. Mã nguồn định dạng bằng rustfmt (`rustfmt.toml`); dọn cảnh báo clippy và mã chết.

# hitechcloud-edge v1.3.1 (phát hành cùng v1.3.2)

- **proxy_cache** (micro-cache) cho `proxy_pass`: trước đây chỉ `fastcgi_cache` hoạt động, các directive `proxy_cache*` bị bỏ qua. Nay `proxy_cache <zone>` trong location bật cache (location đó đi đường proxy có đệm) với `proxy_cache_key`, `proxy_cache_valid`, `proxy_cache_bypass`, `proxy_no_cache`, `proxy_ignore_headers`, `proxy_cache_methods`, `proxy_cache_lock` + `proxy_cache_lock_timeout`, `proxy_cache_use_stale` (updating / error / timeout / http_5xx). Response có `Set-Cookie` không bao giờ được lưu; chỉ GET (HEAD dùng chung mục của GET), request không body, không áp khi error_page đặt lại mã trạng thái; body > 8 MiB không lưu. Header `X-Cache: HIT|MISS|EXPIRED|UPDATING|STALE|BYPASS` (và `$upstream_cache_status`). `updating`: một request làm mới, các request khác nhận bản cũ (UPDATING) — không dùng tác vụ nền.

# hitechcloud-edge v1.3.0 (chưa phát hành)

Nền Pingora 0.9.1 vendored + các bản vá upstream; chi tiết và bảng rà soát issue/discussion: [docs/vi/upstream-pingora.md](docs/vi/upstream-pingora.md).

- **Upload HTTP/2 nhanh hơn**: cửa sổ nhận cấu hình được và tự mở rộng theo băng thông x RTT (đo bằng PING). Directive (cấp `http`): `http2_initial_window_size` (mặc định `1m`), `http2_connection_window_size` (`4m`), `http2_max_window_size` (`16m`), `http2_adaptive_window on|off` (`on`).
- **103 Early Hints / 100 Continue qua HTTP/2**: 1xx của upstream giờ được chuyển cho client HTTP/2 (trước đây chỉ HTTP/1.1). Directive `early_hints <điều kiện>` (`0`/rỗng = không chuyển 1xx) ở http/server/location. Đường proxy có đệm (WAF) bỏ qua 1xx thay vì coi là response cuối.
- **Deadline header upstream**: `proxy_header_timeout <thời gian>` — tổng thời gian chờ header response kể từ khi gửi xong request (không reset bởi từng gói/1xx); hết hạn trả 504. `proxy_read_timeout` giữ nguyên ý nghĩa (từng lần đọc, áp cả body/SSE).
- **TLS upstream**: `proxy_ssl_sigalgs <danh sách>` hoặc `proxy_ssl_conf_command SignatureAlgorithms <danh sách>` (tên kiểu `ed25519:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:mldsa65`); mặc định gồm ed25519 và ML-DSA. `proxy_ssl_trusted_public_key <file PEM PUBLIC KEY>` — upstream dùng raw public key RFC 7250 (TLS 1.3), ghim đúng khoá. Credential không phải X.509 không còn làm tiến trình panic.
- **client_body_timeout / send_timeout** nay có hiệu lực (trước đây bị bỏ qua) cho HTTP/1.1 và HTTP/2 (mặc định 60 s): stream HTTP/2 im lặng giữa chừng upload không còn treo vĩnh viễn; hết hạn đọc body trả 408. Request websocket giữ timeout tunnel 60 s như cũ.
- **Cookie**: client HTTP/2/HTTP/3 gửi nhiều trường `cookie` — upstream nhận một header `Cookie` gộp bằng `; `.
- Proxy có đệm (WAF/intercept) áp `proxy_read_timeout` / `proxy_send_timeout` (trước đây không có timeout).
- Pool keepalive upstream: không còn bỏ nhầm kết nối khoẻ khi lấy ra đúng lúc idle watcher nhả khoá (backport upstream 80b68c3, 56965c3).
- TinyUFO (chỉ mục cache, biến thể gzip): vá đếm trọng số khi put/evict song song, mục cũ sau remove, sketch 4 hàng.
- Không panic khi log trace header không phải UTF-8.
- API Pingora mới cho mã nhúng: `SocketDigest::extensions` (dữ liệu per-connection từ PreTlsProcess), `PeerOptions::{sigalgs, server_raw_public_keys, response_header_timeout}`.
- **Bảo mật dependency** (Dependabot): bỏ crate `failure` (critical, RUSTSEC-2019-0036/2020-0036) bằng bản vendored `wirefilter-engine` dùng `thiserror`; `maxminddb` 0.24 → 0.27.
- Kiểm tra cấu hình (`-t`) từ chối giá trị sai của các directive mới.

# hitechcloud-edge v1.2.1

- **Bỏ dashboard web** (giao diện + `/api/certs`, `/api/firewall`) và host công khai của nó; cổng quản trị chỉ còn `/metrics`, `/status`, `/xdp/top` trên 127.0.0.1.

# hitechcloud-edge v1.2.0

- **HTTP/3 (QUIC)** trên các socket `listen … quic` (quinn 0.11 + h3 0.0.9, rustls/aws-lc-rs dùng chung với TCP): chỉ TLS 1.3, ALPN `h3`, X25519MLKEM768 ưu tiên, chứng chỉ theo SNI như TCP, không 0-RTT. Mỗi request HTTP/3 đi qua đúng engine hiện có (phase/rewrite/WAF/firewall/proxy/FastCGI/static/log) dưới dạng phiên downstream của Pingora.
- Biến: `$server_protocol` = `HTTP/3.0`, `$http3` = `h3`, `$ssl_protocol`/`$ssl_cipher`/`$ssl_server_name`/`$ssl_curve` có giá trị như trên TCP.
- Alt-Svc **không** tự thêm: quảng bá h3 chỉ theo `add_header Alt-Svc …` trong cấu hình.
- Host yêu cầu chứng chỉ client (`ssl_verify_client`) không được phục vụ qua QUIC (client tự dùng TCP).
- Nâng cấp nóng: socket UDP được chuyển cho tiến trình mới qua bảng fd của Pingora (khoá `quic/<addr>`), cổng không bao giờ bị nhả. Kết nối QUIC đang mở bị đóng khi reload (client kết nối lại); TCP không ảnh hưởng.
- Metrics: `hitechcloud_edge_http3_{listeners,connections_total,connections_active,handshake_failures_total,retries_total,requests_total,stream_errors_total}`.
- Bảo vệ: Retry (xác thực địa chỉ) khi > 512 handshake đang dở; timeout handshake 10 s; idle = `keepalive_timeout`; header = `client_header_timeout`.
- Upstream: kết nối keepalive cũ bị upstream đóng được thử lại trên kết nối mới (method idempotent), không tính là peer lỗi.
- Công cụ: `examples/h3get.rs` (client HTTP/3 để kiểm tra), test tích hợp `tests/http3.rs`.

# hitechcloud-edge v1.1.0

- Thương hiệu riêng hoàn toàn: header `Server: hitechcloud-edge`, trang lỗi mang tên hitechcloud-edge, `SERVER_SOFTWARE` cho FastCGI qua biến `$edge_version`.
- Thư mục riêng: cấu hình `/etc/hitechcloud-edge/hitechcloud-edge.conf`; đường dẫn tương đối tính theo thư mục của file cấu hình; log trong `/var/log/hitechcloud-edge/`; log của tiến trình daemon là `daemon.log`.
- Dashboard: thanh điều hướng bên trái; chặn index (`robots.txt`, `X-Robots-Tag`); chỉ IP whitelist quản trị.
- Sửa lỗi: URI đã qua `rewrite` (kể cả `rewrite` ở cấp server) giờ vào được location `internal`, đúng ngữ nghĩa chuẩn. Lỗi này làm CORS preflight của IAM trả 404.
- Sửa lỗi: `add_header Content-Length` không còn tạo header trùng (trước đây làm hỏng HTTP/2); response 1xx/204/304 không gửi Content-Length.
- Upstream: khi mọi peer đều bị đánh dấu lỗi, edge vẫn thử một peer thay vì trả 502 ngay. Backend vừa khởi động lại sẽ được phục vụ lại liền, không phải chờ lượt health check kế tiếp.
- Sửa lỗi: cờ `recursive_error_pages` lấy theo location chạy `error_page` đầu tiên (đúng chuẩn), nên trang 404 có giao diện qua `error_page 418 = @named` hoạt động lại.
- Sửa lỗi: health check upstream, nạp chỉ mục cache và XDP giờ khởi động sau khi daemonize (bản 1.0.0 mất các thread này ở chế độ `-d`).

# v1.0.0

Bản đầu tiên chạy production trên 80/443: TLS hậu lượng tử X25519MLKEM768, ModSecurity v3, firewall wirefilter, XDP chỉ đếm, danh sách IP CDN, cache bản nén gzip (23,8k rps với file tĩnh), WAF keepalive 8k rps, Prometheus, log che tham số nhạy cảm và lưu MinIO WORM, nâng cấp nóng không rớt kết nối.
