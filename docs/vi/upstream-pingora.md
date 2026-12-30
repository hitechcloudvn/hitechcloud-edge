# Upstream Pingora: rà soát issues / discussions và các bản vá (v1.3.0, v1.4.0)

> English version: [../en/upstream-pingora.md](../en/upstream-pingora.md)

Nền: Pingora 0.9.1 vendored (`vendor/`, xem `vendor/PATCHES.md`). Nguồn rà soát (14/12/2026): toàn bộ issue
đang mở của cloudflare/pingora, issue đóng sau bản 0.9.1 (03/11/2026), 50 discussion gần nhất, và 100 commit trên
`main` chưa có trong 0.9.1. Không đăng gì lên repo upstream.

Phân loại theo cách edge dùng Pingora: proxy HTTP/1.1 + HTTP/2 qua `ProxyHttp`, TLS rustls (aws-lc-rs) cả hai
phía, pool keepalive của connector, nâng cấp nóng bằng fd hand-over, websocket, timeouts. Edge **không** dùng:
pingora-cache / memory-cache / RTCache (cache riêng), load balancer / ketama / health check của Pingora (upstream
riêng), pingora-limits, header-serde, h2 upstream, custom L4, s2n / OpenSSL / BoringSSL.

## v1.4.0 (15/12/2026): bảo mật + rà soát toàn bộ

Phiên bản Pingora phát hành mới nhất vẫn là **0.9.1** (03/11/2026) — không có bản mới hơn để nâng; edge tiếp tục
vendored 0.9.1 + các bản vá dưới đây. Rà soát đầy đủ 615 PR, 524 issue, 50 discussion, 8 GHSA (mọi trạng thái):
chi tiết ở [upstream-pingora-review-20261215.md](upstream-pingora-review-20261215.md); phát hiện chính:
tag 0.9.1 = 0.9.0 + 9 cherry-pick, nên các sync vào `main` từ 11/09 đến 31/10 không nằm trong 0.9.1.

### Security

`cargo audit` (advisory-db 15/12/2026) trên `Cargo.lock`: **0 lỗ hổng**; 4 cảnh báo *unmaintained* (không phải lỗ
hổng, không có bản thay thế trực tiếp): chrono 0.4.46 (RUSTSEC-2026-0543), derivative 2.2.0 (RUSTSEC-2024-0388),
rustls-pemfile 2.2.0 (RUSTSEC-2025-0134), unsafe-libyaml 0.2.11 (RUSTSEC-2024-0449). `cargo audit` không xét crate
vendored qua `[patch]` (path) nên các advisory của pingora-*, h2, quinn-proto, TinyUFO được đối chiếu tay với phiên bản
vendored. CI chạy `cargo audit` (job `audit`) trên mọi PR.

| Advisory | Crate / mức | Ảnh hưởng edge? | Xử lý |
|---|---|---|---|
| GHSA-vx4q-2c55-cvmg / CVE-2026-105299 / RUSTSEC-2026-0390 | pingora-proxy < 0.9.0, high: chuyển tiếp header do client chỉ định trong `Connection` lên upstream HTTP/1 | Có một phần: bản vendored 0.9.1 đã vá, nhưng edge **tự dựng** request upstream từ header gốc của client (`src/proxy/pass.rs`) nên bộ lọc của Pingora không áp. Edge vốn bỏ header `Connection` của client và đặt `Connection` riêng (kịch bản tấn công chính không xảy ra), nhưng vẫn chuyển các trường được chỉ định | v1.4.0: bỏ các trường client chỉ định trong `Connection` (RFC 9110 §7.6.1; trừ `upgrade` để giữ websocket như trước; tối đa 32 tuỳ chọn). Test `connection_nominated_fields` |
| GHSA-mgg9-6xw2-jfgp / CVE-2026-105298 / RUSTSEC-2026-0388 | pingora-core/proxy < 0.9.0, medium: `:authority` HTTP/2 khác `Host` → đầu độc cache / vượt ACL theo host | HTTP/1.1 + HTTP/2: không (vendored đã vá, `validate_request_authority`). **HTTP/3: có** — listener QUIC là code riêng của edge; vhost chọn theo `Host` còn ModSecurity/upstream thấy `:authority` | v1.4.0: listener HTTP/3 từ chối `Host` ≠ `:authority`, nhiều `Host`, userinfo, thiếu authority (RFC 9114 §4.3.1). Test `ambiguous_authority_rejected` |
| GHSA-7gpj-mj4q-x62x / CVE-2026-105297 / RUSTSEC-2026-0389 | pingora-core < 0.8.1, high: HTTP/2 cạn bộ nhớ (header list / concurrent streams) | Không (vendored 0.9.1 có giới hạn mặc định). HTTP/3 của edge có `max_field_section_size` và 128 stream hai chiều | — |
| GHSA-f93w-pcj3-rggc / CVE-2026-2836 / RUSTSEC-2026-0035 | pingora-cache ≤ 0.7.0, high: khoá cache mặc định | Không: edge không dùng pingora-cache (cache riêng, khoá cấu hình `proxy_cache_key`/`fastcgi_cache_key`) | — |
| GHSA-hj7x-879w-vrp7 / CVE-2026-2835 / RUSTSEC-2026-0033 | pingora-core ≤ 0.7.0, critical: smuggling HTTP/1.0 + Transfer-Encoding | Không (đã vá trong 0.8.0 ⊂ 0.9.1) | — |
| GHSA-xq2h-p299-vjwv / CVE-2026-2833 / RUSTSEC-2026-0034 | pingora-core ≤ 0.7.0, critical: smuggling qua Upgrade sớm | Không (0.8.0 ⊂ 0.9.1; thêm 8f6abe2/69b58ed đã vendored) | — |
| GHSA-393w-9x6h-8gc7 / CVE-2025-8671 / RUSTSEC-2025-0070 | pingora-core < 0.6.0, high: HTTP/2 MadeYouReset | Không (0.6.0 ⊂ 0.9.1; h2 vendored 0.4.21 ≥ 0.4.12) | — |
| GHSA-93c7-7xqw-w357 / CVE-2025-4366 / RUSTSEC-2025-0037 | pingora-core < 0.5.0, high: request smuggling (cache) | Không | — |
| RUSTSEC-2026-0258, -2024-0332, -2024-0003, -2023-0034 | h2 | Không: vendored h2 0.4.21 ≥ mọi bản vá (0.4.16) | — |
| RUSTSEC-2026-0037/-0185/-0338…-0343/-0523/-0524, -2024-0373, -2023-0063 | quinn-proto | Không: ghim `=0.11.19` ≥ mọi bản vá (0.11.19) | — |
| 11 issue theo dõi RUSTSEC trên repo upstream (#856 #843 #788 #772 #553 #552 #533 #463 #450 #373 #158) | rand, rustls-webpki, lru, rustls-pemfile, paste, protobuf, ring, derivative, atty, proc-macro-error, yaml-rust | Không có lỗ hổng trong lock của edge (crate nào còn thì đã ở bản vá; advisory ring đã rút) | Xem mục 7 của [bản rà soát](upstream-pingora-review-20261215.md) |

### Bản vá áp trong v1.4.0

| Mục | Loại | Thay đổi | Test |
|---|---|---|---|
| GHSA-mgg9 (HTTP/3) | bảo mật, tự sửa | `src/h3/session.rs::request_header` | `h3::session::tests::ambiguous_authority_rejected` |
| GHSA-vx4q (Connection) | bảo mật, tự sửa | `src/proxy/pass.rs::connection_nominated` | `proxy::pass::tests::connection_nominated_fields` |
| PR #1209 / issue #1208 | bug HTTP/1 (request line bị phân mảnh + URI có khoảng trắng → 400) | backport nguyên bản vào `vendor/pingora-core/.../v1/server.rs` | test upstream `read_request_fragmented_illegal_uri` |
| Commit 10a8345 (issue #935) | phòng thủ: ghi rỗng trong chunked không còn sinh `0\r\n\r\n` sớm | backport `vendor/pingora-core/.../v1/body.rs` | test upstream `write_body_chunked_ignores_empty_chunk` |
| PR #1003 (phần lõi) | tính năng: PreTlsProcess chạy cả trên listener cleartext | `vendor/pingora-core/src/listeners/mod.rs` — nền cho PROXY protocol | `tests/kubernetes.rs` |
| PR #764 / issue #132 | tính năng: PROXY protocol v1/v2 | tự viết (`src/proxyproto.rs`) theo hướng #1003 + `SocketDigest::extensions`, không backport #764 | `proxyproto::tests::*`, `tests/kubernetes.rs` |
| #899/#977 (`h2_idle_timeout`), `keepalive_request_limit` | cấu hình có sẵn nhưng edge chưa đặt | `keepalive_timeout` (mặc định 75 s) đóng kết nối HTTP/2 rảnh; `keepalive_requests` (http) giới hạn số request/kết nối | — |
| least_conn hoà chọn peer đầu | bug của edge | hoà → smooth WRR | `least_conn_ties_rotate` |
| Issue #222 / discussion (DNS discovery) | tính năng | `server name:port resolve` + `resolver_interval` | `resolve_lines_update_peers`, `tests/kubernetes.rs` |
| Issue #41 (Kubernetes ingress), #619 (tự nạp chứng chỉ), #690 (đổi listener không SIGHUP) | tính năng | `hitechcloud-edge run` (giám sát + nạp lại không gián đoạn khi file đổi), `/healthz` `/readyz`, image, Helm, ingress controller MVP — xem [Kubernetes](kubernetes.md) | `tests/kubernetes.rs`, CI kind |

Không backport (lý do trong bản rà soát): #1106 (giữ accept khi graceful shutdown: 960 dòng, xung đột — trên Kubernetes
dùng preStop + readiness), #764 (đã làm theo hướng khác), #1198 (vendor đã có #815), các crate edge không dùng
(lru/ketama/limits/cache/header-serde), OpenSSL/BoringSSL/s2n.

## 7 yêu cầu chính

| Yêu cầu | Issue | Kết quả | Commit |
|---|---|---|---|
| Danh sách signature algorithm upstream cấu hình được, mặc định có ed25519 | #1189 | `PeerOptions::sigalgs` (rustls: verifier quảng bá đúng danh sách và từ chối scheme khác; openssl: `SSL_CTRL_SET_SIGALGS_LIST`, ed25519 thêm vào mặc định). Directive `proxy_ssl_sigalgs` và `proxy_ssl_conf_command SignatureAlgorithms`. Mặc định rustls/aws-lc-rs đã có ed25519 và ML-DSA (test xác nhận). BoringSSL: chỉ cảnh báo (pingora-boringssl không vendored); nhánh openssl chưa được biên dịch trong CI (edge chỉ build rustls). | `3a21713`, `314c2da` |
| PreTlsProcess gắn dữ liệu per-connection đọc từ Session | #1188 | `SocketDigest::extensions` (map theo kiểu, insert qua tham chiếu chung) — đọc qua `session.digest().socket_digest`. Edge chưa có PreTlsProcess nên chưa dùng. | `bb19b34` |
| Upload HTTP/2 bị giới hạn ~64 KB/RTT | #1174 | Cửa sổ mặc định 1 MiB/4 MiB (PR #1179, đã có) nay cấu hình được + tự mở rộng (ước lượng BDP bằng PING, nhân đôi khi upload bị giới hạn bởi cửa sổ, tối đa `http2_max_window_size`, cửa sổ kết nối tới 4x). Directive `http2_initial_window_size` (1m), `http2_connection_window_size` (4m), `http2_adaptive_window` (on), `http2_max_window_size` (16m). | `b235f82`, `314c2da` |
| Gửi 1xx (103 Early Hints, 100-continue) qua HTTP/2 | #1170 | `send_informational` của h2; 101 không bao giờ gửi; `set_ignore_info_resp` có hiệu lực với HTTP/2. Directive `early_hints` (mặc định: chuyển 1xx như trước, nay cả HTTP/2). | `b235f82`, `314c2da` |
| Chứng chỉ không phải X.509 | #1169 | Hết panic khi credential không phải DER X.509 (trước đây upstream tắt verify trả cert hỏng là panic được). RFC 7250 raw public key phía upstream (rustls, TLS 1.3): `PeerOptions::server_raw_public_keys`, directive `proxy_ssl_trusted_public_key`. **Giới hạn**: listener không cung cấp RPK (trình duyệt không hỗ trợ); OpenSSL/BoringSSL không có RPK trong Pingora; client cert RPK (mTLS) không làm. Backport `WrappedX509::parse` (2578e3a, 9c7b63c). | `3a21713`, `314c2da` |
| Deadline riêng cho response header upstream HTTP/1 | #1155, #992 | `PeerOptions::response_header_timeout`: deadline tuyệt đối tính từ khi gửi xong request, không reset bởi mỗi lần đọc hay bởi 1xx, xoá khi có header cuối/101. Directive `proxy_header_timeout`. `proxy_read_timeout` vẫn áp cho từng lần đọc và body (SSE/websocket không bị cắt). HTTP/2 upstream: không làm (edge không dùng). | `583d16e`, `314c2da` |
| Issue #1149 (Extensions trong PeerOptions) | #1149 | Đã có từ trước (PR #1150 vendored); đồng bộ tài liệu theo bản PR mới nhất: `ext` không thuộc reuse hash, danh tính dùng `group_key`. | `3a21713` |

## Bản vá thêm từ rà soát

- **client_body_timeout / send_timeout** (#1029, #1031, #506, #447): trước đây edge không áp hai directive này;
  stream HTTP/2 khai báo body rồi im lặng treo task vĩnh viễn và giữ kết nối "active". Nay có read deadline cho
  body HTTP/2 trong Pingora và edge đặt read/write timeout downstream (HTTP/1.1 + HTTP/2, trừ request Upgrade);
  hết hạn đọc trả 408. `3c69672`
- **Cookie** (#892, #189): client HTTP/2/HTTP/3 gửi nhiều trường `cookie`; upstream HTTP/1.1 nay nhận một header
  `Cookie` gộp bằng "; " (RFC 9113 §8.2.3). `314c2da`
- **Proxy có đệm (WAF/intercept)**: 1xx của upstream bị coi là response cuối; nay bỏ qua 1xx, và
  `proxy_read_timeout`/`proxy_send_timeout` áp cho đường này (trước đây session không có timeout). `314c2da`
- **Pool keepalive**: backport 80b68c3 + 56965c3 (PR #1005, issue #998) — lần lấy kết nối từ pool đua với idle
  watcher làm rơi kết nối khoẻ. Cùng commit: a554e71 (panic trace header không UTF-8, #1023), 47613cc. `edde184`
- **TinyUFO** (chỉ mục cache + biến thể gzip): vendored 0.9.1 + PR #823 (#768, weight underflow khi put đua
  evict), #1089 (mục queue cũ sau remove), #1172 (#1171, sketch 4 hàng). `9e43015`
- **Dependabot** (repo này): `failure` 0.1 (critical, RUSTSEC-2019-0036/2020-0036, không có bản vá) kéo vào bởi
  wirefilter-engine 0.6.1 (bản cuối) → vendored `vendor/wirefilter-engine`, thay `failure` bằng `thiserror`;
  `maxminddb` 0.24 → 0.27.3 (low, `Reader::open_mmap`). `7475eac`
- **cargo-audit** (repo này, 30/12/2026): `wasmtime` 51.0.1 → 51.0.2 (RUSTSEC-2026-0691, -0692, -0693; chỉ khi bật
  feature `wasm`) và `maxminddb` 0.27.3 → 0.31.0 (RUSTSEC-2026-0712).

## Commit trên main upstream (sau 0.9.1) không backport

| Commit | Lý do |
|---|---|
| 69b58ed (upgrade H1 khi body kết thúc sau 101) | Code đã có qua 8f6abe2; commit chỉ thêm test/comment |
| 17f5ac9, 394ae31, 0720194, 298e06a | Chỉ h2 upstream / ALPN h2 upstream (edge không dùng) |
| f993e8a, 9cc79fd, 5104a3e, adf9946, 4a9d66d, 5dc98c4, b0c6e44, 79b44fa, 33a9e21, 81463f8, b62452f, 6dad9c4 | Tính năng opt-in mới, thay đổi API lớn, edge không cần |
| 4fa603e, cb16c87, 42df06a, 4487f7b, df2257c, aa0719e, fb3c639 | OpenSSL/BoringSSL/s2n hoặc verify upstream (edge tắt verify) |
| da2af11, 9836342, 7b709f1, 7de472d | Early request body buffering — edge tự đệm body |
| 5641e50 | Lớp tương thích parser + giới hạn cấu hình được: 1446 dòng, xung đột; rủi ro cao, cần quyết định |
| 018abe0, 6cc56b6 | Response filter async: đổi chữ ký trait, edge không cần |
| lru/cache/limits/ketama (2642b03, 59f0c42, ac63f3d, 11b9eb3, 9c58933, 989ed97, 0741cf0, 565ec1e, ac7cf04, 1889a63, ef23407, c1c4a0d, 1adcb38, …) | Crate không dùng |
| 790916e | Đổi cách đăng ký no-steal runtime; 0358ae7 (bản sửa lỗi) đã có |
| b5dea5a | brotli không dùng (edge chỉ gzip) |

## Bảng phân loại

Tổng: 206 issue mở (13 vá trong đợt này, 20 đã có sẵn trong vendor, 173 không làm), 25 issue đóng sau 0.9.1
(3 đã có, 22 không liên quan/không cần), 50 discussion (không có lỗi cần vá; 2 mục liên quan đã được xử lý qua
#1188/#1189/#1169). "Không làm" kèm lý do; phần lớn là crate/tính năng edge không dùng.

| # | Tiêu đề | Loại | Phân loại | Trạng thái / lý do | Commit |
|---|---|---|---|---|---|
| 1190 | custom_l4 is not part of the HttpPeer connection reuse key | issue mở | Không liên quan | Không làm: edge không dùng custom_l4 |  |
| 1189 | Make the upstream TLS signature algorithm list configurable (SIGALG_LIST excludes ed25519 and ML-DSA) | issue mở | Tính năng hữu ích | Đã vá: `proxy_ssl_sigalgs` / `proxy_ssl_conf_command SignatureAlgorithms`, PeerOptions::sigalgs (rustls + openssl), mặc định có ed25519/ML-DSA | `3a21713` `314c2da` |
| 1188 | Let PreTlsProcess attach per-connection data that is readable from the Session | issue mở | Tính năng hữu ích | Đã vá: SocketDigest::extensions (đọc qua Session::digest()) | `bb19b34` |
| 1186 | Expose downstream requests that Pingora rejects before any `ProxyHttp` callback | issue mở | Tính năng hữu ích | Đã có phần lớn (PR #1004: phản hồi tuỳ biến cho request header lỗi); phần còn lại cần thay đổi API trait — không làm |  |
| 1185 | body_bytes_sent() returns zero when a client disconnects partway through a response | issue mở | Bug ảnh hưởng | Đã có (PR #1184) |  |
| 1177 | LoadBalancerGroup never becomes ready if one-shot discovery fails once | issue mở | Không liên quan | Không làm: edge không dùng LoadBalancerGroup (upstream riêng) |  |
| 1174 | HTTP/2 uploads to a pingora server are capped at ~64 KB per round trip | issue mở | Bug ảnh hưởng | Đã vá: cửa sổ 1 MiB/4 MiB (PR #1179, có từ trước) cấu hình được + tự mở rộng theo BDP (`http2_*_window_size`, `http2_adaptive_window`) | `b235f82` `314c2da` |
| 1171 | TinyUFO: frequency sketch uses log2(n) rows, which makes puts slow and the sketch huge | issue mở | Bug ảnh hưởng | Backport PR #1172 (sketch 4 hàng) | `9e43015` |
| 1170 | Support HTTP/2 informational response sending | issue mở | Tính năng hữu ích | Đã vá: 1xx (103/100) gửi qua HTTP/2; directive `early_hints` | `b235f82` `314c2da` |
| 1169 | Support for non-X509 certificates | issue mở | Bug ảnh hưởng | Đã vá: không còn panic khi credential không phải X.509; RFC 7250 raw public key cho upstream (rustls, `proxy_ssl_trusted_public_key`). Giới hạn: phía listener không cung cấp RPK (trình duyệt không hỗ trợ); backend openssl/boringssl không có RPK | `3a21713` `314c2da` |
| 1156 | rustls: empty SNI fails with InvalidDnsNameError instead of connecting without SNI | issue mở | Bug ảnh hưởng | Đã có (PR #1157) |  |
| 1155 | Add a separate deadline for HTTP/1 upstream response headers | issue mở | Tính năng hữu ích | Đã vá: PeerOptions::response_header_timeout + `proxy_header_timeout` (HTTP/1; HTTP/2 upstream chưa: edge không dùng h2 upstream) | `583d16e` `314c2da` |
| 1153 | rustls: verify_cert/verify_hostname ignored for custom Peers without get_peer_options() | issue mở | Bug ảnh hưởng | Đã có (PR #1154) |  |
| 1149 | Add an Extensions field to PeerOptions | issue mở | Tính năng hữu ích | Đã có (PR #1150 trong vendor); bổ sung tài liệu reuse-hash theo bản PR mới nhất | `3a21713` |
| 1145 | chrono 0.4.45 | issue mở | Không liên quan | Dependency; edge tự quản lock |  |
| 1144 | Let services share a runtime | issue mở | Không liên quan | Không làm: edge chạy mỗi listener một service, không cần runtime chung |  |
| 1143 | HTTP/1 body writer: Content-Length bodies are not flushed until the last byte, so slow downloads stall | issue mở | Bug ảnh hưởng | Đã có (PR #1147) |  |
| 1141 | rustls counterpart of upstream_tls_verify_callback | issue mở | Không liên quan | Không cần: từ v1.4.0 edge tự xác minh chứng chỉ upstream bằng rustls (`proxy_ssl_verify`, mặc định bật; `proxy_ssl_trusted_certificate`, `proxy_ssl_name`); trước v1.4.0 việc xác minh bị tắt |  |
| 1140 | HTTP/2 responses that end in trailers never reach response_body_filter with end_of_stream = true | issue mở | Bug ảnh hưởng | Không làm: PR #1166 xung đột lớn; chỉ ảnh hưởng trailers HTTP/2 (gRPC) — edge chưa proxy gRPC. Cần quyết định nếu mở gRPC |  |
| 1139 | No way to set an upgraded tunnel's read timeout, or end it from the application | issue mở | Không liên quan | Không làm: tunnel websocket đã theo read/write timeout (reference behaviour) |  |
| 1134 | Make connector tests independent of TEST-NET and Class E addresses | issue mở | Không liên quan | Test nội bộ upstream |  |
| 1133 | RUSTSEC-2026-0543: chrono is unmaintained | issue mở | Không liên quan | chrono dùng trong edge cho log; không có lỗ hổng, chỉ unmaintained notice — theo dõi |  |
| 1131 | Replace Chrono in cached HTTP Date formatting with existing httpdate dependency | issue mở | Không liên quan | Như #1133 |  |
| 1130 | Cache miss is never finished when an HTTP/2 upstream sends END_STREAM in a separate frame and the downstream is HTTP/1.1 with Content-Length | issue mở | Không liên quan | pingora-cache không dùng (edge có cache riêng) |  |
| 1129 | Support async private key operations in the BoringSSL TLS handshake (WANT_PRIVATE_KEY_OPERATION) | issue mở | Không liên quan | BoringSSL only |  |
| 1128 | Make connection info available to TLS callbacks that run before certificate_callback | issue mở | Không liên quan | Callback TLS OpenSSL; edge chọn cert bằng selector rustls riêng |  |
| 1125 | Let an application gracefully shut down (GOAWAY) a single downstream HTTP/2 connection | issue mở | Tính năng hữu ích | Đã có (PR #1126) |  |
| 1114 | [bug] Upstream TLS connector never resumes sessions: each new upstream connection does a full handshake | issue mở | Không liên quan | rustls đã có session resumption mặc định (store dùng chung khi clone ClientConfig); PR #1118 chỉ OpenSSL/BoringSSL |  |
| 1110 | Support mbrotli and mzstd as alternative backends for `br` and `zstd` response compression | issue mở | Không liên quan | Edge chỉ nén gzip |  |
| 1104 | pingora-limits: Rate panics on subtract overflow when threads race to reset it | issue mở | Không liên quan | pingora-limits không dùng |  |
| 1100 | Tests: five load balancing, pool and eviction behaviours the unit tests don't pin down | issue mở | Không liên quan | Test |  |
| 1087 | Retry buffer truncates at 64 KiB: request bodies above it can never be retried | issue mở | Không liên quan | Edge chỉ retry khi lỗi connect (body chưa gửi); PR #1070 xung đột |  |
| 1064 | HeaderSerde round-trip drops HTTP version and custom reason phrase | issue mở | Không liên quan | header-serde không dùng |  |
| 1063 | range_header_filter ignores Range when the range count equals max_multipart_ranges | issue mở | Không liên quan | range_header_filter chỉ chạy trong pingora-cache (không dùng) |  |
| 1058 | RUSTSEC-2024-0449: unsafe-libyaml is unmaintained | issue mở | Không liên quan | Dependency của pingora-core (serde_yaml) — chỉ đọc cấu hình YAML, edge không dùng |  |
| 1057 | RUSTSEC-2024-0436: paste - no longer maintained | issue mở | Không liên quan | Dependency notice |  |
| 1056 | Per-peer CA is not part of the connection-reuse key | issue mở | Không liên quan | Edge không đặt CA theo peer |  |
| 1055 | HTTP/1 body writer does not treat 205 Reset Content as bodyless | issue mở | Bug ảnh hưởng | Không làm: PR #1065 đóng không merge, chưa có bản sửa chính thức; chỉ ảnh hưởng upstream trả 205 kèm body (hiếm) |  |
| 1053 | msrv: MSRV is now 1.88.0 | issue mở | Không liên quan | MSRV |  |
| 1050 | HTTP/1.1 websocket upgrade closed right after the 101 when the 101 is read before the request's end of body | issue mở | Bug ảnh hưởng | Đã có (8f6abe2 trong vendor; 69b58ed trên main chỉ thêm test/comment) |  |
| 1049 | Add cargo-fuzz targets for the HTTP/1 downstream request parser | issue mở | Không liên quan | Fuzz |  |
| 1045 | Expose HTTP/1.1 half-close tolerance (set_abort_on_close) via server configuration | issue mở | Không liên quan | Không cần |  |
| 1044 | H2 upstream: upstream_body_bytes_sent is never populated (no body_bytes_sent on the HTTP/2 client session) | issue mở | Không liên quan | Edge không dùng h2 upstream |  |
| 1042 | HTTP/1 client TE parsing diverges from CPython http.client when multiple Transfer-Encoding headers are present (GHSA-hj7x sibling) | issue mở | Bug ảnh hưởng | Đã có (PR #1109) |  |
| 1040 | pingora-limits: Estimator::incr panics on overflow with overflow checks enabled | issue mở | Không liên quan | pingora-limits không dùng |  |
| 1033 | cache: background stale-while-revalidate subrequest fails for HTTP/2 downstream sessions | issue mở | Không liên quan | Đã có (PR #1043); cache pingora không dùng |  |
| 1032 | [bug] Health checks have no total deadline: an endless response body stalls the load balancer | issue mở | Không liên quan | Health check riêng của edge (TCP connect 2s timeout) |  |
| 1031 | [bug] Downstream HTTP/2 response-body writes have no deadline: a never-reading client parks the stream forever | issue mở | Bug ảnh hưởng | Đã vá phía edge: `send_timeout` → write_timeout của session (HTTP/1.1 + HTTP/2) | `3c69672` |
| 1029 | [bug] Downstream HTTP/2 request-body reads have no deadline: stalled streams defeat h2_idle_timeout | issue mở | Bug ảnh hưởng | Đã vá: read timeout cho body HTTP/2 downstream; edge áp `client_body_timeout`/`send_timeout` (trước đây không áp) | `3c69672` |
| 1028 | [bug] HTTP/2 readiness reads have no deadline: a silent peer parks the connection forever | issue mở | Bug ảnh hưởng | Đã có (PR #1030 trong vendor) |  |
| 1024 | HTTP/2 connections leak when reused_http_session() races with release_http_session() | issue mở | Bug ảnh hưởng | Đã có (PR #1025) |  |
| 1022 | pingora-core: unsound `setenv` during upstream TLS connector initialization can free `environ` under concurrent readers | issue mở | Không liên quan | OpenSSL only |  |
| 1014 | Add creates.io READMEs for all crates | issue mở | Không liên quan | Tài liệu |  |
| 1013 | Brotli response compression never finishes the stream (flush instead of finish), strict decoders reject every `br` body | issue mở | Không liên quan | Edge chỉ gzip (brotli không dùng) |  |
| 1010 | Add a per-frame HTTP/2 observation hook to Pingora | issue mở | Không liên quan | Không cần |  |
| 1006 | Zero-weight backend panics KetamaHashing and kills the load balancer's background update task | issue mở | Không liên quan | Ketama không dùng |  |
| 999 | connectors tests connect to the real 1.1.1.1, so the suite cannot run without internet access | issue mở | Không liên quan | Test nội bộ upstream |  |
| 994 | ConnectionFilter has no end-of-connection hook, so downstream connections can be counted starting but never ending | issue mở | Không liên quan | Không cần |  |
| 993 | Expose configurable HTTP/1 request-header parser admission limits | issue mở | Tính năng hữu ích | Không làm: commit 5641e50 (parser limits) lớn, xung đột; giới hạn header hiện tại đủ. Cần quyết định |  |
| 992 | Add an overall upstream response-header deadline distinct from read_timeout | issue mở | Tính năng hữu ích | Đã vá cùng #1155 (deadline tuyệt đối, không reset bởi read hay 1xx) | `583d16e` |
| 988 | Report actual listener addresses after binding | issue mở | Không liên quan | Không cần |  |
| 984 | Security audit workflow still filters pushes to master | issue mở | Không liên quan | CI upstream |  |
| 980 | Upstream timeouts (connect/read/write) synthesize 502 instead of 504 in fail_to_proxy's default status mapping | issue mở | Bug ảnh hưởng | Đã có (PR #1148) + edge tự map 504 |  |
| 978 | Hold final response headers until an async body verdict is ready | issue mở | Không liên quan | Không cần |  |
| 963 | closes_only_unclaimed_fds is racy: it asserts a closed fd number is invalid, but other test threads reuse it | issue mở | Không liên quan | Test |  |
| 955 | feat(rustls): Expose negotiated key exchange group in SslDigest | issue mở | Tính năng hữu ích | Đã có cách riêng (KxGroup trong SslDigestExtension) |  |
| 951 | Allow 'response_body_filter' to end the downstream response cleanly after the current chunk | issue mở | Không liên quan | Không cần |  |
| 946 | HTTP/1 upgrade torn down when the upstream's 101 is read before the request's empty body | issue mở | Bug ảnh hưởng | Đã có (8f6abe2) |  |
| 933 | Subrequest response finish can lose the terminal Done task if cancelled under channel backpressure | issue mở | Không liên quan | pingora-cache không dùng |  |
| 932 | Streaming partial cache reads can treat a cancelled cache writer as clean EOF | issue mở | Không liên quan | pingora-cache không dùng |  |
| 931 | RTCache lookup cancellation can leave same-key requests blocked on a stale coalescing lock | issue mở | Không liên quan | pingora-cache không dùng |  |
| 930 | Is there any plan to implement an io-uring based gateway | issue mở | Không liên quan | io_uring — không |  |
| 927 | Finishing TODO in pingora-core rustls listeners to avoid panicking | issue mở | Không liên quan | Edge dùng Acceptor::from_selector riêng, không qua đường panic này |  |
| 925 | Finishing TODO in pingora-header-serde for checking if path is a file + avoiding panics | issue mở | Không liên quan | header-serde |  |
| 921 | Avoid panics by removing unwraps during HttpPeer and HttpHealthCheck initialization | issue mở | Không liên quan | Edge dựng HttpPeer từ SocketAddr đã resolve, không unwrap DNS (cả với `server … resolve`, v1.4.0: tên được phân giải bởi tác vụ định kỳ riêng của edge) |  |
| 919 | Malformed HTTP requests bypass ProxyHttp layer, preventing custom error handling and logging | issue mở | Tính năng hữu ích | Đã có (PR #1004) |  |
| 906 | RUSTSEC-2026-0173: proc-macro-error2 is unmaintained | issue mở | Không liên quan | Dependency |  |
| 892 | HTTP/2 multiple Cookie headers not concatenated when proxied to HTTP/1.1 upstream (RFC 9113 §8.2.3) | issue mở | Bug ảnh hưởng | Đã vá trong edge: nhiều trường Cookie (h2/h3) gộp "; " khi gửi upstream HTTP/1.1 | `314c2da` |
| 889 | RUSTSEC-2024-0388: `derivative` is unmaintained; consider using an alternative | issue mở | Không liên quan | Dependency |  |
| 883 | Reusable virtual L4 streams | issue mở | Không liên quan | Không dùng |  |
| 875 | Update prometheus Dependency to Resolve Vulnerability (Currently Locked to 0.13.x) | issue mở | Không liên quan | prometheus crate không dùng (metrics riêng) |  |
| 873 | Allow status-code-driven upstream retries via a ProxyHttp hook | issue mở | Không liên quan | Edge tự xử lý proxy_next_upstream |  |
| 866 | HTTP/1.1 upstream keep-alive lost when following 3xx via `response_filter` error + outer retry loop | issue mở | Bug ảnh hưởng | Đã có (PR #952) |  |
| 852 | response_body_filter not called after overriding 204/304 status in response_filter | issue mở | Không liên quan | Không làm: PR #853 xung đột; module gzip của edge không phụ thuộc body filter khi 204/304 |  |
| 841 | SSE (Server-Sent Events) response body not flushed to downstream on macOS | issue mở | Không liên quan | macOS |  |
| 838 | TLS: structured certificate selection result for async certificate callbacks | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 834 | feat: implement TlsAcceptCallbacks support for rustls backend | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 832 | Support dynamic certificate selection (SNI) in rustls backend by accepting ServerConfig | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 831 | Make response_body_filter async to support async operations | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 804 | Draft Feature: Convert APIs using `&str` for addresses to `ToSocketAddr` | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 786 | Feature Request: TLS Handshake Completion Callback | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 779 | Make serde_yaml optional or configurable | issue mở | Không liên quan | Dependency / advisory của crate upstream không nằm trong đường chạy của edge |  |
| 776 | Inconsistency in the behavior of session.req_header().uri | issue mở | Không liên quan | Ergonomics |  |
| 775 | Provide TlsRef details to HTTP/2 requests | issue mở | Không liên quan | Không cần |  |
| 768 | TinyUfo: evict race condition updating weights | issue mở | Bug ảnh hưởng | Backport PR #823 (TinyUFO vendored) | `9e43015` |
| 721 | Replace once_cell dependency with std LazyLock and OnceLock | issue mở | Không liên quan | Dependency |  |
| 704 | Add way to swap Flate2 feature zlib-ng => zlib-rs | issue mở | Không liên quan | Dependency |  |
| 703 | Feature Request: Using rustls, add support for verify_cert and verify_hostname | issue mở | Bug ảnh hưởng | Đã có (PR #1154) |  |
| 694 | ExecutionPhase after server runtime has been created could usefully include current Tokio runtime handle. | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 690 | Feature Request: Dynamic listener updates without SIGHUP restart | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp). v1.4.0: `hitechcloud-edge run` nạp lại khi file đổi mà không cần SIGHUP (bàn giao socket) |  |
| 686 | `ProxyHttp` types don't implement `Debug` trait | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 676 | Unclear how to get request host | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 674 | Never send incorrect requests to upstream servers, ever. | issue mở | Không liên quan | Thảo luận chung |  |
| 673 | Full pipelining support | issue mở | Không liên quan | Pipelining đã có từ 0.9.0 |  |
| 667 | failure to bind listening socket not handled | issue mở | Không liên quan | Bind fail: edge kiểm tra trước khi chạy |  |
| 653 | Question: how to dynamically route a request to an instance of HttpProxy<SV>? | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 647 | Provide `ProxyHttp` method to take ownership of the `downstream_session` in case of skipping proxying (`response_sent`) | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 636 | Prometheus not show any values in http://localhost:1234/metrics | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 619 | Feature Request: Automatic In-Memory TLS Certificate Reload Based on File Changes | issue mở | Không liên quan | Edge reload nóng (fd hand-over); v1.4.0: `hitechcloud-edge run` tự làm khi file chứng chỉ đổi |  |
| 611 | Support loading TLS certificates from in-memory strings | issue mở | Không liên quan | Edge tự nạp cert |  |
| 607 | Contributing new TLS implementation (s2n-tls) | issue mở | Không liên quan | Nền tảng/backend không dùng |  |
| 602 | Adopt Criterion.rs for Benchmarks | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 601 | Add `Cargo.lock` | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 598 | pingora-core brings in tokio's test-util feature flag | issue mở | Không liên quan | Dependency / advisory của crate upstream không nằm trong đường chạy của edge |  |
| 594 | Feat: Server TLS Certificate bundle + SNI based resolver | issue mở | Không liên quan | Edge có selector SNI riêng |  |
| 591 | Github CI test failed on case of test_eviction in pingora-memory-cache | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 588 | Security Visibility | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 587 | Add associated type and methods to the DynamicCert and ProxyHttp trait for retrieving and reusing meta info of the stream | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 571 | Enable to close tcp socket for stale websocket connection | issue mở | Không liên quan | Đã có (PR #1127 raw fd) |  |
| 570 | Result from a DNS lookup or similar operation causes panic | issue mở | Không liên quan | Edge resolve upstream lúc nạp cấu hình, hoặc định kỳ với `server … resolve` (v1.4.0; lần tra lỗi giữ địa chỉ cũ, không panic) |  |
| 568 | sfv 0.11 breaks pingora cargo build | issue mở | Không liên quan | Dependency / advisory của crate upstream không nằm trong đường chạy của edge |  |
| 566 | Allow mutable reference gathering for custom ShutdownSignalWatch implementation | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 547 | Be able to get the SNI from the HTTP filter context | issue mở | Tính năng hữu ích | Đã có (PR #880) |  |
| 546 | windows cargo run sample demo fail | issue mở | Không liên quan | Nền tảng/backend không dùng |  |
| 545 | Create an example of constructing a load balancer with extensions included | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 527 | Version of `sentry` dependency is 2 years old, many releases behind | issue mở | Không liên quan | Dependency / advisory của crate upstream không nằm trong đường chạy của edge |  |
| 523 | Issue with Compression of Response Body | issue mở | Không liên quan | Nén riêng |  |
| 513 | Incorrectly parsing gRPC-Web requests to native gRPC | issue mở | Không liên quan | gRPC-Web không dùng |  |
| 509 | Performance: remove async-trait | issue mở | Không liên quan | Dependency / advisory của crate upstream không nằm trong đường chạy của edge |  |
| 506 | Question - How to configure stream-level read and write timeouts for downstream connections? | issue mở | Tính năng hữu ích | Đã vá trong edge: client_body_timeout/send_timeout | `3c69672` |
| 499 | Enable Pigora HttpServer Apps to stream Http Body. | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 498 | When I attempt to issue an HTTP Redirect from request_filter the connection hangs | issue mở | Không liên quan | Tài liệu |  |
| 492 | Support running `Server` without `std::process::exit` | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 491 | Is it possible to terminate iteration early in HttpModule | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 483 | Looking forward to pingora ssl supporting more functions. | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 481 | pingora-http test fails on patched_http1 feature | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 476 | pingora-http incorrectly handling URI with host | issue mở | Không liên quan | Edge dựng URI upstream riêng |  |
| 474 | RTCache is prone to lookup storms on failure | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 473 | Add RTCache::remove | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 470 | Is it possible to cache based on request body? | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 466 | Make MAX_RETRIES configurable | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 465 | Can the `BackgroundService`  support a `&mut self` reference? | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 462 | Path rewriting utility function | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 460 | Examples not reproducible | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 447 | Support for Configurable Timeout for Downstream Connections in HTTP/1.1 | issue mở | Tính năng hữu ích | Như #506 | `3c69672` |
| 421 | More fields in `SslDigest` | issue mở | Không liên quan | Edge đã có biến $ssl_* cần dùng |  |
| 408 | Inspecting or modifying bodies requires at least one deep copy.  Make changes so that deep copy is not required | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 386 | `proxy_upstream_filter` return value has opposite meaning | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 381 | session.respond_error with custom headers | issue mở | Không liên quan | Edge trang lỗi riêng |  |
| 374 | Start server on arbitrary free port or uds address | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 354 | Trait methods should not take patterns like `mut IDENT` as arguments | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 347 | Add async modifier for ProxyHttp::response_body_filter  | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 334 | Is it any future plan to make http_proxy crates able to proxy a TCP backend like redis? | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 331 | Daemonize should have a configurable working path | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 328 | Upgrade retries should be configurable | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 321 | Error "Fail to proxy: " is unable to be suppressed with suppress_error_log | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 317 | Support proxy tcp traffic | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 316 | How to get additional input when call new_ctx? | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 315 | Feature Request : MMAP / shm for tinyufo to be shared and used by other processes.  | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 314 | Allow cancelling caching when all downstreams disconnect prematurely | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 302 | [Doc] PeerOptions missing field documentation | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 297 | Implement TCP Connection IP allowlist/blocklist in Pingora | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 276 | `LoadBalancer` and `Backends` interface are `SocketAddr` oriented, while `ProxyHttp::upstream_peer()` is `HttpPeer` oriented | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 266 | support request Mirroring? | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 258 | How-to doc for telemetry | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 253 | example of web server uses only single thread, show examples that uses all thread in multi threaded of...  | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 237 | OpenTelemetry with Tracing Integration for HttpProxy | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 232 | ServerConf::from_yaml() & Co. should be implemented via a trait | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 230 | pinogra_core::protocols::http get back the underlying stream | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 225 | Support observe backend health status | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 222 | Support DNS Discover  | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng). Đã làm trong edge v1.4.0: `server … resolve` + `resolver_interval` |  |
| 213 | Support more tcp socket option | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 212 | Potential memory leakage issues in ConnectionPool | issue mở | Bug ảnh hưởng | Đã sửa ở 0.9.0 (#748 đóng) |  |
| 210 | Disk cache | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 202 | Disable Chunk Encoding by Config | issue mở | Không liên quan | Không cần |  |
| 200 | Pingora In Front Of HTTP/HTTPS Proxies | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 195 | Implement the smooth weighted round-robin balancing for pingora. | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 189 | Handling of RFC7540 8.1.2.5 specification | issue mở | Bug ảnh hưởng | Như #892 | `314c2da` |
| 187 | Guidelines for river and pingora frontend issues | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 183 | IP addresses are often specified as `String`/`&str` | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 182 | File Paths are often specified as `String`/`str`, and file paths may not be UTF-8 | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 178 | Documentation for cache-related proxy filters | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 171 | Support of SCGI protocol and connect upstream via unix domain socket file | issue mở | Không liên quan | UDS upstream không dùng |  |
| 162 | Introduce real-world trace datasets for hit rate testing | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 161 | Automatic DNS certificate generation via CloudFlare API (CF_API_TOKEN) | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 160 | implement zerocopy read/write on Stream with splice | issue mở | Không liên quan | Hiệu năng, không làm (rủi ro) |  |
| 159 | Support starting a `Server` with a `ServerConf`, and make `ServerConf` fields public | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 154 | Run forever supports not exit progam | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 144 | Implement least connection load balancing algorithm | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 137 | Add implementation of Storage based on pingora_memory_cache crate to use in HttpProxy | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 133 | Implement the FastCGI protocol | issue mở | Không liên quan | Edge có FastCGI riêng |  |
| 132 | HAProxy PROXY protocol v1/v2 support | issue mở | Tính năng hữu ích | Đã làm trong v1.4.0: `listen … proxy_protocol` (v1/v2, tự viết trên callback pre-TLS của #1003 + #1188 extensions), `real_ip_header proxy_protocol` |  |
| 125 | Header Availability with HTTP and HTTPS Request | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 122 | Add phase link in QuickStart. | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 119 | SSL connection metadata should be available to request filters | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 110 | Optimize memory cache's singleflight performance | issue mở | Không liên quan | pingora-cache / memory-cache không dùng (edge có cache riêng) |  |
| 109 | Consider Vec<Backend> over BTreeSet<Backend> in pingora::lb::selection::BackendSelection to preserve upstream order | issue mở | Không liên quan | Load balancer của pingora không dùng (edge có upstream riêng) |  |
| 95 | HTTP3/QUIC Support | issue mở | Không liên quan | Edge có HTTP/3 riêng (quinn) |  |
| 94 | monoio for pingora | issue mở | Không liên quan | Nền tảng/backend không dùng |  |
| 92 | Suggestion for Simplifying Module Organization | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 87 | Include rate limiting documentation | issue mở | Không liên quan | Tài liệu / câu hỏi |  |
| 51 | Use GCD to reduce memory usage for WRR | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 47 | Replace BLAKE-2 with BLAKE-3 | issue mở | Không liên quan | Tính năng/ergonomics API không cần cho edge (edge dựng logic riêng trên ProxyHttp) |  |
| 41 | Kubernetes Ingress Controller | issue mở | Không liên quan | Nền tảng/backend không dùng. Edge v1.4.0 có ingress controller MVP riêng (`hitechcloud-edge-ingress`, xem [Kubernetes](kubernetes.md)) |  |
| 40 | serve static file | issue mở | Không liên quan | Edge có static file riêng |  |
| 17 | proxy-wasm support | issue mở | Không liên quan | Nền tảng/backend không dùng |  |
| 1142 | HTTP/1.1 proxy: upgraded (WebSocket) tunnel closes right after the 101 when the pre-upgrade body end marker is read late | issue đóng sau 0.9.1 | Bug ảnh hưởng | Trùng #1050; đã có (8f6abe2) |  |
| 1119 | pingora-core does not compile on 32-bit Windows (i686-pc-windows-msvc): from_raw_socket(fd as u64) | issue đóng sau 0.9.1 | Không liên quan | 32-bit Windows |  |
| 1115 | [bug] H2 upstream RST_STREAM(NO_ERROR) after an early response closes the downstream connection | issue đóng sau 0.9.1 | Bug ảnh hưởng | Chỉ h2 upstream (PR #1116 vào main); edge không dùng h2 upstream — không làm |  |
| 1086 | RUSTSEC-2026-0400: Use-after-free of a dictionary after a one-shot call on a context with an open stream | issue đóng sau 0.9.1 | Không liên quan | zstd (0.9.1 đã nâng) |  |
| 1085 | RUSTSEC-2026-0399: Use-after-free through `init_using_cdict` and `init_using_ddict` | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1084 | RUSTSEC-2026-0396: `Seekable` reads a NULL or out-of-bounds seek table | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1083 | RUSTSEC-2026-0401: Out-of-bounds read in `train_from_buffer` when sample sizes overflow | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1082 | RUSTSEC-2026-0402: Heap buffer overflow in `CCtx::try_clone` on a multithreaded context | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1081 | RUSTSEC-2026-0406: Use-after-free when changing a multithreaded context with an unfinished frame | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1080 | RUSTSEC-2026-0404: Double free in `DCtx::try_clone` | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1079 | RUSTSEC-2026-0405: Out-of-bounds read with an out-of-range `InBuffer::pos` | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1078 | RUSTSEC-2026-0397: `OutBuffer::around_pos` exposes uninitialized memory | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1077 | RUSTSEC-2026-0395: Use-after-free with `CParameter::StableInBuffer` | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1076 | RUSTSEC-2026-0403: Uninitialized memory exposed when streaming decompression of a legacy frame fails | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1075 | RUSTSEC-2026-0398: `Seekable::decompress` sets a `Vec` length beyond its capacity for offsets past the end | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1074 | RUSTSEC-2026-0391: Data from an abandoned stream leaks into the next stream on a reused context | issue đóng sau 0.9.1 | Không liên quan | zstd |  |
| 1072 | Update pingora-header-serde zstd requirements for RustSec advisories | issue đóng sau 0.9.1 | Không liên quan | zstd đã nâng trong 0.9.1 |  |
| 1069 | RUSTSEC-2026-0387: Multiple timing variability issues in operations intended to be constant-time | issue đóng sau 0.9.1 | Không liên quan | Advisory crate phụ thuộc test |  |
| 1062 | RUSTSEC-2026-0381: Bundled root certificates allow trust in distrusted emSign intermediates | issue đóng sau 0.9.1 | Không liên quan | webpki-roots: edge dùng webpki-roots 1.x |  |
| 1061 | RUSTSEC-2026-0382: Certificate verification may accept distrusted intermediates | issue đóng sau 0.9.1 | Không liên quan | Như #1062 |  |
| 1059 | Panic "capacity must be greater than zero" on first accepted connection with tokio 1.54 | issue đóng sau 0.9.1 | Bug ảnh hưởng | Đã có trong 0.9.1 |  |
| 1020 | h1: body read buffer lives for the whole request and is 64 KiB regardless of Content-Length | issue đóng sau 0.9.1 | Bug ảnh hưởng | Đã có (f8ecae9) |  |
| 1018 | docs.rs page failed to build for 0.9.0 | issue đóng sau 0.9.1 | Không liên quan | docs.rs |  |
| 1015 | Link to the user guide from the docs.rs | issue đóng sau 0.9.1 | Không liên quan | Tài liệu |  |
| 981 | current_handle() can return a NoStealRuntime that has already shut down | issue đóng sau 0.9.1 | Bug ảnh hưởng | Đã có (0358ae7) |  |
| 1183 | Pingora Proxy Manager — a self-hosted management panel built on Pingora | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 1093 | Plans to move the rustls backend out of experimental? | discussion | Tính năng hữu ích | Các TODO rustls phía client: sigalgs (đã làm), panic khi cert không phải X.509 (đã sửa); CRL/OCSP upstream: không làm (edge tắt verify upstream) | `3a21713` |
| 789 | Use of threads and version | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 774 | How to Create an HttpPeer with Rustls and Self-Signed Certificates | discussion | Không liên quan | Câu hỏi rustls + self-signed: edge tắt verify upstream |  |
| 1111 | A file system cache implementation for Pingora | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 1099 | Technical write-up for CVE-2026-105299 | discussion | Không liên quan | CVE-2026-105299 (GHSA-vx4q-2c55-cvmg, Connection header) đã sửa trong 0.9.0; edge tự lọc hop-by-hop + Connection: close |  |
| 886 | Use TangleGuard to show the internal code structure | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 900 | Fallible BackgroundService | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 835 | Looking for review help on community-maintained features | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 517 | Broadcasting a request to multiple upstreams | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 641 | Pattern for dynamically adding new listeners/services | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 802 | Pingora Guide | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 656 | Feature Request: Investigate JA4 Fingerprint Calculation via SSL/TLS Handshake Data in Pingora | discussion | Tính năng hữu ích | Nền móng: #1188 extensions cho dữ liệu ClientHello; JA4 chưa làm (cần quyết định) | `bb19b34` |
| 762 | if early_request_filter  can return Result<bool>,just like request_filter? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 725 | More flexible load balancer selector | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 722 | Is there anyone willing to do mentoring? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 714 | Reverse Proxy Similar to [classic server] | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 709 | Unit testing proxy | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 700 | How to use pingora cache | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 698 | LB: set a backend health | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 376 | Runtime flavours | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 664 | Failed to send upstream header to pipe cause: channel closed | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 661 | ProxyHttp and websocket proxy | discussion | Không liên quan | Websocket: đã có |  |
| 662 | "Upstream" vs. "Downstream" Terminology | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 639 | Stop pingora in background service | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 633 | `request_body_filter` not working in `HttpModule` | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 503 | Simple Reverse Proxy Doesn't Work (HTTP/1.1 502 Bad Gateway) | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 627 | I got error "UnsupportedCertVersion" when using rustls. | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 620 | How to implement health checking (readiness, liveness) for pingora server? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 614 | Which trait for implementing websockets inside pingora? | discussion | Không liên quan | Câu hỏi |  |
| 589 | Pingora memory cache types | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 584 | Stopping a daemon via cli | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 581 | Getting "Connection refused" when connects ARE successfull | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 550 | Easier way to return grpc (h2c) status in response in `request_filter`? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 520 | rustls ready for production? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 490 | I want to find the best practices for recording access logs in Pingora. | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 486 | ssl hw offloading | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 478 | Pass redis connection to HttpProxy | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 472 | Downstream handshake error TLSHanshakeFailure context: TLS accept() failed: unexpected EOF | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 453 | The purpose of the examples folders | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 459 | Relationship between ServerApp and ProxyHttp | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 440 | How to do upgrades in a containerized environment | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 439 | How Do you Dynamically Add and Remove Backends from upstream without shutting down the pingora http service? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 428 | How does pingora implement zero downtime reload? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 426 | issue | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 417 | How to Add Custom CLI Flags/Options? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 418 | whats the performance penalty like for read/write in compact mode for tinyufo? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 379 | Evaluate using Profile-Guided Optimization (PGO) | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 366 | Retrieve an entry from pingora-lru | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
| 365 | How to setup a multi-node pingora cluster ? | discussion | Không liên quan | Hỏi đáp / giới thiệu dự án, không có lỗi cần vá |  |
