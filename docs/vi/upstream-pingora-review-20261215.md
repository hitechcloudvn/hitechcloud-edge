# Rà soát upstream Pingora — phần còn lại (15/12/2026)

> English version: [../en/upstream-pingora-review-20261215.md](../en/upstream-pingora-review-20261215.md)

Bổ sung cho [Rà soát Pingora upstream](upstream-pingora.md) và `vendor/PATCHES.md`: mọi PR/issue/discussion của cloudflare/pingora **chưa** được nhắc trong hai tài liệu đó (một mục coi là đã phủ nếu số của nó xuất hiện dạng `#N` hoặc dòng bảng `| N |`). Nguồn: 615 PR, 524 issue, toàn bộ discussion (GraphQL), 8 GHSA, `compare` giữa tag và `main`. Không đăng gì lên upstream. Thử áp diff bằng `patch --dry-run -p1` trên `vendor/` của v1.3.2 (trước các bản vá của v1.4.0).

## 1. Tóm tắt số liệu

**Phát hiện quan trọng về nền 0.9.1:** tag `0.9.1` = `0.9.0` (09/09/2026) + 9 cherry-pick (698c645 wrapping add limits, 572e044 bộ đệm L4 dung lượng 0 với tokio 1.54, daaabc1 zstd 0.14.3, các mục cargo-audit/test/docs.rs). `compare 0.9.1...main` = 100 commit trước + 9 sau tag ⇒ **mọi thứ upstream gộp vào `main` từ 11/09 đến 31/10 (sync #1008, #1052, #1068, #1095) KHÔNG nằm trong 0.9.1**, dù ngày gộp trước ngày phát hành. 100 commit đó chính là danh sách tài liệu cũ đã rà; phần chưa được nhắc được liệt kê ở mục 4. Quy tắc "gộp trước 03/11 ⇒ có trong 0.9.1" chỉ đúng cho PR gộp trước 09/09/2026 21:58 UTC.

| Nhóm | Số mục chưa phủ | Kết quả |
|---|---|---|
| PR mở | 111 | backport ngay 1 (#1209); không backport nguyên bản nhưng làm theo hướng khác 1 (#764); tuỳ chọn 5; đã có/tương đương 8; bỏ qua 96 |
| PR đã gộp | 125 | 118 có trong 0.9.1 (116 PR gộp trước tag 0.9.0 + #1001 là chính commit tag + #1101 Release 0.9.1); 4 sync giữa 0.9.0 và 0.9.1 không có trong 0.9.1 (#1008 #1052 #1068 #1095); 3 sync sau 0.9.1 (#1113 #1136 #1161). Commit chưa phủ: 46, trong đó **1 cần backport (10a8345)** |
| PR đóng không gộp | 317 | 55 xem riêng (crate edge dùng, tiêu đề là sửa lỗi/bảo mật): không còn lỗi nào mở trong vendor ngoài 10a8345 (lớp phòng thủ) và #799→#1003; còn lại gom nhóm |
| Issue đóng | 277 | tất cả đóng trước 03/11/2026; 40 mục bảo mật/crash/leak kiểm tra riêng: tất cả đã sửa trong vendor hoặc không áp dụng, trừ 2 giới hạn thiết kế (#502, #406) |
| Issue mở | 13 | 11 theo dõi RUSTSEC (không có lỗ hổng nào ảnh hưởng lock của edge; 3 crate unmaintained còn trong lock) + #1208 (lỗi của #1209) + #1210 (ketama, bỏ qua) |
| Discussion | 50 (tổng thực tế) | tất cả 50 đã có trong tài liệu cũ (repo chỉ có 50 discussion); không có lỗi cần vá |
| GHSA | 8 | tất cả sửa ở ≤ 0.9.0, vendor 0.9.1 đã có |

`cargo audit` (advisory-db 14/12/2026) trên `Cargo.lock` của HEAD: **0 lỗ hổng**, 4 cảnh báo unmaintained: chrono 0.4.46 (RUSTSEC-2026-0543), derivative 2.2.0 (RUSTSEC-2024-0388), rustls-pemfile 2.2.0 (RUSTSEC-2025-0134), unsafe-libyaml 0.2.11 qua serde_yaml (RUSTSEC-2024-0449).

GHSA của repo (đều đã sửa trong bản vendored):

| GHSA | CVE | Mức | Nội dung | Bản lỗi → sửa |
|---|---|---|---|---|
| GHSA-vx4q-2c55-cvmg | CVE-2026-105299 | high | Chuyển tiếp header do client chỉ định trong Connection lên upstream HTTP/1 | pingora-proxy < 0.9.0 → 0.9.0 |
| GHSA-mgg9-6xw2-jfgp | CVE-2026-105298 | medium | HTTP/2 :authority khác Host → đầu độc cache / vượt ACL theo host | pingora-proxy, pingora-core < 0.9.0 → 0.9.0 |
| GHSA-7gpj-mj4q-x62x | CVE-2026-105297 | high | HTTP/2 server cạn bộ nhớ do giới hạn header list/concurrent stream mặc định | pingora-core < 0.8.1 → 0.8.1 |
| GHSA-f93w-pcj3-rggc | CVE-2026-2836 | high | Đầu độc cache do khoá cache mặc định không an toàn | pingora-cache ≤ 0.7.0 → 0.8.0 |
| GHSA-hj7x-879w-vrp7 | CVE-2026-2835 | critical | Request smuggling qua HTTP/1.0 + Transfer-Encoding | pingora-core ≤ 0.7.0 → 0.8.0 |
| GHSA-xq2h-p299-vjwv | CVE-2026-2833 | critical | Request smuggling qua Upgrade sớm | pingora-core ≤ 0.7.0 → 0.8.0 |
| GHSA-393w-9x6h-8gc7 | CVE-2025-8671 | high | HTTP/2 MadeYouReset | pingora-core < 0.6.0 → 0.6.0 |
| GHSA-93c7-7xqw-w357 | CVE-2025-4366 | high | Request smuggling | pingora-core < 0.5.0 → 0.5.0 |

## 2. Cần hành động

| # | Mục | Đường code edge dùng | Diff upstream | Áp vào HEAD vendor | Khuyến nghị |
|---|---|---|---|---|---|
| 1 | PR #1209 (issue #1208): đọc tiếp request line bị phân mảnh trước khi từ chối vì URI có khoảng trắng | HTTP/1 server `read_request` | `pingora-core/src/protocols/http/v1/server.rs` +21 −0 (6 dòng code + 1 test) | sạch (offset) | **Backport ngay.** Lỗi thật: `GET /a?q=x y HTTP` + `/1.1…` ở gói sau → 400 thay vì escape. **Đã áp trong v1.4.0.** Vòng đọc vẫn bị chặn bởi MAX_HEADER_SIZE nên không mở DoS mới |
| 2 | PR #1003: chạy PreTlsProcess cho cả listener cleartext | listener `UninitializedStream::handshake` (PROXY protocol) | `pingora-core/src/listeners/mod.rs` +47 −13 | xung đột (hunk lệch vì vendor đã có `set_buffer(self.l4_buffer)`/#1188); thực chất chỉ dời 4 dòng | **Làm ngay (thủ công)** — **đã làm trong v1.4.0** (`listeners/mod.rs`, callback chỉ gắn cho listener `proxy_protocol`, timeout đọc header 5 s). Lưu ý: chỉ gắn callback cho listener khai báo proxy_protocol; parser nên có timeout ngắn riêng (timeout handshake chung của Pingora là 60 s) |
| 3 | Commit 10a8345 (issue #935, PR #936): bỏ qua ghi rỗng trong chunked encoding ở lớp codec | HTTP/1 body writer (upstream request body + downstream response) | `pingora-core/src/protocols/http/v1/body.rs` 3 hunk (~+25 dòng code + test); test proxy không có trong vendor | sạch (fuzz 1) | **Đã áp trong v1.4.0** (phòng thủ, rủi ro thấp). 0.9.1 đã chặn chunk rỗng ở `send_body_to1`, nhưng mọi lời gọi `write_body(&[])` khác (module/đường riêng của edge) vẫn ghi `0\r\n\r\n` sớm → hỏng keepalive upstream |
| 4 | PR #1106: dịch vụ opt-in tiếp tục accept trong graceful shutdown (#505) | SIGTERM → `shutdown_watch` dừng accept ngay (services/listening.rs) | 10 file +960 −2; code lõi ~130 dòng (`services/listening.rs` +42 −1, `services/listening/keep_listening.rs` +87, feature Cargo); phần còn lại là test/ví dụ | xung đột: services/listening.rs (vendor có #990/#1004); Cargo.toml sửa tay | **Chưa backport.** Với K8s: preStop đánh dấu draining (readiness trả lỗi) rồi `sleep 10–15` để endpoint được gỡ trước khi SIGTERM làm Pingora ngừng accept; `terminationGracePeriodSeconds` ≥ preStop + grace_period (30) + shutdown_timeout (30). Chỉ backport thủ công nếu cần cổng readiness/metrics vẫn trả lời trong lúc drain |
| 5 | PR #764: trait nhận PROXY protocol | listener | 6 file +302 (proxy_protocol.rs mới 223 dòng) | xung đột: listeners/mod.rs, protocols/digest.rs | **Không backport.** Hướng #1003 + parser của edge + `SocketDigest::extensions` (#1188, đã vendored) gọn hơn và đã được làm |
| 6 | PR #1198: dùng lại pinned delay trong pingora-timeout | timeout | `pingora-timeout/src/lib.rs` +28 −3 | xung đột | **Không cần**: vendor đã có #815 (future cụ thể, không Box::pin lớp hai) — hiệu năng tương đương hoặc tốt hơn |
| 7 | Cấu hình đã có trong vendor nhưng edge chưa đặt: `HttpServerOptions::h2_idle_timeout` (#899/#977) và `keepalive_request_limit` | HTTP/2 + HTTP/1 downstream | — | — | **Đã làm trong v1.4.0:** ánh xạ `keepalive_timeout`/`keepalive_requests` (mặc định máy chủ cổ điển 75 s / 1000) vào hai trường này trong `src/main.rs`; hiện chưa thấy đặt nên kết nối HTTP/2 không còn stream nào chỉ đóng khi client đóng hoặc khi shutdown |
| 8 | Dependency unmaintained: rustls-pemfile (#1011), serde_yaml/unsafe-libyaml (#1117), chrono (#1132), derivative | build | #1011 +23 −28; #1117 +21 −17; #1132 +54 −19 | src sạch; Cargo.toml vendor là bản chuẩn hoá → sửa tay | **Thấp:** không có lỗ hổng; gom làm một đợt khi nâng vendor. chrono vẫn còn vì edge tự dùng |
| 9 | Commit 66c1364: TODO "lingering close" khi đóng phiên HTTP/1 | HTTP/1 server khi trả lời sớm (403/413) mà body chưa đọc hết | chỉ comment | — | **Ghi nhận:** upstream chưa sửa; đóng socket khi còn body chưa đọc → kernel gửi RST, client có thể mất response (RFC 9112 §9.6). Edge có thể xả body có giới hạn trước khi đóng |

## 3. PR đang mở chưa phủ

Cột "Áp vào HEAD": `sạch` = toàn bộ hunk trong vendor áp được; `src sạch; Cargo.toml sửa tay` = chỉ hunk manifest hỏng (vendor dùng manifest crates.io đã chuẩn hoá); `n/a` = chỉ đụng file ngoài vendor (CI, docs, test).

| # | Tiêu đề | Crate | Diff | Liên quan edge? | Áp vào HEAD | Khuyến nghị |
|---|---|---|---|---|---|---|
| 1211 | perf(pingora-ketama): add 12-bit radix-prefix index for faster node_idx lookups | ketama | +147 −26 | Không | sạch | Bỏ qua: edge không dùng ketama |
| 1209 | fix(http/v1): continue reading fragmented request line before URI-escape rejection | core (HTTP/1 server) | +21 −0 | Có | sạch | **Backport ngay** – lỗi thật: request line có khoảng trắng bị tách giữa 2 lần đọc → 400 sai; đang được áp trong worktree (chưa commit) |
| 1207 | ci: restrict GITHUB_TOKEN to read-only in build and docs workflows | CI | +6 −0 | Không | n/a (ngoài vendor) | Bỏ qua: workflow upstream |
| 1206 | bench(lru): replay promotion workloads and require opt-in for the large tier | lru | +21 −26 | Không | sạch | Bỏ qua: pingora-lru chỉ dùng qua pingora-cache (edge không dùng) |
| 1205 | fix(cache): wait for async LRU shards during restore and reject unavailable snapshots | cache | +110 −15 | Không | sạch | Bỏ qua: pingora-cache không dùng |
| 1204 | fix(lru): skip queued evictions once the cache is within limits | lru | +40 −4 | Không | sạch | Bỏ qua |
| 1203 | test(lru): wait for shard replies and eviction callbacks instead of sleeping | lru | +49 −83 | Không | sạch | Bỏ qua (test) |
| 1202 | perf(lru): apply the async capacity hint to the shared lookup map | lru | +7 −2 | Không | sạch | Bỏ qua |
| 1201 | fix(lru): avoid double-counting weight during replacements and transfers | lru | +122 −91 | Không | xung đột: lib.rs | Bỏ qua |
| 1200 | bench(lru): keep shard actors alive and honor Criterion iteration counts | lru | +111 −180 | Không | sạch | Bỏ qua (bench) |
| 1199 | perf(ketama): reuse a stack buffer for bucket hash input | ketama | +26 −14 | Không | sạch | Bỏ qua |
| 1198 | perf(timeout): reuse the pinned delay returned by the callback | timeout | +28 −3 | Có | xung đột: lib.rs | Đã có tương đương: vendor dùng future cụ thể của PR #815 (không còn Box::pin thứ hai) → bỏ qua |
| 1197 | bench(ketama): exclude bucket and key generation from timings | ketama | +13 −4 | Không | sạch | Bỏ qua (bench) |
| 1196 | bench(limits): preserve concurrent increments on DashMap misses | limits | +30 −23 | Không | n/a (ngoài vendor) | Bỏ qua (bench) |
| 1195 | docs: include the workspace README in Pingora crate packages | đóng gói crate | +66 −26 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua: chỉ README trong package |
| 1193 | bench(timeout): measure the lazy Tokio wrapper separately from fast timeout | timeout | +109 −165 | Không | sạch | Bỏ qua: chỉ benchmark |
| 1187 | chores: remove unused dependencies | core, runtime | +0 −2 | Gián tiếp | src sạch; Cargo.toml sửa tay | Tuỳ chọn: bỏ 2 dependency thừa; vendor dùng manifest đã chuẩn hoá → sửa tay, lợi ích nhỏ |
| 1181 | Only read the file extension from the last path segment | http | +19 −5 | Không | sạch | Bỏ qua: edge không gọi uri_file_extension() |
| 1180 | Fix ketama V1 ring truncating node indexes above u16::MAX | ketama | +19 −3 | Không | sạch | Bỏ qua |
| 1175 | Skip compression for 206 and no-transform responses | core (compression) | +56 −0 | Không | sạch | Bỏ qua: edge tự gzip (chỉ 200/403/404, nên 206 đã bị loại); no-transform chưa xét – giống máy chủ cổ điển |
| 1173 | Build cached response headers as slices of one buffer | header-serde | +14 −5 | Không | xung đột: lib.rs | Bỏ qua |
| 1168 | refactor: remove ineffective mut patterns from trait declarations | core | +3 −3 | Không | xung đột: apps/mod.rs | Bỏ qua: refactor, draft |
| 1158 | Add opt-in rustls listener TLS version and crypto provider settings | core, rustls (listener) | +237 −5 | Gián tiếp | xung đột: listeners/tls/rustls/mod.rs | Bỏ qua: edge tự dựng ServerConfig theo SNI (Acceptor::from_selector) nên đã chọn được phiên bản TLS/provider |
| 1146 | fix(header-serde): preserve HTTP version and reason phrase in round-trip | header-serde | +97 −3 | Không | xung đột: lib.rs | Bỏ qua |
| 1132 | refactor(core): format cached HTTP dates with httpdate | core (date) | +54 −19 | Gián tiếp | src sạch; Cargo.toml sửa tay | Tuỳ chọn: bỏ chrono khỏi pingora-core (RUSTSEC-2026-0543) – edge vẫn tự dùng chrono nên cảnh báo không mất |
| 1124 | Fix hermetic connector tests | core, proxy (test) | +733 −53 | Không | xung đột: connectors/http/mod.rs, connectors/http/v1.rs, connectors/http/v2.rs | Bỏ qua: chỉ test connector |
| 1123 | fix Peer guide link in quick start | docs | +1 −1 | Không | n/a (ngoài vendor) | Bỏ qua |
| 1121 | lru: Stop mixed iteration when cursors meet | lru | +34 −2 | Không | sạch | Bỏ qua |
| 1120 | Fix compilation of pingora-core on 32-bit Windows | core (Windows 32-bit) | +3 −2 | Không | sạch | Bỏ qua |
| 1117 | refactor(core): replace the unmaintained serde_yaml with serde-saphyr (RUSTSEC-2024-0449) | core (conf YAML) | +21 −17 | Gián tiếp | src sạch; Cargo.toml sửa tay | Tuỳ chọn: serde_yaml → serde-saphyr (RUSTSEC-2024-0449 unsafe-libyaml, unmaintained); edge dựng ServerConf bằng code; sửa tay Cargo.toml |
| 1108 | Add regression tests for five load balancing, pool and eviction behaviours | test | +70 −0 | Không | sạch | Bỏ qua: chỉ test |
| 1105 | fix(limits): avoid underflow panic when Rate resets race | limits | +26 −3 | Không | n/a (ngoài vendor) | Bỏ qua |
| 1103 | feat(rustls): expose negotiated key exchange group to callbacks | core, rustls | +183 −4 | Có | sạch | Đã có tương đương: vendor gắn key-exchange group vào digest (SslDigestExtension) → bỏ qua |
| 1102 | chore(audit): ignore RUSTSEC-2024-0436 for unmaintained paste | cargo audit | +12 −0 | Không | n/a (ngoài vendor) | Bỏ qua |
| 1098 | docs: fix ServiceApp typo to ServerApp in internals guide | docs | +2 −2 | Không | n/a (ngoài vendor) | Bỏ qua |
| 1094 | fix(proxy): fix off-by-one check in range_header_filter | proxy (range của cache) | +25 −1 | Không | sạch | Bỏ qua: range_header_filter chỉ chạy với pingora-cache |
| 1092 | Hold the final response header for async body verdicts (Session methods) | proxy | +1190 −5 | Không | xung đột: lib.rs, proxy_custom.rs, proxy_h2.rs | Bỏ qua: tính năng lớn (giữ header chờ phán quyết body), xung đột |
| 1091 | Hold the final response header for async body verdicts (typed capability) | proxy | +1188 −5 | Không | xung đột: lib.rs, proxy_custom.rs, proxy_h2.rs | Bỏ qua: biến thể của #1092 |
| 1054 | msrv: Bump MSRV to 1.88 | MSRV | +12 −12 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua |
| 1051 | Keep an h1 upgraded stream open when the 101 is read before the request end | proxy (upgrade H1) | +83 −2 | Có | xung đột: key.rs, proxy_h1.rs | Đã có trong vendor (commit 8f6abe2 trên main) |
| 1017 | Link to the user guide from the crate docs | docs | +6 −0 | Không | sạch | Bỏ qua |
| 1016 | Don't end an upgraded H1 tunnel on the request's own body end | proxy (upgrade H1) | +97 −1 | Có | xung đột: proxy_h1.rs | Đã có: code tương đương qua 8f6abe2/69b58ed (xem tài liệu cũ) |
| 1011 | Remove rustls-pemfile dependency | rustls | +23 −28 | Gián tiếp | src sạch; Cargo.toml sửa tay | Tuỳ chọn: bỏ rustls-pemfile (RUSTSEC-2025-0134, unmaintained, không có lỗ hổng); src áp sạch, Cargo.toml sửa tay; rustls-native-certs 0.7 cũng phải nâng |
| 1009 | Show backend extensions in the load balancer example | ví dụ LB | +101 −8 | Không | sạch | Bỏ qua |
| 1007 | Fix KetamaHashing panic on zero-weight backend killing load balancer background task | load-balancing | +31 −1 | Không | sạch | Bỏ qua: edge tự cân bằng tải |
| 1002 | Fix cancelled subrequest finish losing Done | core (subrequest) | +187 −9 | Không | sạch | Bỏ qua: edge không dùng subrequest của Pingora |
| 973 | Add upstream response body filter benchmark | bench | +149 −0 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua |
| 971 | Make pooled virtual L4 streams reusable | core (virtual L4) | +206 −13 | Không | sạch | Bỏ qua: không dùng L4 ảo |
| 970 | Recheck the cache before becoming the RTCache lookup writer | memory-cache | +14 −5 | Không | n/a (ngoài vendor) | Bỏ qua |
| 958 | Document missing PeerOptions fields | docs PeerOptions | +29 −4 | Không | xung đột: upstreams/peer.rs | Bỏ qua |
| 957 | Document redirects from request_filter | docs | +46 −3 | Không | sạch | Bỏ qua |
| 956 | Replace once_cell with standard library primitives | nhiều crate (once_cell) | +198 −173 | Không | xung đột: lib.rs, memory.rs, meta.rs, offload.rs, protocols/digest.rs, put.rs | Bỏ qua: refactor phụ thuộc, xung đột rộng |
| 948 | fix: release per-key coalescing lock when RTCache writer is cancelled | memory-cache | +156 −19 | Không | n/a (ngoài vendor) | Bỏ qua |
| 947 | Keep an upgraded tunnel open when the request body ends after 101 | proxy (upgrade H1) | +87 −1 | Có | xung đột: proxy_h1.rs | Đã có: thay bằng 69b58ed/8f6abe2 |
| 929 | fix(header-serde): change train() to return Result and skip subdirectories | header-serde | +31 −39 | Không | sạch | Bỏ qua |
| 928 | Implementing the TODO in pingora-core rustls listener to avoid panics by returning a Result | core (listener TLS) | +40 −23 | Gián tiếp | xung đột: listeners/tls/boringssl_openssl/mod.rs, listeners/tls/rustls/mod.rs, listeners/tls/s2n/mod.rs | Bỏ qua: chỉ đổi panic→Result ở with_callbacks/intermediate; edge dùng from_acceptor |
| 926 | Finishing TODO in pingora-header-serde for checking if path is a file + avoiding panics on unwrap | header-serde | +14 −9 | Không | sạch | Bỏ qua |
| 924 | Cleartext HTTP/2 support H2C | proxy (h2c) | +28 −0 | Gián tiếp | sạch | Bỏ qua: h2c cleartext tuỳ chọn; chỉ cần nếu K8s gọi edge bằng h2c (gRPC nội bộ) |
| 902 | feat: extract and expose TLS SNI in session digest | core, http, proxy (SNI digest) | +116 −25 | Gián tiếp | xung đột: lib.rs, protocols/tls/boringssl_openssl/stream.rs, protocols/tls/digest.rs, protocols/tls/rustls/stream.rs, protocols/tls/s2n/stream.rs | Bỏ qua: edge đã có SNI qua selector |
| 895 | Add support for rustls multiple dynamic certificates | rustls (đa chứng chỉ) | +330 −26 | Gián tiếp | xung đột: lib.rs, listeners/tls/rustls/mod.rs | Bỏ qua: thay bằng Acceptor::from_selector của edge |
| 887 | Make ring an optional dependency in pingora-rustls | rustls (ring tuỳ chọn) | +87 −29 | Gián tiếp | xung đột: connectors/http/mod.rs, lib.rs | Bỏ qua: vendor đã dùng aws-lc-rs; ring vẫn bị kéo bởi quinn-proto/rustls-webpki |
| 874 | Add flags to enable X509_V_FLAG_PARTIAL_CHAIN in upstream connector | core (OpenSSL) | +22 −0 | Không | sạch | Bỏ qua: OpenSSL |
| 862 | feat: add `suppress_pre_request_error_log` | proxy (log) | +23 −2 | Không | xung đột: lib.rs | Bỏ qua |
| 861 | Add optional MPTCP support for upstream TCP sockets | core (MPTCP) | +196 −60 | Không | xung đột: connectors/l4.rs, protocols/l4/ext.rs, upstreams/peer.rs | Bỏ qua |
| 851 | tls: preserve TlsAccept compatibility while surfacing certificate callback errors | core (TlsAccept OpenSSL) | +129 −4 | Không | sạch | Bỏ qua: chủ yếu boringssl/openssl |
| 847 | bench(pingora-lru): migrate benchmarks to Criterion | lru bench | +348 −221 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua |
| 821 | feat: Add least (weighted) connections load balancing | load-balancing | +466 −1 | Không | sạch | Bỏ qua |
| 790 | Supporting smaller TCP_INFO shapes optionally relaxing get_opt_sized response validation with strict flag | core (TCP_INFO) | +20 −16 | Không | sạch | Bỏ qua: chỉ cần trên kernel cũ/không chuẩn |
| 769 | fix(FiFoQueues): Prevent evict race condition updating weights | tinyufo | +4 −4 | Có | sạch | Đã có tương đương: vendor đã áp #823 (cùng lỗi #768) → bỏ qua |
| 764 | HAProxy protocol receiver trait and data types | core (PROXY protocol) | +302 −0 | Có | xung đột: listeners/mod.rs, protocols/digest.rs | **Không backport nguyên bản** (302 dòng, xung đột listeners/mod.rs + digest.rs): dùng hướng #1003 (callback pre-TLS cho cả cleartext) + parser của edge, dữ liệu gắn qua SocketDigest::extensions (#1188) |
| 754 | Add path rewriting helpers to RequestHeader | http | +55 −0 | Không | sạch | Bỏ qua: helper |
| 751 | Add finish_downstream_session to ProxyHttp | proxy | +22 −10 | Không | sạch | Bỏ qua: hook mới |
| 750 | Add host() method to RequestHeader | http | +11 −0 | Không | sạch | Bỏ qua: helper |
| 749 | Add Debug impl for Session | proxy | +15 −0 | Không | sạch | Bỏ qua: Debug impl |
| 743 | Add export_keying_material support to pingora-rustls | rustls (EKM) | +108 −5 | Không | sạch | Bỏ qua |
| 742 | Document Prometheus crate version compatibility | docs | +16 −0 | Không | n/a (ngoài vendor) | Bỏ qua |
| 737 | Document HTTP/2 authority header behavior | docs | +16 −0 | Không | n/a (ngoài vendor) | Bỏ qua |
| 732 | replace dep `once_cell` with std library equivalent `LazyLock`/`OnceLock` | nhiều crate (once_cell) | +114 −110 | Không | xung đột: cache_control.rs, connectors/offload.rs, fast_timeout.rs, lib.rs, memory.rs, protocols/digest.rs, protocols/http/v1/server.rs, put.rs | Bỏ qua |
| 726 | Update mod.rs to add support for custom ServerConfig in RustTLS TlsSettings | core (rustls ServerConfig) | +46 −21 | Gián tiếp | xung đột: listeners/tls/rustls/mod.rs | Bỏ qua: đã có from_acceptor/from_selector |
| 713 | Fix Pingora forwarding Connection: closed to upstream, causing the co… | core, http, proxy (hop-by-hop) | +229 −10 | Có | xung đột: protocols/tls/boringssl_openssl/stream.rs, protocols/tls/digest.rs, protocols/tls/rustls/stream.rs, protocols/tls/s2n/stream.rs, proxy_h1.rs, proxy_h2.rs | Đã có: GHSA-vx4q (0.9.0) + edge tự lọc Connection/hop-by-hop |
| 693 | feat: Pass current runtime handle in ExecutionPhase::Running | core (runtime handle) | +63 −11 | Không | sạch | Bỏ qua |
| 687 | bug: basic peer error handling | core (BasicPeer) | +50 −11 | Không | xung đột: connectors/l4.rs | Bỏ qua: L4 peer, edge không dùng |
| 678 | Fix dead code warning on mac | core (macOS) | +1 −1 | Không | xung đột: connectors/l4.rs | Bỏ qua |
| 677 | Explain why http::HeaderValue::from_maybe_shared_unchecked is safe | core (comment) | +4 −2 | Không | xung đột: protocols/http/v1/client.rs | Bỏ qua |
| 648 | chore: adding an mtls example | ví dụ mTLS | +369 −2 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua |
| 646 | runtime: optimize NoStealRuntime initialization to prevent race condi… | runtime | +12 −12 | Gián tiếp | xung đột: lib.rs | Bỏ qua: chỉ tránh tạo thừa thread lúc khởi tạo NoSteal; 0358ae7 đã có |
| 632 | rustls TlsAcceptor allow using custom ResolvesServerCert on Listener | rustls (ResolvesServerCert) | +85 −40 | Gián tiếp | xung đột: lib.rs, listeners/mod.rs, listeners/tls/boringssl_openssl/mod.rs, listeners/tls/rustls/mod.rs | Bỏ qua: thay bằng from_selector |
| 630 | Allow using ring or aws-lc-rs as rustls crypto provider | rustls (ring/aws-lc) | +51 −15 | Gián tiếp | xung đột: connectors/tls/rustls/mod.rs, lib.rs | Bỏ qua: vendor đã chọn aws-lc-rs |
| 628 | Add toml config support | core (TOML conf) | +113 −24 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua |
| 599 | Feat: impl `rustls` server certificate bundle + SNI based resolver | rustls (SNI resolver) | +124 −29 | Gián tiếp | xung đột: lib.rs, listeners/tls/rustls/mod.rs | Bỏ qua: thay bằng from_selector |
| 590 | Add StreamMeta apis to get and reuse meta info of the stream | core, proxy (StreamMeta) | +226 −93 | Không | xung đột: apps/http_app.rs, apps/mod.rs, lib.rs, listeners/mod.rs, listeners/tls/boringssl_openssl/mod.rs, listeners/tls/rustls/mod.rs, protocols/tls/boringssl_openssl/server.rs, protocols/tls/noop_tls/mod.rs, protocols/tls/rustls/server.rs, protocols/tls/rustls/stream.rs, services/listening.rs | Bỏ qua: API lớn, xung đột |
| 576 | chore: update flate2 version & use zlib-rs | core (flate2) | +1 −1 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua |
| 569 | Fix `sfv` breaking changes | core (sfv) | +9 −9 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua: đã giải quyết |
| 567 | Add sni to the SSL session digest | core (SNI digest) | +9 −0 | Gián tiếp | xung đột: protocols/tls/boringssl_openssl/stream.rs, protocols/tls/digest.rs, protocols/tls/rustls/stream.rs | Bỏ qua: như #902 |
| 537 | feat: Docker buildx bake for debian and alpine | Docker | +37 −0 | Không | n/a (ngoài vendor) | Bỏ qua |
| 530 | feat: make ketama Node be generic | ketama | +54 −35 | Không | xung đột: lib.rs | Bỏ qua |
| 526 | cleanup: examples should use reexported clap dep | ví dụ | +7 −14 | Không | src sạch; Cargo.toml sửa tay | Bỏ qua |
| 525 | Add async modifier for ProxyHttp::response_body_filter and for ProxyHttp::upstream_response_body_filter | proxy (filter async) | +19 −14 | Không | xung đột: lib.rs, proxy_h1.rs, proxy_h2.rs | Bỏ qua: thay bằng 018abe0 trên main |
| 489 | fix: use vec instead of arr to avoid size check and add logging in unlink | core (transfer_fd) | +15 −8 | Gián tiếp | sạch | Bỏ qua: chỉ đổi buffer/log khi unlink; không phải lỗi |
| 482 | feature(blake3): add blake3 | cache (blake3) | +42 −38 | Không | xung đột: key.rs, variance.rs | Bỏ qua |
| 477 | Fixes #476: Correctly handle URI which contains hostname | http (absolute-form) | +12 −6 | Gián tiếp | xung đột: lib.rs | Đã có: #923 (baf4fe5) trong 0.9.0 |
| 461 | Pingora tutorial start added | tutorial | +7590 −0 | Không | n/a (ngoài vendor) | Bỏ qua |
| 425 | Fix Windows server shutdown | core (Windows) | +23 −3 | Không | xung đột: server/mod.rs | Bỏ qua |
| 405 | Add non-exiting methods and implement SIGHUP reload | core (SIGHUP reload) | +222 −55 | Gián tiếp | xung đột: server/mod.rs | Bỏ qua: edge reload bằng fd hand-over; xung đột server/mod.rs |
| 329 | Add session on ProxyHttp#new_ctx function | proxy (new_ctx) | +16 −15 | Không | xung đột: lib.rs, protocols/ssl/mod.rs | Bỏ qua |
| 194 | Implement smooth weighted round-robin balancing for pingora. | load-balancing | +132 −50 | Không | xung đột: selection/weighted.rs | Bỏ qua |
| 167 | docs: fix example in ctx.md | docs | +2 −2 | Không | n/a (ngoài vendor) | Bỏ qua |
| 153 | feat: Implement a shutdown signal listener function | core (shutdown signal) | +94 −45 | Gián tiếp | xung đột: server/mod.rs | Bỏ qua: đã có ShutdownSignalWatch |
| 141 | feat: added uds support for ketama && load-balancing | ketama/LB (UDS) | +156 −58 | Không | xung đột: lib.rs, protocols/l4/socket.rs, selection/consistent.rs | Bỏ qua |
| 104 | timeout: use SeqCst consistently to operate on the clock_watchdog variable | timeout | +1 −1 | Gián tiếp | sạch | Tuỳ chọn, 1 dòng: Relaxed→SeqCst cho clock_watchdog; không có lỗi quan sát được |
| 52 | opt: use gcd to reduce memory overhead | load-balancing | +19 −2 | Không | sạch | Bỏ qua |

## 4. PR đã gộp chưa phủ

### 4a. Có trong 0.9.1 (gộp nhóm)

118 PR, đã có trong 0.9.1 (phần lớn là các PR "Sync internal"/phát hành và CI): #3 #73 #86 #108 #124 #135 #140 #151 #172 #173 #184 #185 #203 #204 #211 #219 #221 #238 #242 #246 #257 #267 #268 #280 #281 #282 #300 #301 #310 #323 #324 #338 #340 #341 #348 #351 #353 #361 #364 #369 #375 #382 #391 #393 #394 #409 #410 #422 #423 #424 #435 #436 #437 #438 #443 #444 #448 #451 #452 #458 #479 #494 #496 #497 #516 #518 #521 #522 #529 #531 #532 #538 #544 #559 #586 #592 #600 #609 #634 #642 #650 #659 #665 #681 #682 #691 #701 #702 #710 #715 #720 #730 #759 #770 #771 #777 #782 #794 #803 #806 #830 #839 #842 #850 #854 #864 #869 #871 #879 #893 #904 #918 #939 #940 #953 #977 #1001 #1101.

### 4b. Sync không có trong 0.9.1

| PR | Gộp | Tiêu đề | Số commit | Trạng thái |
|---|---|---|---|---|
| 1008 | 2026-09-11 (giữa 0.9.0 và 0.9.1) | Sync internal, 2026-09-11 | 5 | Commit đã được tài liệu cũ rà trừ các commit ở bảng 4c |
| 1052 | 2026-10-19 (giữa 0.9.0 và 0.9.1) | Sync internal, 2026-10-16 | 24 | Commit đã được tài liệu cũ rà trừ các commit ở bảng 4c |
| 1068 | 2026-10-24 (giữa 0.9.0 và 0.9.1) | Sync internal, 2026-10-23 | 7 | Commit đã được tài liệu cũ rà trừ các commit ở bảng 4c |
| 1095 | 2026-10-31 (giữa 0.9.0 và 0.9.1) | Sync internal 2026-10-30 | 15 | Commit đã được tài liệu cũ rà trừ các commit ở bảng 4c |
| 1113 | 2026-11-09 (sau 0.9.1) | Sync internal 2026-11-6 | 16 | Commit đã được tài liệu cũ rà trừ các commit ở bảng 4c |
| 1136 | 2026-11-23 (sau 0.9.1) | Sync 2026-11-20 | 8 | Commit đã được tài liệu cũ rà trừ các commit ở bảng 4c |
| 1161 | 2026-12-07 (sau 0.9.1) | Sync 2026-11-25 | 25 | Commit đã được tài liệu cũ rà trừ các commit ở bảng 4c |

### 4c. Commit trong các sync trên chưa được tài liệu cũ nhắc

| Commit | Sync | Nội dung | Có trong vendor? | Khuyến nghị |
|---|---|---|---|---|
| 10a8345 | #1052 | Ignore empty writes in chunked encoding (sửa #935) | **Không** (chỉ có chặn ở lớp proxy) | **Backport** — mục 2.3 |
| 5b30d71 | #1068 | Bộ đệm L4 dung lượng 0 với tokio 1.54 (panic khi accept/connect) | Có (cherry-pick 572e044 trong 0.9.1; lock dùng tokio 1.54.2) | Không cần |
| 8d1adda | #1095 | zstd 0.14.3 (RUSTSEC-2026-0403) | Có (daaabc1 trong 0.9.1; lock zstd 0.14.5) | Không cần |
| e479d66 | #1095 | Tokio unstable cho docs.rs | Có (96e9abd) | Không cần |
| 962a6b6, 84f21ee, 6502a63 | #1052/#1068/#1095 | Bỏ qua advisory bắc cầu trong cargo-audit | Không liên quan | Không cần |
| 34bda86 | #1161 | pingora-rustls dùng provider aws-lc-rs | Có tương đương (vendor tự chuyển aws-lc-rs, ưu tiên X25519MLKEM768); fingerprint chứng chỉ vẫn dùng `ring::digest` | Tuỳ chọn: đổi sang `aws_lc_rs::digest` (ring vẫn bị kéo bởi quinn-proto/rustls-webpki) |
| b44baef | #1113 | `HttpPeer::new` trả `Result` thay vì panic (PR #577) | Không | Bỏ qua: đổi API; edge truyền SocketAddr đã parse (`src/server.rs`) nên không panic |
| 66c1364 | #1136 | TODO lingering close khi đóng phiên HTTP/1 | — | Ghi nhận — mục 2.9 |
| 62b3227 | #1052 | Tuỳ chọn runtime profiling Dial9 | Không | Bỏ qua |
| 327cc69, 27e90f9, 1f59e57 | #1052 | pingora-lru (peek, lỗi serialize) | Không | Bỏ qua: crate không dùng |
| 95857fe, c0521b3 | #1095/#1161 | Build illumos/Solaris, Windows 32-bit | Không | Bỏ qua |
| bfb9c1f, 3658daf, 7010f0d, a884c5b, 9b88c0f, 1b0a4b9, d316bab, a710680, f2fca31, e55d680, 9865123, 1f0925b | nhiều | Chỉ test | — | Bỏ qua |
| 952b5ca, 3e20414, 623e163, b559294, 3f87e92, 4aa2e5a, bc4bdf8 | nhiều | CI / clippy | — | Bỏ qua |
| 23d4360, c261234, 4f20393, 5825456, 40e1d17, 037d47e, 16b6b19, ffeda87 | nhiều | Tài liệu | — | Bỏ qua |

## 5. PR đóng không gộp

### 5a. Xem riêng (crate edge dùng, tiêu đề sửa lỗi/bảo mật)

| # | Tiêu đề | Crate | Lỗi còn trong vendor? | Thay thế / ghi chú |
|---|---|---|---|---|
| 1060 | fix(core): avoid zero-capacity BufStream panic with Tokio 1.54 | core (L4 buffer) | Không | Tokio 1.54 panic khi BufStream capacity 0 → sửa bằng 5b30d71/572e044, có trong 0.9.1; vendor có BufferedStream (lock dùng tokio 1.54.2) |
| 1026 | Avoid panic tracing a non-UTF-8 raw response header | core (trace H1) | Không | a554e71 đã backport (v1.3.0) |
| 1012 | Wire-up upgrade_sock_connect_accept_max_retries | core (hand-over) | Không | upgrade_sock_connect_accept_max_retries đã được nối dây trong transfer_fd của vendor |
| 995 | Report downstream connection lifetime through a listener Tracer | core (Tracer) | Không áp dụng | 4a9d66d trên main; tính năng, đã xét ở tài liệu cũ |
| 983 | timeout: prevent lost wakeup in TimerStub::poll | timeout | Không | TimerStub lost wakeup: 18cf8ddb đã vendored |
| 982 | fix(runtime): do not hand a thread a shut-down no-steal runtime | runtime | Không | 0358ae7 đã vendored |
| 969 | Shard the HttpProxy shutdown Notify to cut lock contention | proxy (shutdown Notify) | Không | b01edce, có trong 0.9.0 |
| 960 | Close the transfer socket and set CLOEXEC on received listener fds | core (fd hand-over leak) | Không | Có trong 0.9.0; vendor đóng fd accept (OwnedFd) + MSG_CMSG_CLOEXEC |
| 944 | Make H2 response header reads cancellation safe | core (h2 client) | Không áp dụng | Landed qua #977 (0.9.0); chỉ h2 upstream |
| 942 | Add Acceptor::from_server_config for runtime-built rustls ServerConfig | core (rustls Acceptor) | Không áp dụng | Edge có Acceptor::from_selector riêng |
| 936 | fix: don't emit the chunked terminator for zero-length body writes | core (chunked write) | Một phần | Bản sửa 10a8345 KHÔNG có trong 0.9.1; vendor chặn ở lớp proxy (send_body_to1 bỏ chunk rỗng) nên đường H2→H1 an toàn; khuyên backport 10a8345 làm lớp phòng thủ (áp sạch body.rs) |
| 923 | Accept CONNECT and absolute-form request-targets (RFC 9112 §3.2) | core, http (absolute-form) | Không | baf4fe5 trong 0.9.0; edge có thêm RawTarget riêng |
| 912 | fix: support CONNECT and absolute-form parsing with http >= 1.4.1 | core (CONNECT/http 1.4.1) | Không | Thay bởi #923 |
| 911 | proxy_h2: acknowledge downstream RST_STREAM while the upstream request-body write is blocked | proxy (H2→H2 RST) | Không áp dụng | Chỉ h2 upstream |
| 908 | TlsAcceptCallbacks support for rustls backend | rustls (TlsAcceptCallbacks) | Không áp dụng | Thay bởi from_selector của edge |
| 903 | Apply safe-by-default H2Options on HTTP/2 handshake | core (H2Options mặc định) | Không | GHSA-7gpj sửa ở 0.8.1 (giới hạn header list + concurrent streams) |
| 899 | Add an optional idle timeout for downstream HTTP/2 connections | core (h2 idle timeout) | Không | Landed qua #977: HttpServerOptions::h2_idle_timeout có trong vendor (edge chưa đặt – xem mục Cần hành động) |
| 894 | Escape bracket query chars in HTTP/1 request lines | core (escape [ ]) | Không | httparse 1.10 nhận [ ]; edge đổi Uri lỗi sang bản percent-encoded (RawTarget::Lossy) |
| 885 | Return rustls listener FIPS failures as errors | rustls (FIPS) | Không áp dụng | FIPS không dùng |
| 876 | Support HTTP/1.1 request pipelining on the downstream session | core (pipelining H1) | Không | Accepted, vào bản phát hành trước 0.9.0 |
| 870 | flush pingora stream immediately | core (flush upgraded body) | Không | Body writer until-close của vendor đã flush sau mỗi lần ghi (websocket close frame không bị giữ) |
| 867 | Add H1 same-connection redirect follow-up | proxy (redirect H1) | Không áp dụng | Tính năng, bị từ chối |
| 840 | fix(security): patch 4 medium-severity vulnerabilities | core, http (4 lỗi medium) | Không | Upstream nhận xử lý nội bộ; phần liên quan đã vào 0.8.x/0.9.0 (GHSA 2026-03, 2026-10) |
| 836 | Add abort_on_close functionality to HTTP session handling | core (abort_on_close) | Không | 63c5f21 có trong 0.9.1 |
| 826 | fix: skip h2c preface detection on TLS streams | core (h2c trên TLS) | Không | Vào qua #842 (0.9.1) |
| 810 | fix: don't use all permissions for socket | core (quyền socket hand-over) | Không | Panic fchmodat dưới systemd RestrictSUIDSGID; vào qua #830/b85f724 — vendor dùng 0o666 |
| 799 | Add pre-TLS processing hook for PROXY protocol support and expose methods for HTTP2 shutdown | core (pre-TLS hook) | Một phần | PreTlsProcess có trong 0.9.1 nhưng chỉ chạy với listener TLS → #1003 |
| 795 | feat: Implement per-peer CA support in TLS configuration | core (CA theo peer) | Không áp dụng | Accepted; edge tắt verify upstream |
| 781 | Fix wrong log-level when FD transfer is failed at once | core (log hand-over) | Không | 47613cc đã backport |
| 763 | Client hello fixes | core (client hello, fork) | Không áp dụng | PR nhầm fork |
| 761 | fix: Client Hello extraction fix | core (client hello, fork) | Không áp dụng | PR nhầm fork |
| 757 | Proxy protocol fix | core (PROXY, fork) | Không áp dụng | PR nhầm fork |
| 747 | Handle proxy protocol | core (PROXY, fork) | Không áp dụng | PR nhầm fork |
| 746 | feat: add IP_TRANSPARENT and SO_MARK socket options for TPROXY mode | core (TPROXY) | Không áp dụng | Không dùng IP_TRANSPARENT |
| 741 | Fix chunked encoding terminator parsing | core (chunked terminator) | Không | a88d048 có trong 0.9.1 |
| 734 | Strip hop-by-hop headers in H1 upstream proxy | proxy (hop-by-hop) | Không | GHSA-vx4q sửa ở 0.9.0 + edge tự lọc |
| 733 | Fix shutdown sleeping twice for graceful timeout | core (shutdown ngủ 2 lần) | Không | 6f15714 trong 0.9.0 |
| 718 | Fix H1 proxy deadlock when upstream ignores request body | core, proxy (deadlock body) | Không rõ | PR nhầm fork, không có issue; không tái hiện được từ mô tả |
| 716 | feat: add support for verify_cert and verify_hostname using rustls | rustls (verify) | Không | verify_cert/verify_hostname rustls có trong 0.9.x (+#1154 vendored) |
| 712 | Make downstream read timeout configurable | core (downstream read timeout) | Không | Edge tự đặt read timeout (3c69672); #507 đã accepted |
| 643 | Add config option for so_reuseport | core (SO_REUSEPORT) | Không | Accepted |
| 617 | Read body without discard | core (body discard) | Không | 03c2f68 trong 0.9.1 |
| 615 | Try to fix sticky header in HTTP/1 | core (1xx dính gói) | Không | 29c9f7b trong 0.9.1 |
| 543 | Fixes issue where if TLS client never sends any bytes, hangs forever | core (TLS handshake treo) | Không | Có timeout handshake downstream (services/listening.rs) |
| 541 | Fixes broken Keep-alive: Persist `keepalive_timeout` between requests on same stream | core, proxy (keepalive_timeout) | Không | 6f44ac7 trong 0.9.1 |
| 539 | Fixes HTTP1 client reads to properly timeout | core (H1 client read timeout) | Không | Accepted |
| 480 | Fix deadloop if proxy_handle_upstream exit early than proxy_handle_downstream | proxy (deadloop) | Không | Code 98bdb52 có trong vendor (proxy_h1 maybe_finished) |
| 434 | fix: max_streams in ConnectionRefInner is not synced | core (h2 max_streams) | Không áp dụng | Chỉ h2 upstream |
| 415 | shutdown h2 connection gracefully with GOAWAYs | core (h2 GOAWAY) | Không | Accepted; aece993 (drain stream khi shutdown) trong 0.9.1 |
| 389 | shutdown h2 connection gracefully with GOAWAYs | core (h2 GOAWAY) | Không | Như #415 |
| 345 | Fix h2 request_summary | core (h2 request_summary) | Không | Accepted |
| 312 | Fixes #311 - Make timeouts Sync | timeout (Sync) | Không | Accepted |
| 289 | Fixed `Session::write_response_header_ref` bypassing downstream modules | proxy (write_response_header_ref) | Không | Vendor gọi write_response_header (qua module) |
| 286 | Fixes #233 – Set `Vary` response header when compression is enabled | core (Vary khi nén) | Không áp dụng | Edge tự gzip |
| 97 | Do not sleep after calling Runtime::shutdown_timeout | core (shutdown sleep) | Không | Thay bởi #733 |

### 5b. Gom nhóm

| Nhóm | Số | Các PR | Kết luận |
|---|---|---|---|
| Tính năng / ergonomics khác (đã gộp nội bộ nếu có nhãn Accepted, hoặc bị từ chối) | 86 | #1090 #1066 #1021 #968 #915 #896 #890 #877 #872 #858 #820 #819 #811 #793 #784 #765 #756 #753 #752 #745 #744 #740 #738 #736 #729 #705 #695 #684 #683 #680 #679 #675 #671 #663 #605 #577 #562 #536 #524 #514 #512 #511 #507 #493 #488 #487 #484 #471 #416 #412 #390 #387 #367 #336 #333 #327 #308 #284 #277 #272 #271 #247 #218 #217 #216 #215 #214 #209 #205 #177 #176 #175 #170 #149 #146 #136 #131 #100 #99 #71 #68 #63 #36 #33 #24 #21 | Không có lỗi cần vá; phần Accepted có trong 0.9.1 hoặc trong 100 commit main đã rà |
| Tài liệu / typo / ví dụ | 84 | #1067 #898 #897 #828 #825 #812 #808 #731 #717 #657 #651 #645 #640 #613 #579 #548 #515 #495 #485 #433 #402 #371 #368 #360 #356 #330 #326 #274 #273 #262 #244 #198 #179 #168 #142 #128 #123 #120 #117 #116 #112 #103 #102 #101 #96 #90 #88 #72 #70 #69 #64 #62 #60 #59 #58 #57 #55 #54 #53 #50 #49 #48 #46 #44 #43 #42 #39 #38 #35 #34 #32 #27 #26 #22 #20 #19 #15 #11 #10 #9 #8 #7 #6 #4 | Không ảnh hưởng code edge |
| Phụ thuộc / CI / nền tảng | 56 | #1088 #1073 #997 #985 #972 #966 #962 #950 #914 #881 #863 #855 #845 #824 #817 #809 #798 #797 #767 #760 #755 #739 #735 #708 #707 #697 #612 #610 #597 #593 #572 #534 #528 #456 #454 #429 #414 #413 #399 #396 #346 #344 #248 #239 #197 #83 #82 #81 #80 #79 #78 #77 #76 #75 #74 #28 | Edge tự quản Cargo.lock; nền tảng ngoài Linux không dùng |
| Crate edge không dùng (cache, lru, LB, limits, tinyufo, header-serde) | 29 | #1138 #1107 #1041 #1036 #949 #891 #884 #833 #816 #711 #652 #649 #554 #549 #510 #442 #380 #325 #304 #269 #208 #174 #165 #130 #111 #93 #18 #16 #13 | Không áp dụng (TinyUFO: các bản vá liên quan đã vendored theo tài liệu cũ) |
| PR nhầm fork / đồng bộ / không liên quan | 7 | #974 #922 #907 #849 #339 #322 #193 | Không áp dụng |

## 6. Issue đã đóng

Tất cả 277 issue chưa phủ đều đóng trước 0.9.1 (03/11/2026): đã sửa trong bản phát hành hoặc upstream từ chối/đóng vì stale. Lưu ý: issue đóng sau 09/09/2026 được sửa trên `main` có thể không nằm trong 0.9.1 (xem mục 1) — các mục bảo mật/crash/leak dưới đây đã được kiểm tra trực tiếp trên mã vendored.

### 6a. Bảo mật / crash / leak — kiểm tra riêng

| # | Nội dung | Lỗi còn trong vendor? | Bằng chứng |
|---|---|---|---|
| 961 | RUSTSEC-2026-0253 lru | Không | Lock: lru 0.18.5 |
| 959 | Rò fd khi hand-over + thiếu CLOEXEC | Không | #960 trong 0.9.0; vendor dùng OwnedFd + MSG_CMSG_CLOEXEC |
| 945 | Smuggling CL.TE/TE.CL (0.8.0) | Không | Hành vi đúng RFC 9112 §6.3: TE thắng, bỏ Content-Length, tắt keepalive (server.rs) – kiểm tra trong vendor |
| 935 | Chunked terminator ghi 2 lần (H2→H1) | Không (đường proxy) | 0.9.1 chặn chunk rỗng ở send_body_to1; 10a8345 (lớp codec) chưa có → backport phòng thủ |
| 934 | Panic khi retry sau timeout header H2 | Không áp dụng | Chỉ h2 upstream; #977 (0.9.0) |
| 917 | DerefMut RequestHeader phá tính nhất quán | Không | Accepted, 0.9.0 |
| 910 | H2→H2 không thấy RST_STREAM | Không áp dụng | h2 upstream |
| 909 | CONNECT/absolute-form lỗi với http ≥1.4.1 | Không | #923 trong 0.9.0 |
| 888 | RUSTSEC-2025-0069 daemonize | Không | Không còn trong lock |
| 868 | RUSTSEC-2026-0104 panic CRL (rustls-webpki) | Không | Lock: rustls-webpki 0.103.17 (≥0.103.13) |
| 865 | H2 graceful shutdown bỏ stream đang chạy | Không | aece993 trong 0.9.1 (accept loop drain) |
| 860 | RUSTSEC-2026-0099 name constraints wildcard | Không | 0.103.17 ≥ 0.103.12 |
| 859 | RUSTSEC-2026-0098 name constraints URI | Không | 0.103.17 ≥ 0.103.12 |
| 813 | Như #727 (trùng) | Không | #733 |
| 807 | RUSTSEC-2026-0009 time stack exhaustion | Không | Lock: time 0.3.55 (≥0.3.47) |
| 773 | RUSTSEC-2025-0134 rustls-pemfile | Còn | rustls-pemfile 2.2.0 vẫn trong lock (xem mục RUSTSEC) |
| 727 | Shutdown luôn ngủ hết graceful timeout | Không | #733 (0.9.0) |
| 706 | Chuyển tiếp header Connection lên upstream | Không | GHSA-vx4q (0.9.0) + edge tự lọc |
| 699 | RUSTSEC-2025-0069 (trùng) | Không | Như #888 |
| 668 | Chunked kết thúc lặp (cache) | Không áp dụng | pingora-cache |
| 658 | Treo khi sửa body trong request_body_filter | Không | Hướng dẫn dùng (sửa header CL/TE) |
| 635 | Busy loop khi đọc chunked body | Không | a3230bb trong 0.9.1 |
| 616 | Bỏ dữ liệu khi peer gửi thừa | Không | 03c2f68/60a7bcc trong 0.9.1 |
| 603 | Đọc chunked body sai | Không | a88d048 trong 0.9.1 |
| 596 | Nhiều response trong một gói TCP | Không | 29c9f7b trong 0.9.1 |
| 558 | H2 stream CANCEL | Không | c0fa506 trong 0.9.1 |
| 557 | RUSTSEC-2025-0014 humantime | Không | Không còn trong lock |
| 540 | set_keepalive(Some(0)) treo | Không | 6f44ac7 trong 0.9.1 |
| 502 | Panic khi bind lỗi | Có (thiết kế) | Đóng vì stale; Pingora vẫn panic khi không bind được – edge kiểm tra cấu hình trước khi chạy |
| 475 | Deadloop proxy_handle_downstream | Không | Code 98bdb52 có trong vendor |
| 406 | TinyUFO không xử lý va chạm hash | Có (thiết kế) | Upstream chấp nhận: khoá = u64 hash; edge dùng TinyUFO làm chỉ mục cache → nên so khoá đầy đủ ở tầng edge |
| 320 | H2 stream PROTOCOL_ERROR | Không rõ | Không tái hiện được |
| 309 | Ví dụ gateway chuyển nhiều Content-Length | Không | eef3576 trong 0.9.1 |
| 307 | Websocket invalid frame header | Không rõ | Đóng stale; logic websocket đã đổi |
| 305 | Lỗi khi client đóng sớm (netcat) | Không | set_abort_on_close (63c5f21) |
| 296 | Crit: FD mismatch | Không | 2ff09e7 trong 0.9.1 |
| 255 | Websocket đứt sau ~30 s | Không rõ | Đóng; edge đặt proxy_read_timeout riêng cho websocket |
| 150 | RUSTSEC-2021-0145 atty unaligned read | Không | atty không còn trong lock |
| 85 | RUSTSEC-2021-0145 (trùng) | Không | Như #150 |
| 84 | RUSTSEC-2021-0139 ansi_term | Không | Không còn trong lock |

### 6b. Gom nhóm

| Nhóm | Số | Các issue |
|---|---|---|
| Hỏi đáp / stale | 108 | #989 #846 #801 #796 #766 #719 #696 #692 #689 #688 #672 #670 #655 #654 #644 #638 #637 #629 #608 #606 #583 #582 #578 #575 #574 #573 #564 #563 #561 #556 #555 #542 #505 #504 #500 #464 #455 #449 #445 #441 #431 #427 #420 #411 #403 #400 #398 #392 #384 #372 #350 #343 #337 #335 #332 #319 #318 #313 #303 #299 #298 #294 #293 #292 #291 #290 #285 #278 #260 #259 #256 #252 #251 #250 #245 #243 #240 #231 #227 #224 #223 #206 #190 #188 #180 #169 #166 #157 #155 #152 #148 #147 #145 #143 #139 #138 #129 #127 #121 #115 #114 #91 #61 #37 #25 #23 #2 #1 |
| Lỗi/tính năng khác (đã sửa hoặc đã có trong bản phát hành) | 75 | #1046 #1034 #979 #967 #964 #916 #905 #844 #837 #805 #792 #791 #787 #783 #780 #728 #724 #723 #685 #669 #660 #631 #618 #604 #565 #551 #535 #519 #508 #457 #446 #430 #404 #401 #397 #395 #388 #385 #383 #378 #359 #358 #357 #352 #349 #311 #306 #288 #279 #270 #264 #263 #261 #249 #241 #235 #233 #229 #228 #226 #220 #201 #196 #192 #191 #181 #126 #118 #106 #105 #98 #89 #67 #66 #29 |
| Build / phụ thuộc / phát hành | 22 | #986 #965 #943 #913 #822 #818 #814 #785 #778 #666 #595 #585 #580 #468 #355 #342 #254 #207 #199 #156 #113 #30 |
| Tài liệu / ví dụ | 17 | #827 #469 #432 #377 #370 #363 #295 #287 #234 #134 #65 #56 #45 #31 #14 #12 #5 |
| Crate/tính năng edge không dùng | 15 | #1035 #878 #560 #501 #467 #419 #407 #362 #283 #275 #265 #236 #186 #164 #163 |

Issue liên quan K8s/edge nên đọc: #505 (readiness khi graceful shutdown → PR #1106), #359 (service discovery consul/k8s, Long Term Goal), #263 (Ingress Controller/Gateway), #138 (upstream là ClusterIP → gần như mọi request vào một endpoint do pool keepalive; dùng headless Service + phân giải DNS định kỳ của edge), #724 (thêm cổng nghe không downtime), #357/#719/#606 (hành vi shutdown/grace period), #1034 (quan sát pool connector).

## 7. Issue theo dõi RUSTSEC (đang mở)

| # | Advisory | Crate (bản nêu trong issue) | Trong Cargo.lock của edge | Bản sửa | Khuyến nghị |
|---|---|---|---|---|---|
| 856 | RUSTSEC-2026-0097 (unsound, logger tuỳ biến + `rand::rng()`) | rand 0.8.5 | rand 0.8.8 và 0.10.5 | ≥0.10.1, ^0.9.3, ^0.8.6 | Đã an toàn: cả hai bản trong lock đều ở dải đã vá |
| 843 | RUSTSEC-2026-0049 (CRL distribution point) | rustls-webpki 0.101.7 | rustls-webpki 0.103.17 | ≥0.103.10 | Đã an toàn; 0.101 không có trong lock (edge cũng tắt verify upstream) |
| 788 | RUSTSEC-2026-0002 (IterMut Stacked Borrows) | lru 0.14.0 | lru 0.18.5 (qua pingora-pool, pingora-cache) | ≥0.16.3 | Đã an toàn (RUSTSEC-2026-0253 cũng đã vá ở 0.18.x) |
| 772 | RUSTSEC-2025-0134 (unmaintained) | rustls-pemfile 1.0.4 | rustls-pemfile 2.2.0 (qua pingora-rustls, rustls-native-certs 0.7.3) | không có | Thấp: không có lỗ hổng; PR #1011 + nâng rustls-native-certs khi tiện |
| 553 | RUSTSEC-2024-0436 (paste unmaintained) | paste 1.0.15 | Không có | không có | Không cần |
| 552 | RUSTSEC-2024-0437 (protobuf đệ quy) | protobuf 2.28.0 | Không có (feature prometheus/protobuf không bật) | ≥3.7.2 | Không cần |
| 533 | RUSTSEC-2025-0007 (ring unmaintained) | ring 0.17.10 | ring 0.17.14 (pingora-rustls, quinn-proto, rustls-webpki) | advisory đã rút (withdrawn 22/02/2025) | Không cần |
| 463 | RUSTSEC-2024-0388 (derivative unmaintained) | derivative 2.2.0 | derivative 2.2.0 (pingora-core, pingora-load-balancing) | không có | Thấp: proc-macro lúc build, không chạy ở runtime |
| 450 | RUSTSEC-2024-0375 (atty unmaintained) | atty 0.2.14 | Không có | không có | Không cần |
| 373 | RUSTSEC-2024-0370 (proc-macro-error unmaintained) | proc-macro-error 1.0.4 | Không có | không có | Không cần |
| 158 | RUSTSEC-2024-0320 (yaml-rust unmaintained) | yaml-rust 0.4.5 | Không có (nhưng serde_yaml 0.9.34 → unsafe-libyaml, RUSTSEC-2024-0449) | không có | Thấp: PR #1117 nếu muốn sạch cảnh báo |

Hai issue mở còn lại: #1208 (lỗi của PR #1209 — mục 2.1), #1210 (tăng tốc ketama — bỏ qua).

## 8. Discussion

Repo chỉ có 50 discussion (GraphQL `totalCount` = 50) và tất cả đã có dòng trong tài liệu cũ; bảng dưới chỉ để đối chiếu nhanh, đánh dấu mục hữu ích cho edge chạy trên K8s.

| # | Tiêu đề | Loại | Ghi chú |
|---|---|---|---|
| 1183 | Pingora Proxy Manager — a self-hosted management panel built on Pingora | Giới thiệu dự án | Không có lỗi cần vá |
| 1111 | A file system cache implementation for Pingora | Giới thiệu dự án | Không có lỗi cần vá |
| 1099 | Technical write-up for CVE-2026-105299 | Hỏi đáp | CVE-2026-105299 — đã sửa ở 0.9.0 |
| 1093 | Plans to move the rustls backend out of experimental? | Hỏi đáp | rustls ra khỏi experimental — liên quan, đã xử lý TODO phía client |
| 900 | Fallible BackgroundService | Hỏi đáp | Hỏi đáp, không có lỗi |
| 886 | Use TangleGuard to show the internal code structure | Giới thiệu dự án | Không có lỗi cần vá |
| 835 | Looking for review help on community-maintained features | Thông báo | Không có lỗi cần vá |
| 802 | Pingora Guide | Giới thiệu dự án | Không có lỗi cần vá |
| 789 | Use of threads and version | Hỏi đáp | Hỏi đáp, không có lỗi |
| 774 | How to Create an HttpPeer with Rustls and Self-Signed Certificates | Hỏi đáp | Hỏi đáp, không có lỗi |
| 762 | if early_request_filter  can return Result<bool>,just like request_filter? | Hỏi đáp | Hỏi đáp, không có lỗi |
| 725 | More flexible load balancer selector | Ý tưởng | Ý tưởng selector LB — không áp dụng |
| 722 | Is there anyone willing to do mentoring? | Hỏi đáp | Hỏi đáp, không có lỗi |
| 714 | Reverse Proxy Similar to [máy chủ cổ điển] | Hỏi đáp | Hỏi đáp, không có lỗi |
| 709 | Unit testing proxy | Hỏi đáp | Hỏi đáp, không có lỗi |
| 700 | How to use pingora cache | Hỏi đáp | Hỏi đáp, không có lỗi |
| 698 | LB: set a backend health | Hỏi đáp | Health LB — edge không dùng LB của Pingora |
| 664 | Failed to send upstream header to pipe cause: channel closed | Hỏi đáp | Hỏi đáp, không có lỗi |
| 662 | "Upstream" vs. "Downstream" Terminology | Hỏi đáp | Hỏi đáp, không có lỗi |
| 661 | ProxyHttp and websocket proxy | Hỏi đáp | Hỏi đáp, không có lỗi |
| 656 | Feature Request: Investigate JA4 Fingerprint Calculation via SSL/TLS Handshake Data in Pingora | Hỏi đáp | Ý tưởng JA4 fingerprint — có thể hữu ích cho WAF edge (ClientHello đã có trong selector) |
| 641 | Pattern for dynamically adding new listeners/services | Chung | **Hot reload:** thêm listener/service động — Pingora không hỗ trợ, cần restart/hand-over |
| 639 | Stop pingora in background service | Hỏi đáp | Hỏi đáp, không có lỗi |
| 633 | `request_body_filter` not working in `HttpModule` | Hỏi đáp | Hỏi đáp, không có lỗi |
| 627 | I got error "UnsupportedCertVersion" when using rustls. | Hỏi đáp | Hỏi đáp, không có lỗi |
| 620 | How to implement health checking (readiness, liveness) for pingora server? | Hỏi đáp | **K8s:** readiness/liveness — edge tự có endpoint; khi drain cần readiness báo lỗi trước (xem #1106) |
| 614 | Which trait for implementing websockets inside pingora? | Hỏi đáp | Hỏi đáp, không có lỗi |
| 589 | Pingora memory cache types | Ý tưởng | Không có lỗi cần vá |
| 584 | Stopping a daemon via cli | Hỏi đáp | Hỏi đáp, không có lỗi |
| 581 | Getting "Connection refused" when connects ARE successfull | Hỏi đáp | Hỏi đáp, không có lỗi |
| 550 | Easier way to return grpc (h2c) status in response in `request_filter`? | Hỏi đáp | Hỏi đáp, không có lỗi |
| 520 | rustls ready for production? | Hỏi đáp | rustls cho production — edge đã dùng |
| 517 | Broadcasting a request to multiple upstreams | Hỏi đáp | Broadcast tới nhiều upstream — không áp dụng |
| 503 | Simple Reverse Proxy Doesn't Work (HTTP/1.1 502 Bad Gateway) | Hỏi đáp | Hỏi đáp, không có lỗi |
| 490 | I want to find the best practices for recording access logs in Pingora. | Hỏi đáp | **Metrics/log:** best practice access log — edge có log riêng |
| 486 | ssl hw offloading | Hỏi đáp | Offload SSL phần cứng — không áp dụng |
| 478 | Pass redis connection to HttpProxy | Hỏi đáp | Hỏi đáp, không có lỗi |
| 472 | Downstream handshake error TLSHanshakeFailure context: TLS accept() failed: unexpected EOF | Hỏi đáp | Lỗi handshake do client đóng sớm — log, không phải lỗi |
| 459 | Relationship between ServerApp and ProxyHttp | Hỏi đáp | Hỏi đáp, không có lỗi |
| 453 | The purpose of the examples folders | Chung | Không có lỗi cần vá |
| 440 | How to do upgrades in a containerized environment | Hỏi đáp | **K8s:** nâng cấp trong container — fd hand-over không dùng được giữa pod; dùng rolling update + preStop |
| 439 | How Do you Dynamically Add and Remove Backends from upstream without shutting down the pingora http service? | Hỏi đáp | **Service discovery:** thêm/bớt backend động — edge có upstream riêng + phân giải DNS định kỳ |
| 428 | How does pingora implement zero downtime reload? | Hỏi đáp | **K8s/hot reload:** cơ chế zero-downtime bằng chuyển fd — edge đã dùng trên máy đơn |
| 426 | issue | Hỏi đáp | Hỏi đáp, không có lỗi |
| 418 | whats the performance penalty like for read/write in compact mode for tinyufo? | Hỏi đáp | Hỏi đáp, không có lỗi |
| 417 | How to Add Custom CLI Flags/Options? | Hỏi đáp | Hỏi đáp, không có lỗi |
| 379 | Evaluate using Profile-Guided Optimization (PGO) | Ý tưởng | Không có lỗi cần vá |
| 376 | Runtime flavours | Hỏi đáp | Hỏi đáp, không có lỗi |
| 366 | Retrieve an entry from pingora-lru | Hỏi đáp | Hỏi đáp, không có lỗi |
| 365 | How to setup a multi-node pingora cluster ? | Hỏi đáp | **K8s:** cluster nhiều node — Pingora không có trạng thái chia sẻ; edge tự lo (cache/limit theo pod) |

