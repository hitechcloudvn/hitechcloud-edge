# hitechcloud-edge

Webserver/reverse proxy của HiTechCloud, viết bằng Rust trên nền [Pingora](https://github.com/cloudflare/pingora). Chạy production trên cổng 80/443 từ ngày 14/12/2026. Cấu hình nằm ở `/etc/hitechcloud-edge/hitechcloud-edge.conf` (cú pháp khối `http { server { location … } }`).

## Tính năng

| Nhóm | Chi tiết |
|---|---|
| Cấu hình | server/location, rewrite, if, return, error_page, map, geo, geoip2, proxy_pass, FastCGI, file tĩnh, upstream (có health check chủ động), auth_basic, limit_req/limit_conn, gzip, sub_filter, realip, charset, underscores_in_headers, log_format/access_log, fastcgi_cache/proxy_cache (TinyUFO) |
| TLS | rustls + aws-lc-rs; trao đổi khoá **hậu lượng tử X25519MLKEM768** ưu tiên; chỉ AEAD; TLS 1.2/1.3; chọn chứng chỉ theo SNI; mTLS; HTTP/2 |
| HTTP/3 | QUIC (quinn + h3) trên `listen … quic`, TLS 1.3, cùng engine xử lý request; Alt-Svc chỉ theo `add_header` |
| WAF | ModSecurity v3 (OWASP CRS) qua FFI |
| Firewall tuỳ biến | Luật Cloudflare **wirefilter** trong `/etc/hitechcloud-edge/rules.d/*.rules`, nạp nóng (xem `deploy/firewall-rules.README`) |
| XDP | Lớp eBPF **chỉ đếm** (luôn XDP_PASS, chế độ generic): gói/byte theo giao thức, top nguồn |
| CDN | Danh sách IP CDN tin cậy `/etc/hitechcloud-edge/cdn-ips.d/*.list`, nạp nóng, biến `$edge_cdn` |
| Quan sát | Cổng quản trị nội bộ (chỉ 127.0.0.1): Prometheus `/metrics`, `/status`, `/xdp/top` |
| Log | Che tham số nhạy cảm `$edge_request_masked`; ghi cổng nguồn; đẩy lên MinIO WORM (object lock COMPLIANCE 400 ngày, SHA-256, live 30 s) — `deploy/logs/` |
| Vận hành | Nâng cấp nóng không rớt kết nối (`systemctl reload`), unit systemd có hardening |

## Cài đặt từ bản phát hành

Mỗi tag `v*` được GitHub Actions build và đăng lên [Releases](https://github.com/hitechcloudvn/hitechcloud-edge/releases):

| Nền tảng | Gói | ModSecurity | XDP |
|---|---|---|---|
| Linux x86_64 / aarch64, glibc ≥ 2.28 (Debian 10+, Ubuntu 20.04+, RHEL/AlmaLinux/Rocky 8+, Fedora) | `.deb`, `.rpm`, `.tar.gz` | có (v3.0.17 tĩnh: PCRE2 + YAJL; không có XML body, SecRemoteRules, LMDB, ssdeep, GeoIP) | có |
| Linux x86_64 / aarch64, musl (mọi bản phân phối) | `.tar.gz` (binary tĩnh) | không | có |
| macOS arm64 / x86_64 | `.tar.gz` | không | không |
| FreeBSD x86_64 | `.tar.gz` | không | không |
| Windows | **không hỗ trợ** (Pingora chỉ chạy trên Unix) | | |

```sh
sudo apt install ./hitechcloud-edge_1.3.2-1_amd64.deb          # Debian/Ubuntu
sudo dnf install ./hitechcloud-edge-1.3.2-1.x86_64.rpm         # RHEL/AlmaLinux/Rocky/Fedora
sha256sum -c SHA256SUMS --ignore-missing                       # kiểm tra tải về
gh attestation verify <file> -R hitechcloudvn/hitechcloud-edge # kiểm tra nguồn gốc build
```

Gói cài `/usr/sbin/hitechcloud-edge`, `/usr/sbin/hitechcloud-edge-reload`, unit `hitechcloud-edge.service` (không tự bật/chạy), cấu hình mẫu `/etc/hitechcloud-edge/hitechcloud-edge.conf` và tuỳ chọn `serve` trong `/etc/hitechcloud-edge/hitechcloud-edge.env`. Sau khi sửa cấu hình: `sudo systemctl enable --now hitechcloud-edge`.

## Build

Cần Rust ≥ 1.97, clang + llvm + libbpf headers (chương trình XDP, chỉ Linux) và libmodsecurity 3 (feature `modsecurity`, mặc định bật).

```sh
MODSECURITY_LIB=/usr/local/modsecurity/lib cargo build --release   # libmodsecurity dạng shared (rpath)
cargo build --release --no-default-features                       # không có ModSecurity
cargo test --release
```

- `MODSECURITY_STATIC=1` (kèm `MODSECURITY_LIB` trỏ tới thư mục có `libmodsecurity.a`, `libpcre2-8.a`, `libyajl.a`; danh sách phụ thuộc đổi được bằng `MODSECURITY_STATIC_DEPS`): liên kết tĩnh như gói phát hành — `packaging/build-modsecurity-static.sh` dựng các thư viện này.
- Build gói như CI: `docker run --rm -v "$PWD:/src" almalinux:8 sh /src/packaging/build-linux.sh gnu v1.3.2` (hoặc `alpine:3.22 … musl …`), kết quả ở `dist/`.
- Bản build không có ModSecurity từ chối `modsecurity on` khi `-t`.

## Chạy

```sh
hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf            # kiểm tra cấu hình + luật firewall
hitechcloud-edge serve -c /etc/hitechcloud-edge/hitechcloud-edge.conf -d --threads 32 --xdp eth0 --metrics 127.0.0.1:9180
```

Tuỳ chọn của `serve`: `-d` (daemon), `-u` (nhận socket từ tiến trình cũ khi nâng cấp nóng), `--threads N`, `--xdp IFACE`, `--metrics ADDR`, `--pid FILE`, `--upgrade-sock FILE`, `--error-log FILE`, `--log-timezone local|utc`, `--grace S`, `--shutdown-timeout S`, `--port-offset N` (chạy song song để so sánh). `hitechcloud-edge --version`, `hitechcloud-edge --help`.

Daemon/error log (`daemon.log` khi chạy `-d`, nếu không thì stderr) ghi giờ địa phương của máy kèm offset: `[2026-12-15T12:01:28.855+07:00 WARN  target] …`. Muốn UTC: directive cấp main `log_timezone utc;` (đặt ngoài khối `http`) hoặc `--log-timezone utc`.

Biến môi trường: `HITECHCLOUD_EDGE_RULES_DIR`, `HITECHCLOUD_EDGE_CDN_DIR`, `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG`, `RUST_LOG`.

## HTTP/3

- Bật bằng `listen 443 quic;` (cạnh `listen 443 ssl;`) trong server có `ssl_certificate`. Edge lắng nghe UDP, chọn chứng chỉ theo SNI.
- Trình duyệt chỉ dùng HTTP/3 khi được quảng bá. Edge **không** tự thêm Alt-Svc; muốn bật cho một host, đổi trong vhost:
  `add_header Alt-Svc 'h3=":443"; ma=86400' always;` (thay cho `"clear"`), rồi `hitechcloud-edge -t` + `systemctl reload hitechcloud-edge`.
- Firewall phải cho UDP/443 vào và ra (`nft` set `in_udp`, `udp sport 443` ở chain output).
- Reload: socket UDP được chuyển giao, nhưng kết nối QUIC đang mở bị đóng (client kết nối lại, có thể qua TCP).
- Kiểm tra: `cargo run --release --example h3get -- -I https://host/` (hoặc `--connect 127.0.0.1:10443 -k` cho instance song song).
- Metrics: `hitechcloud_edge_http3_*`.

## Triển khai

- `packaging/`: unit systemd, script reload, cấu hình mẫu dùng cho gói `.deb`/`.rpm`; script build trong container.
- `.github/workflows/`: `ci.yml` (fmt, clippy, test, smoke test cho PR và `main`), `release.yml` (tag `v*` → build mọi nền tảng, kiểm thử cài gói trên Debian/Ubuntu/AlmaLinux/Rocky/Fedora, đăng Release; chạy tay `workflow_dispatch` = build thử, không đăng).

- `deploy/hitechcloud-edge.service`, `deploy/hitechcloud-edge-reload`: unit systemd + script nâng cấp nóng.
- `deploy/logs/`: đẩy log lên MinIO WORM và đọc log từ xa (`hitechcloud-log-tail hitechcloud-edge/access.log -f`).

## Mã nguồn bên thứ ba

`vendor/` chứa Pingora 0.9.1 và h2 với các bản vá ghi trong `vendor/PATCHES.md` (Apache-2.0 / MIT). Chương trình XDP (`xdp/`) theo GPL-2.0 như yêu cầu của kernel.
