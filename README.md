# hitechcloud-edge

Webserver/reverse proxy của HiTechCloud, viết bằng Rust trên nền [Pingora](https://github.com/cloudflare/pingora). Từ ngày 14/12/2026 nó **thay nginx** trên cổng 80/443 và **đọc nguyên cấu hình nginx** (`/etc/nginx/nginx.conf`), nên không phải viết lại cấu hình.

## Tính năng

| Nhóm | Chi tiết |
|---|---|
| Tương thích nginx | server/location, rewrite, if, return, error_page, map, geo, geoip2, proxy_pass, FastCGI, file tĩnh, upstream (có health check chủ động), auth_basic, limit_req/limit_conn, gzip, sub_filter, realip, charset, underscores_in_headers, log_format/access_log, fastcgi_cache/proxy_cache (TinyUFO) |
| TLS | rustls + aws-lc-rs; trao đổi khoá **hậu lượng tử X25519MLKEM768** ưu tiên; chỉ AEAD; TLS 1.2/1.3; chọn chứng chỉ theo SNI; mTLS; HTTP/2 |
| WAF | ModSecurity v3 (OWASP CRS) qua FFI, cùng cấu hình với nginx |
| Firewall tuỳ biến | Luật Cloudflare **wirefilter** trong `/etc/hitechcloud-edge/rules.d/*.rules`, nạp nóng (xem `deploy/firewall-rules.README`) |
| XDP | Lớp eBPF **chỉ đếm** (luôn XDP_PASS, chế độ generic): gói/byte theo giao thức, top nguồn |
| CDN | Danh sách IP CDN tin cậy `/etc/hitechcloud-edge/cdn-ips.d/*.list`, nạp nóng, biến `$edge_cdn` |
| Quan sát | Prometheus `/metrics`, dashboard tích hợp (cloudflare.hitechcloud.vn, chỉ IP quản trị), `/xdp/top`, `/api/certs` (hạn chứng chỉ) |
| Log | Che tham số nhạy cảm `$edge_request_masked`; ghi cổng nguồn; đẩy lên MinIO WORM (object lock COMPLIANCE 400 ngày, SHA-256, live 30 s) — `deploy/logs/` |
| Vận hành | Nâng cấp nóng không rớt kết nối (`systemctl reload`), unit systemd có hardening, `cutover.sh` có rollback tự động |

## Build

Cần Rust ≥ 1.97, libmodsecurity 3 (header + thư viện), clang + llvm + libbpf headers (chương trình XDP).

```sh
MODSECURITY_LIB=/usr/local/modsecurity/lib cargo build --release
cargo test --release
```

## Chạy

```sh
hitechcloud-edge -t -c /etc/nginx/nginx.conf            # kiểm tra cấu hình + luật firewall
hitechcloud-edge serve -c /etc/nginx/nginx.conf -d --threads 32 --xdp eth0 --metrics 127.0.0.1:9180
```

Tuỳ chọn của `serve`: `-d` (daemon), `-u` (nhận socket từ tiến trình cũ khi nâng cấp nóng), `--threads N`, `--xdp IFACE`, `--metrics ADDR`, `--pid FILE`, `--upgrade-sock FILE`, `--error-log FILE`, `--grace S`, `--shutdown-timeout S`, `--port-offset N` (chạy song song để so sánh).

Biến môi trường: `HITECHCLOUD_EDGE_RULES_DIR`, `HITECHCLOUD_EDGE_CDN_DIR`, `HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG`, `RUST_LOG`.

## Triển khai

- `deploy/hitechcloud-edge.service`, `deploy/hitechcloud-edge-reload`: unit systemd + script nâng cấp nóng.
- `deploy/cutover.sh <thư mục mã nguồn>`: chuyển từ nginx sang edge (backup, cài, kiểm tra sức khoẻ, tự rollback); `deploy/cutover.sh --rollback` để quay lại nginx.
- `deploy/logs/`: đẩy log lên MinIO WORM và đọc log từ xa (`hitechcloud-log-tail <log> -f`).
- `deploy/16-cloudflare.hitechcloud.vn.conf`: vhost dashboard.

## Mã nguồn bên thứ ba

`vendor/` chứa Pingora 0.9.1 và h2 với các bản vá ghi trong `vendor/PATCHES.md` (Apache-2.0 / MIT). Chương trình XDP (`xdp/`) theo GPL-2.0 như yêu cầu của kernel.
