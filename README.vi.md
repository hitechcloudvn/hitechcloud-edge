<p align="center"><img src="docs/presentation/images/banner-vi.png" alt="hitechcloud-edge: Máy chủ web và reverse proxy viết bằng Rust, có sẵn tường lửa, HTTP/3 và chứng chỉ tự động"></p>

# hitechcloud-edge

[English](README.md) · **Tiếng Việt**

hitechcloud-edge đứng trước website và ứng dụng của bạn. Phần mềm phục vụ tệp, chuyển yêu cầu tới máy chủ phía sau, xử lý HTTPS và lọc tấn công. Cấu hình viết theo các khối http, server và location nên quen thuộc với người vận hành máy chủ web. Dự án xây trên Pingora, do HiTechCloud phát triển và đang chạy thật ở cổng 80 và 443. Giấy phép Apache-2.0.

**Showcase**: [tính năng, luồng xử lý, thành phần](docs/presentation/SHOWCASE.vi.md) · **Bài giới thiệu**: [PowerPoint](docs/presentation/hitechcloud-edge-vi.pptx), [PDF](docs/presentation/hitechcloud-edge-vi.pdf)

<p align="center"><img src="docs/presentation/images/features-vi.png" alt="Làm được những gì: Proxy; Tường lửa; HTTPS; Bộ đệm, giới hạn; Thêm giao thức; Vận hành"></p>

## Cách hoạt động

<p align="center"><img src="docs/presentation/images/flow-vi.png" alt="Kết nối → Lọc → Xác thực → Trả lời → Ghi lại"></p>

## Điểm nổi bật

| Lĩnh vực | Những gì bạn có |
|---|---|
| Cấu hình | Cú pháp khối/directive với `include`, chọn `server`/`location` (khớp chính xác, tiền tố, `^~`, regex, có tên), `rewrite`, `return`, `if`, `set`, `map`, `geo`, `geoip2`, `error_page`, `try_files`, biến |
| Proxy | `proxy_pass` với nhóm `upstream` (round-robin có trọng số, `least_conn`, `ip_hash`, `hash` / `hash … consistent`, `random` / `random two`, `least_time`; backup/down, `max_conns`, `slow_start`, kiểm tra sức khoẻ thụ động và chủ động TCP/HTTP, `sticky cookie`, thử lại `proxy_next_upstream`, phân giải DNS định kỳ với `resolve`), pool keepalive, xác minh TLS upstream, websocket, FastCGI, file tĩnh |
| Cache | `proxy_cache` (micro-cache) và `fastcgi_cache` với chỉ mục TinyUFO trong bộ nhớ, trả bản cũ, khoá cache (cache lock), header `X-Cache`; cache các biến thể gzip của file tĩnh |
| Giới hạn tốc độ | `limit_req` (thùng rò, burst, `nodelay`/`delay`, chạy thử) và `limit_conn`, theo khoá là biến bất kỳ; zone dùng chung giữa nhiều máy qua Valkey/Redis |
| Bảo mật | ModSecurity v3 (tương thích OWASP CRS) qua FFI, luật tường lửa tuỳ biến bằng ngôn ngữ **wirefilter** của Cloudflare (nạp lại nóng), HTTP basic auth, `allow`/`deny`, che query string trong log, quy tắc `header`/`request_header`, CORS, `security_headers`, bouncer CrowdSec, thử thách bot JavaScript / proof-of-work, dấu vân tay TLS JA4 |
| Định danh | `auth_request`, `forward_auth`, JWT (JWS và JWE, xoay khoá JWKS), đăng nhập **OpenID Connect** (code + PKCE, cookie phiên mã hoá), `ext_authz` (gRPC / HTTP) và `ext_proc` tương thích Envoy |
| TLS | rustls + aws-lc-rs, ưu tiên trao đổi khoá hậu lượng tử **X25519MLKEM768**, chỉ bộ mã AEAD, TLS 1.2/1.3, chứng chỉ theo SNI (RSA + ECDSA), TLS hai chiều (mTLS), **chứng chỉ tự động (ACME)**: HTTP-01, TLS-ALPN-01, wildcard qua DNS-01 (cPanel, Cloudflare, RFC 2136, exec), gia hạn theo ARI, nhiều CA |
| TCP/UDP, điều khiển | proxy tầng 4 `stream { }` (TCP, UDP, TLS passthrough theo tên máy chủ với `ssl_preread`, kết thúc TLS, PROXY protocol v1/v2), **admin API** cục bộ (drain peer, xoá cache, kiểm tra/reload, audit log), cấu hình JSON (`adapt`), event bus (exec/webhook), bộ lọc proxy-wasm (feature `wasm`) |
| Giao thức | HTTP/1.1, HTTP/2 (cửa sổ điều khiển luồng thích ứng, 103 Early Hints), **HTTP/3** trên QUIC |
| Mạng | Bộ đếm gói **XDP** (eBPF) chỉ đếm, danh sách IP CDN tin cậy kèm khôi phục IP thật của client, PROXY protocol v1/v2 |
| Vận hành | Kiểm tra cấu hình (`-t`), nạp lại/nâng cấp nóng không rớt kết nối, metrics Prometheus, endpoint health/readiness, log JSON, unit systemd đã gia cố, gói phát hành cho Linux/macOS/FreeBSD |
| Kubernetes | Image container (đa kiến trúc, distroless, không chạy root), Helm chart, manifest Kustomize, tiến trình giám sát (`run`) nạp nóng ConfigMap và Secret, Ingress controller tối giản |
| Mở rộng | Sổ đăng ký directive (`-t` báo directive gõ sai và chưa triển khai), module liên kết tĩnh qua crate `edge-api` (hook access và header response, cấu hình có kiểu), build tuỳ biến bằng `edge-build` |

## Nền tảng hỗ trợ

| Nền tảng | Gói | ModSecurity | XDP |
|---|---|---|---|
| Linux x86_64 / aarch64, glibc ≥ 2.28 (Debian 10+, Ubuntu 20.04+, RHEL/AlmaLinux/Rocky 8+, Fedora) | `.deb`, `.rpm`, `.tar.gz` | có (v3.0.17, liên kết tĩnh) | có |
| Linux x86_64 / aarch64, musl (mọi bản phân phối) | `.tar.gz` (binary tĩnh) | không | có |
| macOS arm64 / x86_64 | `.tar.gz` | không | không |
| FreeBSD x86_64 | `.tar.gz` | không | không |
| Windows | không hỗ trợ (Pingora chỉ chạy trên Unix) | | |

## Cài đặt nhanh

Tải các file cho nền tảng của bạn từ
[bản phát hành mới nhất](https://github.com/hitechcloudvn/hitechcloud-edge/releases/latest), sau đó kiểm tra và cài đặt:

```sh
sha256sum -c SHA256SUMS --ignore-missing                          # toàn vẹn
gh attestation verify <file> -R hitechcloudvn/hitechcloud-edge    # nguồn gốc bản build (GitHub CLI)

sudo apt install ./hitechcloud-edge_<version>-1_amd64.deb         # Debian / Ubuntu
sudo dnf install ./hitechcloud-edge-<version>-1.x86_64.rpm        # RHEL / AlmaLinux / Rocky / Fedora
```

Các gói cài binary (`/usr/sbin/hitechcloud-edge`), công cụ hỗ trợ nạp lại, một unit systemd (không được bật
cũng không được khởi động), file cấu hình mẫu `/etc/hitechcloud-edge/hitechcloud-edge.conf` và file tuỳ chọn
`/etc/hitechcloud-edge/hitechcloud-edge.env`. Các tarball (musl, macOS, FreeBSD) chứa binary và chính các file đó
để sao chép thủ công, xem [Cài đặt](docs/vi/installation.md).

## Chạy

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf   # kiểm tra cấu hình
sudo systemctl enable --now hitechcloud-edge                              # khởi động (systemd)
sudo systemctl reload hitechcloud-edge                                    # nạp lại không gián đoạn
hitechcloud-edge --version
```

Một reverse proxy tối giản:

```
events {}
http {
    upstream app { server 192.0.2.10:8080; server 192.0.2.11:8080; }
    server {
        listen 80;
        server_name example.com;
        location / {
            proxy_pass http://app;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }
    }
}
```

Xem thêm ở [Bắt đầu nhanh](docs/vi/getting-started.md) và [examples/](examples/).

## Kubernetes

Image container `ghcr.io/hitechcloudvn/hitechcloud-edge` (linux/amd64 + arm64, không chạy root, distroless), Helm chart
`charts/hitechcloud-edge`, manifest Kustomize trong `deploy/kubernetes/`; cấu hình và chứng chỉ được
`hitechcloud-edge run` nạp nóng mà không khởi động lại pod. Hướng dẫn: [Kubernetes](docs/vi/kubernetes.md).

```sh
helm install edge oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge --version 1.4.1 -n edge --create-namespace
```

## Tài liệu

Tài liệu nằm trong [`docs/`](docs/README.md), bằng tiếng Anh ([docs/en](docs/en/README.md)) và tiếng Việt
([docs/vi](docs/vi/README.md)) với cùng cấu trúc:

- [Bắt đầu nhanh](docs/vi/getting-started.md) · [Cài đặt](docs/vi/installation.md) · [Cấu hình](docs/vi/configuration.md) · [Tra cứu directive](docs/vi/directives.md) · [Biến](docs/vi/variables.md)
- [Cache](docs/vi/caching.md) · [Giới hạn tốc độ](docs/vi/rate-limiting.md) · [WAF và luật tường lửa](docs/vi/waf.md) · [Log](docs/vi/logging.md)
- [Vận hành](docs/vi/operations.md) · [Kubernetes](docs/vi/kubernetes.md) · [Chứng chỉ tự động (ACME)](docs/vi/acme.md) · [Header và CORS](docs/vi/headers.md) · [Module và bản build tuỳ biến](docs/vi/extensions.md) · [Build từ mã nguồn](docs/vi/building.md) · [CI/CD và phát hành](docs/vi/ci-release.md) · [Proxy TCP/UDP](docs/vi/stream.md) · [Admin API](docs/vi/admin-api.md) · [Sự kiện](docs/vi/events.md) · [WebAssembly](docs/vi/wasm.md)
- [Xử lý sự cố / FAQ](docs/vi/troubleshooting.md) · [Chuyển đổi cấu hình](docs/vi/migration.md) · [Bảng thuật ngữ](docs/vi/glossary.md)

Lịch sử phát hành: [RELEASE_NOTES.vi.md](RELEASE_NOTES.vi.md). Đóng góp: [CONTRIBUTING.vi.md](CONTRIBUTING.vi.md).
Báo cáo lỗ hổng bảo mật: [SECURITY.vi.md](SECURITY.vi.md).

## Giấy phép

hitechcloud-edge phát hành theo [Giấy phép Apache, Phiên bản 2.0](LICENSE): bất kỳ ai cũng được dùng, sửa đổi và
phân phối lại, thương mại hay không, theo các điều khoản của giấy phép đó. [NOTICE](NOTICE) liệt kê các thành phần
bên thứ ba và giấy phép của chúng; phải kèm theo khi phân phối lại. Mã của bên thứ ba giữ giấy phép riêng: `vendor/`
chứa Pingora 0.9.1 và TinyUFO (Apache-2.0), h2 và wirefilter-engine (MIT) kèm các bản vá liệt kê trong
`vendor/PATCHES.md`; bản phát hành Linux liên kết tĩnh ModSecurity v3 (Apache-2.0), PCRE2 (BSD-3-Clause) và YAJL
(ISC); chương trình XDP trong `xdp/` theo giấy phép kép MIT hoặc GPL-2.0 (section license `Dual MIT/GPL`, tương thích GPL với kernel). Giấy phép của các dependency được kiểm trong
CI (`cargo deny check licenses`, xem `deny.toml`).

## Tài liệu dự án

[Giấy phép](LICENSE) · [Thông báo pháp lý](NOTICE) · [Chính sách bảo mật](SECURITY.vi.md) · [Đóng góp](CONTRIBUTING.vi.md) · [Quy tắc ứng xử](CODE_OF_CONDUCT.md) · [Hỗ trợ](SUPPORT.md)
