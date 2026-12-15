# Examples / Ví dụ

> Complete configuration files. Every `.conf` passes `hitechcloud-edge -t`. Names and addresses are reserved for
> documentation (`example.com`, RFC 5737 `192.0.2.0/24` `198.51.100.0/24` `203.0.113.0/24`, RFC 3849 `2001:db8::/32`):
> replace them with your own.
>
> Các file cấu hình hoàn chỉnh. Mọi file `.conf` đều qua được `hitechcloud-edge -t`. Tên miền và địa chỉ là dải dành
> cho tài liệu: hãy thay bằng giá trị của bạn.

| File | English | Tiếng Việt |
|---|---|---|
| [minimal.conf](minimal.conf) | one HTTP server, static files, health check | một server HTTP, file tĩnh, health check |
| [reverse-proxy.conf](reverse-proxy.conf) | HTTPS, HTTP/2, HTTP/3, upstream group, websocket, real client address | HTTPS, HTTP/2, HTTP/3, nhóm upstream, websocket, IP thật của client |
| [micro-cache.conf](micro-cache.conf) | 15-second cache of public pages with safe bypass rules | cache 15 giây cho trang công khai, quy tắc bỏ qua cache an toàn |
| [rate-limit.conf](rate-limit.conf) | per-address limits, exemptions, crawler budget, 429 page | giới hạn theo địa chỉ, miễn trừ, ngân sách cho crawler, trang 429 |
| [php-fastcgi.conf](php-fastcgi.conf) | PHP through FastCGI with FastCGI cache | PHP qua FastCGI kèm FastCGI cache |
| [waf.conf](waf.conf) | ModSecurity with OWASP CRS (needs the rule files) | ModSecurity với OWASP CRS (cần có file luật) |
| [rules.d/10-example.rules](rules.d/10-example.rules) | custom firewall rules | luật tường lửa tuỳ biến |
| [cdn-ips.d/example-cdn.list](cdn-ips.d/example-cdn.list) | trusted CDN address list | danh sách IP CDN tin cậy |
| [h3get.rs](h3get.rs) | HTTP/3 test client: `cargo run --release --example h3get -- -I https://example.com/` | client HTTP/3 để kiểm tra |
| [modules/hello](modules/hello) | example module crate (edge-api): `cargo build --features example-module`, or with `edge-build` | crate module ví dụ (edge-api): `cargo build --features example-module`, hoặc dùng `edge-build` |

Try one without touching the installed configuration / Thử mà không đụng tới cấu hình đang chạy:

```sh
hitechcloud-edge -t -c "$PWD/examples/reverse-proxy.conf"
HITECHCLOUD_EDGE_RULES_DIR="$PWD/examples/rules.d" hitechcloud-edge -t -c "$PWD/examples/minimal.conf"
```

Documentation / Tài liệu: [docs/en](../docs/en/README.md) · [docs/vi](../docs/vi/README.md).
