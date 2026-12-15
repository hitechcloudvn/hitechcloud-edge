# Glossary

> Tiếng Việt: [../vi/glossary.md](../vi/glossary.md)

Terms used in this documentation, with the Vietnamese term used in `docs/vi`. Directive, variable, option and file
names are never translated.

| English | Tiếng Việt | Meaning |
|---|---|---|
| access log | access log (log truy cập) | one line per request |
| ACME | ACME | protocol (RFC 8555) to obtain certificates automatically from a CA; see `acme` |
| active health check | kiểm tra sức khoẻ chủ động | periodic TCP connect to each upstream peer |
| admin listener | cổng quản trị | `--metrics` address serving `/metrics`, `/status`, `/xdp/top` |
| ARI (ACME Renewal Information) | ARI (thông tin gia hạn ACME) | renewal window suggested by the CA (RFC 9773) |
| block (configuration) | khối | `name { … }` |
| buffered proxy path | đường proxy có đệm | request body read completely before forwarding (WAF, cache, error interception) |
| burst | burst (độ vượt) | requests allowed above the rate in `limit_req` |
| cache key | khoá cache | string identifying a cache entry |
| cache zone | vùng cache | named cache declared by `*_cache_path` |
| CDN address list | danh sách IP CDN | `/etc/hitechcloud-edge/cdn-ips.d/*.list` |
| challenge (ACME) | challenge (thử thách ACME) | proof of control of a name: `http-01`, `tls-alpn-01`, `dns-01` |
| context | ngữ cảnh | where a directive may appear (`main`, `http`, `server`, `location`, `if`, `upstream`) |
| CORS | CORS | cross-origin resource sharing: `Access-Control-*` headers, preflight `OPTIONS` requests |
| daemon log / error log | log daemon / log lỗi | operational messages of the process |
| directive | directive | one configuration statement |
| directive registry | sổ đăng ký directive | table of every known directive (core and modules) used to check the configuration |
| DNS provider | nhà cung cấp DNS | code that creates the `_acme-challenge` TXT records for `dns-01` (`acme_dns`) |
| dry run | chạy thử (dry run) | count and log without enforcing |
| edge-api | edge-api | the crate modules implement: identity, directives, provisioning, hooks |
| edge-build | edge-build | tool that builds the edge with extra module crates |
| firewall rule | luật tường lửa | wirefilter expression in `rules.d/*.rules` |
| graceful shutdown | dừng êm | stop accepting, finish in-flight requests |
| hook | hook (điểm móc) | function of a module called at a fixed point of request processing (`on_access`, `on_response_headers`) |
| hot reload / hot upgrade | nạp lại nóng / nâng cấp nóng | new process takes over listening sockets without dropping connections |
| include | include (nhúng file) | insert other files at parse time |
| inheritance | kế thừa | inner levels use outer values unless they set their own |
| key exchange | trao đổi khoá | TLS step agreeing on keys (e.g. X25519MLKEM768) |
| leaky bucket | thùng rò (leaky bucket) | algorithm of `limit_req` |
| listener / listening socket | socket lắng nghe | address and port the server accepts on |
| location | location | URI space inside a server |
| micro-cache | micro-cache | very short cache of public pages |
| module | module | crate compiled into the binary that owns directives and runs hooks |
| mutual TLS (mTLS) | TLS hai chiều (mTLS) | client authenticates with a certificate |
| named location | location có tên | `location @name`, only for internal redirects |
| passive health check | kiểm tra sức khoẻ thụ động | marking a peer down after failed requests |
| peer | peer (máy chủ upstream) | one server of an upstream group |
| placeholder certificate | chứng chỉ tạm | self-signed certificate served until the CA issued the real one |
| post-quantum | hậu lượng tử | resistant to quantum computers (ML-KEM) |
| provisioning | chuẩn bị (provisioning) | turning a module's directives into compiled state when the configuration is loaded |
| rate limiting | giới hạn tốc độ | limiting requests per key and time |
| real client address | IP thật của client | address restored from a trusted header |
| release | bản phát hành | tagged version with packages |
| reverse proxy | reverse proxy (proxy ngược) | server forwarding client requests to applications |
| rewrite | rewrite (viết lại URI) | changing the URI or redirecting |
| rollback | quay lui (rollback) | returning to the previous binary |
| rule set | bộ luật | ModSecurity rules (e.g. OWASP CRS) |
| server (virtual host) | server (máy chủ ảo) | `server { }` block for a set of names |
| stale entry | bản cũ | expired cache entry that may still be served |
| upstream | upstream | group of application servers |
| variable | biến | `$name` value computed per request |
| WAF | WAF (tường lửa ứng dụng web) | web application firewall (ModSecurity) |
| weight | trọng số | share of traffic of a peer |
| zone | vùng (zone) | named shared state of a cache or limit |
