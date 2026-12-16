# Tài liệu hitechcloud-edge

> English: [../en/README.md](../en/README.md)

Trang này giải thích cách tổ chức tài liệu, trang nào trả lời câu hỏi nào và các quy ước dùng trong ví dụ. Tài liệu
mô tả phiên bản **1.7.0**.

## Tôi cần đọc trang nào?

| Tôi muốn… | Đọc |
|---|---|
| hiểu hitechcloud-edge là gì và dùng thử trong năm phút | [Bắt đầu nhanh](getting-started.md) |
| cài gói phát hành, kiểm tra gói, chạy dưới systemd | [Cài đặt](installation.md) |
| học ngôn ngữ cấu hình: file, khối, `include`, server, location, upstream, TLS, HTTP/2, HTTP/3 | [Cấu hình](configuration.md) |
| tra một directive: được đặt ở đâu, giá trị mặc định, ví dụ | [Tra cứu directive](directives.md) |
| tra một biến (`$host`, `$upstream_cache_status`, `$edge_cdn`…) | [Biến](variables.md) |
| cache response (micro-cache), hiểu `X-Cache` | [Cache](caching.md) |
| giới hạn request hoặc kết nối theo từng client | [Giới hạn tốc độ](rate-limiting.md) |
| nhận diện client theo dấu vân tay TLS (JA4, `$ja4`) | [Dấu vân tay client (JA4)](fingerprints.md) |
| bật ModSecurity hoặc viết luật tường lửa tuỳ biến | [WAF và luật tường lửa](waf.md) |
| cấu hình access log, log daemon, múi giờ của log | [Log](logging.md) |
| kiểm tra, nạp lại, nâng cấp hoặc quay lui; đọc metrics và endpoint health | [Vận hành](operations.md) |
| chạy trong container hoặc trên Kubernetes (image, Helm chart, Kustomize, probe, nạp nóng, ingress controller) | [Kubernetes](kubernetes.md) |
| thêm tính năng bằng module, build binary tuỳ biến (`edge-build`), hiểu các cảnh báo directive | [Module và bản build tuỳ biến](extensions.md) |
| tự lấy và gia hạn chứng chỉ (Let's Encrypt, wildcard qua DNS) | [Chứng chỉ tự động (ACME)](acme.md) |
| đặt hoặc xoá header response/request, CORS, header bảo mật, `Alt-Svc` | [Header, CORS và header bảo mật](headers.md) |
| nén response (gzip, brotli, zstd), phục vụ file nén sẵn, liệt kê thư mục | [Nén và liệt kê thư mục](compression.md) |
| bảo vệ location bằng sub-request, dịch vụ xác thực ngoài, JWT hoặc đăng nhập OpenID Connect | [Xác thực](auth.md) |
| chặn client bị CrowdSec cấm, thử thách bot (JavaScript / proof of work) | [Chống bot](bot-protection.md) |
| gọi dịch vụ ngoài tương thích Envoy (ext_authz qua gRPC hoặc HTTP, ext_proc qua gRPC) | [Dịch vụ ngoài](external-services.md) |
| truy vết request bằng OpenTelemetry (W3C Trace Context, xuất OTLP) | [OpenTelemetry](opentelemetry.md) |
| proxy dịch vụ TCP/UDP (cơ sở dữ liệu, DNS, TLS passthrough theo tên máy chủ, PROXY protocol) | [Proxy TCP và UDP](stream.md) |
| chia lưu lượng theo phần trăm, phát hành canary, nhân bản request sang dịch vụ bóng | [Chia lưu lượng và nhân bản](traffic.md) |
| proxy dịch vụ gRPC (upstream h2c / TLS, streaming, gRPC-Web cho trình duyệt) | [gRPC](grpc.md) |
| drain peer, xoá cache, kiểm tra hoặc reload qua API cục bộ; viết cấu hình bằng JSON | [Admin API và cấu hình JSON](admin-api.md) |
| chạy chương trình hoặc gọi webhook khi chứng chỉ được gia hạn, peer hỏng, reload lỗi | [Event bus](events.md) |
| chạy bộ lọc proxy-wasm (WebAssembly) | [Bộ lọc WebAssembly](wasm.md) |
| tự build binary hoặc các gói | [Build từ mã nguồn](building.md) |
| hiểu các bước kiểm tra CI và cách một bản phát hành được công bố | [CI/CD và phát hành](ci-release.md) |
| sửa một thông báo lỗi hoặc một hành vi không mong đợi | [Xử lý sự cố / FAQ](troubleshooting.md) |
| chuyển một cấu hình khối/directive có sẵn sang hitechcloud-edge | [Chuyển đổi cấu hình](migration.md) |
| biết một thuật ngữ nghĩa là gì (và từ tiếng Việt tương ứng) | [Bảng thuật ngữ](glossary.md) |
| xem các bản sửa và advisory bảo mật của Pingora upstream đã được xử lý (người bảo trì) | [Rà soát Pingora upstream](upstream-pingora.md) và [bản rà soát đầy đủ 15/12/2026](upstream-pingora-review-20261215.md) |

Thứ tự đọc gợi ý cho người vận hành mới: Bắt đầu nhanh → Cài đặt → Cấu hình → Vận hành (hoặc Kubernetes), sau đó là các
trang chủ đề bạn cần. [Tra cứu directive](directives.md) dùng để tra, không phải để đọc từ đầu đến cuối.

## Tài liệu nằm ở đâu

- `README.md` / `README.vi.md` — tổng quan dự án.
- `docs/en/` và `docs/vi/` — bộ tài liệu này; mọi trang đều có ở cả hai ngôn ngữ với cùng tên file. Mỗi trang dẫn
  tới bản dịch của nó ở những dòng đầu tiên.
- `examples/` — các file cấu hình hoàn chỉnh vượt qua `hitechcloud-edge -t` (xem [examples/README.md](../../examples/README.md)).
- `RELEASE_NOTES.md` / `RELEASE_NOTES.vi.md` — những thay đổi trong từng phiên bản.
- `CONTRIBUTING.md`, `SECURITY.md` (và `.vi.md`) — đóng góp và báo cáo lỗ hổng bảo mật.
- `hitechcloud-edge --help` — tóm tắt dòng lệnh; các gói đã cài cũng kèm `README.md` và `RELEASE_NOTES.md` trong
  `/usr/share/doc/hitechcloud-edge/`.

Tài liệu đi theo mã nguồn của phiên bản mà nó được phát hành cùng. Khi một trang và chương trình mâu thuẫn nhau,
chương trình là đúng — vui lòng báo lại (xem [CONTRIBUTING.md](../../CONTRIBUTING.md)).

## Quy ước

- Lệnh bắt đầu bằng `sudo` cần quyền root; dấu nhắc `$` được lược bỏ.
- Các đoạn cấu hình là một phần của `/etc/hitechcloud-edge/hitechcloud-edge.conf` trừ khi có ghi tên file khác.
  `…` nghĩa là "các directive khác được lược bỏ".
- Cú pháp directive dùng `<placeholder>` cho giá trị, `[optional]` cho phần tuỳ chọn và `a | b` cho các lựa chọn
  thay thế, ví dụ `limit_req zone=<name> [burst=<n>] [nodelay | delay=<n>]`.
- **Ngữ cảnh** là nơi được phép viết một directive: `main` (cấp cao nhất của file), `http`, `server`, `location`,
  `if` (khối `if` bên trong server hoặc location) và `upstream`.
- Kích thước nhận hậu tố `k`, `m`, `g` (`1m` = 1 MiB). Thời gian nhận `ms`, `s` (mặc định), `m`, `h`, `d` (`30s`,
  `5m`). Mỗi giá trị chỉ được dùng một đơn vị (`1m30s` không hợp lệ).
- Tên và địa chỉ trong ví dụ là loại dành riêng cho tài liệu: tên miền `example.com`, `example.net`; IPv4
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737); IPv6 `2001:db8::/32` (RFC 3849). Hãy thay bằng
  giá trị của bạn.
- Đường dẫn là mặc định của các gói phát hành: cấu hình trong `/etc/hitechcloud-edge/`, log trong
  `/var/log/hitechcloud-edge/`, cache trong `/var/cache/hitechcloud-edge/`.
- Các ô đánh dấu **Lưu ý** giải thích hành vi khác với điều bạn có thể nghĩ; **Hạn chế** đánh dấu điều chưa được
  triển khai trong phiên bản này.

## Thuật ngữ

Hai ngôn ngữ dùng cùng các thuật ngữ kỹ thuật. Tên directive, biến và tuỳ chọn không bao giờ được dịch.
[Bảng thuật ngữ](glossary.md) liệt kê các thuật ngữ và từ tiếng Việt tương ứng.
