# Bắt đầu nhanh

> English: [../en/getting-started.md](../en/getting-started.md)

## hitechcloud-edge là gì

hitechcloud-edge là một binary duy nhất, làm điểm kết thúc các kết nối HTTP/1.1, HTTP/2 và HTTP/3, phục vụ file tĩnh và
chuyển tiếp request tới máy chủ ứng dụng (HTTP hoặc FastCGI). Chương trình được xây dựng trên
[Pingora](https://github.com/cloudflare/pingora), framework proxy viết bằng Rust của Cloudflare, và được cấu hình bằng
ngôn ngữ khối/directive (`http { server { location … } }`) để các cấu hình kiểu này có sẵn dùng lại được với ít thay
đổi.

Những gì bổ sung trên nền Pingora:

- bộ xử lý request triển khai việc chọn server/location, rewrite, biến, `map`/`geo`, trang lỗi, file tĩnh và
  FastCGI;
- TLS hậu lượng tử theo mặc định (X25519MLKEM768), chứng chỉ theo SNI, TLS hai chiều (mTLS);
- HTTP/3 (QUIC) dùng cùng bộ xử lý request;
- ModSecurity v3 và một bộ máy luật thứ hai, gọn nhẹ (Cloudflare wirefilter), tự nạp lại;
- micro-cache cho response proxy và FastCGI, giới hạn tốc độ và giới hạn kết nối;
- nạp lại nóng và nâng cấp binary mà không đóng kết nối TCP;
- metrics Prometheus, bộ đếm gói XDP tuỳ chọn.

## Dùng thử trong năm phút

Các lệnh dưới đây dùng gói phát hành trên Linux; xem [Cài đặt](installation.md) cho các nền tảng khác.

1. Cài đặt và kiểm tra phiên bản:

   ```sh
   sudo apt install ./hitechcloud-edge_<version>-1_amd64.deb     # hoặc: sudo dnf install ./hitechcloud-edge-<version>-1.x86_64.rpm
   hitechcloud-edge --version
   ```

2. Xem file cấu hình mẫu được cài tại `/etc/hitechcloud-edge/hitechcloud-edge.conf`. Cấu hình này lắng nghe cổng 80
   và trả lời mọi request bằng một đoạn văn bản ngắn.

3. Kiểm tra cấu hình và khởi động dịch vụ:

   ```sh
   sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
   sudo systemctl enable --now hitechcloud-edge
   curl -i http://127.0.0.1/
   ```

   Response có header `Server: hitechcloud-edge`.

4. Biến nó thành reverse proxy. Thay khối `server` bằng:

   ```
   upstream app {
       server 127.0.0.1:8080;
   }

   server {
       listen 80 default_server;
       server_name example.com;

       location / {
           proxy_pass http://app;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto $scheme;
       }
   }
   ```

   (`upstream` đặt bên trong `http`, cạnh `server`.) Sau đó kiểm tra và nạp lại:

   ```sh
   sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf && sudo systemctl reload hitechcloud-edge
   ```

   Lệnh nạp lại khởi động một tiến trình mới nhận lại các socket lắng nghe; các request đang xử lý hoàn tất trên
   tiến trình cũ. Không kết nối nào bị từ chối.

5. Thêm HTTPS: đặt chứng chỉ và khoá vào `/etc/hitechcloud-edge/ssl/` rồi thêm một server thứ hai:

   ```
   server {
       listen 443 ssl;
       http2 on;
       server_name example.com;
       ssl_certificate     ssl/example.com.crt;
       ssl_certificate_key ssl/example.com.key;

       location / {
           proxy_pass http://app;
           proxy_set_header Host $host;
       }
   }
   ```

   Đường dẫn tương đối được tính từ thư mục chứa file cấu hình chính. Client nào hỗ trợ sẽ tự động thương lượng
   trao đổi khoá hậu lượng tử X25519MLKEM768.

6. Theo dõi: khởi động dịch vụ với `--metrics 127.0.0.1:9180` (đặt `EDGE_OPTS` trong
   `/etc/hitechcloud-edge/hitechcloud-edge.env`) và đọc `curl -s 127.0.0.1:9180/metrics`.

## Đọc tiếp

- [Cấu hình](configuration.md) — ngôn ngữ cấu hình chi tiết.
- [Cache](caching.md), [Giới hạn tốc độ](rate-limiting.md), [WAF và luật tường lửa](waf.md).
- [Vận hành](operations.md) — nạp lại, nâng cấp, quay lui, metrics.
- [examples/](../../examples/README.md) — các cấu hình hoàn chỉnh.
