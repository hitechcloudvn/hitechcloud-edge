<p align="center"><img src="images/banner-vi.png" alt="hitechcloud-edge"></p>

# Showcase: hitechcloud-edge

[English](SHOWCASE.md) · **Tiếng Việt** · [Về README](../../README.vi.md)

Máy chủ web và reverse proxy viết bằng Rust, có sẵn tường lửa, HTTP/3 và chứng chỉ tự động.

Tải về: [PowerPoint](hitechcloud-edge-vi.pptx) · [PDF](hitechcloud-edge-vi.pdf)

## Vì sao gom vào một chương trình

| Trước đây | Với dự án này |
| --- | --- |
| Proxy, tường lửa, bộ đệm và công cụ chứng chỉ phải cài riêng từng thứ | Một chương trình và một cấu hình lo cả bốn việc |
| Khởi động lại làm rớt kết nối đang mở | Cấu hình và tệp chạy được thay trong lúc kết nối cũ chạy nốt |
| Gõ sai cấu hình là website ngừng chạy | Lệnh kiểm tra -t báo chỉ thị lạ trước khi nạp lại |

## Làm được những gì

<img src="images/features-vi.png" alt="Proxy; Tường lửa; HTTPS; Bộ đệm, giới hạn; Thêm giao thức; Vận hành">

## Một yêu cầu đi qua những đâu

<img src="images/flow-vi.png" alt="Kết nối → Lọc → Xác thực → Trả lời → Ghi lại">

## Các phần chính của dự án

| Thành phần | Nhiệm vụ |
| --- | --- |
| src | Máy chủ: cấu hình, proxy, TLS, bộ đệm, tường lửa, HTTP/3, TCP/UDP |
| crates/edge-api, edge-build | Viết module riêng và dựng tệp chạy có module đó |
| charts, deploy, ingress | Helm chart, tệp Kustomize và bộ điều khiển Ingress nhỏ |
| packaging | Gói cài cho Debian, RHEL và các hệ khác, kèm unit systemd |
| xdp | Bộ đếm gói tin trong nhân Linux |
| vendor | Pingora và các thư viện kèm bản vá đang dùng |
| docs, examples | Hướng dẫn tiếng Anh, tiếng Việt và cấu hình mẫu đầy đủ |

## Cài và chạy

1. Tải gói cho hệ điều hành của bạn, đối chiếu mã kiểm tra và nguồn gốc bản dựng
2. Viết cấu hình từ một tệp trong examples/
3. Chạy kiểm tra với -t và sửa những gì được báo
4. Khởi động dịch vụ, sau mỗi lần sửa thì nạp lại

```bash
# Debian or Ubuntu, package from the latest release
sha256sum -c SHA256SUMS --ignore-missing
sudo apt install ./hitechcloud-edge_<version>-1_amd64.deb

# check the configuration, start, reload without downtime
sudo hitechcloud-edge -t \
  -c /etc/hitechcloud-edge/hitechcloud-edge.conf
sudo systemctl enable --now hitechcloud-edge
sudo systemctl reload hitechcloud-edge

# Kubernetes: chart in charts/hitechcloud-edge
```

## Giới hạn cần biết trước

- **Chưa hỗ trợ mọi chỉ thị.** Lệnh kiểm tra liệt kê chỉ thị chưa có. Đọc hướng dẫn chuyển đổi trước khi thay máy chủ khác.
- **ModSecurity chỉ có trên Linux glibc.** Bản Linux tĩnh, macOS và FreeBSD không kèm phần này.
- **Không có bản Windows.** Pingora chỉ chạy trên hệ Unix.
- **XDP chỉ đếm gói tin.** Phần này không chặn lưu lượng. Việc chặn do tường lửa và giới hạn đảm nhận.

## Xem trước bài giới thiệu

[<img src="images/deck-vi.png" alt="Xem trước bài giới thiệu">](hitechcloud-edge-vi.pdf)
