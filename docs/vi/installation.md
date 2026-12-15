# Cài đặt

> English: [../en/installation.md](../en/installation.md)

## Chọn gói

Mỗi bản phát hành trên [GitHub Releases](https://github.com/hitechcloudvn/hitechcloud-edge/releases) công bố:

| File | Nền tảng | ModSecurity | XDP |
|---|---|---|---|
| `hitechcloud-edge_<v>-1_amd64.deb`, `…_arm64.deb` | Debian 10+, Ubuntu 20.04+ | có | có |
| `hitechcloud-edge-<v>-1.x86_64.rpm`, `….aarch64.rpm` | RHEL / AlmaLinux / Rocky 8+, Fedora | có | có |
| `hitechcloud-edge-v<v>-<arch>-linux-gnu.tar.gz` | mọi Linux có glibc ≥ 2.28 | có | có |
| `hitechcloud-edge-v<v>-<arch>-linux-musl.tar.gz` | mọi Linux (binary hoàn toàn tĩnh) | không | có |
| `hitechcloud-edge-v<v>-<arch>-macos.tar.gz` | macOS arm64 / x86_64 | không | không |
| `hitechcloud-edge-v<v>-x86_64-freebsd.tar.gz` | FreeBSD 14 x86_64 (hỗ trợ ở mức cố gắng) | không | không |
| `SHA256SUMS` | checksum của mọi file | | |

`<arch>` là `x86_64` hoặc `aarch64`. Bản build glibc liên kết tĩnh ModSecurity v3.0.17 (cùng PCRE2 và YAJL); bản
này chỉ cần thư viện runtime C và C++ của hệ thống. Bản build ModSecurity đó không có bộ phân tích body XML, không
có `SecRemoteRules`, không hỗ trợ LMDB, ssdeep hay GeoIP.

Windows không được hỗ trợ: Pingora chỉ chạy trên hệ thống Unix.

## Kiểm tra file tải về

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify hitechcloud-edge_<v>-1_amd64.deb -R hitechcloudvn/hitechcloud-edge
```

Lệnh thứ hai (GitHub CLI) kiểm tra chứng thực nguồn gốc bản build: file được build bởi workflow phát hành của kho
mã từ commit đã gắn tag. Trên macOS dùng `shasum -a 256 -c SHA256SUMS --ignore-missing`.

## Debian / Ubuntu

```sh
sudo apt install ./hitechcloud-edge_<v>-1_amd64.deb
```

## RHEL / AlmaLinux / Rocky / Fedora

```sh
sudo dnf install ./hitechcloud-edge-<v>-1.x86_64.rpm
```

### Các gói cài những gì

| Đường dẫn | Nội dung |
|---|---|
| `/usr/sbin/hitechcloud-edge` | máy chủ |
| `/usr/sbin/hitechcloud-edge-reload` | công cụ hỗ trợ dùng cho `systemctl reload` |
| `/usr/lib/systemd/system/hitechcloud-edge.service` | unit systemd, **không được bật và không được khởi động** (cổng 80 có thể đang thuộc về máy chủ khác) |
| `/etc/hitechcloud-edge/hitechcloud-edge.conf` | cấu hình mẫu (giữ nguyên khi nâng cấp) |
| `/etc/hitechcloud-edge/hitechcloud-edge.env` | tuỳ chọn `serve` bổ sung trong `EDGE_OPTS` (giữ nguyên khi nâng cấp) |
| `/usr/share/doc/hitechcloud-edge/` | `README.md`, `RELEASE_NOTES.md` và, từ bản phát hành sau 1.3.2, bản tiếng Việt `README.vi.md`, `RELEASE_NOTES.vi.md` (cùng `copyright` trong gói .deb) |

Các thư mục do systemd tạo khi khởi động: `/var/log/hitechcloud-edge` (`LogsDirectory`) và
`/var/cache/hitechcloud-edge` (`CacheDirectory`).

## Tarball (mọi Linux, macOS, FreeBSD)

```sh
tar -xzf hitechcloud-edge-v<v>-x86_64-linux-musl.tar.gz
cd hitechcloud-edge-v<v>-x86_64-linux-musl
./hitechcloud-edge --version
./hitechcloud-edge -t -c hitechcloud-edge.conf
```

Tarball Linux chứa binary, `hitechcloud-edge-reload`, `hitechcloud-edge.service`, `hitechcloud-edge.conf`,
`hitechcloud-edge.env`, `README.md` và `RELEASE_NOTES.md` (cùng các bản `.vi.md` từ bản phát hành sau 1.3.2). Để cài chúng theo cách các gói làm:

```sh
sudo install -m 755 hitechcloud-edge hitechcloud-edge-reload /usr/sbin/
sudo install -d /etc/hitechcloud-edge
sudo install -m 644 hitechcloud-edge.conf hitechcloud-edge.env /etc/hitechcloud-edge/
sudo install -m 644 hitechcloud-edge.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Tarball macOS và FreeBSD chứa binary, cấu hình mẫu và hai file văn bản; không có định nghĩa dịch vụ cho các hệ thống
này. Hãy chạy máy chủ ở foreground hoặc dưới trình giám sát tiến trình của riêng bạn:

```sh
sudo ./hitechcloud-edge serve -c /usr/local/etc/hitechcloud-edge/hitechcloud-edge.conf
```

## Chạy dưới systemd

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
sudo systemctl enable --now hitechcloud-edge
systemctl status hitechcloud-edge
```

Unit này:

- kiểm tra cấu hình trước khi khởi động (`ExecStartPre=… -t`);
- chạy `hitechcloud-edge serve -c /etc/hitechcloud-edge/hitechcloud-edge.conf -d $EDGE_OPTS` dưới dạng daemon
  forking với file PID `/run/hitechcloud-edge.pid`;
- nạp lại bằng `hitechcloud-edge-reload` (không gián đoạn, xem [Vận hành](operations.md#nạp-lại-và-nâng-cấp));
- dừng bằng `SIGINT` (`TimeoutStopSec=40`), tự khởi động lại khi lỗi;
- đặt `RUST_LOG=warn`, `LimitNOFILE=1048576` và một loạt tuỳ chọn sandbox (`ProtectSystem=full`,
  `ProtectHome=read-only`, `NoNewPrivileges=yes`, một tập giới hạn capability…).

Thêm tuỳ chọn trong `/etc/hitechcloud-edge/hitechcloud-edge.env`, ví dụ:

```sh
EDGE_OPTS="--threads 8 --metrics 127.0.0.1:9180 --xdp eth0"
```

Mọi tuỳ chọn của `serve` được liệt kê trong [Vận hành](operations.md#dòng-lệnh).

> **Lưu ý** `ProtectHome=read-only` của unit nghĩa là máy chủ không thể ghi trong `/home`; hãy để thư mục gốc tài
> liệu (document root) ở dạng đọc được và đặt log/cache trong `/var`. Nếu bạn đặt chứng chỉ hoặc log ở nơi khác, hãy
> điều chỉnh `ReadWritePaths` bằng một drop-in (`systemctl edit hitechcloud-edge`).

## Tường lửa

Mở TCP 80/443 cho HTTP/1.1 và HTTP/2. HTTP/3 cần thêm **UDP 443** theo cả hai chiều (datagram đi vào và phản hồi từ
cổng nguồn 443).

## Nâng cấp và gỡ cài đặt

Cài một gói mới hơn sẽ thay binary và giữ nguyên cấu hình. Sau đó khởi động lại hoặc nâng cấp nóng:
`sudo systemctl reload hitechcloud-edge` chạy binary mới mà không rớt kết nối. Xem
[Vận hành](operations.md#nâng-cấp-và-quay-lui) để quay lui.

```sh
sudo apt remove hitechcloud-edge      # hoặc: sudo dnf remove hitechcloud-edge
```
