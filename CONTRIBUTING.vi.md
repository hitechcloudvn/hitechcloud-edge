# Đóng góp

> [English](CONTRIBUTING.md) | **Tiếng Việt**

Cảm ơn bạn đã giúp cải thiện hitechcloud-edge. Trang này hướng dẫn cách báo lỗi và đề xuất thay đổi.

## Báo lỗi và đề xuất tính năng

- Tìm trong [issues](https://github.com/hitechcloudvn/hitechcloud-edge/issues) trước.
- Ghi rõ phiên bản (`hitechcloud-edge --version`), nền tảng, cấu hình tối thiểu để tái hiện lỗi và các dòng liên quan
  trong log daemon. Thay tên miền và địa chỉ thật bằng `example.com` và các dải dành cho tài liệu (`192.0.2.0/24`,
  `2001:db8::/32`). Tuyệt đối không dán chứng chỉ, khoá hay mật khẩu.
- Vấn đề bảo mật báo theo [SECURITY.vi.md](SECURITY.vi.md), không mở issue công khai.

## Môi trường phát triển

Xem [Build từ mã nguồn](docs/vi/building.md). Trước khi mở pull request, chạy:

```sh
cargo fmt --check
cargo clippy --release --all-targets -- -D warnings
cargo clippy --release --no-default-features --all-targets -- -D warnings
cargo test --release
```

CI chạy đúng các bước này cùng một smoke test (xem [CI/CD và phát hành](docs/vi/ci-release.md)).

## Pull request

- Tạo nhánh từ `main`; mỗi pull request một chủ đề.
- Mã nguồn: Rust 2021, định dạng theo `rustfmt.toml` của repository, không có cảnh báo clippy, không có mã chết.
  Thay đổi hành vi phải kèm test (unit test cạnh mã nguồn, test tích hợp trong `tests/`).
- Thay đổi các crate vendored trong `vendor/` phải ghi vào `vendor/PATCHES.md`.
- Hành vi cấu hình: khi thêm hoặc đổi directive, cập nhật [Tra cứu directive](docs/vi/directives.md) và các trang
  liên quan **ở cả hai ngôn ngữ** (`docs/en` và `docs/vi`, cùng tên file, cùng cấu trúc), đồng thời thêm mục vào
  `RELEASE_NOTES.md` và `RELEASE_NOTES.vi.md`.
- Tài liệu: dùng thuật ngữ trong [Bảng thuật ngữ](docs/vi/glossary.md); ví dụ dùng `example.com` và dải địa chỉ dành
  cho tài liệu; không đưa tên máy, địa chỉ thật, đường dẫn nội bộ hay thông tin bí mật.
- Commit message: một dòng tóm tắt ngắn (`phần: thay đổi gì`), sau đó là chi tiết nếu cần.
- Giấy phép (inbound = outbound): đóng góp được nhận theo giấy phép của dự án, [Apache License 2.0](LICENSE) —
  như điều 5 của giấy phép, mọi thứ bạn gửi để đưa vào dự án được cấp phép theo các điều khoản đó, không kèm điều
  kiện nào khác. Chỉ gửi mã do bạn viết hoặc bạn có quyền cấp phép như vậy; mã chép từ nơi khác phải có giấy phép
  tương thích và được ghi vào [NOTICE](NOTICE). Khuyến khích ký xác nhận commit (`git commit -s`,
  [Developer Certificate of Origin](https://developercertificate.org/)).

## Phát hành

Người duy trì phát hành bằng cách đẩy tag `v*`; xem [CI/CD và phát hành](docs/vi/ci-release.md).
