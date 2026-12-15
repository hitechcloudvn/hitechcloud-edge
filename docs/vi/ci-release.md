# CI/CD và phát hành

> English: [../en/ci-release.md](../en/ci-release.md)

Hai workflow GitHub Actions nằm trong `.github/workflows/`.

## ci.yml — mọi pull request và mọi lần push lên `main`

| Job | Các bước |
|---|---|
| `fmt` | `cargo fmt --check` |
| `build-test` | build libmodsecurity v3.0.17 (có cache), `cargo clippy -D warnings` có và không có feature `modsecurity`, `cargo build --release --locked`, `cargo test --release --locked`, smoke test: `--version`, `-t -c deploy/ci/minimal.conf`, khởi động `serve` và gửi request tới `http://127.0.0.1:18080/` |

Workflow cũng có thể chạy thủ công (`workflow_dispatch`). Một pull request chỉ được merge khi cả hai job đều xanh.
Code scanning của GitHub (CodeQL) cũng chạy trên các pull request.

## release.yml — tag `v*`

Push một tag như `v1.3.2` sẽ chạy:

| Job | Kết quả |
|---|---|
| `linux` (ma trận x86_64/aarch64 × gnu/musl) | `packaging/build-linux.sh` trong AlmaLinux 8 (gnu: ModSecurity tĩnh, `.tar.gz` + `.deb` + `.rpm`) hoặc Alpine (musl: binary tĩnh, `.tar.gz`). Các gói gnu được thử cài trên Debian 11/13, Ubuntu 22.04/24.04, AlmaLinux 8/10, Rocky 9 và Fedora; binary musl được chạy thử trên Debian, AlmaLinux, Alpine và BusyBox |
| `macos` (arm64, x86_64) | build không có ModSecurity, `.tar.gz` |
| `freebsd` (x86_64, trong VM) | build không có ModSecurity, `.tar.gz` — làm trong khả năng, không chặn bản phát hành |
| `publish` | chạy khi Linux và macOS thành công: `SHA256SUMS`, chứng thực nguồn gốc build (build provenance attestation) cho mọi file, ghi chú phát hành lấy từ mục của phiên bản này trong `RELEASE_NOTES.md` (và `RELEASE_NOTES.vi.md`), GitHub Release |

Chạy workflow thủ công (`workflow_dispatch`) sẽ build mọi thứ mà không phát hành — một lần chạy thử (dry run).

## Danh sách kiểm tra khi phát hành

1. Cập nhật `version` trong `Cargo.toml` (và `Cargo.lock` bằng `cargo build`).
2. Thêm mục `# hitechcloud-edge vX.Y.Z` ở đầu `RELEASE_NOTES.md` và mục tương ứng trong `RELEASE_NOTES.vi.md`. Một
   phiên bản trước đó chưa phát hành, được phát hành cùng, có thể ghi
   `# hitechcloud-edge vA.B.C (released with vX.Y.Z)` / `(phát hành cùng vX.Y.Z)` và được đưa vào ghi chú phát hành.
3. Cập nhật tài liệu trong `docs/en` và `docs/vi` cho mọi thay đổi người dùng nhìn thấy được.
4. Mở pull request; chờ CI pass; merge.
5. Gắn tag cho commit merge và push tag:

   ```sh
   git tag -a vX.Y.Z -m "hitechcloud-edge vX.Y.Z"
   git push origin vX.Y.Z
   ```

6. Kiểm tra trang phát hành: 11 gói + `SHA256SUMS`, và xác minh một file bằng `gh attestation verify`.

## Đánh số phiên bản

Phiên bản theo dạng `MAJOR.MINOR.PATCH`: bản patch sửa lỗi và giữ cấu hình tương thích; bản minor thêm directive hoặc
hành vi; mọi thay đổi đòi hỏi sửa cấu hình được nêu rõ ở đầu ghi chú phát hành. Thay đổi chỉ về tài liệu không cần
bản phát hành.
