# CI/CD và phát hành

> English: [../en/ci-release.md](../en/ci-release.md)

Ba workflow GitHub Actions nằm trong `.github/workflows/`.

## ci.yml — mọi pull request và mọi lần push lên `main`

| Job | Các bước |
|---|---|
| `fmt` | `cargo fmt --check` |
| `audit` | `cargo audit` (advisory của RustSec) trên `Cargo.lock` và `ingress/Cargo.lock`: có lỗ hổng thì job thất bại, crate không còn được bảo trì chỉ được báo. Crate vendored (`vendor/`) không được xét và được theo dõi thủ công trong [Rà soát Pingora upstream](upstream-pingora.md) |
| `licenses` | `cargo deny check licenses` cho edge và ingress controller: mọi crate trong file lock phải có giấy phép thuộc danh sách cho phép trong `deny.toml` (các giấy phép dễ dãi tương thích Apache-2.0, giấy phép của dự án) |
| `build-test` | build libmodsecurity v3.0.17 (có cache), `cargo clippy -D warnings` có và không có feature `modsecurity`, `cargo build --release --locked`, `cargo test --release --locked`, test hệ thống module (`--features example-module --test extensions`, các crate `edge-api`/`edge-build`/ví dụ; clippy toàn workspace), ACME với Pebble v2.10.3 (binary kiểm SHA-256; HTTP-01, TLS-ALPN-01, wildcard DNS-01 qua `pebble-challtestsrv`, lưu trữ dùng chung với process thứ hai: `--test acme`), smoke test: `--version`, `-t -c deploy/ci/minimal.conf`, khởi động `serve` và gửi request tới `http://127.0.0.1:18080/` |
| `edge-build` | build tuỳ biến bằng `edge-build` với một crate module nằm ngoài kho, phụ thuộc `edge-api` từ crates.io; kiểm `list-modules`, `-t --unknown-directives error` và một request do module trả lời |

Workflow cũng có thể chạy thủ công (`workflow_dispatch`). Một pull request chỉ được merge khi mọi job đều xanh.
Code scanning của GitHub (CodeQL) cũng chạy trên các pull request.

## kubernetes.yml — cùng điều kiện kích hoạt như ci.yml

| Job | Các bước |
|---|---|
| `manifests` | `deploy/kubernetes/validate.sh`: `helm lint`, `helm template` và `kustomize build`, tất cả được kiểm tra bằng kubeconform |
| `image` | build `Dockerfile` cho arm64 trên runner native (không push) |
| `e2e` | build image amd64, chạy smoke test (`--version`, `-t`, user `65532:65532`), rồi chạy `deploy/kubernetes/e2e/run.sh` trên cluster kind: cài đặt, proxy qua Service, `/readyz`, `/metrics`, nạp nóng ConfigMap, cấu hình sai bị từ chối, pod không khởi động lại |

Xem [Kubernetes](kubernetes.md#kiểm-thử).

## release.yml — tag `v*`

Push một tag như `v1.4.0` sẽ chạy:

| Job | Kết quả |
|---|---|
| `linux` (ma trận x86_64/aarch64 × gnu/musl) | `packaging/build-linux.sh` trong AlmaLinux 8 (gnu: ModSecurity tĩnh, `.tar.gz` + `.deb` + `.rpm`) hoặc Alpine (musl: binary tĩnh, `.tar.gz`). Các gói gnu được thử cài trên Debian 11/13, Ubuntu 22.04/24.04, AlmaLinux 8/10, Rocky 9 và Fedora; binary musl được chạy thử trên Debian, AlmaLinux, Alpine và BusyBox |
| `macos` (arm64, x86_64) | build không có ModSecurity, `.tar.gz` |
| `freebsd` (x86_64, trong VM) | build không có ModSecurity, `.tar.gz` — làm trong khả năng, không chặn bản phát hành |
| `image` | image container `ghcr.io/hitechcloudvn/hitechcloud-edge` từ các binary Linux glibc (`Dockerfile.release`): `linux/amd64` + `linux/arm64`, tag `X.Y.Z`, `X.Y` và `latest` (không áp cho bản thử), chữ ký cosign keyless, chứng thực nguồn gốc build và SBOM |
| `publish` | chạy khi Linux và macOS thành công: `SHA256SUMS`, chứng thực nguồn gốc build (build provenance attestation) cho mọi file, ghi chú phát hành lấy từ mục của phiên bản này trong `RELEASE_NOTES.md` (và `RELEASE_NOTES.vi.md`), Helm chart `hitechcloud-edge-X.Y.Z.tgz` (cũng được đẩy lên `oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge`), GitHub Release |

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

6. Kiểm tra trang phát hành: 11 gói + Helm chart + `SHA256SUMS`, xác minh một file bằng `gh attestation verify` và
   image bằng `cosign verify` (xem [Kubernetes](kubernetes.md#image)).

## Đánh số phiên bản

Phiên bản theo dạng `MAJOR.MINOR.PATCH`: bản patch sửa lỗi và giữ cấu hình tương thích; bản minor thêm directive hoặc
hành vi; mọi thay đổi đòi hỏi sửa cấu hình được nêu rõ ở đầu ghi chú phát hành. Thay đổi chỉ về tài liệu không cần
bản phát hành.
