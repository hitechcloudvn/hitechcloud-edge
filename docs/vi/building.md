# Build từ mã nguồn

> English: [../en/building.md](../en/building.md)

## Yêu cầu

| Cần | Dùng cho |
|---|---|
| Rust **1.97** trở lên (`rustup`), `cargo` | mọi thứ |
| `clang`, `llvm` (`llvm-strip`), header libbpf, header kernel | chương trình XDP — chỉ Linux |
| libmodsecurity 3 (+ PCRE2, YAJL…) | feature `modsecurity` (bật mặc định) |
| `cmake`, `perl`, một trình biên dịch C/C++ | aws-lc-rs (mật mã TLS) |

Trên Debian/Ubuntu: `apt install clang llvm libbpf-dev linux-libc-dev pkg-config cmake g++`.
Trên họ RHEL: `dnf install clang llvm libbpf-devel kernel-headers cmake gcc-c++`.

## Build

```sh
git clone https://github.com/hitechcloudvn/hitechcloud-edge.git
cd hitechcloud-edge

# có ModSecurity cài dưới dạng thư viện chia sẻ trong /usr/local/modsecurity
MODSECURITY_LIB=/usr/local/modsecurity/lib cargo build --release

# không có ModSecurity (di động; khi đó `modsecurity on` bị -t từ chối)
cargo build --release --no-default-features

./target/release/hitechcloud-edge --version
```

Binary là `target/release/hitechcloud-edge`. Dự án kèm sẵn các bản đã vá của Pingora, h2, TinyUFO và
wirefilter-engine trong `vendor/` (xem `vendor/PATCHES.md`); không cần tải thêm gì cho chúng.

> **Lưu ý** `cargo test` không build lại `target/release/hitechcloud-edge`. Hãy chạy `cargo build --release` trước khi
> cài một binary bạn vừa sửa.

## Feature flag và biến build

| Thiết lập | Tác dụng |
|---|---|
| feature `modsecurity` (mặc định) | liên kết libmodsecurity; tắt bằng `--no-default-features` |
| `MODSECURITY_LIB=<dir>` | thư mục chứa libmodsecurity (mặc định `/usr/local/modsecurity/lib`); thư viện chia sẻ được tìm lúc chạy qua rpath trỏ tới thư mục này |
| `MODSECURITY_STATIC=1` | liên kết tĩnh `libmodsecurity.a` và các phụ thuộc của nó từ `MODSECURITY_LIB`; khi đó binary chỉ cần runtime C/C++ |
| `MODSECURITY_STATIC_DEPS="pcre2-8 yajl"` | các thư viện tĩnh được liên kết khi có `MODSECURITY_STATIC=1` (phân tách bằng khoảng trắng) |
| `CLANG`, `LLVM_STRIP` | trình biên dịch và công cụ strip cho chương trình XDP |
| feature `example-module` | biên dịch module ví dụ `examples/modules/hello` vào binary (test hệ thống module) |
| `EDGE_MODULES="crate-a,crate-b"` | các crate module đưa vào bảng module được sinh ra (do `edge-build` đặt; các crate này cũng phải là dependency) — xem [Module và bản build tuỳ biến](extensions.md#build-tuỳ-biến-với-edge-build) |

Kho mã là một Cargo workspace: edge (package gốc), `crates/edge-api`, `crates/edge-build` và `examples/modules/hello`.
`cargo build --release` ở thư mục gốc chỉ build edge; `cargo test --workspace` test toàn bộ (ingress controller trong
`ingress/` vẫn là package riêng).

Trên các target không phải Linux, chương trình XDP không được build và `--xdp` chỉ ghi một cảnh báo.

### ModSecurity tĩnh

`packaging/build-modsecurity-static.sh <prefix>` build ModSecurity v3.0.17 với PCRE2 và YAJL tĩnh vào
`<prefix>/lib`, giống như các gói phát hành:

```sh
sh packaging/build-modsecurity-static.sh /opt/modsecurity-static
MODSECURITY_LIB=/opt/modsecurity-static/lib MODSECURITY_STATIC=1 cargo build --release --locked
```

## Build các gói phát hành trên máy cục bộ

Workflow phát hành build các gói Linux trong container để kết quả chạy được trên các bản phân phối cũ:

```sh
# bản build glibc 2.28 với ModSecurity tĩnh, .tar.gz + .deb + .rpm
docker run --rm -v "$PWD:/src" almalinux:8 sh /src/packaging/build-linux.sh gnu v1.4.0
# bản build musl tĩnh hoàn toàn, không có ModSecurity, .tar.gz
docker run --rm -v "$PWD:/src" alpine:3.22 sh /src/packaging/build-linux.sh musl v1.4.0
ls dist/
```

`build-linux.sh` cài bộ công cụ, build, kiểm tra các phụ thuộc động của binary, chạy `--version`, `-t` và một smoke
test trên cổng 20080, rồi ghi các gói nén vào `dist/`. Đặt `HOST_UID=$(id -u)` để các file thuộc sở hữu của người
dùng của bạn. Metadata của gói (`cargo-deb`, `cargo-generate-rpm`) nằm trong `Cargo.toml`.

Biên dịch chéo giữa các kiến trúc CPU không có script sẵn: workflow phát hành dùng runner ARM gốc cho `aarch64`. Bản
build macOS và FreeBSD dùng `cargo build --release --no-default-features` trên chính các hệ thống đó.

## Kiểm thử và kiểm tra

```sh
cargo fmt --check                                              # định dạng mã (rustfmt.toml: max_width 160)
cargo clippy --release --all-targets -- -D warnings            # lint, có ModSecurity
cargo clippy --release --no-default-features --all-targets -- -D warnings
cargo test --release                                           # kiểm thử đơn vị và tích hợp (tests/)
cargo run --release --example h3get -- -k -I https://127.0.0.1:10443/   # client HTTP/3 để kiểm tra thủ công
```

Các kiểm thử tích hợp trong `tests/` khởi động các socket lắng nghe thật trên cổng cục bộ (HTTP/2, HTTP/3, hành vi
upstream, TinyUFO).
