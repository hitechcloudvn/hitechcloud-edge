# Building from source

> Tiếng Việt: [../vi/building.md](../vi/building.md)

## Requirements

| Need | For |
|---|---|
| Rust **1.97** or newer (`rustup`), `cargo` | everything |
| `clang`, `llvm` (`llvm-strip`), libbpf headers, kernel headers | the XDP program — Linux only |
| libmodsecurity 3 (+ PCRE2, YAJL…) | the `modsecurity` feature (enabled by default) |
| `cmake`, `perl`, a C/C++ compiler | aws-lc-rs (TLS cryptography) |

On Debian/Ubuntu: `apt install clang llvm libbpf-dev linux-libc-dev pkg-config cmake g++`.
On RHEL-family: `dnf install clang llvm libbpf-devel kernel-headers cmake gcc-c++`.

## Build

```sh
git clone https://github.com/hitechcloudvn/hitechcloud-edge.git
cd hitechcloud-edge

# with ModSecurity installed as a shared library under /usr/local/modsecurity
MODSECURITY_LIB=/usr/local/modsecurity/lib cargo build --release

# without ModSecurity (portable; `modsecurity on` is then rejected by -t)
cargo build --release --no-default-features

./target/release/hitechcloud-edge --version
```

The binary is `target/release/hitechcloud-edge`. The project vendors patched copies of Pingora, h2, TinyUFO and
wirefilter-engine in `vendor/` (see `vendor/PATCHES.md`); no extra download is needed for them.

> **Note** `cargo test` does not rebuild `target/release/hitechcloud-edge`. Run `cargo build --release` before
> installing a binary you just changed.

## Feature flags and build variables

| Setting | Effect |
|---|---|
| feature `modsecurity` (default) | link libmodsecurity; disable with `--no-default-features` |
| `MODSECURITY_LIB=<dir>` | directory of libmodsecurity (default `/usr/local/modsecurity/lib`); the shared library is found at run time through an rpath to this directory |
| `MODSECURITY_STATIC=1` | link `libmodsecurity.a` and its dependencies statically from `MODSECURITY_LIB`; the binary then needs only the C/C++ runtime |
| `MODSECURITY_STATIC_DEPS="pcre2-8 yajl"` | static libraries linked with `MODSECURITY_STATIC=1` (space separated) |
| `CLANG`, `LLVM_STRIP` | compiler and strip tool for the XDP program |
| feature `example-module` | compile the example module `examples/modules/hello` into the binary (tests of the module system) |
| `EDGE_MODULES="crate-a,crate-b"` | module crates to put in the generated module table (set by `edge-build`; the crates must also be dependencies) — see [Modules and custom builds](extensions.md#custom-builds-with-edge-build) |

The repository is a Cargo workspace: the edge (root package), `crates/edge-api`, `crates/edge-build` and
`examples/modules/hello`. `cargo build --release` at the root builds the edge only; `cargo test --workspace` tests
everything (the ingress controller in `ingress/` stays a separate package).

On non-Linux targets the XDP program is not built and `--xdp` only logs a warning.

### Static ModSecurity

`packaging/build-modsecurity-static.sh <prefix>` builds ModSecurity v3.0.17 with static PCRE2 and YAJL into
`<prefix>/lib`, as the release packages do:

```sh
sh packaging/build-modsecurity-static.sh /opt/modsecurity-static
MODSECURITY_LIB=/opt/modsecurity-static/lib MODSECURITY_STATIC=1 cargo build --release --locked
```

## Building the release packages locally

The release workflow builds Linux packages in containers so the result runs on old distributions:

```sh
# glibc 2.28 build with static ModSecurity, .tar.gz + .deb + .rpm
docker run --rm -v "$PWD:/src" almalinux:8 sh /src/packaging/build-linux.sh gnu v1.4.0
# fully static musl build without ModSecurity, .tar.gz
docker run --rm -v "$PWD:/src" alpine:3.22 sh /src/packaging/build-linux.sh musl v1.4.0
ls dist/
```

`build-linux.sh` installs the toolchain, builds, checks the binary's dynamic dependencies, runs `--version`, `-t`
and a smoke test on port 20080, then writes the archives to `dist/`. Set `HOST_UID=$(id -u)` to get the files owned
by your user. Package metadata (`cargo-deb`, `cargo-generate-rpm`) is in `Cargo.toml`.

Cross-compiling across CPU architectures is not scripted: the release workflow uses native ARM runners for
`aarch64`. macOS and FreeBSD builds use `cargo build --release --no-default-features` on those systems.

## Tests and checks

```sh
cargo fmt --check                                              # formatting (rustfmt.toml: max_width 160)
cargo clippy --release --all-targets -- -D warnings            # lints, with ModSecurity
cargo clippy --release --no-default-features --all-targets -- -D warnings
cargo test --release                                           # unit and integration tests (tests/)
cargo run --release --example h3get -- -k -I https://127.0.0.1:10443/   # HTTP/3 client for manual checks
```

Integration tests in `tests/` start real listeners on local ports (HTTP/2, HTTP/3, upstream behaviour, TinyUFO).
