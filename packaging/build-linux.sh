#!/bin/sh
# Release build of hitechcloud-edge inside a container (run from the repository root, mounted at /src):
#   gnu  - AlmaLinux 8 (glibc 2.28: Debian 10+/Ubuntu 20.04+/RHEL 8+), ModSecurity linked statically.
#   musl - Alpine, fully static binary, without ModSecurity.
# Output: dist/ (tarball; gnu also leaves the binary in target/<triple>/release for cargo-deb/generate-rpm).
# Usage: packaging/build-linux.sh gnu|musl VERSION
set -eu
LIBC=$1
VERSION=$2
ARCH=$(uname -m)
TARGET="$ARCH-unknown-linux-$LIBC"
RUST_VERSION=${RUST_VERSION:-1.97.0}
cd /src

case "$LIBC" in
gnu)
  dnf -y -q install epel-release dnf-plugins-core
  dnf config-manager --set-enabled powertools
  dnf -y -q install gcc-toolset-13-gcc gcc-toolset-13-gcc-c++ gcc-toolset-13-binutils make cmake perl git curl \
    tar gzip autoconf automake libtool pkgconf-pkg-config clang llvm libbpf-devel kernel-headers which file \
    findutils diffutils
  # shellcheck disable=SC1091
  . /opt/rh/gcc-toolset-13/enable
  ;;
musl)
  apk add --no-cache build-base clang llvm libbpf-dev linux-headers cmake perl curl git file bash
  LLVM_STRIP=$(command -v llvm-strip || ls /usr/lib/llvm*/bin/llvm-strip | tail -1)
  export LLVM_STRIP
  ;;
*)
  echo "usage: $0 gnu|musl VERSION" >&2
  exit 2
  ;;
esac

curl -fsSL https://sh.rustup.rs | sh -s -- -y -q --profile minimal --default-toolchain "$RUST_VERSION"
# shellcheck disable=SC1091
. "$HOME/.cargo/env"
rustup target add "$TARGET"

if [ "$LIBC" = gnu ]; then
  sh packaging/build-modsecurity-static.sh /opt/modsecurity-static
  MODSECURITY_LIB=/opt/modsecurity-static/lib MODSECURITY_STATIC=1 cargo build --release --locked --target "$TARGET"
else
  cargo build --release --locked --no-default-features --target "$TARGET"
fi

BIN="target/$TARGET/release/hitechcloud-edge"
strip "$BIN"
# Kubernetes ingress controller (separate crate, shipped in the container image built from the gnu tarballs)
ING=""
if [ "$LIBC" = gnu ] && [ -f ingress/Cargo.toml ]; then
  (cd ingress && cargo build --release --locked --target "$TARGET")
  ING="ingress/target/$TARGET/release/hitechcloud-edge-ingress"
  strip "$ING"
  "$ING" --version
fi
file "$BIN"
if [ "$LIBC" = gnu ]; then
  # only the C/C++ runtime may be dynamic
  ldd "$BIN"
  if ldd "$BIN" | grep -vE 'linux-vdso|ld-linux|lib(c|m|dl|rt|pthread|stdc\+\+|gcc_s)\.so' | grep -q '=>'; then
    echo "unexpected shared library dependency" >&2
    exit 1
  fi
  objdump -T "$BIN" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1
else
  if ldd "$BIN" 2>/dev/null | grep -q '=>'; then
    echo "musl binary is not static" >&2
    exit 1
  fi
fi
"$BIN" --version
"$BIN" -t -c packaging/hitechcloud-edge.conf

# smoke test: serve the sample configuration on port 20080 and request it
mkdir -p /var/log/hitechcloud-edge
"$BIN" serve -c packaging/hitechcloud-edge.conf --port-offset 20000 --threads 2 --pid /tmp/e.pid --upgrade-sock /tmp/e.sock &
PID=$!
i=0
until curl -sf http://127.0.0.1:20080/ >/tmp/body; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || { echo "smoke test failed" >&2; exit 1; }
  sleep 1
done
grep -q "hitechcloud-edge is running" /tmp/body
kill -INT "$PID"
wait "$PID" || true

NAME="hitechcloud-edge-$VERSION-$ARCH-linux-$LIBC"
mkdir -p "dist/$NAME"
cp "$BIN" README.md README.vi.md RELEASE_NOTES.md RELEASE_NOTES.vi.md LICENSE NOTICE "dist/$NAME/"
[ -z "$ING" ] || cp "$ING" "dist/$NAME/"
cp packaging/hitechcloud-edge.service packaging/hitechcloud-edge-reload packaging/hitechcloud-edge.conf \
  packaging/hitechcloud-edge.env "dist/$NAME/"
tar -C dist -czf "dist/$NAME.tar.gz" "$NAME"
rm -rf "dist/${NAME:?}"

if [ "$LIBC" = gnu ]; then
  # .deb (Debian/Ubuntu) and .rpm (RHEL/AlmaLinux/Rocky/Fedora/openSUSE) from the same binary
  cargo install -q --locked cargo-deb@"${CARGO_DEB_VERSION:-3.8.0}" cargo-generate-rpm@"${CARGO_GENERATE_RPM_VERSION:-0.21.1}"
  cargo deb --no-build --no-strip --target "$TARGET" --output dist/
  # rpm versions cannot contain '-': a pre-release 1.5.0-alpha.1 becomes 1.5.0~alpha.1 (sorts before 1.5.0)
  RPM_VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2 | tr '-' '~')
  cargo generate-rpm --target "$TARGET" --output dist/ --set-metadata "version = \"$RPM_VERSION\""
fi
if [ -n "${HOST_UID:-}" ]; then
  chown -R "$HOST_UID" dist target
  [ ! -d ingress/target ] || chown -R "$HOST_UID" ingress/target
fi
ls -l dist
