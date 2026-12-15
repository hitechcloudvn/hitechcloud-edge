# syntax=docker/dockerfile:1.7
# hitechcloud-edge container image built from source (CI on pull requests, local builds).
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t hitechcloud-edge:dev .
#
# - Builder: Alpine + rustup (same toolchain and packages as the release musl build, packaging/build-linux.sh).
#   Each platform builds natively (QEMU or a native builder node); there is no cross compilation.
# - hitechcloud-edge is built without ModSecurity (--no-default-features) and linked fully statically against musl.
#   The release image (Dockerfile.release) ships the glibc build WITH ModSecurity instead.
# - The ingress controller (hitechcloud-edge-ingress) is built when ingress/Cargo.toml exists
#   (BUILD_INGRESS=auto, default), always (true: fails without the crate) or never (false).
# - Runtime: distroless static, non-root (65532), no shell. Configuration layout: packaging/container/.

ARG ALPINE_VERSION=3.22

FROM alpine:${ALPINE_VERSION} AS build
ARG RUST_VERSION=1.97.0
ARG BUILD_INGRESS=auto
ARG TARGETARCH
RUN apk add --no-cache build-base clang llvm libbpf-dev linux-headers cmake perl curl git file bash \
        pkgconf openssl-dev openssl-libs-static
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    CARGO_TERM_COLOR=always \
    CARGO_TARGET_DIR=/build/target \
    OPENSSL_STATIC=1
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y -q --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION" \
    && rustc --version
WORKDIR /src
COPY . .
RUN --mount=type=cache,id=hitechcloud-edge-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=hitechcloud-edge-target-${TARGETARCH},target=/build/target,sharing=locked \
    set -eu; \
    TARGET="$(uname -m)-unknown-linux-musl"; \
    LLVM_STRIP="$(command -v llvm-strip || ls /usr/lib/llvm*/bin/llvm-strip | tail -1)"; \
    export LLVM_STRIP; \
    rustup target add "$TARGET"; \
    mkdir -p /out; \
    cargo build --release --locked --no-default-features --target "$TARGET"; \
    cp "$CARGO_TARGET_DIR/$TARGET/release/hitechcloud-edge" /out/; \
    if [ "$BUILD_INGRESS" = true ] || { [ "$BUILD_INGRESS" = auto ] && [ -f ingress/Cargo.toml ]; }; then \
        LOCKED=--locked; \
        if [ ! -f ingress/Cargo.lock ] && ! grep -q '^\[workspace\]' Cargo.toml; then LOCKED=; fi; \
        cargo build --release $LOCKED --manifest-path ingress/Cargo.toml --target "$TARGET"; \
        cp "$CARGO_TARGET_DIR/$TARGET/release/hitechcloud-edge-ingress" /out/; \
    fi; \
    for b in /out/*; do \
        strip "$b"; \
        file "$b"; \
        if ldd "$b" 2>/dev/null | grep -q '=>'; then echo "$b is not static" >&2; exit 1; fi; \
    done; \
    /out/hitechcloud-edge --version; \
    /out/hitechcloud-edge -t -c packaging/container/default.conf

# Root file system of the runtime image (distroless has no shell to create directories).
RUN set -eu; \
    mkdir -p /rootfs/usr/local/bin /rootfs/etc/hitechcloud-edge/conf /rootfs/etc/hitechcloud-edge/tls \
             /rootfs/etc/hitechcloud-edge/generated /rootfs/tmp; \
    install -m 0755 /out/* /rootfs/usr/local/bin/; \
    install -m 0644 packaging/container/hitechcloud-edge.conf /rootfs/etc/hitechcloud-edge/hitechcloud-edge.conf; \
    install -m 0644 packaging/container/default.conf /rootfs/etc/hitechcloud-edge/conf/hitechcloud-edge.conf; \
    chown 65532:65532 /rootfs/etc/hitechcloud-edge/generated; \
    chmod 1777 /rootfs/tmp

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="hitechcloud-edge" \
      org.opencontainers.image.description="Web server and reverse proxy on Pingora (musl static build, without ModSecurity)" \
      org.opencontainers.image.source="https://github.com/hitechcloudvn/hitechcloud-edge" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.url="https://github.com/hitechcloudvn/hitechcloud-edge" \
      org.opencontainers.image.documentation="https://github.com/hitechcloudvn/hitechcloud-edge/blob/main/docs/en/kubernetes.md" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /rootfs/ /
USER 65532:65532
# 8080 HTTP, 8443 HTTPS (+ UDP for HTTP/3), 9180 admin (/metrics, /healthz, /readyz, /status)
EXPOSE 8080 8443 8443/udp 9180
ENTRYPOINT ["/usr/local/bin/hitechcloud-edge", "run"]
CMD ["-c", "/etc/hitechcloud-edge/hitechcloud-edge.conf", "--metrics", "0.0.0.0:9180", \
     "--pid", "/tmp/hitechcloud-edge.pid", "--upgrade-sock", "/tmp/hitechcloud-edge-upgrade.sock"]
