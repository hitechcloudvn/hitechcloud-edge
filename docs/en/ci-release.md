# CI/CD and releases

> Tiếng Việt: [../vi/ci-release.md](../vi/ci-release.md)

Three GitHub Actions workflows live in `.github/workflows/`.

## ci.yml — every pull request and every push to `main`

| Job | Steps |
|---|---|
| `fmt` | `cargo fmt --check` |
| `audit` | `cargo audit` (RustSec advisories) on `Cargo.lock` and `ingress/Cargo.lock`: a vulnerability fails the job, unmaintained crates are reported. Vendored crates (`vendor/`) are not covered and are tracked by hand in [Upstream Pingora review](upstream-pingora.md) |
| `licenses` | `cargo deny check licenses` for the edge and the ingress controller: every crate in the lock files must carry a license of the allow-list in `deny.toml` (permissive licenses compatible with Apache-2.0, the project's license) |
| `build-test` | build libmodsecurity v3.0.17 (cached), `cargo clippy -D warnings` with and without the `modsecurity` feature, `cargo build --release --locked`, `cargo test --release --locked`, the module-system tests (`--features example-module --test extensions`, the `edge-api`/`edge-build`/example crates; clippy over the whole workspace), ACME against Pebble v2.10.3 (binaries checked by SHA-256; HTTP-01, TLS-ALPN-01, wildcard DNS-01 with `pebble-challtestsrv`, shared storage with a second process: `--test acme`), smoke test: `--version`, `-t -c deploy/ci/minimal.conf`, start `serve` and request `http://127.0.0.1:18080/` |
| `edge-build` | custom build with `edge-build` and an out-of-tree module crate that depends on `edge-api` from crates.io; checks `list-modules`, `-t --unknown-directives error` and a request served by the module |

It can also be started by hand (`workflow_dispatch`). A pull request is mergeable only with all jobs green.
GitHub's code scanning (CodeQL) also runs on pull requests.

## kubernetes.yml — same triggers as ci.yml

| Job | Steps |
|---|---|
| `manifests` | `deploy/kubernetes/validate.sh`: `helm lint`, `helm template` and `kustomize build`, all validated with kubeconform |
| `image` | builds `Dockerfile` for arm64 on a native runner (not pushed) |
| `e2e` | builds the amd64 image, smoke-tests it (`--version`, `-t`, user `65532:65532`), then runs `deploy/kubernetes/e2e/run.sh` on a kind cluster: install, proxy through the Service, `/readyz`, `/metrics`, hot reload of the ConfigMap, invalid configuration rejected, no pod restart |

See [Kubernetes](kubernetes.md#testing).

## release.yml — tags `v*`

Pushing a tag such as `v1.4.0` runs:

| Job | Result |
|---|---|
| `linux` (matrix x86_64/aarch64 × gnu/musl) | `packaging/build-linux.sh` in AlmaLinux 8 (gnu: static ModSecurity, `.tar.gz` + `.deb` + `.rpm`) or Alpine (musl: static binary, `.tar.gz`). gnu packages are install-tested on Debian 11/13, Ubuntu 22.04/24.04, AlmaLinux 8/10, Rocky 9 and Fedora; the musl binary is run on Debian, AlmaLinux, Alpine and BusyBox |
| `macos` (arm64, x86_64) | build without ModSecurity, `.tar.gz` |
| `freebsd` (x86_64, in a VM) | build without ModSecurity, `.tar.gz` — best effort, does not block the release |
| `image` | container image `ghcr.io/hitechcloudvn/hitechcloud-edge` from the glibc Linux binaries (`Dockerfile.release`): `linux/amd64` + `linux/arm64`, tags `X.Y.Z`, `X.Y` and `latest` (not for pre-releases), cosign keyless signature, build provenance attestation and SBOM |
| `publish` | runs when Linux and macOS succeeded: `SHA256SUMS`, build provenance attestation for every file, release notes taken from the section of `RELEASE_NOTES.md` (and `RELEASE_NOTES.vi.md`) for this version, the Helm chart `hitechcloud-edge-X.Y.Z.tgz` (also pushed to `oci://ghcr.io/hitechcloudvn/charts/hitechcloud-edge`), GitHub Release |

Starting the workflow by hand (`workflow_dispatch`) builds everything without publishing — a dry run.

## Release checklist

1. Update `version` in `Cargo.toml` (and `Cargo.lock` with `cargo build`).
2. Add a section `# hitechcloud-edge vX.Y.Z` at the top of `RELEASE_NOTES.md` and the same section in
   `RELEASE_NOTES.vi.md`. An earlier unreleased version shipped together can be marked
   `# hitechcloud-edge vA.B.C (released with vX.Y.Z)` / `(phát hành cùng vX.Y.Z)` and is included in the notes.
3. Update the documentation in `docs/en` and `docs/vi` for any user-visible change.
4. Open a pull request; wait for CI to pass; merge.
5. Tag the merge commit and push the tag:

   ```sh
   git tag -a vX.Y.Z -m "hitechcloud-edge vX.Y.Z"
   git push origin vX.Y.Z
   ```

6. Check the release page: 11 packages + the Helm chart + `SHA256SUMS`, verify one file with `gh attestation verify`
   and the image with `cosign verify` (see [Kubernetes](kubernetes.md#images)).

## Versioning

Versions follow `MAJOR.MINOR.PATCH`: patch releases fix bugs and keep the configuration compatible; minor releases
add directives or behaviour; anything that requires a configuration change is called out at the top of the release
notes. Documentation-only changes do not need a release.
