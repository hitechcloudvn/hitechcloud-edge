# CI/CD and releases

> Tiếng Việt: [../vi/ci-release.md](../vi/ci-release.md)

Two GitHub Actions workflows live in `.github/workflows/`.

## ci.yml — every pull request and every push to `main`

| Job | Steps |
|---|---|
| `fmt` | `cargo fmt --check` |
| `build-test` | build libmodsecurity v3.0.17 (cached), `cargo clippy -D warnings` with and without the `modsecurity` feature, `cargo build --release --locked`, `cargo test --release --locked`, smoke test: `--version`, `-t -c deploy/ci/minimal.conf`, start `serve` and request `http://127.0.0.1:18080/` |

It can also be started by hand (`workflow_dispatch`). A pull request is mergeable only with both jobs green.
GitHub's code scanning (CodeQL) also runs on pull requests.

## release.yml — tags `v*`

Pushing a tag such as `v1.3.2` runs:

| Job | Result |
|---|---|
| `linux` (matrix x86_64/aarch64 × gnu/musl) | `packaging/build-linux.sh` in AlmaLinux 8 (gnu: static ModSecurity, `.tar.gz` + `.deb` + `.rpm`) or Alpine (musl: static binary, `.tar.gz`). gnu packages are install-tested on Debian 11/13, Ubuntu 22.04/24.04, AlmaLinux 8/10, Rocky 9 and Fedora; the musl binary is run on Debian, AlmaLinux, Alpine and BusyBox |
| `macos` (arm64, x86_64) | build without ModSecurity, `.tar.gz` |
| `freebsd` (x86_64, in a VM) | build without ModSecurity, `.tar.gz` — best effort, does not block the release |
| `publish` | runs when Linux and macOS succeeded: `SHA256SUMS`, build provenance attestation for every file, release notes taken from the section of `RELEASE_NOTES.md` (and `RELEASE_NOTES.vi.md`) for this version, GitHub Release |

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

6. Check the release page: 11 packages + `SHA256SUMS`, and verify one file with `gh attestation verify`.

## Versioning

Versions follow `MAJOR.MINOR.PATCH`: patch releases fix bugs and keep the configuration compatible; minor releases
add directives or behaviour; anything that requires a configuration change is called out at the top of the release
notes. Documentation-only changes do not need a release.
