# Contributing

> **English** | [Tiếng Việt](CONTRIBUTING.vi.md)

Thank you for helping improve hitechcloud-edge. This page explains how to report problems and propose changes.

## Reporting bugs and requesting features

- Search the [issues](https://github.com/hitechcloudvn/hitechcloud-edge/issues) first.
- Include the version (`hitechcloud-edge --version`), the platform, the smallest configuration that reproduces the
  problem and the relevant lines of the daemon log. Replace real names and addresses with `example.com` and the
  documentation ranges (`192.0.2.0/24`, `2001:db8::/32`). Never paste certificates, keys or passwords.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Development setup

See [Building from source](docs/en/building.md). Before opening a pull request, run:

```sh
cargo fmt --check
cargo clippy --release --all-targets -- -D warnings
cargo clippy --release --no-default-features --all-targets -- -D warnings
cargo test --release
```

CI runs the same checks plus a smoke test (see [CI/CD and releases](docs/en/ci-release.md)).

## Pull requests

- Branch from `main`; keep one topic per pull request.
- Code: Rust 2021, formatted with the repository's `rustfmt.toml`, no clippy warnings, no dead code. Add tests for
  behaviour changes (unit tests next to the code, integration tests in `tests/`).
- Changes to the vendored crates in `vendor/` must be listed in `vendor/PATCHES.md`.
- Configuration behaviour: when a directive is added or changes, update the
  [Directive reference](docs/en/directives.md) and the related pages **in both languages** (`docs/en` and
  `docs/vi`, same file names, same structure), and add an entry to `RELEASE_NOTES.md` and `RELEASE_NOTES.vi.md`.
- Documentation: use the terms of the [Glossary](docs/vi/glossary.md); examples use `example.com` and documentation
  address ranges; do not include real host names, addresses, internal paths or secrets.
- Commit messages: a short summary line (`area: what changed`), then details if useful.
- License (inbound = outbound): contributions are accepted under the project's license, the
  [Apache License 2.0](LICENSE) — as section 5 of the license states, anything you submit for inclusion is
  licensed under its terms, without additional conditions. Only submit code you wrote or may license that way;
  code copied from elsewhere must carry a compatible license and be listed in [NOTICE](NOTICE). Signing off your
  commits (`git commit -s`, [Developer Certificate of Origin](https://developercertificate.org/)) is welcome.

## Releases

Maintainers publish releases by pushing a `v*` tag; see [CI/CD and releases](docs/en/ci-release.md).
