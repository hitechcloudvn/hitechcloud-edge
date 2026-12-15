# Installation

> Tiếng Việt: [../vi/installation.md](../vi/installation.md)

## Choose a package

Every release on [GitHub Releases](https://github.com/hitechcloudvn/hitechcloud-edge/releases) publishes:

| File | Platform | ModSecurity | XDP |
|---|---|---|---|
| `hitechcloud-edge_<v>-1_amd64.deb`, `…_arm64.deb` | Debian 10+, Ubuntu 20.04+ | yes | yes |
| `hitechcloud-edge-<v>-1.x86_64.rpm`, `….aarch64.rpm` | RHEL / AlmaLinux / Rocky 8+, Fedora | yes | yes |
| `hitechcloud-edge-v<v>-<arch>-linux-gnu.tar.gz` | any Linux with glibc ≥ 2.28 | yes | yes |
| `hitechcloud-edge-v<v>-<arch>-linux-musl.tar.gz` | any Linux (fully static binary) | no | yes |
| `hitechcloud-edge-v<v>-<arch>-macos.tar.gz` | macOS arm64 / x86_64 | no | no |
| `hitechcloud-edge-v<v>-x86_64-freebsd.tar.gz` | FreeBSD 14 x86_64 (best effort) | no | no |
| `SHA256SUMS` | checksums of every file | | |

`<arch>` is `x86_64` or `aarch64`. The glibc build links ModSecurity v3.0.17 statically (with PCRE2 and YAJL);
it needs only the C and C++ runtime of the system. That ModSecurity build has no XML body parser, no
`SecRemoteRules`, no LMDB, ssdeep or GeoIP support.

Windows is not supported: Pingora runs on Unix systems only.

## Verify the download

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify hitechcloud-edge_<v>-1_amd64.deb -R hitechcloudvn/hitechcloud-edge
```

The second command (GitHub CLI) checks the build provenance attestation: the file was built by the repository's
release workflow from the tagged commit. On macOS use `shasum -a 256 -c SHA256SUMS --ignore-missing`.

## Debian / Ubuntu

```sh
sudo apt install ./hitechcloud-edge_<v>-1_amd64.deb
```

## RHEL / AlmaLinux / Rocky / Fedora

```sh
sudo dnf install ./hitechcloud-edge-<v>-1.x86_64.rpm
```

### What the packages install

| Path | Content |
|---|---|
| `/usr/sbin/hitechcloud-edge` | the server |
| `/usr/sbin/hitechcloud-edge-reload` | helper used by `systemctl reload` |
| `/usr/lib/systemd/system/hitechcloud-edge.service` | systemd unit, **not enabled and not started** (port 80 may belong to another server) |
| `/etc/hitechcloud-edge/hitechcloud-edge.conf` | sample configuration (kept on upgrade) |
| `/etc/hitechcloud-edge/hitechcloud-edge.env` | extra `serve` options in `EDGE_OPTS` (kept on upgrade) |
| `/usr/share/doc/hitechcloud-edge/` | `README.md`, `RELEASE_NOTES.md` and, from the release after 1.3.2, their Vietnamese versions `README.vi.md`, `RELEASE_NOTES.vi.md` (plus `copyright` in the .deb) |

Directories created at start by systemd: `/var/log/hitechcloud-edge` (`LogsDirectory`) and
`/var/cache/hitechcloud-edge` (`CacheDirectory`).

## Tarballs (any Linux, macOS, FreeBSD)

```sh
tar -xzf hitechcloud-edge-v<v>-x86_64-linux-musl.tar.gz
cd hitechcloud-edge-v<v>-x86_64-linux-musl
./hitechcloud-edge --version
./hitechcloud-edge -t -c hitechcloud-edge.conf
```

Linux tarballs contain the binary, `hitechcloud-edge-reload`, `hitechcloud-edge.service`,
`hitechcloud-edge.conf`, `hitechcloud-edge.env`, `README.md` and `RELEASE_NOTES.md` (plus the `.vi.md` versions from the release after 1.3.2). To install them the way the
packages do:

```sh
sudo install -m 755 hitechcloud-edge hitechcloud-edge-reload /usr/sbin/
sudo install -d /etc/hitechcloud-edge
sudo install -m 644 hitechcloud-edge.conf hitechcloud-edge.env /etc/hitechcloud-edge/
sudo install -m 644 hitechcloud-edge.service /etc/systemd/system/
sudo systemctl daemon-reload
```

macOS and FreeBSD tarballs contain the binary, the sample configuration and the two text files; there is no
service definition for those systems. Run the server in the foreground or under your own supervisor:

```sh
sudo ./hitechcloud-edge serve -c /usr/local/etc/hitechcloud-edge/hitechcloud-edge.conf
```

## Run under systemd

```sh
sudo hitechcloud-edge -t -c /etc/hitechcloud-edge/hitechcloud-edge.conf
sudo systemctl enable --now hitechcloud-edge
systemctl status hitechcloud-edge
```

The unit:

- checks the configuration before starting (`ExecStartPre=… -t`);
- runs `hitechcloud-edge serve -c /etc/hitechcloud-edge/hitechcloud-edge.conf -d $EDGE_OPTS` as a forking daemon
  with PID file `/run/hitechcloud-edge.pid`;
- reloads with `hitechcloud-edge-reload` (zero-downtime, see [Operations](operations.md#reload-and-upgrade));
- stops with `SIGINT` (`TimeoutStopSec=40`), restarts on failure;
- sets `RUST_LOG=warn`, `LimitNOFILE=1048576` and a set of sandboxing options (`ProtectSystem=full`,
  `ProtectHome=read-only`, `NoNewPrivileges=yes`, a capability bounding set…).

Add options in `/etc/hitechcloud-edge/hitechcloud-edge.env`, for example:

```sh
EDGE_OPTS="--threads 8 --metrics 127.0.0.1:9180 --xdp eth0"
```

All `serve` options are listed in [Operations](operations.md#command-line).

> **Note** The unit's `ProtectHome=read-only` means the server cannot write under `/home`; keep document roots
> readable and logs/cache in `/var`. If you put certificates or logs elsewhere, adjust `ReadWritePaths` with a
> drop-in (`systemctl edit hitechcloud-edge`).

## Firewall

Open TCP 80/443 for HTTP/1.1 and HTTP/2. HTTP/3 also needs **UDP 443** in both directions (incoming datagrams and
replies from source port 443).

## Upgrade and uninstall

Installing a newer package replaces the binary and keeps the configuration. Restart or hot-upgrade afterwards:
`sudo systemctl reload hitechcloud-edge` runs the new binary without dropping connections. See
[Operations](operations.md#upgrade-and-rollback) for rollback.

```sh
sudo apt remove hitechcloud-edge      # or: sudo dnf remove hitechcloud-edge
```
