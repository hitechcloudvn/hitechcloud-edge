<p align="center"><img src="images/banner-en.png" alt="hitechcloud-edge"></p>

# hitechcloud-edge: showcase

**English** · [Tiếng Việt](SHOWCASE.vi.md) · [Back to README](../../README.md)

Web server and reverse proxy in Rust with a built-in firewall, HTTP/3 and automatic certificates.

Download: [PowerPoint](hitechcloud-edge-en.pptx) · [PDF](hitechcloud-edge-en.pdf)

## Why one program at the edge

| Before | With this project |
| --- | --- |
| A proxy, a firewall, a cache and a certificate tool are set up apart | One program and one configuration cover all four |
| A restart drops open connections | Configuration and binary are replaced while connections finish |
| A typing error in the configuration breaks the site | The -t check reports unknown directives before the reload |

## What it does

<img src="images/features-en.png" alt="Proxy; Firewall; HTTPS; Cache and limits; More protocols; Operation">

## What happens to one request

<img src="images/flow-en.png" alt="Connect → Filter → Identify → Answer → Record">

## Main parts of the project

| Part | What it does |
| --- | --- |
| src | The server: configuration, proxy, TLS, cache, firewall, HTTP/3 and TCP/UDP |
| crates/edge-api, edge-build | Write your own modules and build a binary that contains them |
| charts, deploy, ingress | Helm chart, Kustomize files and a small Ingress controller |
| packaging | Packages for Debian, RHEL and others, and the systemd unit |
| xdp | Packet counters in the Linux kernel |
| vendor | Pingora and other libraries with the patches in use |
| docs, examples | Guides in English and Vietnamese, complete sample configurations |

## Install and run

1. Download the package for your system and verify its checksum and build record
2. Write the configuration from a file in examples/
3. Run the check with -t and fix what it reports
4. Start the service, then reload after each change

```bash
# Debian or Ubuntu, package from the latest release
sha256sum -c SHA256SUMS --ignore-missing
sudo apt install ./hitechcloud-edge_<version>-1_amd64.deb

# check the configuration, start, reload without downtime
sudo hitechcloud-edge -t \
  -c /etc/hitechcloud-edge/hitechcloud-edge.conf
sudo systemctl enable --now hitechcloud-edge
sudo systemctl reload hitechcloud-edge

# Kubernetes: chart in charts/hitechcloud-edge
```

## Limits to know first

- **Not every directive is supported.** The check lists the ones that are not. Read the migration guide before replacing another server.
- **ModSecurity is Linux with glibc only.** The static Linux build and the macOS and FreeBSD builds do not contain it.
- **No Windows version.** Pingora runs only on Unix systems.
- **XDP only counts packets.** It does not block traffic. Blocking happens in the firewall and the limits.

## Deck preview

[<img src="images/deck-en.png" alt="Deck preview">](hitechcloud-edge-en.pdf)
