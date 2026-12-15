# Upstream Pingora review — the remainder (15/12/2026)

> Vietnamese version: [../vi/upstream-pingora-review-20261215.md](../vi/upstream-pingora-review-20261215.md)

Supplement to [Upstream Pingora review](upstream-pingora.md) and `vendor/PATCHES.md`: every PR/issue/discussion of cloudflare/pingora **not yet** mentioned in those two documents (an item counts as covered if its number appears as `#N` or as a table row `| N |`). Sources: 615 PRs, 524 issues, all discussions (GraphQL), 8 GHSAs, `compare` between tags and `main`. Nothing was posted upstream. Diffs were test-applied with `patch --dry-run -p1` on the `vendor/` of v1.3.2 (before the v1.4.0 patches).

## 1. Summary of figures

**Important finding about the 0.9.1 base:** tag `0.9.1` = `0.9.0` (09/09/2026) + 9 cherry-picks (698c645 wrapping add limits, 572e044 zero-capacity L4 buffer with tokio 1.54, daaabc1 zstd 0.14.3, the cargo-audit/test/docs.rs items). `compare 0.9.1...main` = 100 commits ahead + 9 behind the tag ⇒ **everything upstream merged into `main` from 11/09 to 31/10 (syncs #1008, #1052, #1068, #1095) is NOT in 0.9.1**, even though the merge date is before the release date. Those 100 commits are exactly the list the previous document reviewed; the parts not yet mentioned are listed in section 4. The rule "merged before 03/11 ⇒ in 0.9.1" only holds for PRs merged before 09/09/2026 21:58 UTC.

| Group | Uncovered items | Result |
|---|---|---|
| Open PRs | 111 | backport now 1 (#1209); not backported as-is but done another way 1 (#764); optional 5; already present/equivalent 8; skip 96 |
| Merged PRs | 125 | 118 in 0.9.1 (116 PRs merged before tag 0.9.0 + #1001 is the tag commit itself + #1101 Release 0.9.1); 4 syncs between 0.9.0 and 0.9.1 not in 0.9.1 (#1008 #1052 #1068 #1095); 3 syncs after 0.9.1 (#1113 #1136 #1161). Uncovered commits: 46, of which **1 needs a backport (10a8345)** |
| Closed unmerged PRs | 317 | 55 reviewed individually (crates edge uses, title is a bug/security fix): no bug still open in vendor except 10a8345 (defensive layer) and #799→#1003; the rest grouped |
| Closed issues | 277 | all closed before 03/11/2026; 40 security/crash/leak items checked individually: all fixed in vendor or not applicable, except 2 design limits (#502, #406) |
| Open issues | 13 | 11 tracking RUSTSEC (no vulnerability affects edge's lock; 3 unmaintained crates still in the lock) + #1208 (bug for #1209) + #1210 (ketama, skip) |
| Discussions | 50 (actual total) | all 50 already in the previous document (the repo has only 50 discussions); no bug to patch |
| GHSA | 8 | all fixed in ≤ 0.9.0, vendored 0.9.1 already has them |

`cargo audit` (advisory-db 14/12/2026) on HEAD's `Cargo.lock`: **0 vulnerabilities**, 4 unmaintained warnings: chrono 0.4.46 (RUSTSEC-2026-0543), derivative 2.2.0 (RUSTSEC-2024-0388), rustls-pemfile 2.2.0 (RUSTSEC-2025-0134), unsafe-libyaml 0.2.11 via serde_yaml (RUSTSEC-2024-0449).

The repo's GHSAs (all fixed in the vendored release):

| GHSA | CVE | Severity | Description | Affected → fixed |
|---|---|---|---|---|
| GHSA-vx4q-2c55-cvmg | CVE-2026-105299 | high | Forwarding client-designated headers in Connection to an HTTP/1 upstream | pingora-proxy < 0.9.0 → 0.9.0 |
| GHSA-mgg9-6xw2-jfgp | CVE-2026-105298 | medium | HTTP/2 :authority differing from Host → cache poisoning / host-based ACL bypass | pingora-proxy, pingora-core < 0.9.0 → 0.9.0 |
| GHSA-7gpj-mj4q-x62x | CVE-2026-105297 | high | HTTP/2 server memory exhaustion due to default header list/concurrent stream limits | pingora-core < 0.8.1 → 0.8.1 |
| GHSA-f93w-pcj3-rggc | CVE-2026-2836 | high | Cache poisoning due to an unsafe default cache key | pingora-cache ≤ 0.7.0 → 0.8.0 |
| GHSA-hj7x-879w-vrp7 | CVE-2026-2835 | critical | Request smuggling via HTTP/1.0 + Transfer-Encoding | pingora-core ≤ 0.7.0 → 0.8.0 |
| GHSA-xq2h-p299-vjwv | CVE-2026-2833 | critical | Request smuggling via early Upgrade | pingora-core ≤ 0.7.0 → 0.8.0 |
| GHSA-393w-9x6h-8gc7 | CVE-2025-8671 | high | HTTP/2 MadeYouReset | pingora-core < 0.6.0 → 0.6.0 |
| GHSA-93c7-7xqw-w357 | CVE-2025-4366 | high | Request smuggling | pingora-core < 0.5.0 → 0.5.0 |

## 2. Action needed

| # | Item | Code path edge uses | Upstream diff | Applies to vendor HEAD | Recommendation |
|---|---|---|---|---|---|
| 1 | PR #1209 (issue #1208): keep reading a fragmented request line before rejecting for a URI containing a space | HTTP/1 server `read_request` | `pingora-core/src/protocols/http/v1/server.rs` +21 −0 (6 lines of code + 1 test) | clean (offset) | **Backport now.** Real bug: `GET /a?q=x y HTTP` + `/1.1…` in a later packet → 400 instead of escaping. **Applied in v1.4.0.** The read loop is still bounded by MAX_HEADER_SIZE, so no new DoS is opened |
| 2 | PR #1003: run PreTlsProcess for cleartext listeners too | listener `UninitializedStream::handshake` (PROXY protocol) | `pingora-core/src/listeners/mod.rs` +47 −13 | conflict (hunk offset because vendor already has `set_buffer(self.l4_buffer)`/#1188); in substance it only moves 4 lines | **Do now (manually)** — **done in v1.4.0** (`listeners/mod.rs`, callback attached only to `proxy_protocol` listeners, 5 s header read timeout). Note: only attach the callback to listeners declaring proxy_protocol; the parser should have its own short timeout (Pingora's general handshake timeout is 60 s) |
| 3 | Commit 10a8345 (issue #935, PR #936): ignore empty writes in chunked encoding at the codec layer | HTTP/1 body writer (upstream request body + downstream response) | `pingora-core/src/protocols/http/v1/body.rs` 3 hunks (~+25 lines of code + tests); the proxy test is not in vendor | clean (fuzz 1) | **Applied in v1.4.0** (defensive, low risk). 0.9.1 already blocks empty chunks in `send_body_to1`, but any other `write_body(&[])` call (edge's own modules/paths) still writes `0\r\n\r\n` early → breaks upstream keepalive |
| 4 | PR #1106: opt-in services keep accepting during graceful shutdown (#505) | SIGTERM → `shutdown_watch` stops accepting immediately (services/listening.rs) | 10 files +960 −2; core code ~130 lines (`services/listening.rs` +42 −1, `services/listening/keep_listening.rs` +87, Cargo feature); the rest is tests/examples | conflict: services/listening.rs (vendor has #990/#1004); Cargo.toml edited by hand | **Not backported.** For K8s: preStop marks draining (readiness returns an error) then `sleep 10–15` so the endpoint is removed before SIGTERM makes Pingora stop accepting; `terminationGracePeriodSeconds` ≥ preStop + grace_period (30) + shutdown_timeout (30). Only backport manually if the readiness/metrics port must keep answering during drain |
| 5 | PR #764: PROXY protocol receiver trait | listener | 6 files +302 (new proxy_protocol.rs, 223 lines) | conflict: listeners/mod.rs, protocols/digest.rs | **Not backported.** The #1003 approach + edge's parser + `SocketDigest::extensions` (#1188, already vendored) is leaner and already done |
| 6 | PR #1198: reuse the pinned delay in pingora-timeout | timeout | `pingora-timeout/src/lib.rs` +28 −3 | conflict | **Not needed**: vendor already has #815 (concrete future, no second Box::pin layer) — equal or better performance |
| 7 | Settings already in vendor but not set by edge: `HttpServerOptions::h2_idle_timeout` (#899/#977) and `keepalive_request_limit` | HTTP/2 + HTTP/1 downstream | — | — | **Done in v1.4.0:** map `keepalive_timeout`/`keepalive_requests` (classic server defaults 75 s / 1000) to these two fields in `src/main.rs`; previously they were not set, so an HTTP/2 connection with no streams left only closed when the client closed it or at shutdown |
| 8 | Unmaintained dependencies: rustls-pemfile (#1011), serde_yaml/unsafe-libyaml (#1117), chrono (#1132), derivative | build | #1011 +23 −28; #1117 +21 −17; #1132 +54 −19 | src clean; vendor Cargo.toml is the normalized version → edit by hand | **Low:** no vulnerability; batch them together when upgrading vendor. chrono stays because edge uses it directly |
| 9 | Commit 66c1364: TODO "lingering close" when closing an HTTP/1 session | HTTP/1 server when answering early (403/413) with the body not fully read | comment only | — | **Noted:** not fixed upstream; closing the socket with an unread body → the kernel sends RST, the client may lose the response (RFC 9112 §9.6). Edge could drain the body up to a limit before closing |

## 3. Uncovered open PRs

Column "Applies to HEAD": `clean` = every hunk in vendor applies; `src clean; Cargo.toml by hand` = only the manifest hunk fails (vendor uses the normalized crates.io manifest); `n/a` = only touches files outside vendor (CI, docs, tests).

| # | Title | Crate | Diff | Relevant to edge? | Applies to HEAD | Recommendation |
|---|---|---|---|---|---|---|
| 1211 | perf(pingora-ketama): add 12-bit radix-prefix index for faster node_idx lookups | ketama | +147 −26 | No | clean | Skip: edge does not use ketama |
| 1209 | fix(http/v1): continue reading fragmented request line before URI-escape rejection | core (HTTP/1 server) | +21 −0 | Yes | clean | **Backport now** – real bug: a request line containing a space split across 2 reads → wrong 400; being applied in the worktree (not committed) |
| 1207 | ci: restrict GITHUB_TOKEN to read-only in build and docs workflows | CI | +6 −0 | No | n/a (outside vendor) | Skip: upstream workflow |
| 1206 | bench(lru): replay promotion workloads and require opt-in for the large tier | lru | +21 −26 | No | clean | Skip: pingora-lru is only used via pingora-cache (edge does not use it) |
| 1205 | fix(cache): wait for async LRU shards during restore and reject unavailable snapshots | cache | +110 −15 | No | clean | Skip: pingora-cache not used |
| 1204 | fix(lru): skip queued evictions once the cache is within limits | lru | +40 −4 | No | clean | Skip |
| 1203 | test(lru): wait for shard replies and eviction callbacks instead of sleeping | lru | +49 −83 | No | clean | Skip (test) |
| 1202 | perf(lru): apply the async capacity hint to the shared lookup map | lru | +7 −2 | No | clean | Skip |
| 1201 | fix(lru): avoid double-counting weight during replacements and transfers | lru | +122 −91 | No | conflict: lib.rs | Skip |
| 1200 | bench(lru): keep shard actors alive and honor Criterion iteration counts | lru | +111 −180 | No | clean | Skip (bench) |
| 1199 | perf(ketama): reuse a stack buffer for bucket hash input | ketama | +26 −14 | No | clean | Skip |
| 1198 | perf(timeout): reuse the pinned delay returned by the callback | timeout | +28 −3 | Yes | conflict: lib.rs | Equivalent already present: vendor uses the concrete future of PR #815 (no second Box::pin) → skip |
| 1197 | bench(ketama): exclude bucket and key generation from timings | ketama | +13 −4 | No | clean | Skip (bench) |
| 1196 | bench(limits): preserve concurrent increments on DashMap misses | limits | +30 −23 | No | n/a (outside vendor) | Skip (bench) |
| 1195 | docs: include the workspace README in Pingora crate packages | crate packaging | +66 −26 | No | src clean; Cargo.toml by hand | Skip: only the README in the package |
| 1193 | bench(timeout): measure the lazy Tokio wrapper separately from fast timeout | timeout | +109 −165 | No | clean | Skip: benchmark only |
| 1187 | chores: remove unused dependencies | core, runtime | +0 −2 | Indirect | src clean; Cargo.toml by hand | Optional: drop 2 unneeded dependencies; vendor uses the normalized manifest → edit by hand, small benefit |
| 1181 | Only read the file extension from the last path segment | http | +19 −5 | No | clean | Skip: edge does not call uri_file_extension() |
| 1180 | Fix ketama V1 ring truncating node indexes above u16::MAX | ketama | +19 −3 | No | clean | Skip |
| 1175 | Skip compression for 206 and no-transform responses | core (compression) | +56 −0 | No | clean | Skip: edge does its own gzip (only 200/403/404, so 206 is already excluded); no-transform not considered – same as the classic server |
| 1173 | Build cached response headers as slices of one buffer | header-serde | +14 −5 | No | conflict: lib.rs | Skip |
| 1168 | refactor: remove ineffective mut patterns from trait declarations | core | +3 −3 | No | conflict: apps/mod.rs | Skip: refactor, draft |
| 1158 | Add opt-in rustls listener TLS version and crypto provider settings | core, rustls (listener) | +237 −5 | Indirect | conflict: listeners/tls/rustls/mod.rs | Skip: edge builds its own ServerConfig per SNI (Acceptor::from_selector), so it can already choose the TLS version/provider |
| 1146 | fix(header-serde): preserve HTTP version and reason phrase in round-trip | header-serde | +97 −3 | No | conflict: lib.rs | Skip |
| 1132 | refactor(core): format cached HTTP dates with httpdate | core (date) | +54 −19 | Indirect | src clean; Cargo.toml by hand | Optional: remove chrono from pingora-core (RUSTSEC-2026-0543) – edge still uses chrono directly, so the warning does not go away |
| 1124 | Fix hermetic connector tests | core, proxy (test) | +733 −53 | No | conflict: connectors/http/mod.rs, connectors/http/v1.rs, connectors/http/v2.rs | Skip: connector tests only |
| 1123 | fix Peer guide link in quick start | docs | +1 −1 | No | n/a (outside vendor) | Skip |
| 1121 | lru: Stop mixed iteration when cursors meet | lru | +34 −2 | No | clean | Skip |
| 1120 | Fix compilation of pingora-core on 32-bit Windows | core (Windows 32-bit) | +3 −2 | No | clean | Skip |
| 1117 | refactor(core): replace the unmaintained serde_yaml with serde-saphyr (RUSTSEC-2024-0449) | core (conf YAML) | +21 −17 | Indirect | src clean; Cargo.toml by hand | Optional: serde_yaml → serde-saphyr (RUSTSEC-2024-0449 unsafe-libyaml, unmaintained); edge builds ServerConf in code; edit Cargo.toml by hand |
| 1108 | Add regression tests for five load balancing, pool and eviction behaviours | test | +70 −0 | No | clean | Skip: tests only |
| 1105 | fix(limits): avoid underflow panic when Rate resets race | limits | +26 −3 | No | n/a (outside vendor) | Skip |
| 1103 | feat(rustls): expose negotiated key exchange group to callbacks | core, rustls | +183 −4 | Yes | clean | Equivalent already present: vendor attaches the key-exchange group to the digest (SslDigestExtension) → skip |
| 1102 | chore(audit): ignore RUSTSEC-2024-0436 for unmaintained paste | cargo audit | +12 −0 | No | n/a (outside vendor) | Skip |
| 1098 | docs: fix ServiceApp typo to ServerApp in internals guide | docs | +2 −2 | No | n/a (outside vendor) | Skip |
| 1094 | fix(proxy): fix off-by-one check in range_header_filter | proxy (cache range) | +25 −1 | No | clean | Skip: range_header_filter only runs with pingora-cache |
| 1092 | Hold the final response header for async body verdicts (Session methods) | proxy | +1190 −5 | No | conflict: lib.rs, proxy_custom.rs, proxy_h2.rs | Skip: large feature (hold the header pending a body verdict), conflicts |
| 1091 | Hold the final response header for async body verdicts (typed capability) | proxy | +1188 −5 | No | conflict: lib.rs, proxy_custom.rs, proxy_h2.rs | Skip: variant of #1092 |
| 1054 | msrv: Bump MSRV to 1.88 | MSRV | +12 −12 | No | src clean; Cargo.toml by hand | Skip |
| 1051 | Keep an h1 upgraded stream open when the 101 is read before the request end | proxy (H1 upgrade) | +83 −2 | Yes | conflict: key.rs, proxy_h1.rs | Already in vendor (commit 8f6abe2 on main) |
| 1017 | Link to the user guide from the crate docs | docs | +6 −0 | No | clean | Skip |
| 1016 | Don't end an upgraded H1 tunnel on the request's own body end | proxy (H1 upgrade) | +97 −1 | Yes | conflict: proxy_h1.rs | Already present: equivalent code via 8f6abe2/69b58ed (see previous document) |
| 1011 | Remove rustls-pemfile dependency | rustls | +23 −28 | Indirect | src clean; Cargo.toml by hand | Optional: drop rustls-pemfile (RUSTSEC-2025-0134, unmaintained, no vulnerability); src applies cleanly, Cargo.toml by hand; rustls-native-certs 0.7 must be upgraded too |
| 1009 | Show backend extensions in the load balancer example | LB example | +101 −8 | No | clean | Skip |
| 1007 | Fix KetamaHashing panic on zero-weight backend killing load balancer background task | load-balancing | +31 −1 | No | clean | Skip: edge does its own load balancing |
| 1002 | Fix cancelled subrequest finish losing Done | core (subrequest) | +187 −9 | No | clean | Skip: edge does not use Pingora subrequests |
| 973 | Add upstream response body filter benchmark | bench | +149 −0 | No | src clean; Cargo.toml by hand | Skip |
| 971 | Make pooled virtual L4 streams reusable | core (virtual L4) | +206 −13 | No | clean | Skip: virtual L4 not used |
| 970 | Recheck the cache before becoming the RTCache lookup writer | memory-cache | +14 −5 | No | n/a (outside vendor) | Skip |
| 958 | Document missing PeerOptions fields | PeerOptions docs | +29 −4 | No | conflict: upstreams/peer.rs | Skip |
| 957 | Document redirects from request_filter | docs | +46 −3 | No | clean | Skip |
| 956 | Replace once_cell with standard library primitives | many crates (once_cell) | +198 −173 | No | conflict: lib.rs, memory.rs, meta.rs, offload.rs, protocols/digest.rs, put.rs | Skip: dependency refactor, wide conflicts |
| 948 | fix: release per-key coalescing lock when RTCache writer is cancelled | memory-cache | +156 −19 | No | n/a (outside vendor) | Skip |
| 947 | Keep an upgraded tunnel open when the request body ends after 101 | proxy (H1 upgrade) | +87 −1 | Yes | conflict: proxy_h1.rs | Already present: superseded by 69b58ed/8f6abe2 |
| 929 | fix(header-serde): change train() to return Result and skip subdirectories | header-serde | +31 −39 | No | clean | Skip |
| 928 | Implementing the TODO in pingora-core rustls listener to avoid panics by returning a Result | core (TLS listener) | +40 −23 | Indirect | conflict: listeners/tls/boringssl_openssl/mod.rs, listeners/tls/rustls/mod.rs, listeners/tls/s2n/mod.rs | Skip: only changes panic→Result in with_callbacks/intermediate; edge uses from_acceptor |
| 926 | Finishing TODO in pingora-header-serde for checking if path is a file + avoiding panics on unwrap | header-serde | +14 −9 | No | clean | Skip |
| 924 | Cleartext HTTP/2 support H2C | proxy (h2c) | +28 −0 | Indirect | clean | Skip: optional cleartext h2c; only needed if K8s calls edge over h2c (internal gRPC) |
| 902 | feat: extract and expose TLS SNI in session digest | core, http, proxy (SNI digest) | +116 −25 | Indirect | conflict: lib.rs, protocols/tls/boringssl_openssl/stream.rs, protocols/tls/digest.rs, protocols/tls/rustls/stream.rs, protocols/tls/s2n/stream.rs | Skip: edge already has SNI via the selector |
| 895 | Add support for rustls multiple dynamic certificates | rustls (multiple certificates) | +330 −26 | Indirect | conflict: lib.rs, listeners/tls/rustls/mod.rs | Skip: superseded by edge's Acceptor::from_selector |
| 887 | Make ring an optional dependency in pingora-rustls | rustls (optional ring) | +87 −29 | Indirect | conflict: connectors/http/mod.rs, lib.rs | Skip: vendor already uses aws-lc-rs; ring is still pulled in by quinn-proto/rustls-webpki |
| 874 | Add flags to enable X509_V_FLAG_PARTIAL_CHAIN in upstream connector | core (OpenSSL) | +22 −0 | No | clean | Skip: OpenSSL |
| 862 | feat: add `suppress_pre_request_error_log` | proxy (log) | +23 −2 | No | conflict: lib.rs | Skip |
| 861 | Add optional MPTCP support for upstream TCP sockets | core (MPTCP) | +196 −60 | No | conflict: connectors/l4.rs, protocols/l4/ext.rs, upstreams/peer.rs | Skip |
| 851 | tls: preserve TlsAccept compatibility while surfacing certificate callback errors | core (TlsAccept OpenSSL) | +129 −4 | No | clean | Skip: mainly boringssl/openssl |
| 847 | bench(pingora-lru): migrate benchmarks to Criterion | lru bench | +348 −221 | No | src clean; Cargo.toml by hand | Skip |
| 821 | feat: Add least (weighted) connections load balancing | load-balancing | +466 −1 | No | clean | Skip |
| 790 | Supporting smaller TCP_INFO shapes optionally relaxing get_opt_sized response validation with strict flag | core (TCP_INFO) | +20 −16 | No | clean | Skip: only needed on old/non-standard kernels |
| 769 | fix(FiFoQueues): Prevent evict race condition updating weights | tinyufo | +4 −4 | Yes | clean | Equivalent already present: vendor already applied #823 (same bug #768) → skip |
| 764 | HAProxy protocol receiver trait and data types | core (PROXY protocol) | +302 −0 | Yes | conflict: listeners/mod.rs, protocols/digest.rs | **Not backported as-is** (302 lines, conflicts in listeners/mod.rs + digest.rs): use the #1003 approach (pre-TLS callback for cleartext too) + edge's parser, data attached via SocketDigest::extensions (#1188) |
| 754 | Add path rewriting helpers to RequestHeader | http | +55 −0 | No | clean | Skip: helper |
| 751 | Add finish_downstream_session to ProxyHttp | proxy | +22 −10 | No | clean | Skip: new hook |
| 750 | Add host() method to RequestHeader | http | +11 −0 | No | clean | Skip: helper |
| 749 | Add Debug impl for Session | proxy | +15 −0 | No | clean | Skip: Debug impl |
| 743 | Add export_keying_material support to pingora-rustls | rustls (EKM) | +108 −5 | No | clean | Skip |
| 742 | Document Prometheus crate version compatibility | docs | +16 −0 | No | n/a (outside vendor) | Skip |
| 737 | Document HTTP/2 authority header behavior | docs | +16 −0 | No | n/a (outside vendor) | Skip |
| 732 | replace dep `once_cell` with std library equivalent `LazyLock`/`OnceLock` | many crates (once_cell) | +114 −110 | No | conflict: cache_control.rs, connectors/offload.rs, fast_timeout.rs, lib.rs, memory.rs, protocols/digest.rs, protocols/http/v1/server.rs, put.rs | Skip |
| 726 | Update mod.rs to add support for custom ServerConfig in RustTLS TlsSettings | core (rustls ServerConfig) | +46 −21 | Indirect | conflict: listeners/tls/rustls/mod.rs | Skip: from_acceptor/from_selector already exist |
| 713 | Fix Pingora forwarding Connection: closed to upstream, causing the co… | core, http, proxy (hop-by-hop) | +229 −10 | Yes | conflict: protocols/tls/boringssl_openssl/stream.rs, protocols/tls/digest.rs, protocols/tls/rustls/stream.rs, protocols/tls/s2n/stream.rs, proxy_h1.rs, proxy_h2.rs | Already present: GHSA-vx4q (0.9.0) + edge filters Connection/hop-by-hop itself |
| 693 | feat: Pass current runtime handle in ExecutionPhase::Running | core (runtime handle) | +63 −11 | No | clean | Skip |
| 687 | bug: basic peer error handling | core (BasicPeer) | +50 −11 | No | conflict: connectors/l4.rs | Skip: L4 peer, edge does not use it |
| 678 | Fix dead code warning on mac | core (macOS) | +1 −1 | No | conflict: connectors/l4.rs | Skip |
| 677 | Explain why http::HeaderValue::from_maybe_shared_unchecked is safe | core (comment) | +4 −2 | No | conflict: protocols/http/v1/client.rs | Skip |
| 648 | chore: adding an mtls example | mTLS example | +369 −2 | No | src clean; Cargo.toml by hand | Skip |
| 646 | runtime: optimize NoStealRuntime initialization to prevent race condi… | runtime | +12 −12 | Indirect | conflict: lib.rs | Skip: only avoids creating extra threads during NoSteal init; 0358ae7 already present |
| 632 | rustls TlsAcceptor allow using custom ResolvesServerCert on Listener | rustls (ResolvesServerCert) | +85 −40 | Indirect | conflict: lib.rs, listeners/mod.rs, listeners/tls/boringssl_openssl/mod.rs, listeners/tls/rustls/mod.rs | Skip: superseded by from_selector |
| 630 | Allow using ring or aws-lc-rs as rustls crypto provider | rustls (ring/aws-lc) | +51 −15 | Indirect | conflict: connectors/tls/rustls/mod.rs, lib.rs | Skip: vendor already chose aws-lc-rs |
| 628 | Add toml config support | core (TOML conf) | +113 −24 | No | src clean; Cargo.toml by hand | Skip |
| 599 | Feat: impl `rustls` server certificate bundle + SNI based resolver | rustls (SNI resolver) | +124 −29 | Indirect | conflict: lib.rs, listeners/tls/rustls/mod.rs | Skip: superseded by from_selector |
| 590 | Add StreamMeta apis to get and reuse meta info of the stream | core, proxy (StreamMeta) | +226 −93 | No | conflict: apps/http_app.rs, apps/mod.rs, lib.rs, listeners/mod.rs, listeners/tls/boringssl_openssl/mod.rs, listeners/tls/rustls/mod.rs, protocols/tls/boringssl_openssl/server.rs, protocols/tls/noop_tls/mod.rs, protocols/tls/rustls/server.rs, protocols/tls/rustls/stream.rs, services/listening.rs | Skip: large API, conflicts |
| 576 | chore: update flate2 version & use zlib-rs | core (flate2) | +1 −1 | No | src clean; Cargo.toml by hand | Skip |
| 569 | Fix `sfv` breaking changes | core (sfv) | +9 −9 | No | src clean; Cargo.toml by hand | Skip: already resolved |
| 567 | Add sni to the SSL session digest | core (SNI digest) | +9 −0 | Indirect | conflict: protocols/tls/boringssl_openssl/stream.rs, protocols/tls/digest.rs, protocols/tls/rustls/stream.rs | Skip: as #902 |
| 537 | feat: Docker buildx bake for debian and alpine | Docker | +37 −0 | No | n/a (outside vendor) | Skip |
| 530 | feat: make ketama Node be generic | ketama | +54 −35 | No | conflict: lib.rs | Skip |
| 526 | cleanup: examples should use reexported clap dep | examples | +7 −14 | No | src clean; Cargo.toml by hand | Skip |
| 525 | Add async modifier for ProxyHttp::response_body_filter and for ProxyHttp::upstream_response_body_filter | proxy (async filter) | +19 −14 | No | conflict: lib.rs, proxy_h1.rs, proxy_h2.rs | Skip: superseded by 018abe0 on main |
| 489 | fix: use vec instead of arr to avoid size check and add logging in unlink | core (transfer_fd) | +15 −8 | Indirect | clean | Skip: only changes the buffer/logging on unlink; not a bug |
| 482 | feature(blake3): add blake3 | cache (blake3) | +42 −38 | No | conflict: key.rs, variance.rs | Skip |
| 477 | Fixes #476: Correctly handle URI which contains hostname | http (absolute-form) | +12 −6 | Indirect | conflict: lib.rs | Already present: #923 (baf4fe5) in 0.9.0 |
| 461 | Pingora tutorial start added | tutorial | +7590 −0 | No | n/a (outside vendor) | Skip |
| 425 | Fix Windows server shutdown | core (Windows) | +23 −3 | No | conflict: server/mod.rs | Skip |
| 405 | Add non-exiting methods and implement SIGHUP reload | core (SIGHUP reload) | +222 −55 | Indirect | conflict: server/mod.rs | Skip: edge reloads via fd hand-over; conflicts in server/mod.rs |
| 329 | Add session on ProxyHttp#new_ctx function | proxy (new_ctx) | +16 −15 | No | conflict: lib.rs, protocols/ssl/mod.rs | Skip |
| 194 | Implement smooth weighted round-robin balancing for pingora. | load-balancing | +132 −50 | No | conflict: selection/weighted.rs | Skip |
| 167 | docs: fix example in ctx.md | docs | +2 −2 | No | n/a (outside vendor) | Skip |
| 153 | feat: Implement a shutdown signal listener function | core (shutdown signal) | +94 −45 | Indirect | conflict: server/mod.rs | Skip: ShutdownSignalWatch already exists |
| 141 | feat: added uds support for ketama && load-balancing | ketama/LB (UDS) | +156 −58 | No | conflict: lib.rs, protocols/l4/socket.rs, selection/consistent.rs | Skip |
| 104 | timeout: use SeqCst consistently to operate on the clock_watchdog variable | timeout | +1 −1 | Indirect | clean | Optional, 1 line: Relaxed→SeqCst for clock_watchdog; no observable bug |
| 52 | opt: use gcd to reduce memory overhead | load-balancing | +19 −2 | No | clean | Skip |

## 4. Uncovered merged PRs

### 4a. In 0.9.1 (grouped)

118 PRs, already in 0.9.1 (mostly "Sync internal"/release PRs and CI): #3 #73 #86 #108 #124 #135 #140 #151 #172 #173 #184 #185 #203 #204 #211 #219 #221 #238 #242 #246 #257 #267 #268 #280 #281 #282 #300 #301 #310 #323 #324 #338 #340 #341 #348 #351 #353 #361 #364 #369 #375 #382 #391 #393 #394 #409 #410 #422 #423 #424 #435 #436 #437 #438 #443 #444 #448 #451 #452 #458 #479 #494 #496 #497 #516 #518 #521 #522 #529 #531 #532 #538 #544 #559 #586 #592 #600 #609 #634 #642 #650 #659 #665 #681 #682 #691 #701 #702 #710 #715 #720 #730 #759 #770 #771 #777 #782 #794 #803 #806 #830 #839 #842 #850 #854 #864 #869 #871 #879 #893 #904 #918 #939 #940 #953 #977 #1001 #1101.

### 4b. Syncs not in 0.9.1

| PR | Merged | Title | Commits | Status |
|---|---|---|---|---|
| 1008 | 2026-09-11 (between 0.9.0 and 0.9.1) | Sync internal, 2026-09-11 | 5 | Commits reviewed in the previous document except those in table 4c |
| 1052 | 2026-10-19 (between 0.9.0 and 0.9.1) | Sync internal, 2026-10-16 | 24 | Commits reviewed in the previous document except those in table 4c |
| 1068 | 2026-10-24 (between 0.9.0 and 0.9.1) | Sync internal, 2026-10-23 | 7 | Commits reviewed in the previous document except those in table 4c |
| 1095 | 2026-10-31 (between 0.9.0 and 0.9.1) | Sync internal 2026-10-30 | 15 | Commits reviewed in the previous document except those in table 4c |
| 1113 | 2026-11-09 (after 0.9.1) | Sync internal 2026-11-6 | 16 | Commits reviewed in the previous document except those in table 4c |
| 1136 | 2026-11-23 (after 0.9.1) | Sync 2026-11-20 | 8 | Commits reviewed in the previous document except those in table 4c |
| 1161 | 2026-12-07 (after 0.9.1) | Sync 2026-11-25 | 25 | Commits reviewed in the previous document except those in table 4c |

### 4c. Commits in the syncs above not mentioned in the previous document

| Commit | Sync | Description | In vendor? | Recommendation |
|---|---|---|---|---|
| 10a8345 | #1052 | Ignore empty writes in chunked encoding (fixes #935) | **No** (only blocked at the proxy layer) | **Backport** — item 2.3 |
| 5b30d71 | #1068 | Zero-capacity L4 buffer with tokio 1.54 (panic on accept/connect) | Yes (cherry-pick 572e044 in 0.9.1; lock uses tokio 1.54.2) | Not needed |
| 8d1adda | #1095 | zstd 0.14.3 (RUSTSEC-2026-0403) | Yes (daaabc1 in 0.9.1; lock zstd 0.14.5) | Not needed |
| e479d66 | #1095 | Tokio unstable for docs.rs | Yes (96e9abd) | Not needed |
| 962a6b6, 84f21ee, 6502a63 | #1052/#1068/#1095 | Ignore transitive advisories in cargo-audit | Not relevant | Not needed |
| 34bda86 | #1161 | pingora-rustls uses the aws-lc-rs provider | Equivalent present (vendor switched to aws-lc-rs itself, preferring X25519MLKEM768); certificate fingerprinting still uses `ring::digest` | Optional: switch to `aws_lc_rs::digest` (ring is still pulled in by quinn-proto/rustls-webpki) |
| b44baef | #1113 | `HttpPeer::new` returns `Result` instead of panicking (PR #577) | No | Skip: API change; edge passes an already-parsed SocketAddr (`src/server.rs`) so it does not panic |
| 66c1364 | #1136 | TODO lingering close when closing an HTTP/1 session | — | Noted — item 2.9 |
| 62b3227 | #1052 | Dial9 runtime profiling option | No | Skip |
| 327cc69, 27e90f9, 1f59e57 | #1052 | pingora-lru (peek, serialize bug) | No | Skip: crate not used |
| 95857fe, c0521b3 | #1095/#1161 | illumos/Solaris, Windows 32-bit builds | No | Skip |
| bfb9c1f, 3658daf, 7010f0d, a884c5b, 9b88c0f, 1b0a4b9, d316bab, a710680, f2fca31, e55d680, 9865123, 1f0925b | several | Tests only | — | Skip |
| 952b5ca, 3e20414, 623e163, b559294, 3f87e92, 4aa2e5a, bc4bdf8 | several | CI / clippy | — | Skip |
| 23d4360, c261234, 4f20393, 5825456, 40e1d17, 037d47e, 16b6b19, ffeda87 | several | Documentation | — | Skip |

## 5. Closed unmerged PRs

### 5a. Reviewed individually (crates edge uses, bug/security fix titles)

| # | Title | Crate | Bug still in vendor? | Replacement / notes |
|---|---|---|---|---|
| 1060 | fix(core): avoid zero-capacity BufStream panic with Tokio 1.54 | core (L4 buffer) | No | Tokio 1.54 panics when BufStream capacity is 0 → fixed by 5b30d71/572e044, in 0.9.1; vendor has BufferedStream (lock uses tokio 1.54.2) |
| 1026 | Avoid panic tracing a non-UTF-8 raw response header | core (H1 trace) | No | a554e71 already backported (v1.3.0) |
| 1012 | Wire-up upgrade_sock_connect_accept_max_retries | core (hand-over) | No | upgrade_sock_connect_accept_max_retries is already wired up in vendor's transfer_fd |
| 995 | Report downstream connection lifetime through a listener Tracer | core (Tracer) | Not applicable | 4a9d66d on main; feature, considered in the previous document |
| 983 | timeout: prevent lost wakeup in TimerStub::poll | timeout | No | TimerStub lost wakeup: 18cf8ddb already vendored |
| 982 | fix(runtime): do not hand a thread a shut-down no-steal runtime | runtime | No | 0358ae7 already vendored |
| 969 | Shard the HttpProxy shutdown Notify to cut lock contention | proxy (shutdown Notify) | No | b01edce, in 0.9.0 |
| 960 | Close the transfer socket and set CLOEXEC on received listener fds | core (fd hand-over leak) | No | In 0.9.0; vendor closes the accepted fd (OwnedFd) + MSG_CMSG_CLOEXEC |
| 944 | Make H2 response header reads cancellation safe | core (h2 client) | Not applicable | Landed via #977 (0.9.0); h2 upstream only |
| 942 | Add Acceptor::from_server_config for runtime-built rustls ServerConfig | core (rustls Acceptor) | Not applicable | Edge has its own Acceptor::from_selector |
| 936 | fix: don't emit the chunked terminator for zero-length body writes | core (chunked write) | Partly | The fix 10a8345 is NOT in 0.9.1; vendor blocks it at the proxy layer (send_body_to1 drops empty chunks) so the H2→H1 path is safe; recommend backporting 10a8345 as a defensive layer (applies cleanly to body.rs) |
| 923 | Accept CONNECT and absolute-form request-targets (RFC 9112 §3.2) | core, http (absolute-form) | No | baf4fe5 in 0.9.0; edge additionally has its own RawTarget |
| 912 | fix: support CONNECT and absolute-form parsing with http >= 1.4.1 | core (CONNECT/http 1.4.1) | No | Superseded by #923 |
| 911 | proxy_h2: acknowledge downstream RST_STREAM while the upstream request-body write is blocked | proxy (H2→H2 RST) | Not applicable | h2 upstream only |
| 908 | TlsAcceptCallbacks support for rustls backend | rustls (TlsAcceptCallbacks) | Not applicable | Superseded by edge's from_selector |
| 903 | Apply safe-by-default H2Options on HTTP/2 handshake | core (default H2Options) | No | GHSA-7gpj fixed in 0.8.1 (header list + concurrent stream limits) |
| 899 | Add an optional idle timeout for downstream HTTP/2 connections | core (h2 idle timeout) | No | Landed via #977: HttpServerOptions::h2_idle_timeout is in vendor (edge does not set it yet – see Action needed) |
| 894 | Escape bracket query chars in HTTP/1 request lines | core (escape [ ]) | No | httparse 1.10 accepts [ ]; edge converts an invalid Uri to its percent-encoded form (RawTarget::Lossy) |
| 885 | Return rustls listener FIPS failures as errors | rustls (FIPS) | Not applicable | FIPS not used |
| 876 | Support HTTP/1.1 request pipelining on the downstream session | core (H1 pipelining) | No | Accepted, went into a release before 0.9.0 |
| 870 | flush pingora stream immediately | core (flush upgraded body) | No | Vendor's until-close body writer already flushes after every write (websocket close frame is not held back) |
| 867 | Add H1 same-connection redirect follow-up | proxy (H1 redirect) | Not applicable | Feature, rejected |
| 840 | fix(security): patch 4 medium-severity vulnerabilities | core, http (4 medium bugs) | No | Upstream took it to handle internally; the relevant parts went into 0.8.x/0.9.0 (GHSA 2026-03, 2026-10) |
| 836 | Add abort_on_close functionality to HTTP session handling | core (abort_on_close) | No | 63c5f21 in 0.9.1 |
| 826 | fix: skip h2c preface detection on TLS streams | core (h2c over TLS) | No | Went in via #842 (0.9.1) |
| 810 | fix: don't use all permissions for socket | core (hand-over socket permissions) | No | fchmodat panic under systemd RestrictSUIDSGID; went in via #830/b85f724 — vendor uses 0o666 |
| 799 | Add pre-TLS processing hook for PROXY protocol support and expose methods for HTTP2 shutdown | core (pre-TLS hook) | Partly | PreTlsProcess is in 0.9.1 but only runs for TLS listeners → #1003 |
| 795 | feat: Implement per-peer CA support in TLS configuration | core (per-peer CA) | Not applicable | Accepted; edge has upstream verify off |
| 781 | Fix wrong log-level when FD transfer is failed at once | core (hand-over log) | No | 47613cc already backported |
| 763 | Client hello fixes | core (client hello, fork) | Not applicable | PR opened against the wrong fork |
| 761 | fix: Client Hello extraction fix | core (client hello, fork) | Not applicable | PR opened against the wrong fork |
| 757 | Proxy protocol fix | core (PROXY, fork) | Not applicable | PR opened against the wrong fork |
| 747 | Handle proxy protocol | core (PROXY, fork) | Not applicable | PR opened against the wrong fork |
| 746 | feat: add IP_TRANSPARENT and SO_MARK socket options for TPROXY mode | core (TPROXY) | Not applicable | IP_TRANSPARENT not used |
| 741 | Fix chunked encoding terminator parsing | core (chunked terminator) | No | a88d048 in 0.9.1 |
| 734 | Strip hop-by-hop headers in H1 upstream proxy | proxy (hop-by-hop) | No | GHSA-vx4q fixed in 0.9.0 + edge filters itself |
| 733 | Fix shutdown sleeping twice for graceful timeout | core (shutdown sleeps twice) | No | 6f15714 in 0.9.0 |
| 718 | Fix H1 proxy deadlock when upstream ignores request body | core, proxy (body deadlock) | Unclear | PR against the wrong fork, no issue; not reproducible from the description |
| 716 | feat: add support for verify_cert and verify_hostname using rustls | rustls (verify) | No | rustls verify_cert/verify_hostname are in 0.9.x (+#1154 vendored) |
| 712 | Make downstream read timeout configurable | core (downstream read timeout) | No | Edge sets its own read timeout (3c69672); #507 already accepted |
| 643 | Add config option for so_reuseport | core (SO_REUSEPORT) | No | Accepted |
| 617 | Read body without discard | core (body discard) | No | 03c2f68 in 0.9.1 |
| 615 | Try to fix sticky header in HTTP/1 | core (1xx stuck in the same packet) | No | 29c9f7b in 0.9.1 |
| 543 | Fixes issue where if TLS client never sends any bytes, hangs forever | core (TLS handshake hang) | No | Downstream handshake timeout exists (services/listening.rs) |
| 541 | Fixes broken Keep-alive: Persist `keepalive_timeout` between requests on same stream | core, proxy (keepalive_timeout) | No | 6f44ac7 in 0.9.1 |
| 539 | Fixes HTTP1 client reads to properly timeout | core (H1 client read timeout) | No | Accepted |
| 480 | Fix deadloop if proxy_handle_upstream exit early than proxy_handle_downstream | proxy (deadloop) | No | Code from 98bdb52 is in vendor (proxy_h1 maybe_finished) |
| 434 | fix: max_streams in ConnectionRefInner is not synced | core (h2 max_streams) | Not applicable | h2 upstream only |
| 415 | shutdown h2 connection gracefully with GOAWAYs | core (h2 GOAWAY) | No | Accepted; aece993 (drain streams on shutdown) in 0.9.1 |
| 389 | shutdown h2 connection gracefully with GOAWAYs | core (h2 GOAWAY) | No | As #415 |
| 345 | Fix h2 request_summary | core (h2 request_summary) | No | Accepted |
| 312 | Fixes #311 - Make timeouts Sync | timeout (Sync) | No | Accepted |
| 289 | Fixed `Session::write_response_header_ref` bypassing downstream modules | proxy (write_response_header_ref) | No | Vendor calls write_response_header (through modules) |
| 286 | Fixes #233 – Set `Vary` response header when compression is enabled | core (Vary when compressing) | Not applicable | Edge does its own gzip |
| 97 | Do not sleep after calling Runtime::shutdown_timeout | core (shutdown sleep) | No | Superseded by #733 |

### 5b. Grouped

| Group | Count | PRs | Conclusion |
|---|---|---|---|
| Other features / ergonomics (merged internally if labeled Accepted, or rejected) | 86 | #1090 #1066 #1021 #968 #915 #896 #890 #877 #872 #858 #820 #819 #811 #793 #784 #765 #756 #753 #752 #745 #744 #740 #738 #736 #729 #705 #695 #684 #683 #680 #679 #675 #671 #663 #605 #577 #562 #536 #524 #514 #512 #511 #507 #493 #488 #487 #484 #471 #416 #412 #390 #387 #367 #336 #333 #327 #308 #284 #277 #272 #271 #247 #218 #217 #216 #215 #214 #209 #205 #177 #176 #175 #170 #149 #146 #136 #131 #100 #99 #71 #68 #63 #36 #33 #24 #21 | No bug to patch; the Accepted ones are in 0.9.1 or in the 100 reviewed main commits |
| Documentation / typos / examples | 84 | #1067 #898 #897 #828 #825 #812 #808 #731 #717 #657 #651 #645 #640 #613 #579 #548 #515 #495 #485 #433 #402 #371 #368 #360 #356 #330 #326 #274 #273 #262 #244 #198 #179 #168 #142 #128 #123 #120 #117 #116 #112 #103 #102 #101 #96 #90 #88 #72 #70 #69 #64 #62 #60 #59 #58 #57 #55 #54 #53 #50 #49 #48 #46 #44 #43 #42 #39 #38 #35 #34 #32 #27 #26 #22 #20 #19 #15 #11 #10 #9 #8 #7 #6 #4 | No effect on edge code |
| Dependencies / CI / platforms | 56 | #1088 #1073 #997 #985 #972 #966 #962 #950 #914 #881 #863 #855 #845 #824 #817 #809 #798 #797 #767 #760 #755 #739 #735 #708 #707 #697 #612 #610 #597 #593 #572 #534 #528 #456 #454 #429 #414 #413 #399 #396 #346 #344 #248 #239 #197 #83 #82 #81 #80 #79 #78 #77 #76 #75 #74 #28 | Edge manages its own Cargo.lock; non-Linux platforms not used |
| Crates edge does not use (cache, lru, LB, limits, tinyufo, header-serde) | 29 | #1138 #1107 #1041 #1036 #949 #891 #884 #833 #816 #711 #652 #649 #554 #549 #510 #442 #380 #325 #304 #269 #208 #174 #165 #130 #111 #93 #18 #16 #13 | Not applicable (TinyUFO: the related patches are already vendored per the previous document) |
| Wrong-fork / sync / unrelated PRs | 7 | #974 #922 #907 #849 #339 #322 #193 | Not applicable |

## 6. Closed issues

All 277 uncovered issues were closed before 0.9.1 (03/11/2026): fixed in a release, or rejected/closed as stale upstream. Note: issues closed after 09/09/2026 and fixed on `main` may not be in 0.9.1 (see section 1) — the security/crash/leak items below were checked directly against the vendored code.

### 6a. Security / crash / leak — checked individually

| # | Description | Bug still in vendor? | Evidence |
|---|---|---|---|
| 961 | RUSTSEC-2026-0253 lru | No | Lock: lru 0.18.5 |
| 959 | fd leak on hand-over + missing CLOEXEC | No | #960 in 0.9.0; vendor uses OwnedFd + MSG_CMSG_CLOEXEC |
| 945 | CL.TE/TE.CL smuggling (0.8.0) | No | Behavior per RFC 9112 §6.3: TE wins, Content-Length dropped, keepalive disabled (server.rs) – checked in vendor |
| 935 | Chunked terminator written twice (H2→H1) | No (proxy path) | 0.9.1 blocks empty chunks in send_body_to1; 10a8345 (codec layer) not present → defensive backport |
| 934 | Panic on retry after H2 header timeout | Not applicable | h2 upstream only; #977 (0.9.0) |
| 917 | DerefMut RequestHeader breaks consistency | No | Accepted, 0.9.0 |
| 910 | H2→H2 does not see RST_STREAM | Not applicable | h2 upstream |
| 909 | CONNECT/absolute-form broken with http ≥1.4.1 | No | #923 in 0.9.0 |
| 888 | RUSTSEC-2025-0069 daemonize | No | No longer in the lock |
| 868 | RUSTSEC-2026-0104 CRL panic (rustls-webpki) | No | Lock: rustls-webpki 0.103.17 (≥0.103.13) |
| 865 | H2 graceful shutdown drops in-flight streams | No | aece993 in 0.9.1 (accept loop drain) |
| 860 | RUSTSEC-2026-0099 name constraints wildcard | No | 0.103.17 ≥ 0.103.12 |
| 859 | RUSTSEC-2026-0098 name constraints URI | No | 0.103.17 ≥ 0.103.12 |
| 813 | Same as #727 (duplicate) | No | #733 |
| 807 | RUSTSEC-2026-0009 time stack exhaustion | No | Lock: time 0.3.55 (≥0.3.47) |
| 773 | RUSTSEC-2025-0134 rustls-pemfile | Present | rustls-pemfile 2.2.0 is still in the lock (see the RUSTSEC section) |
| 727 | Shutdown always sleeps the full graceful timeout | No | #733 (0.9.0) |
| 706 | Forwarding the Connection header to the upstream | No | GHSA-vx4q (0.9.0) + edge filters itself |
| 699 | RUSTSEC-2025-0069 (duplicate) | No | As #888 |
| 668 | Repeated chunked terminator (cache) | Not applicable | pingora-cache |
| 658 | Hang when modifying the body in request_body_filter | No | Usage guidance (adjust the CL/TE headers) |
| 635 | Busy loop when reading a chunked body | No | a3230bb in 0.9.1 |
| 616 | Data dropped when the peer sends extra bytes | No | 03c2f68/60a7bcc in 0.9.1 |
| 603 | Chunked body read incorrectly | No | a88d048 in 0.9.1 |
| 596 | Multiple responses in one TCP packet | No | 29c9f7b in 0.9.1 |
| 558 | H2 stream CANCEL | No | c0fa506 in 0.9.1 |
| 557 | RUSTSEC-2025-0014 humantime | No | No longer in the lock |
| 540 | set_keepalive(Some(0)) hangs | No | 6f44ac7 in 0.9.1 |
| 502 | Panic when bind fails | Yes (by design) | Closed as stale; Pingora still panics when it cannot bind – edge validates its configuration before starting |
| 475 | proxy_handle_downstream deadloop | No | Code from 98bdb52 is in vendor |
| 406 | TinyUFO does not handle hash collisions | Yes (by design) | Accepted upstream: key = u64 hash; edge uses TinyUFO as its cache index → should compare the full key at the edge layer |
| 320 | H2 stream PROTOCOL_ERROR | Unclear | Not reproducible |
| 309 | Gateway example forwards multiple Content-Length | No | eef3576 in 0.9.1 |
| 307 | Websocket invalid frame header | Unclear | Closed as stale; the websocket logic has changed |
| 305 | Error when the client closes early (netcat) | No | set_abort_on_close (63c5f21) |
| 296 | Crit: FD mismatch | No | 2ff09e7 in 0.9.1 |
| 255 | Websocket drops after ~30 s | Unclear | Closed; edge sets its own proxy_read_timeout for websockets |
| 150 | RUSTSEC-2021-0145 atty unaligned read | No | atty no longer in the lock |
| 85 | RUSTSEC-2021-0145 (duplicate) | No | As #150 |
| 84 | RUSTSEC-2021-0139 ansi_term | No | No longer in the lock |

### 6b. Grouped

| Group | Count | Issues |
|---|---|---|
| Q&A / stale | 108 | #989 #846 #801 #796 #766 #719 #696 #692 #689 #688 #672 #670 #655 #654 #644 #638 #637 #629 #608 #606 #583 #582 #578 #575 #574 #573 #564 #563 #561 #556 #555 #542 #505 #504 #500 #464 #455 #449 #445 #441 #431 #427 #420 #411 #403 #400 #398 #392 #384 #372 #350 #343 #337 #335 #332 #319 #318 #313 #303 #299 #298 #294 #293 #292 #291 #290 #285 #278 #260 #259 #256 #252 #251 #250 #245 #243 #240 #231 #227 #224 #223 #206 #190 #188 #180 #169 #166 #157 #155 #152 #148 #147 #145 #143 #139 #138 #129 #127 #121 #115 #114 #91 #61 #37 #25 #23 #2 #1 |
| Other bugs/features (fixed or already in a release) | 75 | #1046 #1034 #979 #967 #964 #916 #905 #844 #837 #805 #792 #791 #787 #783 #780 #728 #724 #723 #685 #669 #660 #631 #618 #604 #565 #551 #535 #519 #508 #457 #446 #430 #404 #401 #397 #395 #388 #385 #383 #378 #359 #358 #357 #352 #349 #311 #306 #288 #279 #270 #264 #263 #261 #249 #241 #235 #233 #229 #228 #226 #220 #201 #196 #192 #191 #181 #126 #118 #106 #105 #98 #89 #67 #66 #29 |
| Build / dependencies / releases | 22 | #986 #965 #943 #913 #822 #818 #814 #785 #778 #666 #595 #585 #580 #468 #355 #342 #254 #207 #199 #156 #113 #30 |
| Documentation / examples | 17 | #827 #469 #432 #377 #370 #363 #295 #287 #234 #134 #65 #56 #45 #31 #14 #12 #5 |
| Crates/features edge does not use | 15 | #1035 #878 #560 #501 #467 #419 #407 #362 #283 #275 #265 #236 #186 #164 #163 |

Issues relevant to K8s/edge worth reading: #505 (readiness during graceful shutdown → PR #1106), #359 (consul/k8s service discovery, Long Term Goal), #263 (Ingress Controller/Gateway), #138 (upstream is a ClusterIP → almost every request goes to one endpoint because of the keepalive pool; use a headless Service + edge's periodic DNS resolution), #724 (adding listening ports without downtime), #357/#719/#606 (shutdown/grace period behavior), #1034 (connector pool observability).

## 7. RUSTSEC tracking issues (open)

| # | Advisory | Crate (version named in the issue) | In edge's Cargo.lock | Fixed in | Recommendation |
|---|---|---|---|---|---|
| 856 | RUSTSEC-2026-0097 (unsound, custom logger + `rand::rng()`) | rand 0.8.5 | rand 0.8.8 and 0.10.5 | ≥0.10.1, ^0.9.3, ^0.8.6 | Already safe: both versions in the lock are in the patched ranges |
| 843 | RUSTSEC-2026-0049 (CRL distribution point) | rustls-webpki 0.101.7 | rustls-webpki 0.103.17 | ≥0.103.10 | Already safe; 0.101 is not in the lock (edge also has upstream verify off) |
| 788 | RUSTSEC-2026-0002 (IterMut Stacked Borrows) | lru 0.14.0 | lru 0.18.5 (via pingora-pool, pingora-cache) | ≥0.16.3 | Already safe (RUSTSEC-2026-0253 is also fixed in 0.18.x) |
| 772 | RUSTSEC-2025-0134 (unmaintained) | rustls-pemfile 1.0.4 | rustls-pemfile 2.2.0 (via pingora-rustls, rustls-native-certs 0.7.3) | none | Low: no vulnerability; PR #1011 + upgrade rustls-native-certs when convenient |
| 553 | RUSTSEC-2024-0436 (paste unmaintained) | paste 1.0.15 | Not present | none | Not needed |
| 552 | RUSTSEC-2024-0437 (protobuf recursion) | protobuf 2.28.0 | Not present (prometheus/protobuf feature not enabled) | ≥3.7.2 | Not needed |
| 533 | RUSTSEC-2025-0007 (ring unmaintained) | ring 0.17.10 | ring 0.17.14 (pingora-rustls, quinn-proto, rustls-webpki) | advisory withdrawn (22/02/2025) | Not needed |
| 463 | RUSTSEC-2024-0388 (derivative unmaintained) | derivative 2.2.0 | derivative 2.2.0 (pingora-core, pingora-load-balancing) | none | Low: build-time proc-macro, does not run at runtime |
| 450 | RUSTSEC-2024-0375 (atty unmaintained) | atty 0.2.14 | Not present | none | Not needed |
| 373 | RUSTSEC-2024-0370 (proc-macro-error unmaintained) | proc-macro-error 1.0.4 | Not present | none | Not needed |
| 158 | RUSTSEC-2024-0320 (yaml-rust unmaintained) | yaml-rust 0.4.5 | Not present (but serde_yaml 0.9.34 → unsafe-libyaml, RUSTSEC-2024-0449) | none | Low: PR #1117 if a clean warning list is wanted |

The two remaining open issues: #1208 (bug for PR #1209 — item 2.1), #1210 (ketama speed-up — skip).

## 8. Discussions

The repo has only 50 discussions (GraphQL `totalCount` = 50) and all of them already have a row in the previous document; the table below is only for quick cross-reference, marking items useful for edge running on K8s.

| # | Title | Type | Notes |
|---|---|---|---|
| 1183 | Pingora Proxy Manager — a self-hosted management panel built on Pingora | Show and tell | No bug to patch |
| 1111 | A file system cache implementation for Pingora | Show and tell | No bug to patch |
| 1099 | Technical write-up for CVE-2026-105299 | Q&A | CVE-2026-105299 — fixed in 0.9.0 |
| 1093 | Plans to move the rustls backend out of experimental? | Q&A | rustls out of experimental — relevant, client-side TODO already handled |
| 900 | Fallible BackgroundService | Q&A | Q&A, no bug |
| 886 | Use TangleGuard to show the internal code structure | Show and tell | No bug to patch |
| 835 | Looking for review help on community-maintained features | Announcement | No bug to patch |
| 802 | Pingora Guide | Show and tell | No bug to patch |
| 789 | Use of threads and version | Q&A | Q&A, no bug |
| 774 | How to Create an HttpPeer with Rustls and Self-Signed Certificates | Q&A | Q&A, no bug |
| 762 | if early_request_filter  can return Result<bool>,just like request_filter? | Q&A | Q&A, no bug |
| 725 | More flexible load balancer selector | Idea | LB selector idea — not applicable |
| 722 | Is there anyone willing to do mentoring? | Q&A | Q&A, no bug |
| 714 | Reverse Proxy Similar to [the classic server] | Q&A | Q&A, no bug |
| 709 | Unit testing proxy | Q&A | Q&A, no bug |
| 700 | How to use pingora cache | Q&A | Q&A, no bug |
| 698 | LB: set a backend health | Q&A | LB health — edge does not use Pingora's LB |
| 664 | Failed to send upstream header to pipe cause: channel closed | Q&A | Q&A, no bug |
| 662 | "Upstream" vs. "Downstream" Terminology | Q&A | Q&A, no bug |
| 661 | ProxyHttp and websocket proxy | Q&A | Q&A, no bug |
| 656 | Feature Request: Investigate JA4 Fingerprint Calculation via SSL/TLS Handshake Data in Pingora | Q&A | JA4 fingerprint idea — could be useful for edge's WAF (ClientHello is already available in the selector) |
| 641 | Pattern for dynamically adding new listeners/services | General | **Hot reload:** adding listeners/services dynamically — Pingora does not support it, needs restart/hand-over |
| 639 | Stop pingora in background service | Q&A | Q&A, no bug |
| 633 | `request_body_filter` not working in `HttpModule` | Q&A | Q&A, no bug |
| 627 | I got error "UnsupportedCertVersion" when using rustls. | Q&A | Q&A, no bug |
| 620 | How to implement health checking (readiness, liveness) for pingora server? | Q&A | **K8s:** readiness/liveness — edge has its own endpoint; when draining, readiness must report failure first (see #1106) |
| 614 | Which trait for implementing websockets inside pingora? | Q&A | Q&A, no bug |
| 589 | Pingora memory cache types | Idea | No bug to patch |
| 584 | Stopping a daemon via cli | Q&A | Q&A, no bug |
| 581 | Getting "Connection refused" when connects ARE successfull | Q&A | Q&A, no bug |
| 550 | Easier way to return grpc (h2c) status in response in `request_filter`? | Q&A | Q&A, no bug |
| 520 | rustls ready for production? | Q&A | rustls for production — edge already uses it |
| 517 | Broadcasting a request to multiple upstreams | Q&A | Broadcast to multiple upstreams — not applicable |
| 503 | Simple Reverse Proxy Doesn't Work (HTTP/1.1 502 Bad Gateway) | Q&A | Q&A, no bug |
| 490 | I want to find the best practices for recording access logs in Pingora. | Q&A | **Metrics/logs:** access log best practice — edge has its own logging |
| 486 | ssl hw offloading | Q&A | Hardware SSL offload — not applicable |
| 478 | Pass redis connection to HttpProxy | Q&A | Q&A, no bug |
| 472 | Downstream handshake error TLSHanshakeFailure context: TLS accept() failed: unexpected EOF | Q&A | Handshake error caused by the client closing early — log noise, not a bug |
| 459 | Relationship between ServerApp and ProxyHttp | Q&A | Q&A, no bug |
| 453 | The purpose of the examples folders | General | No bug to patch |
| 440 | How to do upgrades in a containerized environment | Q&A | **K8s:** upgrades in containers — fd hand-over cannot work across pods; use rolling update + preStop |
| 439 | How Do you Dynamically Add and Remove Backends from upstream without shutting down the pingora http service? | Q&A | **Service discovery:** adding/removing backends dynamically — edge has its own upstreams + periodic DNS resolution |
| 428 | How does pingora implement zero downtime reload? | Q&A | **K8s/hot reload:** zero-downtime mechanism via fd transfer — edge already uses it on a single machine |
| 426 | issue | Q&A | Q&A, no bug |
| 418 | whats the performance penalty like for read/write in compact mode for tinyufo? | Q&A | Q&A, no bug |
| 417 | How to Add Custom CLI Flags/Options? | Q&A | Q&A, no bug |
| 379 | Evaluate using Profile-Guided Optimization (PGO) | Idea | No bug to patch |
| 376 | Runtime flavours | Q&A | Q&A, no bug |
| 366 | Retrieve an entry from pingora-lru | Q&A | Q&A, no bug |
| 365 | How to setup a multi-node pingora cluster ? | Q&A | **K8s:** multi-node cluster — Pingora has no shared state; edge handles it itself (per-pod cache/limits) |
