# Pingora 0.9.1 (vendored) — upstream fixes applied for hitechcloud-edge

Baseline: crates.io 0.9.1. Applied via [patch.crates-io]. Source diffs: GitHub cloudflare/pingora (open PRs + commits on main after 0.9.1).

Commits on main: 18cf8ddb (TimerStub lost wakeup — re-implemented on the TimerStubFuture of PR #815),
8f6abe2f (keep h1 upgraded stream after early 101 — websocket), 0358ae7f (no-steal runtime after shutdown),
f8ecae90 (release empty read buffers while idle), 8b91e00c (retry buffer as Bytes chunks).

PRs: #1147 #1025 #1030 #1112 #1109 #1179 #1157 #1154 (merged by hand with #1157) #1182 #1191 #1192 #1163
#1019 #952 #1004 #990 #1122 #976 #1184 #1043 #1097 #1159 #1160 #1164 #1165 #1126 #1135 #1127 #1167 #1148
#987 #941 #880 #815 (+ unboxed FastOrTokioTimeout future) #1162 #1176 #1137 #975 #1194 #1150.

Not applied: #991 (listener addr report — conflicts with #990), #1037 (pingora-memory-cache not used),
#1178 (superseded by #1176 in same hunk), conflicting/large: #1166 #1070 #901 #1106 #1096 #1071 #853 #1003 #920 #800 #1151,
OpenSSL/BoringSSL-only: #1118 #1027.

## hitechcloud-edge additions (14/12/2026)
- pingora-rustls / pingora-core (listeners/tls/rustls, protocols/tls/rustls/stream.rs): `Acceptor::from_selector` +
  `TlsSettings::from_acceptor` — lazy ClientHello acceptor, ServerConfig chosen per SNI (per-host certs, mTLS, ALPN).
- pingora-http: request-targets with bytes nginx accepts but http::Uri refuses (`<>"\^`{}|`, controls) get a
  percent-encoded Uri while raw_path() keeps the original bytes (RawTarget::Lossy).
- h2 0.4.21 (vendored): same for `:path` — percent-encode instead of PROTOCOL_ERROR stream reset.
- pingora-core (protocols/tls/digest.rs): `SslDigestExtension::set` is public, so the HTTP/3 session (QUIC, outside
  pingora-core) can attach the negotiated key exchange group like the TCP rustls stream does.

## v1.3.0 (see docs/en/upstream-pingora.md)
- Backports from main: 80b68c3 + 56965c3 (pool hand-off race, PR #1005 / issue #998), a554e71 (#1023),
  47613cc, 2578e3a + 9c7b63c (`WrappedX509::parse`, no panic on non-X.509 credentials).
- PR #1150 doc sync (ext not part of the reuse hash).
- Own changes: upstream sigalgs (#1189), RFC 7250 raw public keys upstream (#1169), HTTP/1 response header
  deadline (#1155/#992), HTTP/2 1xx (#1170), configurable + adaptive HTTP/2 receive windows (#1174),
  SocketDigest extensions for PreTlsProcess (#1188), HTTP/2 request body read timeout (#1029).
- TinyUFO 0.9.1 vendored (`vendor/tinyufo`) + open PRs #823 (#768), #1089, #1172 (#1171).
- wirefilter-engine 0.6.1 vendored (`vendor/wirefilter-engine`): `failure` replaced by `thiserror` (RUSTSEC-2019-0036).

## v1.4.0 (15/12/2026, see docs/UPSTREAM-PINGORA.md "v1.4.0")
- PR #1209 (issue #1208): keep reading a fragmented request line before rejecting an unescaped URI (v1/server.rs).
- Commit 10a8345 (issue #935): skip empty chunks in the chunked body writer (v1/body.rs).
- PR #1003 (core part, by hand): the pre-TLS callback also runs on cleartext listeners (listeners/mod.rs) —
  used by the edge's PROXY protocol listeners.

## v1.6.0
- pingora-proxy: `Session::upstream_read_ahead` (default `TASK_BUFFER_SIZE`, now public) sizes the upstream →
  downstream task pipe of HTTP/1 and HTTP/2 upstreams, so `proxy_buffering on` + `proxy_buffers` can read ahead of a
  slow client without delaying the first byte.
- pingora-core (listeners/tls/rustls, protocols/tls/rustls/stream.rs): `ConfigSelector` returns a `Selection` —
  a configuration now (`Ready`) or a future to wait for (`Wait`), so the TLS handshake of a name without a
  certificate can wait for an on-demand ACME order.

## v1.6.1
- pingora-core (apps/mod.rs, apps/h2c.rs): cleartext HTTP/2 — the prior-knowledge sniff compares the preface byte by
  byte (`Peek::try_peek_prefix`, so an HTTP/1.1 client is told apart on its first byte instead of waiting for 24
  bytes), and `HttpServerOptions::h2c_upgrade` accepts the HTTP/1.1 `Upgrade: h2c` handshake: the first request is
  read ahead (`HttpSession::preread_request`), answered `101`, and replayed to the HTTP/2 server as stream 1
  (HPACK literals) after the client's preface and SETTINGS.
- pingora-core (v1/server.rs): `preread_request` / `take_preread_result` / `preread_len` — read the request head
  before deciding the protocol, without reading it twice.
- pingora-core (connectors/l4.rs, protocols/l4/ext.rs): `BindTo::transparent` sets `IP_TRANSPARENT` /
  `IPV6_TRANSPARENT` before binding (`proxy_bind … transparent`).
