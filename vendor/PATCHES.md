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
