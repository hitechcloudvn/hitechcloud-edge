//! 1.5 M3 end to end, access control and tracing: `auth_request` (+ `auth_request_set`), `forward_auth` (copied
//! headers, denial passed through, cache), `auth_jwt` (key file and JWKS URL with key rotation, claim checks, claim
//! → variable / header), OpenTelemetry (W3C context propagated upstream, spans exported over OTLP/HTTP and gRPC).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;

struct Edge {
    child: Child,
    dir: PathBuf,
}

impl Drop for Edge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// (status, lowercase head, body)
fn request(port: u16, raw: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_ascii_lowercase(), body.to_string())
}

fn get(port: u16, path: &str, extra: &str) -> (u16, String, String) {
    request(port, &format!("GET {path} HTTP/1.1\r\nHost: a.example.com\r\n{extra}Connection: close\r\n\r\n"))
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(|v| v.trim().to_string()))
}

/// Origin state shared with the test.
#[derive(Default)]
struct Origin {
    forward_calls: AtomicUsize,
    jwks: Mutex<String>,
}

fn read_request(s: &mut TcpStream) -> Option<String> {
    let mut req = Vec::new();
    let mut buf = [0u8; 8192];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    Some(String::from_utf8_lossy(&req).into_owned())
}

fn origin(state: Arc<Origin>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let state = state.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let Some(req) = read_request(&mut s) else { return };
                let lower = req.to_ascii_lowercase();
                let h = |n: &str| lower.lines().find_map(|l| l.strip_prefix(&format!("{n}:")).map(|v| v.trim().to_string())).unwrap_or_default();
                let path = req.split(' ').nth(1).unwrap_or("/").to_string();
                let (status, extra, body): (&str, String, String) = match path.as_str() {
                    "/verify" if h("x-token") == "good" => ("204 No Content", "X-User: alice\r\n".into(), String::new()),
                    "/verify" => ("401 Unauthorized", "WWW-Authenticate: Basic realm=\"sub\"\r\n".into(), String::new()),
                    "/fa" => {
                        state.forward_calls.fetch_add(1, Ordering::SeqCst);
                        if h("authorization") == "bearer ok" {
                            ("200 OK", format!("X-User: bob\r\nX-Seen-Uri: {}\r\n", h("x-forwarded-uri")), String::new())
                        } else {
                            (
                                "302 Found",
                                "Location: https://login.example.com/?rd=x\r\nSet-Cookie: state=1\r\nContent-Type: text/plain\r\n".into(),
                                "login".into(),
                            )
                        }
                    }
                    "/jwks" => ("200 OK", "Content-Type: application/json\r\n".into(), state.jwks.lock().unwrap().clone()),
                    _ => (
                        "200 OK",
                        "Content-Type: text/plain\r\n".into(),
                        format!("user={} sub={} role={} tp={}", h("x-user"), h("x-sub"), h("x-role"), h("traceparent")),
                    ),
                };
                let resp = format!("HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    port
}

/// OTLP/HTTP receiver: keeps the bodies posted to /v1/traces.
fn otlp_http(bodies: Arc<Mutex<Vec<Vec<u8>>>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let bodies = bodies.clone();
            std::thread::spawn(move || {
                let mut s = s;
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                loop {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 65536];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        match s.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                    let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                    while buf.len() < head_end + len {
                        match s.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    if head.starts_with("post /v1/traces") && head.contains("content-type: application/x-protobuf") {
                        bodies.lock().unwrap().push(buf[head_end..head_end + len].to_vec());
                    }
                    if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n").is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// OTLP/gRPC receiver (HTTP/2 prior knowledge): keeps the protobuf messages of TraceService/Export.
fn otlp_grpc(bodies: Arc<Mutex<Vec<Vec<u8>>>>) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            loop {
                let Ok((s, _)) = l.accept().await else { continue };
                let bodies = bodies.clone();
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(s).await else { return };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let bodies = bodies.clone();
                        tokio::spawn(async move {
                            let path = req.uri().path().to_string();
                            let mut body = req.into_body();
                            let mut data = Vec::new();
                            while let Some(Ok(c)) = body.data().await {
                                let _ = body.flow_control().release_capacity(c.len());
                                data.extend_from_slice(&c);
                            }
                            if path == "/opentelemetry.proto.collector.trace.v1.TraceService/Export" && data.len() >= 5 {
                                bodies.lock().unwrap().push(data[5..].to_vec());
                            }
                            let resp = http::Response::builder().status(200).header("content-type", "application/grpc").body(()).unwrap();
                            let mut send = respond.send_response(resp, false).unwrap();
                            let _ = send.send_data(bytes::Bytes::from_static(&[0, 0, 0, 0, 0]), false);
                            let mut t = http::HeaderMap::new();
                            t.insert("grpc-status", "0".parse().unwrap());
                            let _ = send.send_trailers(t);
                        });
                    }
                });
            }
        });
    });
    port
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn hs256(secret: &[u8], header: &str, claims: &str) -> String {
    let m = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
    let s = aws_lc_rs::hmac::sign(&aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret), m.as_bytes());
    format!("{m}.{}", b64(s.as_ref()))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn start(dir: &std::path::Path, conf: &str, port: u16) -> Child {
    let path = dir.join("edge.conf");
    std::fs::write(&path, conf).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["-t", "-c"])
        .arg(&path)
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&check.stderr);
    assert!(check.status.success() && !err.contains("[warn]"), "{err}");
    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--pid"])
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    child
}

fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < limit, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Trace ids of the spans in OTLP ExportTraceServiceRequest messages (resource_spans 1 → scope_spans 2 → spans 2 →
/// trace_id 1), with the span names (5).
fn spans(bodies: &[Vec<u8>]) -> Vec<(String, String)> {
    fn fields(mut b: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        let varint = |b: &mut &[u8]| {
            let (mut v, mut shift) = (0u64, 0);
            loop {
                let x = b[0];
                *b = &b[1..];
                v |= ((x & 0x7f) as u64) << shift;
                if x < 0x80 {
                    return v;
                }
                shift += 7;
            }
        };
        while !b.is_empty() {
            let tag = varint(&mut b);
            match tag & 7 {
                0 => {
                    varint(&mut b);
                }
                1 => b = &b[8..],
                5 => b = &b[4..],
                2 => {
                    let n = varint(&mut b) as usize;
                    out.push((tag >> 3, b[..n].to_vec()));
                    b = &b[n..];
                }
                w => panic!("wire {w}"),
            }
        }
        out
    }
    let sub = |b: &[u8], f: u64| fields(b).into_iter().filter(move |x| x.0 == f).map(|x| x.1).collect::<Vec<_>>();
    let mut out = Vec::new();
    for body in bodies {
        for rs in sub(body, 1) {
            for ss in sub(&rs, 2) {
                for sp in sub(&ss, 2) {
                    let id: String = sub(&sp, 1)[0].iter().map(|x| format!("{x:02x}")).collect();
                    let name = String::from_utf8_lossy(&sub(&sp, 5)[0]).into_owned();
                    out.push((id, name));
                }
            }
        }
    }
    out
}

#[test]
fn auth_request_forward_auth_jwt_otel() {
    let state = Arc::new(Origin::default());
    let (port, backend) = (free_port(), origin(state.clone()));
    let (http_bodies, grpc_bodies) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let (collector, grpc) = (otlp_http(http_bodies.clone()), otlp_grpc(grpc_bodies.clone()));
    let dir = std::env::temp_dir().join(format!("edge-m3-auth-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["rules", "cdn"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let secret = b"a-test-secret-for-hs256-tokens-0123";
    std::fs::write(dir.join("hs.jwks"), format!(r#"{{"keys":[{{"kty":"oct","kid":"hs1","alg":"HS256","k":"{}"}}]}}"#, b64(secret))).unwrap();
    // JWKS endpoint: kid r1 first, rotated to r2 later
    let (s1, s2) = (b"rotating-secret-number-one-000000".to_vec(), b"rotating-secret-number-two-000000".to_vec());
    let jwks = |kid: &str, k: &[u8]| format!(r#"{{"keys":[{{"kty":"oct","kid":"{kid}","k":"{}"}}]}}"#, b64(k));
    *state.jwks.lock().unwrap() = jwks("r1", &s1);
    let conf = format!(
        "http {{
    access_log off;
    otel_exporter http://127.0.0.1:{collector} interval=200ms batch_size=4;
    otel_service_name edge-test;
    server {{
        listen 127.0.0.1:{port};
        server_name a.example.com;
        location = /auth {{ internal; proxy_pass http://127.0.0.1:{backend}/verify; }}
        location = /deny {{ internal; return 403; }}
        location /ar/ {{
            auth_request /auth;
            auth_request_set $who $upstream_http_x_user;
            proxy_set_header X-User $who;
            proxy_pass http://127.0.0.1:{backend};
        }}
        location /ar-deny/ {{ auth_request /deny; proxy_pass http://127.0.0.1:{backend}; }}
        location /fa/ {{
            forward_auth http://127.0.0.1:{backend}/fa copy_headers=X-User cache=30s;
            proxy_pass http://127.0.0.1:{backend};
        }}
        location /jwt/ {{
            auth_jwt api;
            auth_jwt_key_file {hs};
            auth_jwt_issuer https://idp.example.com;
            auth_jwt_audience edge;
            auth_jwt_claim_set $role realm_access role;
            auth_jwt_claim_header X-Sub sub;
            proxy_set_header X-Role $role;
            proxy_pass http://127.0.0.1:{backend};
            add_header X-Claim-Email $jwt_claim_email;
        }}
        location /jwks/ {{
            auth_jwt api token=$cookie_at;
            auth_jwt_key_url http://127.0.0.1:{backend}/jwks refresh=1s;
            add_header X-Kid $jwt_header_kid;
            proxy_pass http://127.0.0.1:{backend};
        }}
        location /traced/ {{
            otel_trace on;
            otel_trace_context propagate;
            otel_span_attr app.tier edge;
            add_header X-Trace $otel_trace_id;
            proxy_pass http://127.0.0.1:{backend};
        }}
    }}
    server {{
        listen 127.0.0.1:{port2};
        server_name grpc.example.com;
        location / {{ otel_trace on; return 200 g; }}
    }}
}}
",
        hs = dir.join("hs.jwks").display(),
        port2 = free_port(),
    );
    let child = start(&dir, &conf, port);
    let _edge = Edge { child, dir: dir.clone() };

    // auth_request: allowed with the variable from the subrequest's response; 401 with its challenge; 403
    let (st, _, body) = get(port, "/ar/x", "X-Token: good\r\n");
    assert_eq!((st, body.as_str()), (200, "user=alice sub= role= tp="));
    let (st, head, _) = get(port, "/ar/x", "X-Token: bad\r\n");
    assert_eq!(st, 401);
    assert_eq!(header(&head, "www-authenticate").as_deref(), Some("basic realm=\"sub\""));
    assert_eq!(get(port, "/ar-deny/", "").0, 403);
    assert_eq!(get(port, "/auth", "").0, 404, "internal location");

    // forward_auth: allowed (copied header wins over the client's), denial passed through, cache
    let (st, _, body) = get(port, "/fa/y", "Authorization: Bearer ok\r\nX-User: mallory\r\n");
    assert_eq!((st, body.as_str()), (200, "user=bob sub= role= tp="));
    let (st, _, body) = get(port, "/fa/y", "Authorization: Bearer ok\r\n");
    assert_eq!((st, body.as_str()), (200, "user=bob sub= role= tp="));
    assert_eq!(state.forward_calls.load(Ordering::SeqCst), 1, "second answer from the cache");
    let (st, head, body) = get(port, "/fa/y", "");
    assert_eq!((st, body.as_str()), (302, "login"));
    assert_eq!(header(&head, "location").as_deref(), Some("https://login.example.com/?rd=x"));
    assert_eq!(header(&head, "set-cookie").as_deref(), Some("state=1"));
    assert_eq!(state.forward_calls.load(Ordering::SeqCst), 2, "denials are not cached");

    // JWT from a key file: claims checked, claims to variable / header / $jwt_claim_*
    let exp = now() + 600;
    let good = hs256(
        secret,
        r#"{"alg":"HS256","kid":"hs1"}"#,
        &format!(r#"{{"sub":"u-42","iss":"https://idp.example.com","aud":["edge"],"exp":{exp},"email":"u@example.com","realm_access":{{"role":"admin"}}}}"#),
    );
    let (st, head, body) = get(port, "/jwt/a", &format!("Authorization: Bearer {good}\r\nX-Sub: forged\r\n"));
    assert_eq!((st, body.as_str()), (200, "user= sub=u-42 role=admin tp="), "{head}");
    assert_eq!(header(&head, "x-claim-email").as_deref(), Some("u@example.com"));
    let (st, head, _) = get(port, "/jwt/a", "");
    assert_eq!((st, header(&head, "www-authenticate").as_deref()), (401, Some("bearer realm=\"api\"")));
    let expired = hs256(secret, r#"{"alg":"HS256"}"#, &format!(r#"{{"iss":"https://idp.example.com","aud":"edge","exp":{}}}"#, now() - 10));
    let (st, head, _) = get(port, "/jwt/a", &format!("Authorization: Bearer {expired}\r\n"));
    assert_eq!((st, header(&head, "www-authenticate").as_deref()), (401, Some("bearer realm=\"api\", error=\"invalid_token\"")));
    let wrong_aud = hs256(secret, r#"{"alg":"HS256"}"#, &format!(r#"{{"iss":"https://idp.example.com","aud":"other","exp":{exp}}}"#));
    assert_eq!(get(port, "/jwt/a", &format!("Authorization: Bearer {wrong_aud}\r\n")).0, 401);
    let forged = hs256(b"not-the-secret-not-the-secret-000", r#"{"alg":"HS256"}"#, &format!(r#"{{"iss":"https://idp.example.com","aud":"edge","exp":{exp}}}"#));
    assert_eq!(get(port, "/jwt/a", &format!("Authorization: Bearer {forged}\r\n")).0, 401);

    // JWKS URL (token in a cookie) and key rotation
    let t1 = hs256(&s1, r#"{"alg":"HS256","kid":"r1"}"#, "{}");
    let (st, head, _) = get(port, "/jwks/", &format!("Cookie: at={t1}\r\n"));
    assert_eq!((st, header(&head, "x-kid").as_deref()), (200, Some("r1")));
    *state.jwks.lock().unwrap() = jwks("r2", &s2);
    let t2 = hs256(&s2, r#"{"alg":"HS256","kid":"r2"}"#, "{}");
    wait_for("rotated JWKS key", Duration::from_secs(10), || get(port, "/jwks/", &format!("Cookie: at={t2}\r\n")).0 == 200);
    wait_for("old key gone", Duration::from_secs(10), || get(port, "/jwks/", &format!("Cookie: at={t1}\r\n")).0 == 401);

    // OpenTelemetry: the client's trace continues; the upstream gets the edge's span as parent; spans exported
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let (st, head, body) = get(port, "/traced/z", &format!("traceparent: {parent}\r\n"));
    assert_eq!(st, 200);
    assert_eq!(header(&head, "x-trace").as_deref(), Some("4bf92f3577b34da6a3ce929d0e0e4736"));
    let tp = body.split("tp=").nth(1).unwrap().to_string();
    assert!(tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-") && tp.ends_with("-01") && !tp.contains("00f067aa0ba902b7"), "{tp}");
    wait_for("spans at the collector", Duration::from_secs(10), || spans(&http_bodies.lock().unwrap()).len() >= 2);
    let got = spans(&http_bodies.lock().unwrap());
    assert!(got.iter().any(|(id, name)| id == "4bf92f3577b34da6a3ce929d0e0e4736" && name == "GET /traced/"), "{got:?}");
    assert!(got.iter().any(|(id, name)| id == "4bf92f3577b34da6a3ce929d0e0e4736" && name == "GET upstream"), "{got:?}");
    // a new trace when the client sends none
    let (_, head, _) = get(port, "/traced/n", "");
    let fresh = header(&head, "x-trace").unwrap();
    assert!(fresh.len() == 32 && fresh != "4bf92f3577b34da6a3ce929d0e0e4736");

    // the same over OTLP/gRPC
    let gport = free_port();
    let gconf = format!(
        "http {{ access_log off; otel_exporter http://127.0.0.1:{grpc} protocol=grpc interval=200ms;
           server {{ listen 127.0.0.1:{gport}; location / {{ otel_trace on; otel_span_name \"edge $uri\"; return 200 g; }} }} }}"
    );
    let gdir = dir.join("grpc");
    for d in ["rules", "cdn"] {
        std::fs::create_dir_all(gdir.join(d)).unwrap();
    }
    let gchild = start(&gdir, &gconf, gport);
    let _g = Edge { child: gchild, dir: gdir };
    assert_eq!(request(gport, "GET /g1 HTTP/1.1\r\nHost: g\r\nConnection: close\r\n\r\n").0, 200);
    wait_for("spans over gRPC", Duration::from_secs(10), || spans(&grpc_bodies.lock().unwrap()).iter().any(|(_, n)| n == "edge /g1"));
}
