//! 1.6 end to end, gRPC: `grpc_pass` to an HTTP/2 cleartext (prior knowledge) and a TLS upstream (unary, server
//! streaming without buffering, a non-zero grpc-status, header directives), upstream failures as gRPC statuses
//! (14 UNAVAILABLE, 4 DEADLINE_EXCEEDED), the gRPC-Web bridge (binary and base64 text over HTTP/1.1) and the
//! `hitechcloud_edge_grpc_requests_total` metric. The upstream is a small gRPC server on the h2 crate.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use bytes::Bytes;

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

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// gRPC length-prefixed message.
fn frame(msg: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8];
    f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    f.extend_from_slice(msg);
    f
}

/// Splits length-prefixed frames: (flag, payload).
fn frames(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while b.len() >= 5 {
        let n = u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize;
        out.push((b[0], b[5..5 + n].to_vec()));
        b = &b[5 + n..];
    }
    out
}

/// The test gRPC service, by method name (last path segment):
/// - `Unary`: echoes the message prefixed with the `x-edge` request header and the `te` value; grpc-status 0
/// - `Stream`: three messages 400 ms apart, then grpc-status 0
/// - `Fail`: no message, grpc-status 5 with a message (in trailers)
/// - `Slow`: answers after 3 s
async fn serve_call(req: http::Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
    let method = req.uri().path().rsplit('/').next().unwrap_or("").to_string();
    let hdr = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("-").to_string();
    let tag = format!("{}|{}|{}|", hdr("x-edge"), hdr("te"), hdr("content-type"));
    let mut body = req.into_body();
    let mut data = Vec::new();
    while let Some(c) = body.data().await {
        let c = c.unwrap();
        let _ = body.flow_control().release_capacity(c.len());
        data.extend_from_slice(&c);
    }
    if method == "Slow" {
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    let resp =
        http::Response::builder().status(200).header("content-type", "application/grpc+proto").header("x-secret", "s").header("x-kept", "k").body(()).unwrap();
    let mut send = respond.send_response(resp, false).unwrap();
    let mut trailers = http::HeaderMap::new();
    match method.as_str() {
        "Stream" => {
            for i in 0..3 {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                send.send_data(Bytes::from(frame(format!("msg{i}").as_bytes())), false).unwrap();
            }
            trailers.insert("grpc-status", "0".parse().unwrap());
        }
        "Fail" => {
            trailers.insert("grpc-status", "5".parse().unwrap());
            trailers.insert("grpc-message", "not%20found".parse().unwrap());
        }
        _ => {
            let msg = frames(&data).into_iter().map(|(_, m)| m).next().unwrap_or_default();
            let mut out = tag.into_bytes();
            out.extend_from_slice(&msg);
            send.send_data(Bytes::from(frame(&out)), false).unwrap();
            trailers.insert("grpc-status", "0".parse().unwrap());
            trailers.insert("x-trailer", "t".parse().unwrap());
        }
    }
    let _ = send.send_trailers(trailers);
}

async fn serve_conn<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(io: S) {
    let Ok(mut conn) = h2::server::handshake(io).await else { return };
    while let Some(Ok((req, respond))) = conn.accept().await {
        tokio::spawn(serve_call(req, respond));
    }
}

/// gRPC upstream (own runtime): h2c when `tls` is None, else TLS with ALPN h2.
fn upstream(tls: Option<Arc<rustls::ServerConfig>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            loop {
                let Ok((tcp, _)) = l.accept().await else { return };
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        None => serve_conn(tcp).await,
                        Some(cfg) => {
                            if let Ok(s) = tokio_rustls::TlsAcceptor::from(cfg).accept(tcp).await {
                                serve_conn(s).await;
                            }
                        }
                    }
                });
            }
        });
    });
    port
}

/// Self-signed certificate for `localhost`: (cert PEM, key PEM).
fn self_signed() -> (String, String) {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    (c.cert.pem(), c.signing_key.serialize_pem())
}

fn server_config(cert: &str, key: &str) -> Arc<rustls::ServerConfig> {
    use rustls_pki_types::pem::PemObject;
    let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_slice_iter(cert.as_bytes()).map(|c| c.unwrap()).collect();
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

/// One HTTP/1.1 request on a new connection: (status, lowercase head, de-chunked body).
fn h1(port: u16, method: &str, path: &str, headers: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").expect("response head");
    let head = String::from_utf8_lossy(&out[..end]).to_ascii_lowercase();
    let mut raw = out[end + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        let mut body = Vec::new();
        let mut rest = &raw[..];
        loop {
            let i = rest.windows(2).position(|w| w == b"\r\n").unwrap();
            let n = usize::from_str_radix(std::str::from_utf8(&rest[..i]).unwrap().trim(), 16).unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&rest[i + 2..i + 2 + n]);
            rest = &rest[i + 4 + n..];
        }
        raw = body;
    }
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, head, raw)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(':')).map(str::trim))
}

/// Concatenated padded base64 quanta (gRPC-Web text).
fn b64_concat(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for q in s.chunks(4) {
        out.extend_from_slice(&base64::engine::general_purpose::STANDARD.decode(q).unwrap());
    }
    out
}

struct Call {
    status: u16,
    headers: http::HeaderMap,
    /// (arrival since the request, message)
    messages: Vec<(Duration, Vec<u8>)>,
    trailers: Option<http::HeaderMap>,
}

impl Call {
    /// grpc-status from the trailers or (Trailers-Only) the headers.
    fn grpc_status(&self) -> Option<String> {
        self.trailers.as_ref().and_then(|t| t.get("grpc-status")).or_else(|| self.headers.get("grpc-status")).map(|v| v.to_str().unwrap().to_string())
    }
}

/// A gRPC call over HTTP/2 + TLS to the edge.
async fn call(port: u16, ca: &str, path: &str, msg: &[u8]) -> Call {
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::CertificateDer::pem_slice_iter(ca.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(rustls_pki_types::ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let (send, conn) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut send = send.ready().await.unwrap();
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("https://localhost{path}"))
        .header("content-type", "application/grpc+proto")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let t0 = Instant::now();
    let (resp, mut body) = send.send_request(req, false).unwrap();
    body.send_data(Bytes::from(frame(msg)), true).unwrap();
    let resp = resp.await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let mut rb = resp.into_body();
    let mut messages = Vec::new();
    let mut buf = Vec::new();
    while let Some(c) = rb.data().await {
        let c = c.unwrap();
        let _ = rb.flow_control().release_capacity(c.len());
        buf.extend_from_slice(&c);
        while buf.len() >= 5 {
            let n = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            if buf.len() < 5 + n {
                break;
            }
            messages.push((t0.elapsed(), buf[5..5 + n].to_vec()));
            buf.drain(..5 + n);
        }
    }
    let trailers = rb.trailers().await.unwrap();
    Call { status, headers, messages, trailers }
}

fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < limit, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn grpc_pass_and_grpc_web() {
    let (edge_cert, edge_key) = self_signed();
    let (up_cert, up_key) = self_signed();
    let up = upstream(None);
    let tls_up = upstream(Some(server_config(&up_cert, &up_key)));
    let (tls_port, plain, admin, dead) = (free_port(), free_port(), free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("edge-grpc-test-{}-{tls_port}", std::process::id()));
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::create_dir_all(dir.join("cdn")).unwrap();
    std::fs::write(dir.join("cert.pem"), &edge_cert).unwrap();
    std::fs::write(dir.join("key.pem"), &edge_key).unwrap();
    std::fs::write(dir.join("up.pem"), &up_cert).unwrap();
    let d = dir.display();
    let conf = format!(
        r#"
events {{ }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{tls_port} ssl;
        listen 127.0.0.1:{plain};
        http2 on;
        server_name localhost;
        ssl_certificate {d}/cert.pem;
        ssl_certificate_key {d}/key.pem;
        grpc_web on;
        location /test.Echo/ {{
            grpc_pass grpc://127.0.0.1:{up};
            grpc_set_header X-Edge yes;
            grpc_hide_header x-secret;
        }}
        location /tls.Echo/ {{
            grpc_pass grpcs://127.0.0.1:{tls_up};
            grpc_ssl_trusted_certificate {d}/up.pem;
            grpc_ssl_name localhost;
        }}
        location /untrusted.Echo/ {{
            grpc_pass grpcs://127.0.0.1:{tls_up};
            grpc_ssl_name localhost;
        }}
        location /dead.Echo/ {{
            grpc_pass grpc://127.0.0.1:{dead};
        }}
        location /slow.Echo/ {{
            grpc_pass 127.0.0.1:{up};
            grpc_read_timeout 500ms;
        }}
        location /noweb.Echo/ {{
            grpc_web off;
            grpc_pass grpc://127.0.0.1:{up};
        }}
    }}
}}
"#
    );
    let conf_path = dir.join("edge.conf");
    std::fs::write(&conf_path, conf).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).arg("-t").arg("-c").arg(&conf_path).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["serve", "-c"])
        .arg(&conf_path)
        .args(["--threads", "2", "--metrics"])
        .arg(format!("127.0.0.1:{admin}"))
        .arg("--pid")
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _edge = Edge { child, dir };
    wait_for("edge", Duration::from_secs(20), || TcpStream::connect(("127.0.0.1", tls_port)).is_ok());

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        // unary over h2c: header directives, TE: trailers to the upstream, trailers passed as they are
        let c = call(tls_port, &edge_cert, "/test.Echo/Unary", b"ping").await;
        assert_eq!(c.status, 200);
        assert_eq!(c.messages.len(), 1);
        assert_eq!(String::from_utf8_lossy(&c.messages[0].1), "yes|trailers|application/grpc+proto|ping");
        assert!(c.headers.get("x-secret").is_none(), "grpc_hide_header");
        assert_eq!(c.headers.get("x-kept").unwrap(), "k");
        assert_eq!(c.grpc_status().as_deref(), Some("0"));
        assert_eq!(c.trailers.as_ref().unwrap().get("x-trailer").unwrap(), "t");

        // server streaming: every message as soon as the upstream sends it
        let c = call(tls_port, &edge_cert, "/test.Echo/Stream", b"").await;
        let got: Vec<String> = c.messages.iter().map(|(_, m)| String::from_utf8_lossy(m).to_string()).collect();
        assert_eq!(got, ["msg0", "msg1", "msg2"]);
        assert!(c.messages[0].0 < Duration::from_millis(600), "first message not held back: {:?}", c.messages[0].0);
        assert!(c.messages[2].0 >= Duration::from_millis(800));
        assert_eq!(c.grpc_status().as_deref(), Some("0"));

        // a non-zero status from the upstream is passed in the trailers
        let c = call(tls_port, &edge_cert, "/test.Echo/Fail", b"").await;
        assert_eq!((c.status, c.grpc_status().as_deref()), (200, Some("5")));
        assert_eq!(c.trailers.as_ref().unwrap().get("grpc-message").unwrap(), "not%20found");

        // grpcs:// with grpc_ssl_trusted_certificate / grpc_ssl_name
        let c = call(tls_port, &edge_cert, "/tls.Echo/Unary", b"secure").await;
        assert_eq!((c.status, c.grpc_status().as_deref()), (200, Some("0")));
        assert!(String::from_utf8_lossy(&c.messages[0].1).ends_with("|secure"));
        // grpc_ssl_verify is on by default: a self-signed upstream without the trusted certificate fails
        let c = call(tls_port, &edge_cert, "/untrusted.Echo/Unary", b"x").await;
        assert_eq!((c.status, c.grpc_status().as_deref()), (200, Some("14")));

        // upstream down → 200 + grpc-status 14 in trailers; timeout → 4
        let c = call(tls_port, &edge_cert, "/dead.Echo/Unary", b"x").await;
        assert_eq!((c.status, c.grpc_status().as_deref()), (200, Some("14")));
        assert!(c.trailers.is_some(), "status in the trailers");
        assert_eq!(c.headers.get("content-type").unwrap(), "application/grpc");
        let c = call(tls_port, &edge_cert, "/slow.Echo/Slow", b"x").await;
        assert_eq!((c.status, c.grpc_status().as_deref()), (200, Some("4")));
    });

    // gRPC-Web, binary, over HTTP/1.1: messages then the 0x80 trailer frame
    let (st, head, body) = h1(plain, "POST", "/test.Echo/Unary", "Content-Type: application/grpc-web+proto\r\nX-Grpc-Web: 1\r\n", &frame(b"web"));
    assert_eq!(st, 200);
    assert_eq!(header(&head, "content-type"), Some("application/grpc-web+proto"));
    let f = frames(&body);
    assert_eq!(f.len(), 2, "{f:?}");
    assert_eq!((f[0].0, String::from_utf8_lossy(&f[0].1).to_string()), (0, "yes|trailers|application/grpc+proto|web".to_string()));
    assert_eq!(f[1].0, 0x80);
    let tr = String::from_utf8_lossy(&f[1].1).to_string();
    assert!(tr.contains("grpc-status:0\r\n") && tr.contains("x-trailer:t\r\n"), "{tr}");

    // gRPC-Web text: base64 both ways (server streaming)
    let req = base64::engine::general_purpose::STANDARD.encode(frame(b"txt"));
    let (st, head, body) =
        h1(plain, "POST", "/test.Echo/Unary", "Content-Type: application/grpc-web-text\r\nAccept: application/grpc-web-text\r\n", req.as_bytes());
    assert_eq!(st, 200);
    assert_eq!(header(&head, "content-type"), Some("application/grpc-web-text+proto"));
    let f = frames(&b64_concat(&body));
    assert_eq!(String::from_utf8_lossy(&f[0].1), "yes|trailers|application/grpc|txt");
    assert_eq!(f.last().unwrap().0, 0x80);
    let (_, _, body) = h1(plain, "POST", "/test.Echo/Stream", "Content-Type: application/grpc-web-text+proto\r\n", b"");
    let f = frames(&b64_concat(&body));
    let got: Vec<String> = f.iter().filter(|(fl, _)| *fl == 0).map(|(_, m)| String::from_utf8_lossy(m).to_string()).collect();
    assert_eq!(got, ["msg0", "msg1", "msg2"]);
    assert!(String::from_utf8_lossy(&f[3].1).contains("grpc-status:0"));

    // gRPC-Web to a dead upstream: the status in the trailer frame
    let (st, head, body) = h1(plain, "POST", "/dead.Echo/Unary", "Content-Type: application/grpc-web+proto\r\n", &frame(b"x"));
    assert_eq!(st, 200);
    assert_eq!(header(&head, "content-type"), Some("application/grpc-web+proto"));
    let f = frames(&body);
    assert_eq!(f[0].0, 0x80);
    assert!(String::from_utf8_lossy(&f[0].1).contains("grpc-status:14"));

    // grpc_web off: the gRPC-Web content type goes to the upstream unchanged
    let (_, _, body) = h1(plain, "POST", "/noweb.Echo/Unary", "Content-Type: application/grpc-web+proto\r\n", &frame(b"raw"));
    let f = frames(&body);
    assert_eq!(String::from_utf8_lossy(&f[0].1), "-|trailers|application/grpc-web+proto|raw");

    let (_, _, m) = h1(admin, "GET", "/metrics", "", b"");
    let m = String::from_utf8_lossy(&m);
    for want in [
        "hitechcloud_edge_grpc_requests_total{status=\"0\"}",
        "hitechcloud_edge_grpc_requests_total{status=\"5\"} 1",
        "hitechcloud_edge_grpc_requests_total{status=\"14\"} 3",
        "hitechcloud_edge_grpc_requests_total{status=\"4\"} 1",
    ] {
        assert!(m.contains(want), "missing {want} in\n{m}");
    }
}
