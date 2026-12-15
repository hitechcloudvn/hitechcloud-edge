//! 1.6.1 end to end: cleartext HTTP/2 from clients (prior knowledge and `Upgrade: h2c`), `grpc_intercept_errors`
//! (with the buffered gRPC path passing trailers), client certificates to TLS upstreams (`proxy_ssl_certificate`),
//! `proxy_bind` (HTTP and stream), `proxy_method` / `proxy_set_body`, `limit_rate` / `limit_rate_after`,
//! `circuit_breaker max_pending`, `ssl_reject_handshake`.
//!
//! Needs `openssl` (test PKI); skipped without it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;

struct Procs(Vec<Child>, PathBuf);

impl Drop for Procs {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_port(port: u16) {
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "port {port} did not open");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn sh(dir: &Path, cmd: &str) {
    let out = Command::new("sh").arg("-c").arg(cmd).current_dir(dir).output().unwrap();
    assert!(out.status.success(), "{cmd}: {}", String::from_utf8_lossy(&out.stderr));
}

fn have_openssl() -> bool {
    Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success())
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// HTTP/1.1 echo upstream: answers `METHOD PATH peer=IP upgrade=… settings=… body=BODY`. Paths starting with
/// `/pend` wait 1.5 s first.
fn echo_upstream() -> u16 {
    let l = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let peer = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let end = loop {
                    let Ok(n) = s.read(&mut b) else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let hv = |n: &str| {
                    head.lines()
                        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.trim().to_string()))
                        .unwrap_or("-".into())
                };
                let len: usize = hv("content-length").parse().unwrap_or(0);
                let mut body = buf[end + 4..].to_vec();
                while body.len() < len {
                    let Ok(n) = s.read(&mut b) else { return };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&b[..n]);
                }
                let mut line = head.lines().next().unwrap_or("").split(' ');
                let (m, p) = (line.next().unwrap_or("").to_string(), line.next().unwrap_or("").to_string());
                if p.starts_with("/pend") {
                    std::thread::sleep(Duration::from_millis(1500));
                }
                let out = format!("{m} {p} peer={peer} upgrade={} settings={} body={}", hv("upgrade"), hv("http2-settings"), String::from_utf8_lossy(&body));
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len()).as_bytes());
            });
        }
    });
    port
}

/// HTTPS upstream that requires a client certificate signed by `ca.pem`: answers `client-cert=<CN-less ok>`.
fn mtls_upstream(dir: &Path) -> u16 {
    use rustls_pki_types::pem::PemObject;
    let certs: Vec<_> = rustls_pki_types::CertificateDer::pem_file_iter(dir.join("leaf.pem")).unwrap().map(|c| c.unwrap()).collect();
    let key = rustls_pki_types::PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::CertificateDer::pem_file_iter(dir.join("ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider()).build().unwrap();
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            loop {
                let Ok((tcp, _)) = l.accept().await else { return };
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = tokio_rustls::TlsAcceptor::from(cfg).accept(tcp).await else { return };
                    let mut buf = vec![0u8; 4096];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let has = s.get_ref().1.peer_certificates().is_some_and(|c| !c.is_empty());
                    let body = format!("client-cert={has}");
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
    });
    port
}

fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8];
    f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    f.extend_from_slice(msg);
    f
}

/// gRPC upstream over h2c: `Unary` echoes the message with trailers; `Http503` answers HTTP 503 (not gRPC).
fn grpc_upstream() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            loop {
                let Ok((tcp, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else { return };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let method = req.uri().path().rsplit('/').next().unwrap_or("").to_string();
                            let mut body = req.into_body();
                            let mut data = Vec::new();
                            while let Some(c) = body.data().await {
                                let c = c.unwrap();
                                let _ = body.flow_control().release_capacity(c.len());
                                data.extend_from_slice(&c);
                            }
                            if method == "Http503" {
                                let resp = http::Response::builder().status(503).header("content-type", "text/plain").body(()).unwrap();
                                let mut send = respond.send_response(resp, false).unwrap();
                                let _ = send.send_data(Bytes::from_static(b"busy"), true);
                                return;
                            }
                            let resp = http::Response::builder().status(200).header("content-type", "application/grpc").body(()).unwrap();
                            let mut send = respond.send_response(resp, false).unwrap();
                            let msg = if data.len() >= 5 { data[5..].to_vec() } else { Vec::new() };
                            let mut out = b"echo:".to_vec();
                            out.extend_from_slice(&msg);
                            send.send_data(Bytes::from(grpc_frame(&out)), false).unwrap();
                            let mut t = http::HeaderMap::new();
                            t.insert("grpc-status", "0".parse().unwrap());
                            t.insert("x-trailer", "t".parse().unwrap());
                            let _ = send.send_trailers(t);
                        });
                    }
                });
            }
        });
    });
    port
}

/// One HTTP/1.1 request: (status, lowercase head, body).
fn h1(port: u16, req: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, head.to_ascii_lowercase(), body.to_string())
}

fn get(port: u16, path: &str) -> (u16, String, String) {
    h1(port, &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
}

/// Reads one HTTP/2 frame: (type, flags, stream, payload).
fn read_frame(s: &mut TcpStream) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut h = [0u8; 9];
    s.read_exact(&mut h)?;
    let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
    let mut p = vec![0u8; len];
    s.read_exact(&mut p)?;
    Ok((h[3], h[4], u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]), p))
}

/// `Upgrade: h2c` by hand: 101, then the response of the upgraded request on stream 1 (DATA payloads).
fn h2c_upgrade(port: u16) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"GET /echo/up HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nX-Test: 1\r\n\r\n")
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    if !head.starts_with("HTTP/1.1 101") {
        return (head, Vec::new());
    }
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
    s.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
    let mut data = Vec::new();
    loop {
        let (t, flags, stream, p) = read_frame(&mut s).unwrap();
        if t == 4 && flags & 1 == 0 {
            s.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).unwrap();
        }
        if stream == 1 && t == 0 {
            data.extend_from_slice(&p);
        }
        if stream == 1 && (t == 0 || t == 1) && flags & 1 != 0 {
            break;
        }
        assert!(t != 3 && t != 7, "stream reset / goaway: type {t}");
    }
    (head, data)
}

/// HTTP/2 prior knowledge over cleartext: (status, headers, body).
async fn h2c_get(port: u16, path: &str) -> (u16, http::HeaderMap, Vec<u8>) {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (send, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut send = send.ready().await.unwrap();
    let req = http::Request::builder().uri(format!("http://localhost{path}")).body(()).unwrap();
    let (resp, _) = send.send_request(req, true).unwrap();
    let resp = resp.await.unwrap();
    let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(c) = body.data().await {
        let c = c.unwrap();
        let _ = body.flow_control().release_capacity(c.len());
        out.extend_from_slice(&c);
    }
    (status, headers, out)
}

/// gRPC unary call over h2c: (HTTP status, headers, messages, trailers).
async fn grpc_call(port: u16, path: &str, msg: &[u8]) -> (u16, http::HeaderMap, Vec<u8>, Option<http::HeaderMap>) {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (send, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut send = send.ready().await.unwrap();
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("http://localhost{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (resp, mut body) = send.send_request(req, false).unwrap();
    body.send_data(Bytes::from(grpc_frame(msg)), true).unwrap();
    let resp = resp.await.unwrap();
    let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
    let mut rb = resp.into_body();
    let mut out = Vec::new();
    while let Some(c) = rb.data().await {
        let c = c.unwrap();
        let _ = rb.flow_control().release_capacity(c.len());
        out.extend_from_slice(&c);
    }
    let trailers = rb.trailers().await.unwrap();
    (status, headers, out, trailers)
}

/// TLS handshake with `sni`, trusting `ca.pem`: Ok(()) or the error text.
async fn tls_handshake(port: u16, dir: &Path, sni: &str) -> Result<(), String> {
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::CertificateDer::pem_file_iter(dir.join("ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn gaps_v161() {
    if !have_openssl() {
        eprintln!("openssl not found: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("edge-v161-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for s in ["rules", "cdn", "files"] {
        std::fs::create_dir_all(dir.join(s)).unwrap();
    }
    sh(&dir, "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca");
    sh(&dir, "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj /CN=localhost");
    std::fs::write(dir.join("ext"), "subjectAltName=DNS:localhost\n").unwrap();
    sh(&dir, "openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 2 -extfile ext");
    sh(&dir, "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout client.key -out client.csr -subj /CN=edge-client");
    std::fs::write(dir.join("cext"), "extendedKeyUsage=clientAuth\n").unwrap();
    sh(&dir, "openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 2 -extfile cext");
    std::fs::write(dir.join("files/big.bin"), vec![b'x'; 50 * 1024]).unwrap();
    std::fs::write(dir.join("files/small.bin"), vec![b'y'; 4 * 1024]).unwrap();

    let echo = echo_upstream();
    let mtls = mtls_upstream(&dir);
    let grpc = grpc_upstream();
    let (plain, plain2, tls, sport, metrics) = (free_port(), free_port(), free_port(), free_port(), free_port());
    let d = dir.display();
    let conf = format!(
        r#"
events {{ }}
http {{
    access_log off;
    upstream pend {{
        server 127.0.0.1:{echo} max_conns=1;
        queue 5 timeout=5s;
        circuit_breaker max_pending=1;
    }}
    server {{
        listen 127.0.0.1:{plain};
        http2 on;
        h2c_upgrade on;
        server_name localhost;
        location /echo {{ proxy_pass http://127.0.0.1:{echo}; }}
        location /bind {{ proxy_pass http://127.0.0.1:{echo}; proxy_bind 127.0.0.2; }}
        location /method {{ proxy_pass http://127.0.0.1:{echo}; proxy_method PUT; proxy_set_body "x=$arg_x"; }}
        location /mtls {{
            proxy_pass https://127.0.0.1:{mtls};
            proxy_ssl_trusted_certificate {d}/ca.pem;
            proxy_ssl_name localhost;
            proxy_ssl_certificate {d}/client.pem;
            proxy_ssl_certificate_key {d}/client.key;
        }}
        location /nomtls {{
            proxy_pass https://127.0.0.1:{mtls};
            proxy_ssl_trusted_certificate {d}/ca.pem;
            proxy_ssl_name localhost;
        }}
        location /files/ {{ root {d}; limit_rate_after 10k; limit_rate 40k; }}
        location /pend {{ proxy_pass http://pend; }}
        location /ie.Echo/ {{
            grpc_pass grpc://127.0.0.1:{grpc};
            grpc_intercept_errors on;
            error_page 503 = @unavailable;
        }}
        location @unavailable {{
            add_header x-intercepted 1 always;
            return 429;
        }}
    }}
    server {{
        listen 127.0.0.1:{plain2};
        server_name other;
        location / {{ proxy_pass http://127.0.0.1:{echo}; }}
    }}
    server {{
        listen 127.0.0.1:{tls} ssl default_server;
        ssl_reject_handshake on;
    }}
    server {{
        listen 127.0.0.1:{tls} ssl;
        server_name localhost;
        ssl_certificate {d}/leaf.pem;
        ssl_certificate_key {d}/leaf.key;
        location / {{ return 200 "tls ok"; }}
    }}
}}
stream {{
    server {{
        listen 127.0.0.1:{sport};
        proxy_pass 127.0.0.1:{echo};
        proxy_bind 127.0.0.3;
    }}
}}
"#
    );
    let path = dir.join("edge.conf");
    std::fs::write(&path, conf).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .arg("-t")
        .arg("-c")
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
        .args(["--threads", "2", "--metrics"])
        .arg(format!("127.0.0.1:{metrics}"))
        .arg("--pid")
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("edge.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("edge.log")).unwrap())
        .spawn()
        .unwrap();
    let _p = Procs(vec![child], dir.clone());
    for p in [plain, plain2, tls, sport] {
        wait_port(p);
    }

    // HTTP/1.1 still works on an h2c listener
    let (st, _, body) = get(plain, "/echo/a");
    assert_eq!(st, 200);
    assert!(body.starts_with("GET /echo/a "), "{body}");

    // Upgrade: h2c → 101, then the response on stream 1; the upstream never sees the upgrade fields
    let (head, data) = h2c_upgrade(plain);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_ascii_lowercase().contains("upgrade: h2c"), "{head}");
    let text = String::from_utf8_lossy(&data);
    assert!(text.starts_with("GET /echo/up ") && text.contains("upgrade=- settings=-"), "{text}");
    // without http2 / h2c_upgrade: served over HTTP/1.1, upgrade fields not passed on
    let (st, _, body) =
        h1(plain2, "GET /x HTTP/1.1\r\nHost: other\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n");
    assert_eq!(st, 200);
    assert!(body.contains("upgrade=- settings=-"), "{body}");

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        // prior knowledge
        let (st, _, body) = h2c_get(plain, "/echo/h2").await;
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).starts_with("GET /echo/h2 "));

        // grpc_intercept_errors: success passes messages and trailers (buffered path), HTTP 503 goes to error_page
        let (st, _, msgs, trailers) = grpc_call(plain, "/ie.Echo/Unary", b"hi").await;
        assert_eq!(st, 200);
        assert_eq!(&msgs[5..], b"echo:hi");
        let t = trailers.expect("trailers");
        assert_eq!(t.get("grpc-status").unwrap(), "0");
        assert_eq!(t.get("x-trailer").unwrap(), "t");
        let (st, h, _, _) = grpc_call(plain, "/ie.Echo/Http503", b"x").await;
        assert_eq!(st, 429);
        assert_eq!(h.get("x-intercepted").unwrap(), "1");

        // ssl_reject_handshake on the default server: unknown names are refused, known names served
        assert!(tls_handshake(tls, &dir, "localhost").await.is_ok());
        let e = tls_handshake(tls, &dir, "unknown.localhost").await.unwrap_err();
        assert!(!e.contains("certificate"), "handshake should be refused, not answered with a certificate: {e}");
    });

    // client certificate to the upstream
    let (st, _, body) = get(plain, "/mtls");
    assert_eq!((st, body.as_str()), (200, "client-cert=true"));
    let (st, _, _) = get(plain, "/nomtls");
    assert_eq!(st, 502);

    // proxy_bind (HTTP and stream)
    let (_, _, body) = get(plain, "/bind");
    assert!(body.contains("peer=127.0.0.2"), "{body}");
    let (_, _, body) = h1(sport, "GET /s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(body.contains("peer=127.0.0.3"), "{body}");

    // proxy_method + proxy_set_body
    let (_, _, body) = h1(plain, "POST /method?x=42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    assert!(body.starts_with("PUT /method?x=42 ") && body.ends_with("body=x=42"), "{body}");

    // limit_rate after limit_rate_after: 40 KiB at 40 KiB/s take about a second
    let t0 = Instant::now();
    let (st, _, body) = get(plain, "/files/big.bin");
    let took = t0.elapsed();
    assert_eq!((st, body.len()), (200, 50 * 1024));
    assert!(took >= Duration::from_millis(800) && took < Duration::from_secs(6), "{took:?}");
    let t0 = Instant::now();
    let (st, _, _) = get(plain, "/files/small.bin");
    assert_eq!(st, 200);
    assert!(t0.elapsed() < Duration::from_millis(500));

    // circuit_breaker max_pending=1 with max_conns=1: one runs, one waits, the third is refused (503)
    let handles: Vec<_> = (0..3)
        .map(|i| {
            std::thread::sleep(Duration::from_millis(150));
            std::thread::spawn(move || get(plain, &format!("/pend{i}")).0)
        })
        .collect();
    let mut codes: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    codes.sort();
    assert_eq!(codes, [200, 200, 503]);
    let (_, _, m) = get(metrics, "/metrics");
    assert!(m.contains("hitechcloud_edge_upstream_circuit_breaker_pending_rejected_total{upstream=\"pend\"} 1"), "{m}");
}
