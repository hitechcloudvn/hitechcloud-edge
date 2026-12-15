//! 1.3.0 end to end: the real binary with a temporary configuration, HTTP/1.1 and HTTP/2 clients.
//! Upstream TLS signature algorithms / raw public keys, `proxy_header_timeout`, 1xx (103 Early
//! Hints) over HTTP/2 with `early_hints`, HTTP/2 receive windows and large uploads, and Cookie
//! fields joined for HTTP/1.1 upstreams. Needs the `openssl` and `curl` commands.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

struct Edge {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Edge {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGINT);
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn openssl(args: &[&str]) {
    let ok = Command::new("openssl").args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().expect("openssl");
    assert!(ok.success(), "openssl {args:?}");
}

fn read_head(s: &mut std::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = s.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some((String::from_utf8_lossy(&buf[..i]).to_string(), buf[i + 4..].to_vec()));
        }
    }
}

fn header<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines().filter_map(|l| l.split_once(':').filter(|(n, _)| n.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())).collect()
}

/// HTTP/1.1 origin. Paths: /hints (103 then 200), /slow (header dripped, never finished),
/// /sse (header at once, body 1.5 s later), anything else: echo of the Cookie lines and body size.
fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let Some((head, mut body)) = read_head(&mut s) else { return };
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                let mut tmp = [0u8; 65536];
                if let Some(cl) = header(&head, "content-length").first().and_then(|v| v.parse::<usize>().ok()) {
                    while body.len() < cl {
                        match s.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&tmp[..n]),
                        }
                    }
                } else if !header(&head, "transfer-encoding").is_empty() {
                    while !body.ends_with(b"0\r\n\r\n") {
                        match s.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&tmp[..n]),
                        }
                    }
                }
                match path.as_str() {
                    "/hints" | "/nohints" => {
                        let _ = s.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload; as=style\r\n\r\n");
                        std::thread::sleep(Duration::from_millis(100));
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfinal");
                    }
                    "/slow" => {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Slow: ");
                        for _ in 0..100 {
                            std::thread::sleep(Duration::from_millis(100));
                            if s.write_all(b"a").is_err() {
                                return;
                            }
                        }
                    }
                    "/sse" => {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 12\r\nConnection: close\r\n\r\n");
                        std::thread::sleep(Duration::from_millis(1500));
                        let _ = s.write_all(b"data: late\n\n");
                    }
                    _ => {
                        let out = format!("cookie={} len={}", header(&head, "cookie").join("|"), body.len());
                        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
                    }
                }
            });
        }
    });
    port
}

/// TLS origin (own runtime) answering "tls-ok" to any request.
fn tls_origin(cfg: Arc<rustls::ServerConfig>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let acceptor = Arc::new(pingora::listeners::tls::Acceptor::from_server_config(cfg));
            loop {
                let Ok((tcp, _)) = l.accept().await else { return };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.tls_handshake(pingora::protocols::l4::stream::Stream::from(tcp)).await else { return };
                    let mut buf = [0u8; 8192];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok").await;
                    let _ = s.shutdown().await;
                });
            }
        });
    });
    port
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn ed25519_origin(dir: &Path) -> u16 {
    let (c, k) = (dir.join("ed.crt"), dir.join("ed.key"));
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ed25519",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=up.test",
        "-keyout",
        k.to_str().unwrap(),
        "-out",
        c.to_str().unwrap(),
    ]);
    let certs: Vec<_> = CertificateDer::pem_file_iter(&c).unwrap().map(|c| c.unwrap()).collect();
    let key = PrivateKeyDer::from_pem_file(&k).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    tls_origin(Arc::new(cfg))
}

/// Origin with the edge's own test certificate (CN/SAN edge.test, CA:FALSE) for proxy_ssl_verify.
fn verified_origin(dir: &Path) -> u16 {
    let certs: Vec<_> = CertificateDer::pem_file_iter(dir.join("cert.pem")).unwrap().map(|c| c.unwrap()).collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("key.pem")).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    tls_origin(Arc::new(cfg))
}

/// Raw-public-key origin; writes the public key as PEM to `pub_pem`.
fn rpk_origin(dir: &Path, pub_pem: &Path) -> u16 {
    let k = dir.join("rpk.key");
    openssl(&["genpkey", "-algorithm", "ed25519", "-out", k.to_str().unwrap()]);
    openssl(&["pkey", "-in", k.to_str().unwrap(), "-pubout", "-out", pub_pem.to_str().unwrap()]);
    let spki = rustls_pki_types::SubjectPublicKeyInfoDer::from_pem_file(pub_pem).unwrap();
    let key = PrivateKeyDer::from_pem_file(&k).unwrap();
    let p = provider();
    let signing = p.key_provider.load_private_key(key).unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![CertificateDer::from(spki.as_ref().to_vec())], signing));
    let cfg = rustls::ServerConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified)));
    tls_origin(Arc::new(cfg))
}

fn start() -> Edge {
    let port = free_port();
    let dir = std::env::temp_dir().join(format!("edge-up-test-{}-{port}", std::process::id()));
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::create_dir_all(dir.join("cdn")).unwrap();
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=edge.test",
        "-addext",
        "subjectAltName=DNS:edge.test",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-addext",
        "extendedKeyUsage=serverAuth",
        "-keyout",
        dir.join("key.pem").to_str().unwrap(),
        "-out",
        dir.join("cert.pem").to_str().unwrap(),
    ]);
    let up = origin();
    let ed = ed25519_origin(&dir);
    let vo = verified_origin(&dir);
    let rpk = rpk_origin(&dir, &dir.join("rpk.pub.pem"));
    let d = dir.display();
    let conf = format!(
        r#"
events {{ }}
http {{
    access_log off;
    # self-signed test origins (proxy_ssl_verify is on by default since 1.4.0)
    proxy_ssl_verify off;
    client_max_body_size 64m;
    client_body_timeout 2s;
    http2_initial_window_size 2m;
    http2_connection_window_size 8m;
    server {{
        listen 127.0.0.1:{port} ssl;
        http2 on;
        server_name edge.test;
        ssl_certificate {d}/cert.pem;
        ssl_certificate_key {d}/key.pem;
        location / {{
            proxy_pass http://127.0.0.1:{up};
        }}
        location = /nohints {{
            early_hints 0;
            proxy_pass http://127.0.0.1:{up};
        }}
        location = /slow {{
            proxy_header_timeout 1s;
            proxy_read_timeout 10s;
            proxy_pass http://127.0.0.1:{up};
        }}
        location = /sse {{
            proxy_header_timeout 1s;
            proxy_pass http://127.0.0.1:{up};
        }}
        location = /ed-default {{
            proxy_pass https://127.0.0.1:{ed}/;
        }}
        location = /ed-ecdsa-only {{
            proxy_ssl_sigalgs ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256;
            proxy_pass https://127.0.0.1:{ed}/;
        }}
        location = /ed-conf-command {{
            proxy_ssl_conf_command SignatureAlgorithms ed25519;
            proxy_pass https://127.0.0.1:{ed}/;
        }}
        location = /rpk {{
            proxy_ssl_trusted_public_key {d}/rpk.pub.pem;
            proxy_pass https://127.0.0.1:{rpk}/;
        }}
        location = /verify-ca {{
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate {d}/cert.pem;
            proxy_ssl_name edge.test;
            proxy_pass https://127.0.0.1:{vo}/;
        }}
        location = /verify-system-store {{
            proxy_ssl_verify on;
            proxy_ssl_name edge.test;
            proxy_pass https://127.0.0.1:{vo}/;
        }}
        location = /verify-wrong-name {{
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate {d}/cert.pem;
            proxy_ssl_name other.test;
            proxy_pass https://127.0.0.1:{vo}/;
        }}
        location = /rpk-missing {{
            proxy_pass https://127.0.0.1:{rpk}/;
        }}
    }}
}}
"#
    );
    let conf_path = dir.join("edge.conf");
    std::fs::write(&conf_path, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .arg("serve")
        .arg("-c")
        .arg(&conf_path)
        .args(["--threads", "2", "--grace", "0", "--shutdown-timeout", "1"])
        .arg("--pid")
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start hitechcloud-edge");
    let edge = Edge { child, dir, port };
    let t0 = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(300));
    edge
}

/// curl → (status, stderr verbose output, body)
fn curl(e: &Edge, http2: bool, path: &str) -> (u16, String, String) {
    let out = Command::new("curl")
        .args(["-sk", "-v", "--max-time", "20", if http2 { "--http2" } else { "--http1.1" }])
        .args(["--resolve", &format!("edge.test:{}:127.0.0.1", e.port), "-o", "-", "-w", "\n%{http_code}"])
        .arg(format!("https://edge.test:{}{path}", e.port))
        .output()
        .expect("curl");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = stdout.rsplit_once('\n').unwrap_or(("", "0"));
    (code.trim().parse().unwrap_or(0), String::from_utf8_lossy(&out.stderr).to_string(), body.to_string())
}

async fn h2_client(e: &Edge) -> h2::client::SendRequest<Bytes> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(e.dir.join("cert.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", e.port)).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(rustls_pki_types::ServerName::try_from("edge.test").unwrap(), tcp).await.unwrap();
    // the default 400 KiB send buffer would hide the advertised window
    let (send, conn) = h2::client::Builder::new().max_send_buffer_size(16 << 20).handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    send
}

async fn h2_body(resp: h2::client::ResponseFuture) -> (u16, String) {
    let resp = resp.await.unwrap();
    let status = resp.status().as_u16();
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(c) = body.data().await {
        let c = c.unwrap();
        let _ = body.flow_control().release_capacity(c.len());
        out.extend_from_slice(&c);
    }
    (status, String::from_utf8_lossy(&out).to_string())
}

#[test]
fn edge_upstream_features() {
    let e = start();

    // --- upstream TLS signature algorithms (ed25519-only origin)
    assert_eq!(curl(&e, false, "/ed-default").0, 200, "ed25519 offered by default");
    assert_eq!(curl(&e, false, "/ed-conf-command").0, 200);
    assert_eq!(curl(&e, false, "/ed-ecdsa-only").0, 502, "no common signature algorithm");
    // --- RFC 7250 raw public key origin
    let (s, _, b) = curl(&e, false, "/rpk");
    assert_eq!((s, b.as_str()), (200, "tls-ok"));
    assert_eq!(curl(&e, false, "/rpk-missing").0, 502);
    // --- proxy_ssl_verify: trusted CA + name, untrusted (system store), wrong name
    let (s, _, b) = curl(&e, false, "/verify-ca");
    assert_eq!((s, b.as_str()), (200, "tls-ok"));
    assert_eq!(curl(&e, false, "/verify-system-store").0, 502, "self-signed origin not in the system store");
    assert_eq!(curl(&e, false, "/verify-wrong-name").0, 502, "certificate name mismatch");

    // --- proxy_header_timeout: dripped header fails at the deadline, slow body is fine
    let t0 = Instant::now();
    assert_eq!(curl(&e, false, "/slow").0, 504);
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let (s, _, b) = curl(&e, true, "/sse");
    assert_eq!((s, b.as_str()), (200, "data: late\n\n"), "body after the header deadline is not cut");

    // --- 1xx: 103 Early Hints over HTTP/2 and HTTP/1.1, suppressed by `early_hints 0`
    let (s, v, b) = curl(&e, true, "/hints");
    assert_eq!((s, b.as_str()), (200, "final"));
    assert!(v.contains("< HTTP/2 103"), "{v}");
    assert!(v.to_ascii_lowercase().contains("< link: </app.css>"), "{v}");
    let (s, v, _) = curl(&e, false, "/hints");
    assert_eq!(s, 200);
    assert!(v.contains("< HTTP/1.1 103"), "{v}");
    let (s, v, b) = curl(&e, true, "/nohints");
    assert_eq!((s, b.as_str()), (200, "final"));
    assert!(!v.contains(" 103"), "{v}");

    // --- HTTP/2: receive windows, a 3 MiB upload, Cookie fields joined for HTTP/1.1
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut send = h2_client(&e).await;
        // two cookie fields, as browsers send them over HTTP/2
        let req = http::Request::builder().uri(format!("https://edge.test:{}/echo", e.port)).header("cookie", "a=1").header("cookie", "b=2").body(()).unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let (s, b) = h2_body(resp).await;
        assert_eq!((s, b.as_str()), (200, "cookie=a=1; b=2 len=0"));

        // the edge advertises a 2 MiB stream window (http2_initial_window_size)
        let size = 3 << 20;
        let req = http::Request::builder()
            .method("POST")
            .uri(format!("https://edge.test:{}/upload", e.port))
            .header("content-length", size.to_string())
            .body(())
            .unwrap();
        let mut send = send.ready().await.unwrap();
        let (resp, mut stream) = send.send_request(req, false).unwrap();
        stream.reserve_capacity(size);
        let t0 = Instant::now();
        let mut cap = 0;
        while cap < 2 << 20 && t0.elapsed() < Duration::from_secs(3) {
            if let Ok(Some(Ok(c))) = tokio::time::timeout(Duration::from_millis(200), std::future::poll_fn(|cx| stream.poll_capacity(cx))).await {
                cap = c;
            }
        }
        assert!(cap >= 2 << 20, "stream window {cap}");
        let mut sent = 0;
        let chunk = Bytes::from(vec![b'x'; 256 * 1024]);
        while sent < size {
            let n = chunk.len().min(size - sent);
            stream.reserve_capacity(n);
            while stream.capacity() < n {
                std::future::poll_fn(|cx| stream.poll_capacity(cx)).await.unwrap().unwrap();
            }
            sent += n;
            stream.send_data(chunk.slice(..n), sent == size).unwrap();
        }
        let (s, b) = h2_body(resp).await;
        assert_eq!((s, b), (200, format!("cookie= len={size}")));

        // client_body_timeout over HTTP/2: a stream that announces a body and goes silent ends
        let req =
            http::Request::builder().method("POST").uri(format!("https://edge.test:{}/stalled", e.port)).header("content-length", "100").body(()).unwrap();
        let mut send = send.ready().await.unwrap();
        let (resp, mut stream) = send.send_request(req, false).unwrap();
        stream.send_data(Bytes::from_static(b"0123456789"), false).unwrap();
        let t0 = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(8), resp).await.expect("stalled stream is not parked forever");
        if let Ok(r) = r {
            assert_eq!(r.status().as_u16(), 408);
        }
        assert!(t0.elapsed() >= Duration::from_millis(1500), "{:?}", t0.elapsed());
        drop(stream);
    });

    // --- HTTP/1.1 upload, same echo
    let out = Command::new("curl")
        .args(["-sk", "--http1.1", "--max-time", "20", "--data-binary", "@-"])
        .args(["--resolve", &format!("edge.test:{}:127.0.0.1", e.port)])
        .arg(format!("https://edge.test:{}/upload", e.port))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(&vec![b'y'; 1 << 20])?;
            c.wait_with_output()
        })
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), format!("cookie= len={}", 1 << 20));
}

#[test]
fn config_check_rejects_bad_values() {
    let dir = std::env::temp_dir().join(format!("edge-up-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let check = |body: &str| -> (bool, String) {
        let p = dir.join("t.conf");
        std::fs::write(&p, format!("events {{ }}\nhttp {{\n{body}\n server {{ listen 127.0.0.1:1; location / {{ return 200; }} }}\n}}\n")).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).arg("-t").arg("-c").arg(&p).env("HITECHCLOUD_EDGE_RULES_DIR", &dir).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
    };
    assert!(check("proxy_ssl_sigalgs ed25519:ecdsa_secp256r1_sha256:mldsa65;").0);
    let (ok, err) = check("proxy_ssl_sigalgs ed25519:bogus;");
    assert!(!ok && err.contains("bogus"), "{err}");
    let (ok, err) = check("proxy_ssl_conf_command Curves X25519;");
    assert!(!ok && err.contains("not supported"), "{err}");
    assert!(!check("proxy_header_timeout soon;").0);
    assert!(!check("proxy_ssl_trusted_public_key /nonexistent.pem;").0);
    assert!(!check("http2_initial_window_size 1k;").0);
    assert!(!check("http2_adaptive_window maybe;").0);
    assert!(check("http2_initial_window_size 4m; http2_max_window_size 32m; http2_adaptive_window off; proxy_header_timeout 15s;").0);
    let _ = std::fs::remove_dir_all(dir);
}
