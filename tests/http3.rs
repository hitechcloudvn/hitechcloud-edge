//! HTTP/3 end to end: starts the real binary with a temporary configuration (`listen … ssl` + `listen … quic`
//! on the same port) and talks to it with a quinn/h3 client. Needs the `openssl` command for a test certificate.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};

struct Edge {
    child: Child,
    dir: PathBuf,
}

impl Drop for Edge {
    fn drop(&mut self) {
        // SIGINT: fast shutdown of the process this test started.
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGINT);
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    // A port free for both TCP and UDP on 127.0.0.1.
    loop {
        let t = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = t.local_addr().unwrap().port();
        if UdpSocket::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}

/// Minimal HTTP/1.1 upstream: answers every request with its method, Host header and body.
fn echo_upstream() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (head, mut body) = loop {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break (String::from_utf8_lossy(&buf[..i]).to_string(), buf[i + 4..].to_vec());
                    }
                };
                let header =
                    |name: &str| head.lines().find_map(|l| l.split_once(':').filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()));
                let chunked = header("transfer-encoding").is_some();
                if chunked {
                    while !body.ends_with(b"0\r\n\r\n") {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body = dechunk(&body);
                } else if let Some(cl) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
                    while body.len() < cl {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                }
                let method = head.split(' ').next().unwrap_or("").to_string();
                let out = format!("{method} host={} te={chunked} body={}", header("host").unwrap_or_default(), String::from_utf8_lossy(&body));
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
            });
        }
    });
    port
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap_or("0").trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&b[i + 2..i + 2 + n]);
        b = &b[i + 2 + n + 2..];
    }
    out
}

fn start(port: u16, upstream: u16) -> Edge {
    let dir = std::env::temp_dir().join(format!("edge-h3-test-{}-{port}", std::process::id()));
    std::fs::create_dir_all(dir.join("www/static")).unwrap();
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::create_dir_all(dir.join("cdn")).unwrap();
    std::fs::write(dir.join("www/static/hello.txt"), "hello over h3\n").unwrap();
    let ok = Command::new("openssl")
        .args([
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
            "/CN=h3.test",
            "-addext",
            "subjectAltName=DNS:h3.test",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "extendedKeyUsage=serverAuth",
        ])
        .arg("-keyout")
        .arg(dir.join("key.pem"))
        .arg("-out")
        .arg(dir.join("cert.pem"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl");
    assert!(ok.success());
    let d = dir.display();
    let conf = format!(
        r#"
events {{ }}
http {{
    log_format t '$server_protocol $status $request_method $http3 $ssl_protocol $ssl_curve "$host"';
    access_log {d}/access.log t;
    keepalive_timeout 30;
    server {{
        listen 127.0.0.1:{port} ssl;
        listen 127.0.0.1:{port} quic;
        http2 on;
        server_name h3.test;
        ssl_certificate {d}/cert.pem;
        ssl_certificate_key {d}/key.pem;
        add_header Alt-Svc 'h3=":{port}"; ma=60' always;
        location = /vars {{
            return 200 "$server_protocol|$http3|$ssl_protocol|$ssl_server_name|$scheme|$https|$host\n";
        }}
        location /static/ {{
            root {d}/www;
        }}
        location /echo {{
            proxy_pass http://127.0.0.1:{upstream};
        }}
        location = /missing {{
            return 404;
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
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start hitechcloud-edge");
    let edge = Edge { child, dir };
    // wait for the TCP side (the QUIC socket is bound by the same startup)
    let t0 = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(300));
    edge
}

struct Resp {
    status: u16,
    headers: http::HeaderMap,
    body: String,
}

async fn client(cert: &Path) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    use rustls_pki_types::pem::PemObject;
    for c in rustls_pki_types::CertificateDer::pem_file_iter(cert).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
    ep
}

async fn request(ep: &quinn::Endpoint, port: u16, method: &str, path: &str, body: Option<&str>) -> Resp {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let conn = ep.connect(addr, "h3.test").unwrap().await.expect("QUIC handshake");
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let mut req = http::Request::builder().method(method).uri(format!("https://h3.test{path}"));
    // "?cl=1": send Content-Length like browsers do; otherwise the body length is only known from the stream end.
    if let (Some(b), true) = (body, path.contains("cl=1")) {
        req = req.header("content-length", b.len());
    }
    let req = req.body(()).unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    if let Some(b) = body {
        stream.send_data(Bytes::copy_from_slice(b.as_bytes())).await.unwrap();
    }
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    let mut out = Vec::new();
    while let Some(mut c) = stream.recv_data().await.unwrap() {
        let n = c.remaining();
        out.extend_from_slice(&c.copy_to_bytes(n));
    }
    drop(send);
    drive.abort();
    Resp { status: resp.status().as_u16(), headers: resp.headers().clone(), body: String::from_utf8_lossy(&out).into_owned() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3_end_to_end() {
    let upstream = echo_upstream();
    let port = free_port();
    let edge = start(port, upstream);
    let ep = client(&edge.dir.join("cert.pem")).await;

    // engine variables over QUIC
    let r = request(&ep, port, "GET", "/vars", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body.trim(), "HTTP/3.0|h3|TLSv1.3|h3.test|https|on|h3.test");
    // add_header from the configuration (Alt-Svc is only what the configuration says)
    assert_eq!(r.headers.get("alt-svc").unwrap(), &format!("h3=\":{port}\"; ma=60"));
    assert!(r.headers.get("connection").is_none() && r.headers.get("transfer-encoding").is_none());

    // static file
    let r = request(&ep, port, "GET", "/static/hello.txt", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, "hello over h3\n");

    // HEAD: headers only
    let r = request(&ep, port, "HEAD", "/static/hello.txt", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, "");

    // proxy: GET without body must not grow a chunked body; POST body reaches the upstream; Host from :authority
    let r = request(&ep, port, "GET", "/echo", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, format!("GET host=127.0.0.1:{upstream} te=false body="));
    let r = request(&ep, port, "POST", "/echo", Some("a=1&b=2")).await;
    assert_eq!(r.status, 200);
    assert!(r.body.starts_with("POST host=") && r.body.contains("te=true") && r.body.ends_with("body=a=1&b=2"), "{}", r.body);
    let r = request(&ep, port, "PUT", "/echo?cl=1", Some("x=9")).await;
    assert_eq!(r.status, 200);
    assert!(r.body.starts_with("PUT host=") && r.body.contains("te=false") && r.body.ends_with("body=x=9"), "{}", r.body);

    // built-in error page
    let r = request(&ep, port, "GET", "/missing", None).await;
    assert_eq!(r.status, 404);
    assert!(r.body.contains("404 Not Found"));

    // several requests on one connection
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let conn = ep.connect(addr, "h3.test").unwrap().await.unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    for _ in 0..5 {
        let req = http::Request::builder().uri("https://h3.test/vars").body(()).unwrap();
        let mut s = send.send_request(req).await.unwrap();
        s.finish().await.unwrap();
        assert_eq!(s.recv_response().await.unwrap().status(), 200);
        while s.recv_data().await.unwrap().is_some() {}
    }
    drop(send);
    drive.abort();

    // access log in the configured format (the log writer flushes once per second)
    let mut log = String::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        log = std::fs::read_to_string(edge.dir.join("access.log")).unwrap_or_default();
        if !log.is_empty() {
            break;
        }
    }
    let first = log.lines().next().unwrap_or("");
    assert!(first.starts_with("HTTP/3.0 200 GET h3 TLSv1.3 X25519MLKEM768 \"h3.test\""), "access log: {log}");
}
