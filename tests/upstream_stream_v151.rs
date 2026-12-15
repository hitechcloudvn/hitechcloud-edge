//! v1.5.1 end to end: upstream `queue`, `sticky route` / `sticky learn`, HTTPS health checks, and the stream proxy's
//! `proxy_ssl` (TLS to the upstream), `proxy_download_rate` / `proxy_upload_rate` and `geo`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

/// HTTP/1.1 origin (one request per connection): answers `<name>`, waits `delay` first, and on `/login` sets the
/// cookie `sid=<name>-<n>`.
fn origin(name: &'static str, delay: Duration) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, s) in l.incoming().enumerate() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(k) => req.extend_from_slice(&buf[..k]),
                    }
                }
                std::thread::sleep(delay);
                let login = req.starts_with(b"GET /login");
                let cookie = if login { format!("Set-Cookie: sid={name}-{n}; Path=/; HttpOnly\r\n") } else { String::new() };
                let r = format!("HTTP/1.1 200 OK\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{name}", name.len());
                let _ = s.write_all(r.as_bytes());
            });
        }
    });
    port
}

fn get(port: u16, path: &str, cookie: Option<&str>) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let c = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: v151.example.com\r\n{c}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_string(), body.to_string())
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Self-signed certificate for `localhost` / 127.0.0.1: (certificate PEM path, server configuration).
fn tls_material(dir: &Path) -> (PathBuf, Arc<rustls::ServerConfig>) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap().self_signed(&kp).unwrap();
    let path = dir.join("ca.pem");
    std::fs::write(&path, cert.pem()).unwrap();
    let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    (path, Arc::new(cfg))
}

/// TLS server: HTTP 200 "tls-ok" to an HTTP request, otherwise echoes what it reads prefixed with `TLS:`.
fn tls_backend(cfg: Arc<rustls::ServerConfig>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
            loop {
                let Ok((tcp, _)) = l.accept().await else { return };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(tcp).await else { return };
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if buf[..n].starts_with(b"GET ") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok").await;
                    } else {
                        let _ = s.write_all(b"TLS:").await;
                        let _ = s.write_all(&buf[..n]).await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });
    });
    port
}

/// TCP backend that sends `size` bytes and closes.
fn bulk_backend(size: usize) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let _ = s.write_all(&vec![b'x'; size]);
            });
        }
    });
    port
}

/// TCP backend that counts the bytes it receives and answers the count when the client half-closes.
fn sink_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut all = Vec::new();
                let _ = s.read_to_end(&mut all);
                let _ = s.write_all(all.len().to_string().as_bytes());
            });
        }
    });
    port
}

fn exchange(port: u16, data: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(data).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn queue_sticky_health_tls_stream() {
    let dir = std::env::temp_dir().join(format!("edge-v151-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["rules", "cdn", "cache"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let (ca, tls_cfg) = tls_material(&dir);
    let (a, c) = (origin("a", Duration::ZERO), origin("c", Duration::ZERO));
    let slow = origin("slow", Duration::from_millis(400));
    let slower = origin("slower", Duration::from_millis(1500));
    let tlsb = tls_backend(tls_cfg);
    let (bulk, sink) = (bulk_backend(60_000), sink_backend());
    let (port, metrics) = (free_port(), free_port());
    let (s_tls, s_tls_bad, s_rate, s_up, s_geo) = (free_port(), free_port(), free_port(), free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
stream {{
    geo $remote_addr $where {{ default far; 127.0.0.0/8 local; }}
    server {{ listen 127.0.0.1:{s_tls}; proxy_pass 127.0.0.1:{tlsb}; proxy_ssl on; proxy_ssl_name localhost; proxy_ssl_trusted_certificate {ca}; }}
    server {{ listen 127.0.0.1:{s_tls_bad}; proxy_pass 127.0.0.1:{tlsb}; proxy_ssl on; proxy_connect_timeout 2s; }}
    server {{ listen 127.0.0.1:{s_rate}; proxy_pass 127.0.0.1:{bulk}; proxy_download_rate 20k; }}
    server {{ listen 127.0.0.1:{s_up}; proxy_pass 127.0.0.1:{sink}; proxy_upload_rate 20k; }}
    server {{ listen 127.0.0.1:{s_geo}; return "geo=$where"; }}
}}
http {{
    access_log off;
    upstream queued {{ server 127.0.0.1:{slow} max_conns=1; queue 5 timeout=10s; }}
    upstream short {{ server 127.0.0.1:{slower} max_conns=1; queue 1 timeout=200ms; }}
    upstream routed {{ sticky route $arg_r $cookie_r; server 127.0.0.1:{a} route=ra; server 127.0.0.1:{c} route=rc; }}
    upstream learned {{ sticky learn create=$upstream_cookie_sid lookup=$cookie_sid zone=sessions:1m timeout=1h; server 127.0.0.1:{a}; server 127.0.0.1:{c}; }}
    upstream checked {{ server 127.0.0.1:{tlsb}; server 127.0.0.1:{a}; health_check interval=200ms fails=1 passes=1 uri=/ tls tls_verify=off body=tls-ok; }}
    server {{
        listen 127.0.0.1:{port};
        location /queued {{ proxy_pass http://queued; }}
        location /short {{ proxy_pass http://short; }}
        location / {{ proxy_pass http://routed; }}
        location /login {{ proxy_pass http://learned; }}
        location /app {{ proxy_pass http://learned; }}
    }}
}}
"#,
        ca = ca.display()
    );
    let conf_path = dir.join("edge.conf");
    std::fs::write(&conf_path, conf).unwrap();
    let bin = env!("CARGO_BIN_EXE_hitechcloud-edge");
    let env = |c: &mut Command| {
        c.env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
            .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
            .env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache"));
    };
    let mut t = Command::new(bin);
    t.arg("-t").arg("-c").arg(&conf_path);
    env(&mut t);
    let out = t.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !err.contains("[warn]"), "{err}");
    let mut serve = Command::new(bin);
    serve
        .args(["serve", "-c"])
        .arg(&conf_path)
        .args(["--threads", "4", "--metrics"])
        .arg(format!("127.0.0.1:{metrics}"))
        .arg("--pid")
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    env(&mut serve);
    let _edge = Edge { child: serve.spawn().unwrap(), dir: dir.clone() };
    wait_for("edge", || TcpStream::connect(("127.0.0.1", port)).is_ok() && TcpStream::connect(("127.0.0.1", s_geo)).is_ok());

    // queue: max_conns=1 and 4 concurrent requests — they wait their turn instead of failing
    let t0 = Instant::now();
    let hs: Vec<_> = (0..4).map(|_| std::thread::spawn(move || get(port, "/queued", None))).collect();
    let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(rs.iter().all(|(s, _, b)| *s == 200 && b == "slow"), "{rs:?}");
    assert!(t0.elapsed() >= Duration::from_millis(1100), "served one at a time: {:?}", t0.elapsed());
    // queue of 1 with a short timeout: the third request finds the queue full, the second times out
    let hs: Vec<_> = (0..3)
        .map(|i| {
            std::thread::sleep(Duration::from_millis(if i == 0 { 0 } else { 50 }));
            std::thread::spawn(move || get(port, "/short", None).0)
        })
        .collect();
    let mut codes: Vec<u16> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    codes.sort();
    assert_eq!(codes, [200, 502, 502]);

    // sticky route: the variable names the peer by its route= id
    for _ in 0..4 {
        assert_eq!(get(port, "/x?r=rc", None).2, "c");
        assert_eq!(get(port, "/x", Some("r=ra")).2, "a");
    }

    // sticky learn: the session created by one peer stays on it
    let (s, head, who) = get(port, "/login", None);
    assert_eq!(s, 200);
    let sid = head.lines().find_map(|l| l.strip_prefix("Set-Cookie: sid=")).and_then(|v| v.split(';').next()).expect("session cookie").to_string();
    assert!(sid.starts_with(&format!("{who}-")), "{sid}");
    for _ in 0..6 {
        assert_eq!(get(port, "/app", Some(&format!("sid={sid}"))).2, who);
    }

    // HTTPS health check: the TLS peer passes, the plain HTTP one fails the handshake
    let m = || {
        let mut s = TcpStream::connect(("127.0.0.1", metrics)).unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n").unwrap();
        let mut o = String::new();
        let _ = s.read_to_string(&mut o);
        o
    };
    wait_for("health checks", || {
        let t = m();
        t.contains(&format!("hitechcloud_edge_upstream_peer_healthy{{upstream=\"checked\",peer=\"127.0.0.1:{tlsb}\"}} 1"))
            && t.contains(&format!("hitechcloud_edge_upstream_peer_healthy{{upstream=\"checked\",peer=\"127.0.0.1:{a}\"}} 0"))
    });
    let text = m();
    assert!(text.contains("hitechcloud_edge_upstream_queue_rejected_total{upstream=\"short\",reason=\"full\"} 1"), "{text}");
    assert!(text.contains("hitechcloud_edge_upstream_queue_rejected_total{upstream=\"short\",reason=\"timeout\"} 1"), "{text}");
    assert!(text.contains("hitechcloud_edge_upstream_sticky_sessions{upstream=\"learned\",zone=\"sessions\"} 1"), "{text}");

    // stream: TLS to the upstream (verified against the trusted certificate and name); unverified → closed
    assert_eq!(exchange(s_tls, b"abc"), "TLS:abc");
    assert_eq!(exchange(s_tls_bad, b"abc"), "", "self-signed upstream certificate is not trusted by default");

    // stream bandwidth: 60 000 bytes at 20k/s (one second of burst) take about 2 s
    let t0 = Instant::now();
    let got = exchange(s_rate, b"");
    assert_eq!(got.len(), 60_000);
    let took = t0.elapsed();
    assert!(took >= Duration::from_millis(1500) && took < Duration::from_secs(10), "{took:?}");
    let t0 = Instant::now();
    assert_eq!(exchange(s_up, &vec![b'y'; 60_000]), "60000");
    assert!(t0.elapsed() >= Duration::from_millis(1500), "{:?}", t0.elapsed());

    // stream geo
    assert_eq!(exchange(s_geo, b""), "geo=local");
}
