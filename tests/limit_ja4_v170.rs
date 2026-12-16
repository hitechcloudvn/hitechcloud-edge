//! 1.7.0 end to end: `limit_req_zone … backend=redis://…` (one limit shared by two edges through Valkey/Redis,
//! fail to local when the backend is gone, refused or silent) and the `$ja4` / `$ja4_r` TLS fingerprints.
//!
//! The shared part needs `valkey-server` or `redis-server` on PATH (skipped with a message otherwise); the
//! fallback paths always run.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod support;
use support::free_port;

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

fn wait_port(port: u16) {
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "port {port} did not open");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("edge-v170b-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("files")).unwrap();
    dir
}

/// `-t` output (stderr) and success.
fn check(path: &Path) -> (bool, String) {
    let rules = path.parent().unwrap().join("rules");
    let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).arg("-t").arg("-c").arg(path).env("HITECHCLOUD_EDGE_RULES_DIR", rules).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn edge(dir: &Path, name: &str, conf: &str, metrics: u16) -> Child {
    let path = dir.join(format!("{name}.conf"));
    std::fs::write(&path, conf).unwrap();
    let (ok, err) = check(&path);
    assert!(ok && !err.contains("[warn]") && !err.contains("WARN"), "{err}");
    Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--metrics"])
        .arg(format!("127.0.0.1:{metrics}"))
        .arg("--pid")
        .arg(dir.join(format!("{name}.pid")))
        .arg("--upgrade-sock")
        .arg(dir.join(format!("{name}.sock")))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join(format!("{name}.log"))).unwrap())
        .spawn()
        .unwrap()
}

fn get(port: u16, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), body.to_string())
}

/// Value of one metric line (`name{labels}`), 0 when absent.
fn metric(port: u16, series: &str) -> f64 {
    let (_, m) = get(port, "/metrics");
    m.lines().find_map(|l| l.strip_prefix(series).and_then(|v| v.trim().parse().ok())).unwrap_or(0.0)
}

fn statuses(seq: &[(u16, &str)]) -> Vec<u16> {
    seq.iter().map(|(p, path)| get(*p, path).0).collect()
}

/// A Valkey/Redis server on a free port (persistence off, password `pw`), if one is installed.
fn start_server(dir: &Path) -> Option<(Child, u16)> {
    let bin = ["valkey-server", "redis-server"]
        .into_iter()
        .find(|b| Command::new(b).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()))?;
    let port = free_port();
    let child = Command::new(bin)
        .args(["--port", &port.to_string(), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--requirepass", "pw"])
        .arg("--dir")
        .arg(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    wait_port(port);
    Some((child, port))
}

/// A TCP server that accepts connections and never answers.
fn silent_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in l.incoming().flatten() {
            held.push(s);
        }
    });
    port
}

fn limit_conf(port: u16, zones: &str, locations: &str, dir: &Path) -> String {
    let d = dir.display();
    format!(
        r#"
events {{ }}
http {{
    access_log off;
{zones}
    server {{
        listen 127.0.0.1:{port};
        server_name localhost;
        root {d}/files;
        limit_req_status 429;
{locations}
    }}
}}
"#
    )
}

#[test]
fn limit_req_backend() {
    let dir = tmpdir("limit");
    std::fs::write(dir.join("files/ok.txt"), "ok").unwrap();
    std::fs::write(dir.join("pw"), "pw\n").unwrap();
    let mut procs = Procs(Vec::new(), dir.clone());

    // `sync` has no effect: a warning says so; rediss:// and an inline password are refused
    let p = dir.join("sync.conf");
    std::fs::write(&p, limit_conf(free_port(), "limit_req_zone $remote_addr zone=s:1m rate=1r/s sync;", "", &dir)).unwrap();
    let (ok, err) = check(&p);
    assert!(ok && (err.contains("[warn]") || err.contains("WARN")) && err.contains("sync"), "{err}");
    for bad in ["backend=rediss://127.0.0.1", "backend=redis://u:pw@127.0.0.1", "backend_timeout=1s"] {
        std::fs::write(&p, limit_conf(free_port(), &format!("limit_req_zone $remote_addr zone=s:1m rate=1r/s {bad};"), "", &dir)).unwrap();
        let (ok, err) = check(&p);
        assert!(!ok && err.contains("sync.conf:"), "{bad}: {err}");
    }

    // fallback paths, always: a closed port (refused) and a server that never answers (timeout)
    let closed = free_port();
    let silent = silent_server();
    let (pc, mc) = (free_port(), free_port());
    let zones = format!(
        "limit_req_zone $remote_addr zone=refused:1m rate=1r/m backend=redis://127.0.0.1:{closed};\n\
         limit_req_zone $remote_addr zone=silent:1m rate=1r/m backend=redis://127.0.0.1:{silent}/1 backend_timeout=100ms;"
    );
    let locs = "location /refused/ { alias __D__/files/; limit_req zone=refused burst=4 nodelay; }\n\
                location /silent/ { alias __D__/files/; limit_req zone=silent burst=1 nodelay; }"
        .replace("__D__", &dir.display().to_string());
    procs.0.push(edge(&dir, "fallback", &limit_conf(pc, &zones, &locs, &dir), mc));
    wait_port(pc);
    wait_port(mc);
    // burst=4 nodelay: 5 requests pass, the 6th is over the burst — decided by this process
    assert_eq!(statuses(&[(pc, "/refused/ok.txt"); 6]), vec![200, 200, 200, 200, 200, 429]);
    let t0 = Instant::now();
    assert_eq!(statuses(&[(pc, "/silent/ok.txt"); 3]), vec![200, 200, 429]);
    assert!(t0.elapsed() < Duration::from_secs(5), "backend timeout not applied: {:?}", t0.elapsed());
    assert!(metric(mc, "hitechcloud_edge_limit_req_backend_errors_total{zone=\"refused\"}") >= 1.0);
    assert_eq!(metric(mc, "hitechcloud_edge_limit_req_backend_fallback_total{zone=\"refused\"}"), 6.0);
    assert!(metric(mc, "hitechcloud_edge_limit_req_backend_errors_total{zone=\"silent\"}") >= 1.0);
    assert_eq!(metric(mc, "hitechcloud_edge_limit_req_backend_fallback_total{zone=\"silent\"}"), 3.0);
    assert!(metric(mc, "hitechcloud_edge_limit_req_backend_latency_seconds_count{zone=\"silent\"}") >= 1.0);
    let log = std::fs::read_to_string(dir.join("fallback.log")).unwrap_or_default();
    assert!(log.contains("limit_req backend redis://127.0.0.1:") && log.contains("limited by this process only"), "{log}");

    // shared zone across two edges
    let Some((server, sport)) = start_server(&dir) else {
        eprintln!("valkey-server / redis-server not found: shared-zone part skipped (fallback paths tested)");
        return;
    };
    procs.0.push(server);
    let zone = format!(
        "limit_req_zone $remote_addr zone=shared:1m rate=1r/m backend=redis://127.0.0.1:{sport}/2 backend_password_file={}/pw \
         backend_timeout=2s backend_prefix=edge-test-{}:;",
        dir.display(),
        std::process::id()
    );
    let loc = "location / { limit_req zone=shared burst=4 nodelay; }";
    let (pa, ma, pb, mb) = (free_port(), free_port(), free_port(), free_port());
    procs.0.push(edge(&dir, "a", &limit_conf(pa, &zone, loc, &dir), ma));
    procs.0.push(edge(&dir, "b", &limit_conf(pb, &zone, loc, &dir), mb));
    for p in [pa, ma, pb, mb] {
        wait_port(p);
    }
    // 5 requests in all pass (burst 4), whichever edge receives them
    let seq: Vec<(u16, &str)> = (0..8).map(|i| (if i % 2 == 0 { pa } else { pb }, "/ok.txt")).collect();
    let got = statuses(&seq);
    assert_eq!(got.iter().filter(|s| **s == 200).count(), 5, "{got:?}");
    assert_eq!(&got[5..], &[429, 429, 429], "{got:?}");
    assert_eq!(metric(ma, "hitechcloud_edge_limit_req_backend_errors_total{zone=\"shared\"}"), 0.0);
    assert_eq!(metric(mb, "hitechcloud_edge_limit_req_backend_fallback_total{zone=\"shared\"}"), 0.0);
    assert_eq!(metric(ma, "hitechcloud_edge_limit_req_backend_latency_seconds_count{zone=\"shared\"}"), 4.0);

    // the server goes away: edge a decides alone with its own (empty) local state
    let mut server = procs.0.remove(1);
    let _ = server.kill();
    let _ = server.wait();
    assert_eq!(statuses(&[(pa, "/ok.txt"); 6]), vec![200, 200, 200, 200, 200, 429]);
    assert_eq!(metric(ma, "hitechcloud_edge_limit_req_backend_fallback_total{zone=\"shared\"}"), 6.0);
    assert!(metric(ma, "hitechcloud_edge_limit_req_backend_errors_total{zone=\"shared\"}") >= 1.0);
}

#[derive(Debug)]
struct AcceptAll;

impl rustls::client::danger::ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _: &rustls_pki_types::CertificateDer<'_>,
        _: &[rustls_pki_types::CertificateDer<'_>],
        _: &rustls_pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls_pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls_pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// Body of `GET /` over TLS (`server_name`: SNI name or IP address = no SNI), after an optional PROXY header.
async fn tls_get(port: u16, server_name: &str, proxy_header: Option<&str>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    if let Some(h) = proxy_header {
        tcp.write_all(h.as_bytes()).await.unwrap();
    }
    let name = rustls_pki_types::ServerName::try_from(server_name.to_string()).unwrap();
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).to_string();
    text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or(text)
}

fn sha12(s: &str) -> String {
    if s.is_empty() {
        return "000000000000".into();
    }
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes()).as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// `$ja4` has the JA4 shape and agrees with `$ja4_r` (counts and hashes).
fn check_ja4(body: &str, sni: char) -> String {
    let (ja4, raw) = body.split_once('|').unwrap_or_else(|| panic!("body {body:?}"));
    let parts: Vec<&str> = ja4.split('_').collect();
    assert_eq!(parts.len(), 3, "{ja4}");
    let a = parts[0].as_bytes();
    assert_eq!(a.len(), 10, "{ja4}");
    assert_eq!(&parts[0][..3], "t13", "{ja4}");
    assert_eq!(a[3] as char, sni, "{ja4}");
    assert!(a[4..8].iter().all(u8::is_ascii_digit), "{ja4}");
    assert_eq!(&parts[0][8..], "h1", "{ja4}");
    assert!(parts[1..].iter().all(|p| p.len() == 12 && p.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())), "{ja4}");
    let r: Vec<&str> = raw.splitn(4, '_').collect();
    assert_eq!(r[0], parts[0], "{raw}");
    assert_eq!(r[1].split(',').count(), parts[0][4..6].parse::<usize>().unwrap(), "{raw}");
    assert_eq!(sha12(r[1]), parts[1], "{raw}");
    let c = if r.len() == 4 { format!("{}_{}", r[2], r[3]) } else { r[2].to_string() };
    assert_eq!(sha12(&c), parts[2], "{raw}");
    ja4.to_string()
}

#[test]
fn ja4_fingerprints() {
    let dir = tmpdir("ja4");
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.join("cert.pem"), c.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), c.signing_key.serialize_pem()).unwrap();
    let d = dir.display();

    // $ja4h is not implemented: a load-time warning
    let p = dir.join("ja4h.conf");
    std::fs::write(&p, format!("events {{ }}\nhttp {{ server {{ listen 127.0.0.1:{}; location / {{ return 200 \"$ja4h\"; }} }} }}\n", free_port())).unwrap();
    let (ok, err) = check(&p);
    assert!(ok && (err.contains("[warn]") || err.contains("WARN")) && err.contains("$ja4h"), "{err}");

    let (tls, pp, plain, metrics) = (free_port(), free_port(), free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{tls} ssl;
        server_name localhost;
        ssl_certificate {d}/cert.pem;
        ssl_certificate_key {d}/key.pem;
        location / {{ return 200 "$ja4|$ja4_r"; }}
    }}
    server {{
        listen 127.0.0.1:{pp} ssl proxy_protocol;
        server_name localhost;
        ssl_certificate {d}/cert.pem;
        ssl_certificate_key {d}/key.pem;
        location / {{ return 200 "$ja4|$ja4_r|$proxy_protocol_addr"; }}
    }}
    server {{
        listen 127.0.0.1:{plain};
        location / {{ return 200 "[$ja4]"; }}
    }}
}}
"#
    );
    let _p = Procs(vec![edge(&dir, "ja4", &conf, metrics)], dir.clone());
    for p in [tls, pp, plain] {
        wait_port(p);
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let first_fp = rt.block_on(async {
        let first = check_ja4(&tls_get(tls, "localhost", None).await, 'd');
        let again = check_ja4(&tls_get(tls, "localhost", None).await, 'd');
        assert_eq!(first, again, "stable across connections");
        let no_sni = check_ja4(&tls_get(tls, "127.0.0.1", None).await, 'i');
        // without SNI one extension less is counted; the hashes (SNI excluded) are the same
        assert_eq!(first.split_once('_').unwrap().1, no_sni.split_once('_').unwrap().1);
        // PROXY protocol header, then the ClientHello
        let body = tls_get(pp, "localhost", Some("PROXY TCP4 192.0.2.10 192.0.2.1 40000 443\r\n")).await;
        let (fp, addr) = body.rsplit_once('|').unwrap();
        assert_eq!(addr, "192.0.2.10");
        assert_eq!(check_ja4(fp, 'd'), first);
        first
    });
    assert_eq!(get(plain, "/").1, "[]");
    drop(_p);

    // `ja4 on;` reads the ClientHello without any `$ja4` in the configuration: firewall field `tls.ja4`
    let dir = tmpdir("ja4fw");
    std::fs::write(dir.join("cert.pem"), c.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), c.signing_key.serialize_pem()).unwrap();
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    let d = dir.display();
    let (port, metrics) = (free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
http {{
    access_log off;
    ja4 on;
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name localhost;
        ssl_certificate {d}/cert.pem;
        ssl_certificate_key {d}/key.pem;
        # the firewall runs in the access phase: `return` would answer before it
        location / {{ root {d}/files; }}
    }}
}}
"#
    );
    std::fs::write(dir.join("files/index.html"), "served").unwrap();
    let _p = Procs(vec![edge(&dir, "ja4fw", &conf, metrics)], dir.clone());
    wait_port(port);
    rt.block_on(async {
        assert_eq!(tls_get(port, "localhost", None).await, "served");
        std::fs::write(dir.join("rules/ja4.rules"), format!("block=451 tls.ja4 eq \"{first_fp}\"\n")).unwrap();
        let t0 = std::time::Instant::now();
        while tls_get(port, "localhost", None).await == "served" {
            assert!(t0.elapsed() < Duration::from_secs(20), "the tls.ja4 rule never matched");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // another fingerprint (no SNI) is not matched
        assert_eq!(tls_get(port, "127.0.0.1", None).await, "served");
    });
}
