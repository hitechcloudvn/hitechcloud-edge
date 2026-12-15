//! TLS features of 1.6.0 end to end: session tickets (off by default; resumption across two processes sharing the
//! automatic key file), OCSP stapling (a responder answering with a response made by `openssl ocsp`, and
//! `ssl_stapling_file`), on-demand certificates without a reachable CA (allow-list, placeholder, metrics).
//!
//! Needs `openssl`; skipped without it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("edge-tls16-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    for s in ["rules", "cdn"] {
        std::fs::create_dir_all(d.join(s)).unwrap();
    }
    d
}

/// CA + leaf for localhost (with an OCSP responder URL when given).
fn pki(dir: &Path, ocsp: Option<&str>) {
    sh(dir, "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca");
    sh(dir, "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj /CN=localhost");
    let mut ext = "subjectAltName=DNS:localhost\n".to_string();
    if let Some(u) = ocsp {
        ext.push_str(&format!("authorityInfoAccess=OCSP;URI:{u}\n"));
    }
    std::fs::write(dir.join("ext"), ext).unwrap();
    sh(dir, "openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 2 -extfile ext");
    sh(dir, "cat leaf.pem ca.pem > chain.pem");
}

/// OCSP response "good" for leaf.pem, signed by the CA (`openssl ocsp` as responder).
fn ocsp_response(dir: &Path) -> Vec<u8> {
    sh(
        dir,
        "SER=$(openssl x509 -in leaf.pem -noout -serial | cut -d= -f2); EXP=$(date -u -d '+2 days' +%y%m%d%H%M%SZ); \
         printf 'V\\t%s\\t\\t%s\\tunknown\\t/CN=localhost\\n' $EXP $SER > index.txt; \
         openssl ocsp -index index.txt -rsigner ca.pem -rkey ca.key -CA ca.pem -issuer ca.pem -cert leaf.pem -respout resp.der -ndays 1",
    );
    std::fs::read(dir.join("resp.der")).unwrap()
}

fn edge(dir: &Path, conf: &str, name: &str, metrics: u16, env: &[(&str, &Path)]) -> Child {
    let path = dir.join(format!("{name}.conf"));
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
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"));
    cmd.args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--metrics"])
        .arg(format!("127.0.0.1:{metrics}"))
        .arg("--pid")
        .arg(dir.join(format!("{name}.pid")))
        .arg("--upgrade-sock")
        .arg(dir.join(format!("{name}.sock")))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join(format!("{name}.log"))).unwrap());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.spawn().unwrap()
}

fn get(port: u16, path: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_string()
}

/// Accepts any certificate; records the stapled OCSP response.
#[derive(Debug)]
struct Capture(Arc<rustls::crypto::CryptoProvider>, Arc<Mutex<Option<Vec<u8>>>>);

impl rustls::client::danger::ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        _: &rustls_pki_types::CertificateDer<'_>,
        _: &[rustls_pki_types::CertificateDer<'_>],
        _: &rustls_pki_types::ServerName<'_>,
        ocsp: &[u8],
        _: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.1.lock().unwrap() = (!ocsp.is_empty()).then(|| ocsp.to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The OCSP response stapled in the last handshake.
type Seen = Arc<Mutex<Option<Vec<u8>>>>;

/// A client config (one resumption store per config) for TLS 1.3 or 1.2.
fn client(tls12: bool) -> (Arc<rustls::ClientConfig>, Seen) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let seen = Arc::new(Mutex::new(None));
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12 { &[&rustls::version::TLS12] } else { &[&rustls::version::TLS13] };
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Capture(provider, seen.clone())))
        .with_no_client_auth();
    (Arc::new(cfg), seen)
}

/// One HTTPS request; returns (resumed, response, leaf certificate).
fn https(cfg: &Arc<rustls::ClientConfig>, port: u16, sni: &str) -> (bool, String, Vec<u8>) {
    let mut conn = rustls::ClientConnection::new(cfg.clone(), rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap()).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out);
    let resumed = conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    let leaf = conn.peer_certificates().map(|c| c[0].to_vec()).unwrap_or_default();
    (resumed, String::from_utf8_lossy(&out).to_string(), leaf)
}

fn server_block(port: u16, extra: &str) -> String {
    format!(
        "    server {{
        listen 127.0.0.1:{port} ssl;
        server_name localhost;
        ssl_certificate chain.pem;
        ssl_certificate_key leaf.key;
{extra}
        location / {{ return 200 \"ok\\n\"; }}
    }}
"
    )
}

#[test]
fn session_tickets() {
    if !have_openssl() {
        eprintln!("session_tickets skipped: no openssl");
        return;
    }
    let dir = tmpdir("tickets");
    let mut procs = Procs(Vec::new(), dir.clone());
    pki(&dir, None);
    let keys = dir.join("run").join("ticket-keys");
    let (a, b, c, d, ma, mb, mc, md) = (free_port(), free_port(), free_port(), free_port(), free_port(), free_port(), free_port(), free_port());
    let on = |p: u16| format!("http {{\n    access_log off;\n    ssl_session_tickets on;\n    ssl_session_timeout 1h;\n{}}}\n", server_block(p, ""));
    // production-style configurations: tickets explicitly off, or not mentioned at all
    let off = |p: u16, explicit: bool| {
        let extra = if explicit { "        ssl_session_tickets off;" } else { "" };
        format!("http {{\n    access_log off;\n{}}}\n", server_block(p, extra))
    };
    let env = [("HITECHCLOUD_EDGE_TICKET_KEYS", keys.as_path())];
    procs.0.push(edge(&dir, &on(a), "a", ma, &env));
    procs.0.push(edge(&dir, &on(b), "b", mb, &env));
    procs.0.push(edge(&dir, &off(c, true), "c", mc, &env));
    procs.0.push(edge(&dir, &off(d, false), "d", md, &env));
    for p in [a, b, c, d] {
        wait_port(p);
    }
    for tls12 in [false, true] {
        // a ticket of process A resumes on process B (same automatic key file) — TLS 1.3 and TLS 1.2
        let (cfg, _) = client(tls12);
        let (resumed, body, _) = https(&cfg, a, "localhost");
        assert!(!resumed && body.contains("ok"), "{body}");
        let (resumed, body, _) = https(&cfg, b, "localhost");
        assert!(resumed, "tls12={tls12}: ticket of process A not resumed by process B; {body}");
        assert!(body.contains("ok"));
        // default and `ssl_session_tickets off`: no stateless tickets — nothing resumes across processes
        let (cfg, _) = client(tls12);
        https(&cfg, c, "localhost");
        let (resumed, body, _) = https(&cfg, d, "localhost");
        assert!(!resumed && body.contains("ok"), "tls12={tls12}: resumption across processes without tickets");
    }
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(&keys).expect("shared ticket key file");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.len() % 88, 0);

    // ticket key files: the first encrypts, the others decrypt (rotation by hand)
    std::fs::write(dir.join("old.key"), [7u8; 80]).unwrap();
    std::fs::write(dir.join("new.key"), [9u8; 48]).unwrap();
    let (e, f, me, mf) = (free_port(), free_port(), free_port(), free_port());
    let with_keys = |p: u16, files: &[&str]| {
        let k: String = files.iter().map(|f| format!("        ssl_session_ticket_key {f};\n")).collect();
        format!("http {{\n    access_log off;\n{}}}\n", server_block(p, &format!("        ssl_session_tickets on;\n{k}")))
    };
    procs.0.push(edge(&dir, &with_keys(e, &["old.key"]), "e", me, &[]));
    procs.0.push(edge(&dir, &with_keys(f, &["new.key", "old.key"]), "f", mf, &[]));
    wait_port(e);
    wait_port(f);
    let (cfg, _) = client(false);
    https(&cfg, e, "localhost");
    assert!(https(&cfg, f, "localhost").0, "ticket of the old key resumes after rotation");
    let (cfg, _) = client(false);
    https(&cfg, f, "localhost");
    assert!(!https(&cfg, e, "localhost").0, "a ticket of the new key cannot be opened with the old key alone");
}

/// Serves `resp` to every request (an OCSP responder); counts requests.
fn responder(resp: Arc<Mutex<Vec<u8>>>) -> (u16, Arc<std::sync::atomic::AtomicU32>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            h.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = resp.lock().unwrap().clone();
            let _ = s.write_all(
                format!("HTTP/1.1 200 OK\r\ncontent-type: application/ocsp-response\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len()).as_bytes(),
            );
            let _ = s.write_all(&body);
        }
    });
    (port, hits)
}

#[test]
fn ocsp_stapling() {
    if !have_openssl() {
        eprintln!("ocsp_stapling skipped: no openssl");
        return;
    }
    let dir = tmpdir("ocsp");
    let mut procs = Procs(Vec::new(), dir.clone());
    let body = Arc::new(Mutex::new(Vec::new()));
    let (rport, hits) = responder(body.clone());
    pki(&dir, Some(&format!("http://127.0.0.1:{rport}/")));
    let resp = ocsp_response(&dir);
    *body.lock().unwrap() = resp.clone();
    let (a, b, c, ma, mb) = (free_port(), free_port(), free_port(), free_port(), free_port());
    let conf =
        format!("http {{\n    access_log off;\n{}{}}}\n", server_block(a, "        ssl_stapling on;\n        ssl_stapling_verify on;"), server_block(c, ""),);
    procs.0.push(edge(&dir, &conf, "edge", ma, &[]));
    // ssl_stapling_file (another process: one OCSP source per certificate)
    let conf = format!(
        "http {{\n    access_log off;\n{}}}\n",
        server_block(b, "        ssl_stapling on;\n        ssl_stapling_verify on;\n        ssl_stapling_file resp.der;")
    );
    procs.0.push(edge(&dir, &conf, "file", mb, &[]));
    for p in [a, b, c] {
        wait_port(p);
    }
    // the responder is asked in the background: the staple appears within a few seconds
    let t0 = Instant::now();
    loop {
        let (cfg, seen) = client(false);
        https(&cfg, a, "localhost");
        if seen.lock().unwrap().as_deref() == Some(resp.as_slice()) {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "no OCSP staple; log:\n{}", std::fs::read_to_string(dir.join("edge.log")).unwrap_or_default());
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(hits.load(std::sync::atomic::Ordering::Relaxed) >= 1);
    // TLS 1.2 too
    let (cfg, seen) = client(true);
    https(&cfg, a, "localhost");
    assert_eq!(seen.lock().unwrap().as_deref(), Some(resp.as_slice()));
    // ssl_stapling_file: stapled from the file
    let (cfg, seen) = client(false);
    https(&cfg, b, "localhost");
    assert_eq!(seen.lock().unwrap().as_deref(), Some(resp.as_slice()));
    // default (no ssl_stapling): nothing stapled
    let (cfg, seen) = client(false);
    let (_, ok, _) = https(&cfg, c, "localhost");
    assert!(ok.contains("ok"));
    assert_eq!(*seen.lock().unwrap(), None);
    let m = get(ma, "/metrics");
    assert!(m.contains("hitechcloud_edge_ocsp_response_expiry_timestamp_seconds{certificate=\"localhost\"}"), "{m}");
}

#[test]
fn ocsp_bad_response_is_not_stapled() {
    if !have_openssl() {
        eprintln!("ocsp_bad_response_is_not_stapled skipped: no openssl");
        return;
    }
    let dir = tmpdir("ocsp-bad");
    let mut procs = Procs(Vec::new(), dir.clone());
    let body = Arc::new(Mutex::new(Vec::new()));
    let (rport, hits) = responder(body.clone());
    pki(&dir, Some(&format!("http://127.0.0.1:{rport}/")));
    // a response of another CA for the same serial: signature does not verify
    let other = dir.join("other");
    std::fs::create_dir_all(&other).unwrap();
    sh(&dir, "cp leaf.pem other/ && cd other && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca");
    *body.lock().unwrap() = ocsp_response(&other);
    let (a, ma) = (free_port(), free_port());
    let conf = format!("http {{\n    access_log off;\n{}}}\n", server_block(a, "        ssl_stapling on;\n        ssl_stapling_verify on;"));
    procs.0.push(edge(&dir, &conf, "edge", ma, &[]));
    wait_port(a);
    let t0 = Instant::now();
    while hits.load(std::sync::atomic::Ordering::Relaxed) == 0 {
        assert!(t0.elapsed() < Duration::from_secs(20), "responder not asked");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(500));
    let (cfg, seen) = client(false);
    https(&cfg, a, "localhost");
    assert_eq!(*seen.lock().unwrap(), None);
    let log = std::fs::read_to_string(dir.join("edge.log")).unwrap_or_default();
    assert!(log.contains("ssl_stapling"), "{log}");
}

#[test]
fn on_demand_without_ca() {
    if !have_openssl() {
        eprintln!("on_demand_without_ca skipped: no openssl");
        return;
    }
    let dir = tmpdir("od");
    let mut procs = Procs(Vec::new(), dir.clone());
    let (https_port, m) = (free_port(), free_port());
    let d = dir.display();
    // the CA is unreachable: allowed names fail fast (placeholder served), others are refused without an order
    let conf = format!(
        "http {{
    access_log off;
    acme_ca http://127.0.0.1:1/dir;
    acme_storage {d}/acme;
    server {{
        listen 127.0.0.1:{https_port} ssl;
        server_name _;
        acme_on_demand on;
        acme_on_demand_allow *.allowed.test;
        acme_on_demand_timeout 10s;
        location / {{ return 200 \"od\\n\"; }}
    }}
}}
"
    );
    procs.0.push(edge(&dir, &conf, "edge", m, &[]));
    wait_port(https_port);
    let (cfg, _) = client(false);
    let t0 = Instant::now();
    let (_, body, leaf) = https(&cfg, https_port, "x.other.test");
    assert!(body.contains("od"), "{body}");
    assert!(t0.elapsed() < Duration::from_secs(3), "refused names are answered at once");
    let (_, c) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    assert!(c.subject().to_string().contains("placeholder"), "{}", c.subject());
    let (_, body, _) = https(&cfg, https_port, "a.allowed.test");
    assert!(body.contains("od"));
    let metrics = get(m, "/metrics");
    assert!(metrics.contains("hitechcloud_edge_acme_on_demand_total{result=\"denied\"} 1"), "{metrics}");
    assert!(metrics.contains("hitechcloud_edge_acme_on_demand_total{result=\"failed\"} 1"), "{metrics}");
    assert!(metrics.contains("hitechcloud_edge_acme_on_demand_total{result=\"issued\"} 0"), "{metrics}");
}

#[test]
fn configuration_errors() {
    let dir = tmpdir("conf");
    let _procs = Procs(Vec::new(), dir.clone());
    let check = |conf: &str| {
        let path = dir.join("t.conf");
        std::fs::write(&path, conf).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
            .arg("-t")
            .arg("-c")
            .arg(&path)
            .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
            .output()
            .unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
    };
    let (ok, err) = check("http { server { listen 127.0.0.1:1 ssl; server_name _; acme_on_demand on; } }");
    assert!(!ok && err.contains("acme_on_demand_allow"), "{err}");
}
