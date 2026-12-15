//! ACME end to end against Pebble (the test CA of Let's Encrypt): HTTP-01 behind a redirect, TLS-ALPN-01, a wildcard
//! through DNS-01 with the `exec` provider (pebble-challtestsrv as DNS server), the event hook, the metrics and a
//! second process sharing the storage (it serves the stored certificates and does not order).
//!
//! Needs `PEBBLE` and `PEBBLE_CHALLTESTSRV` (paths of the binaries, github.com/letsencrypt/pebble releases), `openssl`
//! and `curl`; skipped without them.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Procs(Vec<Child>, PathBuf);

impl Drop for Procs {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
        if std::env::var_os("KEEP_ACME_TEST").is_none() {
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_port(port: u16, what: &str) {
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "{what} did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn sh(cmd: &str) {
    let ok = Command::new("sh").arg("-c").arg(cmd).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success();
    assert!(ok, "{cmd}");
}

/// CA + certificate for 127.0.0.1 / localhost (Pebble's own HTTPS endpoint).
fn pebble_tls(dir: &Path) {
    let d = dir.display();
    sh(&format!("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {d}/ca.key -out {d}/ca.pem -days 2 -subj /CN=test-ca"));
    sh(&format!("openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {d}/pebble.key -out {d}/pebble.csr -subj /CN=localhost"));
    std::fs::write(dir.join("san.ext"), "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
    sh(&format!("openssl x509 -req -in {d}/pebble.csr -CA {d}/ca.pem -CAkey {d}/ca.key -CAcreateserial -out {d}/pebble.pem -days 2 -extfile {d}/san.ext"));
}

fn get(port: u16, host: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    (text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), text)
}

#[derive(Debug)]
struct AcceptAll(Arc<rustls::crypto::CryptoProvider>);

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

/// Leaf certificate served for `sni` (any certificate accepted: the test compares it with the stored one).
fn served_leaf(port: u16, sni: &str) -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll(provider)))
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap()).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).unwrap();
    }
    conn.peer_certificates().unwrap()[0].to_vec()
}

fn stored_leaf(dir: &Path) -> Option<Vec<u8>> {
    use rustls_pki_types::pem::PemObject;
    let pem = std::fs::read(dir.join("cert.pem")).ok()?;
    rustls_pki_types::CertificateDer::pem_slice_iter(&pem).next()?.ok().map(|c| c.to_vec())
}

fn issuer_cn(der: &[u8]) -> String {
    let (_, c) = x509_parser::parse_x509_certificate(der).unwrap();
    c.issuer().to_string()
}

fn edge(dir: &Path, conf: &str, name: &str, admin: u16) -> Child {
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
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
    let log = std::fs::File::create(dir.join(format!("{name}.log"))).unwrap();
    Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--metrics"])
        .arg(format!("127.0.0.1:{admin}"))
        .arg("--pid")
        .arg(dir.join(format!("{name}.pid")))
        .arg("--upgrade-sock")
        .arg(dir.join(format!("{name}.sock")))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap()
}

#[test]
fn acme_with_pebble() {
    let (Some(pebble), Some(challtest)) = (std::env::var_os("PEBBLE"), std::env::var_os("PEBBLE_CHALLTESTSRV")) else {
        eprintln!("acme_with_pebble skipped: set PEBBLE and PEBBLE_CHALLTESTSRV");
        return;
    };
    let dir = std::env::temp_dir().join(format!("edge-acme-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["rules", "cdn"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let mut procs = Procs(Vec::new(), dir.clone());
    pebble_tls(&dir);
    let (http, https, acme_port, acme_mgmt, dns, dns_mgmt, admin, admin2, https2) =
        (free_port(), free_port(), free_port(), free_port(), free_port(), free_port(), free_port(), free_port(), free_port());

    procs.0.push(
        Command::new(&challtest)
            .args(["-dnsserver", &format!("127.0.0.1:{dns}"), "-management", &format!("127.0.0.1:{dns_mgmt}")])
            .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let cfg = format!(
        r#"{{"pebble": {{"listenAddress": "127.0.0.1:{acme_port}", "managementListenAddress": "127.0.0.1:{acme_mgmt}",
            "certificate": "{d}/pebble.pem", "privateKey": "{d}/pebble.key", "httpPort": {http}, "tlsPort": {https},
            "ocspResponderURL": "", "externalAccountBindingRequired": false, "keyAlgorithm": "ecdsa",
            "profiles": {{"default": {{"description": "default", "validityPeriod": 7776000}}}}}}}}"#,
        d = dir.display()
    );
    std::fs::write(dir.join("pebble.json"), cfg).unwrap();
    procs.0.push(
        Command::new(&pebble)
            .arg("-config")
            .arg(dir.join("pebble.json"))
            .args(["-dnsserver", &format!("127.0.0.1:{dns}")])
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "0")
            .env("PEBBLE_AUTHZREUSE", "0")
            .stdout(std::fs::File::create(dir.join("pebble.log")).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_port(acme_port, "pebble");
    wait_port(dns_mgmt, "challtestsrv");

    let d = dir.display();
    std::fs::write(
        dir.join("dns.sh"),
        format!(
            "#!/bin/sh\ncase \"$1\" in\n  present) curl -sf -X POST -d \"{{\\\"host\\\":\\\"$2.\\\",\\\"value\\\":\\\"$3\\\"}}\" http://127.0.0.1:{dns_mgmt}/set-txt ;;\n  cleanup) curl -sf -X POST -d \"{{\\\"host\\\":\\\"$2.\\\"}}\" http://127.0.0.1:{dns_mgmt}/clear-txt ;;\nesac\n"
        ),
    )
    .unwrap();
    std::fs::write(dir.join("hook.sh"), format!("#!/bin/sh\necho \"$1 $2 $EDGE_ACME_NAMES\" >> {d}/events\n")).unwrap();
    sh(&format!("chmod +x {d}/dns.sh {d}/hook.sh"));

    let servers = |https: u16, plain: Option<u16>| {
        let plain =
            plain.map(|p| format!("    server {{ listen 127.0.0.1:{p}; server_name a.test; return 301 https://$host$request_uri; }}\n")).unwrap_or_default();
        format!(
            "http {{
    access_log off;
    acme_ca https://127.0.0.1:{acme_port}/dir root={d}/ca.pem;
    acme_email ops@example.com;
    acme_storage {d}/acme;
    acme_hook {d}/hook.sh;
{plain}    server {{ listen 127.0.0.1:{https} ssl; server_name a.test; acme on; acme_challenge http-01; location / {{ return 200 \"a\\n\"; }} }}
    server {{ listen 127.0.0.1:{https} ssl; server_name b.test; acme on; acme_challenge tls-alpn-01; location / {{ return 200 \"b\\n\"; }} }}
    server {{
        listen 127.0.0.1:{https} ssl;
        server_name *.c.test;
        acme on;
        acme_dns exec program={d}/dns.sh propagation=0s;
        location / {{ return 200 \"c\\n\"; }}
    }}
}}
"
        )
    };
    procs.0.push(edge(&dir, &servers(https, Some(http)), "edge", admin));
    wait_port(https, "edge");
    // placeholder until the CA issued
    let store = dir.join("acme/certificates");
    let t0 = Instant::now();
    while ["a.test", "b.test", "_wildcard.c.test"].iter().any(|c| stored_leaf(&store.join(c)).is_none()) {
        assert!(
            t0.elapsed() < Duration::from_secs(90),
            "certificates not issued; edge log:\n{}",
            std::fs::read_to_string(dir.join("edge.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    std::thread::sleep(Duration::from_millis(500));
    for (sni, id) in [("a.test", "a.test"), ("b.test", "b.test"), ("x.c.test", "_wildcard.c.test")] {
        let leaf = served_leaf(https, sni);
        assert_eq!(Some(leaf.clone()), stored_leaf(&store.join(id)), "{sni} serves the issued certificate");
        assert!(issuer_cn(&leaf).contains("Pebble"), "{sni}: {}", issuer_cn(&leaf));
    }
    // HTTP-01 tokens are removed after the order; port 80 keeps redirecting
    assert_eq!(get(http, "a.test", "/.well-known/acme-challenge/unknown").0, 301);
    let events = std::fs::read_to_string(dir.join("events")).unwrap_or_default();
    for id in ["a.test", "b.test", "_wildcard.c.test"] {
        assert!(events.contains(&format!("certificate_obtained {id} ")), "{events}");
    }
    let (_, m) = get(admin, "localhost", "/metrics");
    assert!(m.contains("hitechcloud_edge_acme_orders_total{certificate=\"b.test\",result=\"success\"} 1"), "{m}");
    assert!(m.contains("hitechcloud_edge_acme_issuer 1"), "{m}");
    assert!(!m.contains("hitechcloud_edge_acme_certificate_expiry_timestamp_seconds{certificate=\"a.test\"} 0"), "{m}");

    // a second process on the same storage serves the stored certificates at once and does not order
    procs.0.push(edge(&dir, &servers(https2, None), "edge2", admin2));
    wait_port(https2, "second edge");
    assert_eq!(Some(served_leaf(https2, "b.test")), stored_leaf(&store.join("b.test")));
    let t0 = Instant::now();
    loop {
        let (_, m) = get(admin2, "localhost", "/metrics");
        if m.contains("hitechcloud_edge_acme_issuer 0") {
            assert!(m.contains("hitechcloud_edge_acme_orders_total{certificate=\"a.test\",result=\"success\"} 0"), "{m}");
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "{m}");
        std::thread::sleep(Duration::from_millis(200));
    }
}
