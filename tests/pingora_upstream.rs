//! Vendored Pingora changes of 1.3.0, exercised through the public API (the vendored crates' own
//! unit tests are not part of this workspace): upstream signature algorithms, RFC 7250 raw public
//! keys, per-connection extensions filled before TLS, the adaptive HTTP/2 window rule and the
//! HTTP/1 response header deadline. Needs the `openssl` command for test keys.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pingora::connectors::http::Connector;
use pingora::connectors::tls_options::{default_sigalgs, parse_sigalgs};
use pingora::listeners::tls::Acceptor;
use pingora::protocols::{GetSocketDigest, SocketDigest};
use pingora::upstreams::peer::HttpPeer;
use rustls::SignatureScheme;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("edge-pingora-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn openssl(args: &[&str]) -> bool {
    Command::new("openssl").args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

/// Self-signed certificate + key for `alg` ("ed25519", "ec", "ML-DSA-65"). None when the local
/// openssl cannot make one (ML-DSA needs OpenSSL 3.5).
fn cert(dir: &Path, alg: &str) -> Option<(PathBuf, PathBuf)> {
    let (c, k) = (dir.join(format!("{alg}.crt")), dir.join(format!("{alg}.key")));
    let mut args = vec!["req", "-x509", "-nodes", "-days", "1", "-subj", "/CN=up.test", "-addext", "subjectAltName=DNS:up.test"];
    let newkey = if alg == "ec" { "ec" } else { alg };
    args.extend(["-newkey", newkey]);
    if alg == "ec" {
        args.extend(["-pkeyopt", "ec_paramgen_curve:P-256"]);
    }
    let (cs, ks) = (c.to_str().unwrap().to_string(), k.to_str().unwrap().to_string());
    args.extend(["-keyout", ks.as_str(), "-out", cs.as_str()]);
    openssl(&args).then_some((c, k))
}

fn server_config(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    Arc::new(cfg)
}

/// TLS server: completes handshakes and answers one HTTP/1.1 request per connection.
async fn tls_server(acceptor: Acceptor) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let acceptor = Arc::new(acceptor);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.tls_handshake(pingora::protocols::l4::stream::Stream::from(tcp)).await else { return };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                let _ = s.shutdown().await;
            });
        }
    });
    port
}

fn peer(port: u16) -> HttpPeer {
    let mut p = HttpPeer::new(("127.0.0.1", port), true, "up.test".to_string());
    p.options.verify_cert = false;
    p.options.verify_hostname = false;
    p.options.connection_timeout = Some(Duration::from_secs(5));
    p
}

async fn fetch(connector: &Connector, p: &HttpPeer) -> pingora::Result<u16> {
    let (mut s, _) = connector.get_http_session(p).await?;
    let req = pingora::http::RequestHeader::build("GET", b"/", None)?;
    s.write_request_header(Box::new(req)).await?;
    s.finish_request_body().await?;
    s.read_response_header().await?;
    Ok(s.response_header().unwrap().status.as_u16())
}

#[test]
fn sigalg_names() {
    let l = parse_sigalgs("ed25519:ecdsa_secp256r1_sha256, RSA_PSS_RSAE_SHA256:mldsa65:0x0807").unwrap();
    assert_eq!(l, vec![SignatureScheme::ED25519, SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ML_DSA_65]);
    assert!(parse_sigalgs("ed25519:nope").is_err());
    assert!(parse_sigalgs(" : ").is_err());
    // default list of the rustls/aws-lc-rs backend: ed25519 and ML-DSA are offered (issue #1189)
    let d = default_sigalgs();
    assert!(d.contains(&SignatureScheme::ED25519), "{d:?}");
    assert!(d.contains(&SignatureScheme::ML_DSA_65), "{d:?}");
}

#[tokio::test]
async fn upstream_sigalgs_select_the_certificate_type() {
    let dir = tmpdir("sigalgs");
    let (c, k) = cert(&dir, "ed25519").expect("openssl ed25519");
    let certs: Vec<_> = CertificateDer::pem_file_iter(&c).unwrap().map(|c| c.unwrap()).collect();
    let key = PrivateKeyDer::from_pem_file(&k).unwrap();
    let port = tls_server(Acceptor::from_server_config(server_config(certs, key))).await;
    let connector = Connector::new(None);

    // default list: ed25519 is offered
    assert_eq!(fetch(&connector, &peer(port)).await.unwrap(), 200);
    // ECDSA only: the ed25519-only server cannot sign the handshake
    let mut p = peer(port);
    p.options.sigalgs = Some("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256".into());
    assert!(fetch(&connector, &p).await.is_err());
    // explicit list with ed25519
    let mut p = peer(port);
    p.options.sigalgs = Some("ed25519".into());
    assert_eq!(fetch(&connector, &p).await.unwrap(), 200);
    // ML-DSA when the local openssl can make such a certificate
    if let Some((c, k)) = cert(&dir, "ML-DSA-65") {
        let certs: Vec<_> = CertificateDer::pem_file_iter(&c).unwrap().map(|c| c.unwrap()).collect();
        let key = PrivateKeyDer::from_pem_file(&k).unwrap();
        let port = tls_server(Acceptor::from_server_config(server_config(certs, key))).await;
        assert_eq!(fetch(&connector, &peer(port)).await.unwrap(), 200);
        let mut p = peer(port);
        p.options.sigalgs = Some("ed25519:ecdsa_secp256r1_sha256".into());
        assert!(fetch(&connector, &p).await.is_err());
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn upstream_raw_public_keys() {
    let dir = tmpdir("rpk");
    let k = dir.join("rpk.key");
    let spki = dir.join("rpk.pub.der");
    assert!(openssl(&["genpkey", "-algorithm", "ed25519", "-out", k.to_str().unwrap()]));
    assert!(openssl(&["pkey", "-in", k.to_str().unwrap(), "-pubout", "-outform", "DER", "-out", spki.to_str().unwrap()]));
    let spki = std::fs::read(&spki).unwrap();
    let key = PrivateKeyDer::from_pem_file(&k).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let signing = provider.key_provider.load_private_key(key).unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![CertificateDer::from(spki.clone())], signing));
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified)));
    let port = tls_server(Acceptor::from_server_config(Arc::new(cfg))).await;
    let connector = Connector::new(None);

    let mut p = peer(port);
    p.options.server_raw_public_keys = Some(Arc::new(vec![spki.clone()]));
    let (s, _) = connector.get_http_session(&p).await.expect("raw public key accepted");
    // the digest of a non-X.509 peer credential is built without panicking
    let d = s.digest().and_then(|d| d.ssl_digest.clone()).expect("ssl digest");
    assert!(d.serial_number.is_none() && d.organization.is_none());
    assert!(!d.cert_digest.is_empty());
    drop(s);

    // another key is refused, even with certificate verification off
    let mut other = spki.clone();
    let last = other.len() - 1;
    other[last] ^= 0xff;
    let mut p = peer(port);
    p.options.server_raw_public_keys = Some(Arc::new(vec![other]));
    assert!(connector.get_http_session(&p).await.is_err());
    // a client not negotiating raw public keys cannot talk to this server
    assert!(fetch(&connector, &peer(port)).await.is_err());
    let _ = std::fs::remove_dir_all(dir);
}

struct ClientHelloSeen(&'static str);

#[tokio::test]
async fn per_connection_extensions_survive_tls() {
    let dir = tmpdir("ext");
    let (c, k) = cert(&dir, "ec").expect("openssl ec");
    let certs: Vec<_> = CertificateDer::pem_file_iter(&c).unwrap().map(|c| c.unwrap()).collect();
    let key = PrivateKeyDer::from_pem_file(&k).unwrap();
    let acceptor = Acceptor::from_server_config(server_config(certs, key));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let client = tokio::spawn(async move {
        let connector = Connector::new(None);
        let mut p = HttpPeer::new(addr, true, "up.test".to_string());
        p.options.verify_cert = false;
        p.options.verify_hostname = false;
        let _ = connector.get_http_session(&p).await;
    });
    let (tcp, _) = l.accept().await.unwrap();
    use std::os::fd::AsRawFd;
    let fd = tcp.as_raw_fd();
    let mut l4 = pingora::protocols::l4::stream::Stream::from(tcp);
    l4.set_socket_digest(SocketDigest::from_raw_fd(fd));
    // what a PreTlsProcess callback does: attach data to the connection
    l4.get_socket_digest().unwrap().extensions.insert(ClientHelloSeen("ja4-test"));
    let tls = acceptor.tls_handshake(l4).await.unwrap();
    let d = tls.get_socket_digest().expect("digest through TLS");
    assert_eq!(d.extensions.get::<ClientHelloSeen>().unwrap().0, "ja4-test");
    assert!(d.extensions.get::<u32>().is_none());
    assert_eq!(d.extensions.insert(ClientHelloSeen("b")).unwrap().0, "ja4-test");
    assert_eq!(d.extensions.remove::<ClientHelloSeen>().unwrap().0, "b");
    assert!(d.extensions.is_empty());
    client.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn adaptive_window_rule() {
    use pingora::protocols::http::v2::window::{next_window, AdaptiveWindow};
    let rtt = Duration::from_millis(40);
    assert_eq!(next_window(1 << 20, 1 << 20, rtt, 16 << 20), Some(2 << 20));
    assert_eq!(next_window(1 << 20, 100_000, rtt, 16 << 20), None);
    assert_eq!(next_window(16 << 20, 16 << 20, rtt, 16 << 20), None);
    let w = AdaptiveWindow::new(1 << 20, 4 << 20, 16 << 20);
    assert_eq!((w.stream_window(), w.conn_window()), (1 << 20, 4 << 20));
}

/// Origin that sends the status line, then one header byte every 100 ms, never finishing.
async fn dripping_origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Slow: ").await;
                for _ in 0..200 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if s.write_all(b"a").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn response_header_deadline_is_not_reset_by_reads() {
    let port = dripping_origin().await;
    let connector = Connector::new(None);
    let mut p = HttpPeer::new(("127.0.0.1", port), false, String::new());
    p.options.read_timeout = Some(Duration::from_secs(5));
    p.options.response_header_timeout = Some(Duration::from_millis(700));
    let t0 = Instant::now();
    let e = fetch(&connector, &p).await.unwrap_err();
    let took = t0.elapsed();
    assert_eq!(e.etype(), &pingora::ErrorType::ReadTimedout, "{e}");
    assert!(took >= Duration::from_millis(650) && took < Duration::from_secs(3), "{took:?}");
    assert!(e.to_string().contains("response header timeout"), "{e}");

    // without the deadline, only read_timeout (reset by every byte) applies: still waiting at 1.5 s
    let mut p = HttpPeer::new(("127.0.0.1", port), false, String::new());
    p.options.read_timeout = Some(Duration::from_secs(5));
    assert!(tokio::time::timeout(Duration::from_millis(1500), fetch(&connector, &p)).await.is_err());
}

/// Keep-alive origin: answers every request on the same connection.
async fn keepalive_origin(conns: Arc<std::sync::atomic::AtomicUsize>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            conns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let Ok(n) = s.read(&mut tmp).await else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    while let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.drain(..i + 4);
                        if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

/// Pooled connections are reused back to back (backport 80b68c3 / 56965c3: the pickup racing the
/// idle watcher used to drop a healthy connection and dial a new one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keepalive_pool_reuses_connections() {
    let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let port = keepalive_origin(conns.clone()).await;
    let connector = Connector::new(None);
    let p = HttpPeer::new(("127.0.0.1", port), false, String::new());
    let mut reused = 0;
    for _ in 0..300 {
        let (mut s, r) = connector.get_http_session(&p).await.unwrap();
        reused += r as usize;
        let req = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        s.write_request_header(Box::new(req)).await.unwrap();
        s.finish_request_body().await.unwrap();
        s.read_response_header().await.unwrap();
        while s.read_response_body().await.unwrap().is_some() {}
        connector.release_http_session(s, &p, Some(Duration::from_secs(30))).await;
    }
    assert_eq!(reused, 299);
    assert_eq!(conns.load(std::sync::atomic::Ordering::Relaxed), 1);
}
