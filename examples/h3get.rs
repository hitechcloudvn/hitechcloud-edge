//! Minimal HTTP/3 client for checking a running edge (curl on the hosts here has no HTTP/3).
//!
//! `cargo run --release --example h3get -- [-k] [-I] [--connect IP:PORT] https://host[:port]/path`
//!   -k                skip certificate verification (e.g. a parallel instance reached by IP)
//!   -I                print status + headers only
//!   --connect IP:PORT UDP address to use instead of resolving the URL host

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use bytes::Buf;

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let insecure = args.iter().any(|a| a == "-k");
    let head_only = args.iter().any(|a| a == "-I");
    let connect = args.windows(2).find(|w| w[0] == "--connect").map(|w| w[1].clone());
    let url: http::Uri =
        args.iter().rev().find(|a| a.starts_with("https://")).ok_or("usage: h3get [-k] [-I] [--connect IP:PORT] https://host/path")?.parse()?;
    let host = url.host().ok_or("no host")?.to_string();
    let port = url.port_u16().unwrap_or(443);
    let addr: SocketAddr = match connect {
        Some(c) => c.parse()?,
        None => (host.as_str(), port).to_socket_addrs()?.next().ok_or("cannot resolve")?,
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut tls = if insecure {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        for path in ["/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt"] {
            use rustls_pki_types::pem::PemObject;
            if let Ok(it) = rustls_pki_types::CertificateDer::pem_file_iter(path) {
                for c in it.flatten() {
                    let _ = roots.add(c);
                }
                break;
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let bind: SocketAddr = if addr.is_ipv6() { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? };
    let mut ep = quinn::Endpoint::client(bind)?;
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?)));
    let conn = ep.connect(addr, &host)?.await?;
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let req = http::Request::builder()
        .method(if head_only { "HEAD" } else { "GET" })
        .uri(url.clone())
        .header("user-agent", "Mozilla/5.0 Chrome/142.0 h3get")
        .body(())?;
    let mut stream = send.send_request(req).await?;
    stream.finish().await?;
    let resp = stream.recv_response().await?;
    println!("HTTP/3 {}", resp.status());
    for (n, v) in resp.headers() {
        println!("{n}: {}", v.to_str().unwrap_or("<binary>"));
    }
    if !head_only {
        println!();
        let mut out = std::io::stdout();
        while let Some(mut c) = stream.recv_data().await? {
            let n = c.remaining();
            std::io::Write::write_all(&mut out, &c.copy_to_bytes(n))?;
        }
    }
    drop(send);
    drive.abort();
    ep.close(0u32.into(), b"");
    Ok(())
}
