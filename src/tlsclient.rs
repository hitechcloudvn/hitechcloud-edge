//! TLS client of the edge's own connections that do not go through the HTTP proxy connector: HTTPS health checks
//! and `proxy_ssl` of the stream proxy.
//!
//! Peers are verified against the system trust store (or `trusted` certificates) and the expected name, unless
//! verification is turned off. Same crypto policy as the server side (aws-lc-rs, post-quantum hybrid key exchange
//! first, AEAD suites only).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};

/// What a client configuration is built from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Opts {
    /// Verify the certificate chain and name of the peer.
    pub verify: bool,
    /// PEM file of trusted CA certificates (None = system trust store).
    pub trusted: Option<String>,
    /// Client certificate and key (PEM files).
    pub client_cert: Option<(String, String)>,
    /// Allowed versions: "TLSv1.2", "TLSv1.3" (empty = both).
    pub protocols: Vec<String>,
    /// ALPN protocols offered.
    pub alpn: Vec<String>,
    /// Send the server name (SNI).
    pub sni: bool,
}

/// Accepts any certificate (`verify off`). Signatures are still checked so the key exchange is bound to the
/// presented key.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// System trust store (loaded once; unreadable entries are skipped).
fn system_roots() -> Arc<RootCertStore> {
    static R: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    R.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        let found = rustls_native_certs::load_native_certs();
        for e in &found.errors {
            log::warn!("system trust store: {e}");
        }
        let (added, ignored) = roots.add_parsable_certificates(found.certs);
        log::debug!("system trust store: {added} certificates ({ignored} ignored)");
        Arc::new(roots)
    })
    .clone()
}

fn build(o: &Opts) -> Result<Arc<ClientConfig>, String> {
    let provider = crate::tls::provider();
    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    if o.protocols.is_empty() || o.protocols.iter().any(|p| p == "TLSv1.3") {
        versions.push(&rustls::version::TLS13);
    }
    if o.protocols.is_empty() || o.protocols.iter().any(|p| p == "TLSv1.2") {
        versions.push(&rustls::version::TLS12);
    }
    if versions.is_empty() {
        return Err("no supported TLS protocol (TLSv1.2 / TLSv1.3)".into());
    }
    let b = ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&versions).map_err(|e| e.to_string())?;
    let b = if o.verify {
        let roots = match &o.trusted {
            None => system_roots(),
            Some(path) => {
                let full = crate::util::conf_path(path);
                let mut r = RootCertStore::empty();
                for c in CertificateDer::pem_file_iter(&full).map_err(|e| format!("cannot load certificate \"{path}\": {e}"))? {
                    r.add(c.map_err(|e| format!("cannot load certificate \"{path}\": {e}"))?).map_err(|e| format!("certificate \"{path}\": {e}"))?;
                }
                if r.is_empty() {
                    return Err(format!("no certificates in \"{path}\""));
                }
                Arc::new(r)
            }
        };
        b.with_root_certificates(roots)
    } else {
        b.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
    };
    let mut cfg = match &o.client_cert {
        None => b.with_no_client_auth(),
        Some((cert, key)) => {
            let (cert, key) = (crate::util::conf_path(cert), crate::util::conf_path(key));
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert)
                .and_then(|i| i.collect::<Result<_, _>>())
                .map_err(|e| format!("cannot load certificate \"{cert}\": {e}"))?;
            let key = PrivateKeyDer::from_pem_file(&key).map_err(|e| format!("cannot load key \"{key}\": {e}"))?;
            b.with_client_auth_cert(chain, key).map_err(|e| format!("client certificate: {e}"))?
        }
    };
    cfg.alpn_protocols = o.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    cfg.enable_sni = o.sni;
    Ok(Arc::new(cfg))
}

/// Client configuration for `o` (built once per distinct set of options).
pub fn config(o: &Opts) -> Result<Arc<ClientConfig>, String> {
    static CACHE: OnceLock<Mutex<HashMap<Opts, Arc<ClientConfig>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(c) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(o) {
        return Ok(c.clone());
    }
    let c = build(o)?;
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(o.clone(), c.clone());
    Ok(c)
}

/// TLS handshake over `io` with the server `name` (a host name or an IP address).
pub async fn connect<S>(cfg: Arc<ClientConfig>, name: &str, io: S) -> std::io::Result<tokio_rustls::client::TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let host = name.trim_start_matches('[').trim_end_matches(']');
    let sn =
        ServerName::try_from(host.to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("server name \"{host}\": {e}")))?;
    tokio_rustls::TlsConnector::from(cfg).connect(sn, io).await
}

/// Test helper: a self-signed certificate for `localhost` and 127.0.0.1 (PEM) and a server configuration with it.
#[cfg(test)]
pub fn test_server(alpn: &[&str]) -> (String, Arc<rustls::ServerConfig>) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let p = rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    let cert = p.self_signed(&kp).unwrap();
    let pem = cert.pem();
    let key = PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    (pem, Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs() {
        let v = config(&Opts { verify: true, sni: true, ..Default::default() }).unwrap();
        assert!(v.enable_sni);
        let n = config(&Opts { verify: false, alpn: vec!["h2".into()], protocols: vec!["TLSv1.3".into()], ..Default::default() }).unwrap();
        assert_eq!(n.alpn_protocols, vec![b"h2".to_vec()]);
        assert!(!n.enable_sni);
        assert!(Arc::ptr_eq(&n, &config(&Opts { verify: false, alpn: vec!["h2".into()], protocols: vec!["TLSv1.3".into()], ..Default::default() }).unwrap()));
        assert!(config(&Opts { verify: true, protocols: vec!["SSLv3".into()], ..Default::default() }).is_err());
        assert!(config(&Opts { verify: true, trusted: Some("/nonexistent/ca.pem".into()), ..Default::default() }).is_err());
    }
}
