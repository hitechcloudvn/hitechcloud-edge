//! TLS termination with rustls (memory-safe; no OpenSSL on the data path).
//!
//! One `ServerConfig` per classic `server` (picked after the ClientHello by SNI with the same server-name rules
//! as HTTP), so certificates, client-certificate policy (`ssl_verify_client`) and ALPN (`http2 on`) are
//! per virtual host — browsers on other hosts are never asked for a client certificate.
//!
//! Crypto policy (aws-lc-rs provider):
//! - key exchange: X25519MLKEM768 (post-quantum hybrid) first, then X25519, P-256, P-384;
//! - AEAD suites only (TLS 1.3 AES-GCM/CHACHA20; TLS 1.2 ECDHE AES-GCM/CHACHA20) — no CBC, RSA kex, 3DES, RC4;
//! - TLS 1.2 + 1.3 (narrowed by `ssl_protocols`); no session tickets (`ssl_session_tickets off`);
//! - several certificates per host (RSA + ECDSA) chosen from the client's signature schemes.

use std::collections::HashMap;
use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::conf::model::{Server, VirtualHosts};
use crate::conf::parse::Directive;

pub fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1, aws_lc_rs::kx_group::SECP384R1];
    Arc::new(p)
}

/// Certificates of one virtual host: files (`ssl_certificate`) or the slot of an ACME-managed certificate.
#[derive(Debug)]
enum MultiCert {
    Files(Vec<Arc<CertifiedKey>>),
    Acme(Arc<crate::acme::Slot>),
}

impl MultiCert {
    fn pick(&self, schemes: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        match self {
            MultiCert::Files(v) => v.iter().find(|k| k.key.choose_scheme(schemes).is_some()).or_else(|| v.first()).cloned(),
            MultiCert::Acme(slot) => Some(slot.get()),
        }
    }
}

impl ResolvesServerCert for MultiCert {
    fn resolve(&self, ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.pick(ch.signature_schemes())
    }
}

/// Directive lookup: server level, then http level (classic inheritance for ssl_*).
fn dirs<'a>(server: &'a Server, http: &'a [Directive], name: &str) -> Vec<&'a Directive> {
    let s: Vec<&Directive> = server.directives.iter().filter(|d| d.name == name).collect();
    if s.is_empty() {
        http.iter().filter(|d| d.name == name).collect()
    } else {
        s
    }
}

pub fn abs(p: &str) -> String {
    crate::util::conf_path(p)
}

pub fn load_key(provider: &CryptoProvider, cert: &str, key: &str) -> Result<Arc<CertifiedKey>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("cannot load certificate \"{cert}\": {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot load certificate \"{cert}\": {e}"))?;
    if chain.is_empty() {
        return Err(format!("cannot load certificate \"{cert}\": no certificates"));
    }
    let der = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("cannot load certificate key \"{key}\": {e}"))?;
    let signing = provider.key_provider.load_private_key(der).map_err(|e| format!("cannot load certificate key \"{key}\": {e}"))?;
    Ok(Arc::new(CertifiedKey::new(chain, signing)))
}

/// Certificates (`ssl_certificate` / `ssl_certificate_key` pairs) of one virtual host. Ok(None) without any.
fn server_certs(server: &Arc<Server>, http: &[Directive], provider: &CryptoProvider, acme: Option<&crate::acme::Acme>) -> Result<Option<MultiCert>, String> {
    if let Some(slot) = acme.and_then(|a| a.slot(server)) {
        return Ok(Some(MultiCert::Acme(slot)));
    }
    let certs = dirs(server, http, "ssl_certificate");
    let keys = dirs(server, http, "ssl_certificate_key");
    if certs.is_empty() {
        return Ok(None);
    }
    let mut ck = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let k = keys.get(i).or(keys.last()).ok_or_else(|| format!("no \"ssl_certificate_key\" for \"ssl_certificate\" in {}", c.at()))?;
        ck.push(load_key(provider, &abs(c.arg(0).unwrap_or("")), &abs(k.arg(0).unwrap_or("")))?);
    }
    Ok(Some(MultiCert::Files(ck)))
}

/// ServerConfig for one virtual host. Ok(None) when the server has no certificate.
pub fn server_config(
    server: &Arc<Server>,
    http: &[Directive],
    provider: &Arc<CryptoProvider>,
    h2: bool,
    acme: Option<&crate::acme::Acme>,
) -> Result<Option<Arc<ServerConfig>>, String> {
    let Some(ck) = server_certs(server, http, provider, acme)? else { return Ok(None) };
    let protocols: Vec<String> =
        dirs(server, http, "ssl_protocols").first().map(|d| d.args.clone()).unwrap_or_else(|| vec!["TLSv1.2".into(), "TLSv1.3".into()]);
    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    if protocols.iter().any(|p| p == "TLSv1.3") {
        versions.push(&rustls::version::TLS13);
    }
    if protocols.iter().any(|p| p == "TLSv1.2") {
        versions.push(&rustls::version::TLS12);
    }
    if versions.is_empty() {
        return Err(format!("no supported ssl_protocols (TLSv1.2/TLSv1.3) for server {}", server.primary_name));
    }
    let builder = ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(&versions).map_err(|e| e.to_string())?;
    let verify = dirs(server, http, "ssl_verify_client").first().and_then(|d| d.arg(0)).unwrap_or("off").to_string();
    let builder = if verify == "off" {
        builder.with_no_client_auth()
    } else {
        let ca =
            dirs(server, http, "ssl_client_certificate").first().and_then(|d| d.arg(0)).map(abs).ok_or("ssl_verify_client requires ssl_client_certificate")?;
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&ca).map_err(|e| format!("{ca}: {e}"))? {
            roots.add(c.map_err(|e| format!("{ca}: {e}"))?).map_err(|e| format!("{ca}: {e}"))?;
        }
        let vb = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
        let vb = if verify == "on" { vb } else { vb.allow_unauthenticated() };
        builder.with_client_cert_verifier(vb.build().map_err(|e| format!("{ca}: {e}"))?)
    };
    let mut cfg = builder.with_cert_resolver(Arc::new(ck));
    cfg.alpn_protocols = if h2 { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { vec![b"http/1.1".to_vec()] };
    cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(20480);
    cfg.max_early_data_size = 0;
    cfg.ignore_client_order = false;
    Ok(Some(Arc::new(cfg)))
}

fn http2_on(server: &Server, http: &[Directive], listen_h2: bool) -> bool {
    listen_h2 || dirs(server, http, "http2").first().and_then(|d| d.arg(0)) == Some("on")
}

/// Per-SNI selector for one listening socket.
pub fn acceptor(
    vh: Arc<VirtualHosts>,
    http: &[Directive],
    listen_h2: bool,
    acme: Option<Arc<crate::acme::Acme>>,
) -> Result<pingora::listeners::tls::Acceptor, String> {
    let provider = provider();
    let mut configs: HashMap<usize, Arc<ServerConfig>> = HashMap::new();
    let mut first = None;
    for s in &vh.servers {
        if let Some(c) = server_config(s, http, &provider, http2_on(s, http, listen_h2), acme.as_deref())? {
            first.get_or_insert_with(|| c.clone());
            configs.insert(Arc::as_ptr(s) as usize, c);
        }
    }
    let fallback = first.ok_or("no \"ssl_certificate\" is defined for any server of this listener")?;
    let configs = Arc::new(configs);
    let selector: pingora::listeners::tls::ConfigSelector = Arc::new(move |ch: &ClientHello<'_>| {
        let name = ch.server_name().unwrap_or("").to_ascii_lowercase();
        // ACME TLS-ALPN-01 validation (RFC 8737): only when the client offers nothing but acme-tls/1
        if let Some(a) = &acme {
            if ch.alpn().is_some_and(|mut p| p.next() == Some(crate::acme::ACME_TLS_ALPN) && p.next().is_none()) {
                return a.alpn_config(&name);
            }
        }
        let s = vh.find(&name);
        configs.get(&(Arc::as_ptr(s) as usize)).cloned()
    });
    Ok(pingora::listeners::tls::Acceptor::from_selector(fallback, selector))
}

// ---------------------------------------------------------------------------------------------------------------
// QUIC (HTTP/3): one rustls config per UDP socket — TLS 1.3 only (RFC 9001), ALPN "h3", no 0-RTT, the same
// provider (post-quantum X25519MLKEM768 first) and the same certificate per SNI as the TCP listener.

/// Certificates of the servers on one QUIC socket, picked by SNI with the HTTP server-name rules.
#[derive(Debug)]
struct QuicCerts {
    vh: Arc<VirtualHosts>,
    certs: HashMap<usize, MultiCert>,
}

impl QuicCerts {
    fn pick(&self, ch: &ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = ch.server_name().unwrap_or("").to_ascii_lowercase();
        let s = self.vh.find(&name);
        self.certs.get(&(Arc::as_ptr(s) as usize))?.pick(ch.signature_schemes())
    }
}

/// What the TLS layer learnt about one QUIC handshake: the rustls cipher suite name ($ssl_cipher, mapped by
/// [`cipher_name`] like on TCP), filled from the ClientHello.
#[derive(Debug, Default)]
pub struct QuicHello {
    pub cipher: std::sync::OnceLock<String>,
}

/// Resolver of one QUIC connection: the socket's certificates + a slot for the handshake facts.
#[derive(Debug)]
struct QuicResolver {
    certs: Arc<QuicCerts>,
    provider: Arc<CryptoProvider>,
    hello: Arc<QuicHello>,
}

impl ResolvesServerCert for QuicResolver {
    fn resolve(&self, ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // rustls honours the client's order (ignore_client_order = false): the first TLS 1.3 suite offered that
        // the provider has is the negotiated one (all TLS 1.3 AEAD suites are usable for QUIC).
        let suite = ch
            .cipher_suites()
            .iter()
            .find(|cs| self.provider.cipher_suites.iter().any(|s| s.suite() == **cs && matches!(s, rustls::SupportedCipherSuite::Tls13(_))));
        if let Some(cs) = suite {
            let _ = self.hello.cipher.set(format!("{cs:?}"));
        }
        self.certs.pick(&ch)
    }
}

/// rustls configuration shared by all connections of one QUIC socket.
#[derive(Debug)]
pub struct QuicTls {
    base: ServerConfig,
    certs: Arc<QuicCerts>,
    provider: Arc<CryptoProvider>,
    /// Hosts left out because they require a client certificate (`ssl_verify_client`).
    pub skipped: Vec<String>,
}

impl QuicTls {
    pub fn build(vh: Arc<VirtualHosts>, http: &[Directive], acme: Option<&crate::acme::Acme>) -> Result<QuicTls, String> {
        let provider = provider();
        let mut certs = HashMap::new();
        let mut skipped = Vec::new();
        for s in &vh.servers {
            // Client certificates are negotiated per host on TCP; one QUIC config cannot do that, so such hosts
            // are not offered over QUIC (the handshake fails and clients stay on TCP).
            if dirs(s, http, "ssl_verify_client").first().and_then(|d| d.arg(0)).unwrap_or("off") != "off" {
                skipped.push(s.primary_name.clone());
                continue;
            }
            if let Some(c) = server_certs(s, http, &provider, acme)? {
                certs.insert(Arc::as_ptr(s) as usize, c);
            }
        }
        if certs.is_empty() {
            return Err("no \"ssl_certificate\" is defined for any server of this quic listener".into());
        }
        let certs = Arc::new(QuicCerts { vh, certs });
        let mut base = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(QuicResolver { certs: certs.clone(), provider: provider.clone(), hello: Arc::default() }));
        base.alpn_protocols = vec![b"h3".to_vec()];
        base.session_storage = rustls::server::ServerSessionMemoryCache::new(20480);
        // No 0-RTT: replayable requests would reach the request engine before the handshake is confirmed.
        base.max_early_data_size = 0;
        base.ignore_client_order = false;
        Ok(QuicTls { base, certs, provider, skipped })
    }

    /// Config for one incoming connection (a cheap clone with its own [`QuicHello`] slot).
    pub fn for_connection(&self) -> (Arc<ServerConfig>, Arc<QuicHello>) {
        let hello = Arc::new(QuicHello::default());
        let mut cfg = self.base.clone();
        cfg.cert_resolver = Arc::new(QuicResolver { certs: self.certs.clone(), provider: self.provider.clone(), hello: hello.clone() });
        (Arc::new(cfg), hello)
    }
}

/// classic-style names: $ssl_protocol "TLSv1.3", $ssl_cipher OpenSSL names.
pub fn protocol_name(rustls_name: &str) -> String {
    rustls_name.replace('_', ".")
}

pub fn cipher_name(rustls_name: &str) -> String {
    match rustls_name {
        "TLS13_AES_128_GCM_SHA256" => "TLS_AES_128_GCM_SHA256".into(),
        "TLS13_AES_256_GCM_SHA384" => "TLS_AES_256_GCM_SHA384".into(),
        "TLS13_CHACHA20_POLY1305_SHA256" => "TLS_CHACHA20_POLY1305_SHA256".into(),
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => "ECDHE-ECDSA-AES128-GCM-SHA256".into(),
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => "ECDHE-ECDSA-AES256-GCM-SHA384".into(),
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-ECDSA-CHACHA20-POLY1305".into(),
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => "ECDHE-RSA-AES128-GCM-SHA256".into(),
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => "ECDHE-RSA-AES256-GCM-SHA384".into(),
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-RSA-CHACHA20-POLY1305".into(),
        other => other.to_string(),
    }
}
