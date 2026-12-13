//! TLS termination with rustls (memory-safe; no OpenSSL on the data path).
//!
//! One `ServerConfig` per nginx `server` (picked after the ClientHello by SNI with the same server-name rules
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
    p.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    Arc::new(p)
}

#[derive(Debug)]
struct MultiCert(Vec<Arc<CertifiedKey>>);

impl ResolvesServerCert for MultiCert {
    fn resolve(&self, ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let schemes = ch.signature_schemes();
        self.0.iter().find(|k| k.key.choose_scheme(schemes).is_some()).or_else(|| self.0.first()).cloned()
    }
}

/// Directive lookup: server level, then http level (nginx inheritance for ssl_*).
fn dirs<'a>(server: &'a Server, http: &'a [Directive], name: &str) -> Vec<&'a Directive> {
    let s: Vec<&Directive> = server.directives.iter().filter(|d| d.name == name).collect();
    if s.is_empty() {
        http.iter().filter(|d| d.name == name).collect()
    } else {
        s
    }
}

pub fn abs(p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/etc/nginx/{p}")
    }
}

fn load_key(provider: &CryptoProvider, cert: &str, key: &str) -> Result<Arc<CertifiedKey>, String> {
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

/// ServerConfig for one virtual host. Ok(None) when the server has no certificate.
pub fn server_config(server: &Server, http: &[Directive], provider: &Arc<CryptoProvider>, h2: bool) -> Result<Option<Arc<ServerConfig>>, String> {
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
    let protocols: Vec<String> = dirs(server, http, "ssl_protocols").first().map(|d| d.args.clone()).unwrap_or_else(|| vec!["TLSv1.2".into(), "TLSv1.3".into()]);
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
        let ca = dirs(server, http, "ssl_client_certificate").first().and_then(|d| d.arg(0)).map(abs).ok_or("ssl_verify_client requires ssl_client_certificate")?;
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&ca).map_err(|e| format!("{ca}: {e}"))? {
            roots.add(c.map_err(|e| format!("{ca}: {e}"))?).map_err(|e| format!("{ca}: {e}"))?;
        }
        let vb = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
        let vb = if verify == "on" { vb } else { vb.allow_unauthenticated() };
        builder.with_client_cert_verifier(vb.build().map_err(|e| format!("{ca}: {e}"))?)
    };
    let mut cfg = builder.with_cert_resolver(Arc::new(MultiCert(ck)));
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
pub fn acceptor(vh: Arc<VirtualHosts>, http: &[Directive], listen_h2: bool) -> Result<pingora::listeners::tls::Acceptor, String> {
    let provider = provider();
    let mut configs: HashMap<usize, Arc<ServerConfig>> = HashMap::new();
    let mut first = None;
    for s in &vh.servers {
        if let Some(c) = server_config(s, http, &provider, http2_on(s, http, listen_h2))? {
            first.get_or_insert_with(|| c.clone());
            configs.insert(Arc::as_ptr(s) as usize, c);
        }
    }
    let fallback = first.ok_or("no \"ssl_certificate\" is defined for any server of this listener")?;
    let configs = Arc::new(configs);
    let selector: pingora::listeners::tls::ConfigSelector = Arc::new(move |ch: &ClientHello<'_>| {
        let name = ch.server_name().unwrap_or("").to_ascii_lowercase();
        let s = vh.find(&name);
        configs.get(&(Arc::as_ptr(s) as usize)).cloned()
    });
    Ok(pingora::listeners::tls::Acceptor::from_selector(fallback, selector))
}

/// nginx-style names: $ssl_protocol "TLSv1.3", $ssl_cipher OpenSSL names.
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
