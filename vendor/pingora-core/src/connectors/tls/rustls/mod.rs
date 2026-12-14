// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::sync::Arc;

use log::debug;
use pingora_error::{
    Error,
    ErrorType::{ConnectTimedout, InternalError, InvalidCert},
    OkOrErr, OrErr, Result,
};
use pingora_rustls::{
    load_ca_file_into_store, load_certs_and_key_files, load_platform_certs_incl_env_into_store,
    version, CertificateDer, CertificateError, ClientConfig as RusTlsClientConfig,
    DigitallySignedStruct, KeyLogFile, PrivateKeyDer, RootCertStore, RusTlsError, ServerName,
    SignatureScheme, TlsConnector as RusTlsConnector, UnixTime, WebPkiServerVerifier,
};

// Uses custom certificate verification from rustls's 'danger' module.
use pingora_rustls::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier as RusTlsServerCertVerifier,
};

use crate::protocols::tls::{client::handshake, TlsStream};
use crate::{connectors::ConnectorOptions, listeners::ALPN, protocols::IO, upstreams::peer::Peer};

use super::replace_leftmost_underscore;

#[derive(Clone)]
pub struct Connector {
    pub ctx: Arc<TlsConnector>,
}

impl Connector {
    /// Create a new connector based on the optional configurations. If no
    /// configurations are provided, no customized certificates or keys will be
    /// used
    pub fn new(config_opt: Option<ConnectorOptions>) -> Self {
        TlsConnector::build_connector(config_opt).unwrap()
    }
}

pub struct TlsConnector {
    config: Arc<RusTlsClientConfig>,
    ca_certs: Arc<RootCertStore>,
}

impl TlsConnector {
    pub(crate) fn build_connector(options: Option<ConnectorOptions>) -> Result<Connector>
    where
        Self: Sized,
    {
        // rustls 0.23+ requires an explicit CryptoProvider.
        pingora_rustls::install_default_crypto_provider();

        // NOTE: Rustls only supports TLS 1.2 & 1.3

        // TODO: currently using Rustls defaults
        // - support SSLKEYLOGFILE
        // - set supported ciphers/algorithms/curves
        // - add options for CRL/OCSP validation

        let (ca_certs, certs_key) = {
            let mut ca_certs = RootCertStore::empty();
            let mut certs_key = None;

            if let Some(conf) = options.as_ref() {
                if let Some(ca_file_path) = conf.ca_file.as_ref() {
                    load_ca_file_into_store(ca_file_path, &mut ca_certs)?;
                } else {
                    load_platform_certs_incl_env_into_store(&mut ca_certs)?;
                }
                if let Some((cert, key)) = conf.cert_key_file.as_ref() {
                    certs_key = load_certs_and_key_files(cert, key)?;
                }
            } else {
                load_platform_certs_incl_env_into_store(&mut ca_certs)?;
            }

            (ca_certs, certs_key)
        };

        // TODO: WebPkiServerVerifier for CRL/OCSP validation
        let builder =
            RusTlsClientConfig::builder_with_protocol_versions(&[&version::TLS12, &version::TLS13])
                .with_root_certificates(ca_certs.clone());

        let mut config = match certs_key {
            Some((certs, key)) => {
                match builder.with_client_auth_cert(certs.clone(), key.clone_key()) {
                    Ok(config) => config,
                    Err(err) => {
                        // TODO: is there a viable alternative to the panic?
                        // falling back to no client auth... does not seem to be reasonable.
                        panic!("Failed to configure client auth cert/key. Error: {}", err);
                    }
                }
            }
            None => builder.with_no_client_auth(),
        };

        // Enable SSLKEYLOGFILE support for debugging TLS traffic
        if let Some(options) = options.as_ref() {
            if options.debug_ssl_keylog {
                config.key_log = Arc::new(KeyLogFile::new());
            }
        }

        Ok(Connector {
            ctx: Arc::new(TlsConnector {
                config: Arc::new(config),
                ca_certs: Arc::new(ca_certs),
            }),
        })
    }
}

pub async fn connect<T, P>(
    stream: T,
    peer: &P,
    alpn_override: Option<ALPN>,
    tls_ctx: &TlsConnector,
) -> Result<TlsStream<T>>
where
    T: IO,
    P: Peer + Send + Sync,
{
    let config = &tls_ctx.config;

    // Build per-peer CA store if provided
    let peer_ca_store: Option<Arc<RootCertStore>> = if let Some(ca_list) = peer.get_ca() {
        if ca_list.is_empty() {
            return Error::e_explain(InvalidCert, "per-peer CA list is empty");
        }
        let mut ca_store = RootCertStore::empty();
        for ca_cert in &**ca_list {
            let cert_der = CertificateDer::from(ca_cert);
            ca_store.add(cert_der).or_err(
                InvalidCert,
                "Failed to add per-peer CA certificate to root store",
            )?;
        }

        Some(Arc::new(ca_store))
    } else {
        None
    };

    // Determine effective CA store for this connection
    let effective_ca_store = peer_ca_store.as_ref().unwrap_or(&tls_ctx.ca_certs);

    let key_pair = peer.get_client_cert_key();
    let mut updated_config_opt: Option<RusTlsClientConfig> = match key_pair {
        None => None,
        Some(key_arc) => {
            debug!("setting client cert and key");

            let mut cert_chain = vec![];
            debug!("adding leaf certificate to mTLS cert chain");
            cert_chain.push(key_arc.leaf());

            debug!("adding intermediate certificates to mTLS cert chain");
            key_arc
                .intermediates()
                .to_owned()
                .iter()
                .copied()
                .for_each(|i| cert_chain.push(i));

            let certs: Vec<CertificateDer> = cert_chain.into_iter().map(|c| c.into()).collect();
            let private_key: PrivateKeyDer =
                key_arc.key().as_slice().to_owned().try_into().unwrap();

            let builder = RusTlsClientConfig::builder_with_protocol_versions(&[
                &version::TLS12,
                &version::TLS13,
            ])
            .with_root_certificates(Arc::clone(effective_ca_store));
            debug!("added root ca certificates");

            let mut updated_config = builder.with_client_auth_cert(certs, private_key).or_err(
                InvalidCert,
                "Failed to use peer cert/key to update Rustls config",
            )?;
            // Preserve keylog setting from original config
            updated_config.key_log = Arc::clone(&config.key_log);
            Some(updated_config)
        }
    };

    // Ensure config is updated if per-peer CA is set but no client cert
    if peer_ca_store.is_some() && updated_config_opt.is_none() {
        let mut updated_config =
            RusTlsClientConfig::builder_with_protocol_versions(&[&version::TLS12, &version::TLS13])
                .with_root_certificates(Arc::clone(effective_ca_store))
                .with_no_client_auth();

        updated_config.key_log = Arc::clone(&config.key_log);
        updated_config_opt = Some(updated_config);
    }

    if let Some(alpn) = alpn_override.as_ref().or(peer.get_alpn()) {
        let alpn_protocols = alpn.to_wire_protocols();
        if let Some(updated_config) = updated_config_opt.as_mut() {
            updated_config.alpn_protocols = alpn_protocols;
        } else {
            let mut updated_config = RusTlsClientConfig::clone(config);
            updated_config.alpn_protocols = alpn_protocols;
            updated_config_opt = Some(updated_config);
        }
    }

    let mut domain = peer.sni().to_string();
    // hitechcloud-edge: PR #1154 (verify/SNI settings applied even when the config was not cloned)
    // merged with PR #1157 (placeholder ServerName for empty SNI).
    let disable_sni = peer.sni().is_empty();

    let verification_mode = if disable_sni {
        // rustls requires a valid ServerName even when verification is disabled
        // so here we use a placeholder value since SkipAll doesn't use it for validation
        domain = String::from("a");
        /* NOTE: technically we can still verify who signs the cert but turn it off to be
        consistent with nginx's behavior */
        Some(VerificationMode::SkipAll) // disable verification if sni does not exist
    } else if !peer.verify_cert() {
        Some(VerificationMode::SkipAll)
    } else if !peer.verify_hostname() {
        Some(VerificationMode::SkipHostname)
    } else {
        // if sni had underscores in leftmost label replace and add
        if let Some(sni_s) = replace_leftmost_underscore(peer.sni()) {
            domain = sni_s;
        }
        None
    };

    // hitechcloud-edge: configurable signature algorithms (issue #1189) and RFC 7250 raw public
    // keys (issue #1169) both need the custom verifier, which decides what is advertised.
    let options = peer.get_peer_options();
    let sigalgs = match options.and_then(|o| o.sigalgs.as_deref()) {
        Some(list) => Some(parse_sigalgs(list)?),
        None => None,
    };
    let raw_keys = options.and_then(|o| o.server_raw_public_keys.clone());
    let custom = verification_mode.is_some() || sigalgs.is_some() || raw_keys.is_some();

    if disable_sni || custom {
        let updated_config =
            updated_config_opt.get_or_insert_with(|| RusTlsClientConfig::clone(config));

        if disable_sni {
            updated_config.enable_sni = false;
        }

        // Builds the custom_verifier when verification_mode, sigalgs or raw keys are set.
        if custom {
            let delegate = WebPkiServerVerifier::builder(Arc::clone(effective_ca_store))
                .build()
                .or_err(InvalidCert, "Failed to build WebPkiServerVerifier")?;

            let mut verifier = CustomServerCertVerifier::new(
                delegate,
                verification_mode.unwrap_or(VerificationMode::Full),
            );
            if let Some(list) = sigalgs {
                verifier = verifier.with_sigalgs(list)?;
            }
            if let Some(keys) = raw_keys {
                verifier = verifier.with_raw_public_keys(keys);
            }

            updated_config
                .dangerous()
                .set_certificate_verifier(Arc::new(verifier));
        }
    }

    // TODO: curve setup from peer
    // - second key share from peer, currently only used in boringssl with PQ features

    let tls_conn = if let Some(cfg) = updated_config_opt {
        RusTlsConnector::from(Arc::new(cfg))
    } else {
        RusTlsConnector::from(Arc::clone(config))
    };

    let connect_future = handshake(&tls_conn, &domain, stream);

    match peer.connection_timeout() {
        Some(t) => match pingora_timeout::timeout(t, connect_future).await {
            Ok(res) => res,
            Err(_) => Error::e_explain(
                ConnectTimedout,
                format!("connecting to server {}, timeout {:?}", peer, t),
            ),
        },
        None => connect_future.await,
    }
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum VerificationMode {
    SkipHostname,
    SkipAll,
    Full,
    // Note: "Full" Included for completeness, making this verifier self-contained
    // and explicit about all possible verification modes, not just exceptions.
}

#[derive(Debug)]
pub struct CustomServerCertVerifier {
    delegate: Arc<WebPkiServerVerifier>,
    verification_mode: VerificationMode,
    /// hitechcloud-edge: advertised signature schemes, in preference order (issue #1189).
    sigalgs: Option<Vec<SignatureScheme>>,
    /// hitechcloud-edge: RFC 7250 pinned server keys, DER SubjectPublicKeyInfo (issue #1169).
    raw_public_keys: Option<Arc<Vec<Vec<u8>>>>,
}

impl CustomServerCertVerifier {
    pub fn new(delegate: Arc<WebPkiServerVerifier>, verification_mode: VerificationMode) -> Self {
        Self {
            delegate,
            verification_mode,
            sigalgs: None,
            raw_public_keys: None,
        }
    }

    /// Restrict (and order) the advertised signature schemes. Schemes the crypto provider cannot
    /// verify are dropped; an error is returned when none is left.
    pub fn with_sigalgs(mut self, wanted: Vec<SignatureScheme>) -> Result<Self> {
        let supported = self.delegate.supported_verify_schemes();
        let list: Vec<SignatureScheme> = wanted
            .into_iter()
            .filter(|s| supported.contains(s))
            .collect();
        if list.is_empty() {
            return Error::e_explain(
                InternalError,
                "none of the configured signature algorithms is supported by the TLS backend",
            );
        }
        self.sigalgs = Some(list);
        Ok(self)
    }

    /// Only accept these raw public keys (RFC 7250) as the server credential.
    pub fn with_raw_public_keys(mut self, keys: Arc<Vec<Vec<u8>>>) -> Self {
        self.raw_public_keys = Some(keys);
        self
    }

    fn check_scheme(&self, scheme: SignatureScheme) -> Result<(), RusTlsError> {
        match &self.sigalgs {
            Some(list) if !list.contains(&scheme) => Err(RusTlsError::PeerMisbehaved(
                pingora_rustls::rustls_crate::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            )),
            _ => Ok(()),
        }
    }
}

/// Parse a colon (or comma) separated signature algorithm list. Accepts the TLS wire names
/// (`ecdsa_secp256r1_sha256`, `rsa_pss_rsae_sha256`, `ed25519`, `mldsa65`, ...), the rustls names
/// (`ECDSA_NISTP256_SHA256`, `ML_DSA_65`, ...) and hex code points (`0x0807`), case-insensitively.
pub fn parse_sigalgs(list: &str) -> Result<Vec<SignatureScheme>> {
    let mut out = Vec::new();
    for name in list.split([':', ',']).map(str::trim).filter(|n| !n.is_empty()) {
        let scheme = sigalg_by_name(name).or_err_with(InternalError, || {
            format!("unknown signature algorithm {name:?}")
        })?;
        if !out.contains(&scheme) {
            out.push(scheme);
        }
    }
    if out.is_empty() {
        return Error::e_explain(InternalError, "empty signature algorithm list");
    }
    Ok(out)
}

fn sigalg_by_name(name: &str) -> Option<SignatureScheme> {
    let n = name.to_ascii_lowercase().replace('-', "_");
    if let Some(hex) = n.strip_prefix("0x") {
        return u16::from_str_radix(hex, 16).ok().map(SignatureScheme::from);
    }
    Some(match n.as_str() {
        "rsa_pkcs1_sha1" => SignatureScheme::RSA_PKCS1_SHA1,
        "ecdsa_sha1" => SignatureScheme::ECDSA_SHA1_Legacy,
        "rsa_pkcs1_sha256" => SignatureScheme::RSA_PKCS1_SHA256,
        "rsa_pkcs1_sha384" => SignatureScheme::RSA_PKCS1_SHA384,
        "rsa_pkcs1_sha512" => SignatureScheme::RSA_PKCS1_SHA512,
        "ecdsa_secp256r1_sha256" | "ecdsa_nistp256_sha256" => SignatureScheme::ECDSA_NISTP256_SHA256,
        "ecdsa_secp384r1_sha384" | "ecdsa_nistp384_sha384" => SignatureScheme::ECDSA_NISTP384_SHA384,
        "ecdsa_secp521r1_sha512" | "ecdsa_nistp521_sha512" => SignatureScheme::ECDSA_NISTP521_SHA512,
        "rsa_pss_rsae_sha256" | "rsa_pss_sha256" => SignatureScheme::RSA_PSS_SHA256,
        "rsa_pss_rsae_sha384" | "rsa_pss_sha384" => SignatureScheme::RSA_PSS_SHA384,
        "rsa_pss_rsae_sha512" | "rsa_pss_sha512" => SignatureScheme::RSA_PSS_SHA512,
        "ed25519" => SignatureScheme::ED25519,
        "ed448" => SignatureScheme::ED448,
        "mldsa44" | "ml_dsa_44" => SignatureScheme::ML_DSA_44,
        "mldsa65" | "ml_dsa_65" => SignatureScheme::ML_DSA_65,
        "mldsa87" | "ml_dsa_87" => SignatureScheme::ML_DSA_87,
        _ => return None,
    })
}

/// The signature schemes advertised to upstream servers when no list is configured
/// (the crypto provider's full verification list; ed25519 and ML-DSA included with aws-lc-rs).
pub fn default_sigalgs() -> Vec<SignatureScheme> {
    pingora_rustls::install_default_crypto_provider();
    pingora_rustls::CryptoProvider::get_default()
        .map(|p| p.signature_verification_algorithms.supported_schemes())
        .unwrap_or_default()
}

// CustomServerCertVerifier delegates TLS signature verification and allows 3 VerificationMode:
// Full: delegates all verification to the original WebPkiServerVerifier
// SkipHostname: same as "Full" but ignores "NotValidForName" certificate errors
// SkipAll: all certificate verification checks are skipped.
impl RusTlsServerCertVerifier for CustomServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RusTlsError> {
        if let Some(keys) = &self.raw_public_keys {
            // RFC 7250: the "certificate" is a DER SubjectPublicKeyInfo; pinning is the verification.
            return if keys.iter().any(|k| k.as_slice() == _end_entity.as_ref()) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(RusTlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ))
            };
        }
        match self.verification_mode {
            VerificationMode::Full => self.delegate.verify_server_cert(
                _end_entity,
                _intermediates,
                _server_name,
                _ocsp,
                _now,
            ),
            VerificationMode::SkipHostname => {
                match self.delegate.verify_server_cert(
                    _end_entity,
                    _intermediates,
                    _server_name,
                    _ocsp,
                    _now,
                ) {
                    Ok(scv) => Ok(scv),
                    Err(RusTlsError::InvalidCertificate(cert_error)) => {
                        if let CertificateError::NotValidForNameContext { .. } = cert_error {
                            Ok(ServerCertVerified::assertion())
                        } else {
                            Err(RusTlsError::InvalidCertificate(cert_error))
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            VerificationMode::SkipAll => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RusTlsError> {
        self.check_scheme(dss.scheme)?;
        self.delegate.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RusTlsError> {
        self.check_scheme(dss.scheme)?;
        if self.raw_public_keys.is_some() {
            use pingora_rustls::rustls_crate::crypto::verify_tls13_signature_with_raw_key;
            use pingora_rustls::rustls_crate::pki_types::SubjectPublicKeyInfoDer;
            let provider = pingora_rustls::CryptoProvider::get_default()
                .ok_or(RusTlsError::General("no crypto provider".into()))?;
            return verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(cert.as_ref()),
                dss,
                &provider.signature_verification_algorithms,
            );
        }
        self.delegate.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match &self.sigalgs {
            Some(list) => list.clone(),
            None => self.delegate.supported_verify_schemes(),
        }
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.raw_public_keys.is_some()
    }
}

#[cfg(feature = "rustls")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::http::Connector;
    use crate::connectors::ConnectorOptions;
    use crate::prelude::HttpPeer;
    use pingora_rustls::load_certs_and_key_files;
    use rustls::server::ServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_empty_sni_peer_ignores_validation() {
        pingora_rustls::install_default_crypto_provider();
        let cert_path = format!("{}/tests/certs/verify-leaf.crt", env!("CARGO_MANIFEST_DIR"));
        let key_path = format!("{}/tests/certs/verify-leaf.key", env!("CARGO_MANIFEST_DIR"));

        let (certs, key) = load_certs_and_key_files(&cert_path, &key_path)
            .unwrap()
            .unwrap();
        let config =
            ServerConfig::builder_with_protocol_versions(&[&version::TLS12, &version::TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
        let acceptor = crate::listeners::tls::Acceptor::from_server_config(Arc::new(config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (tcp_stream, _) = listener.accept().await.unwrap();
            let stream: crate::protocols::l4::stream::Stream = tcp_stream.into();
            let mut tls_stream = acceptor.tls_handshake(stream).await.unwrap();
            let mut buf = [0; 1024];
            let _ = tls_stream.read(&mut buf).await.unwrap();
            tls_stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
                .await
                .unwrap();
            tls_stream.flush().await.unwrap();
        });

        let connector = Connector::new(None);
        let peer = HttpPeer::new(addr, true, "".to_string()).unwrap();
        let result = connector.get_http_session(&peer).await;
        assert!(result.is_ok(), "{:?}", result.err().unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listeners::tls::TlsSettings;
    use crate::protocols::l4::socket::SocketAddr;
    use std::fmt::{Display, Formatter, Result as FmtResult};

    #[derive(Clone)]
    struct CustomPeer {
        addr: SocketAddr,
        sni: String,
        verify_cert: bool,
        verify_hostname: bool,
    }

    impl CustomPeer {
        fn new(sni: &str, verify_cert: bool, verify_hostname: bool) -> Self {
            Self {
                addr: SocketAddr::Inet("127.0.0.1:443".parse().unwrap()),
                sni: sni.to_string(),
                verify_cert,
                verify_hostname,
            }
        }
    }

    impl Display for CustomPeer {
        fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
            write!(f, "{}", self.sni)
        }
    }

    impl Peer for CustomPeer {
        fn address(&self) -> &SocketAddr {
            &self.addr
        }

        fn tls(&self) -> bool {
            true
        }

        fn sni(&self) -> &str {
            &self.sni
        }

        fn reuse_hash(&self) -> u64 {
            0
        }

        fn verify_cert(&self) -> bool {
            self.verify_cert
        }

        fn verify_hostname(&self) -> bool {
            self.verify_hostname
        }
    }

    #[derive(Clone)]
    struct TraitDefaultPeer {
        addr: SocketAddr,
        sni: String,
    }

    impl Display for TraitDefaultPeer {
        fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
            write!(f, "{}", self.sni)
        }
    }

    impl Peer for TraitDefaultPeer {
        fn address(&self) -> &SocketAddr {
            &self.addr
        }

        fn tls(&self) -> bool {
            true
        }

        fn sni(&self) -> &str {
            &self.sni
        }

        fn reuse_hash(&self) -> u64 {
            0
        }
    }

    async fn connect_with_fixture<P: Peer + Send + Sync>(
        peer: &P,
        ca_rel: Option<&str>,
        cert_rel: &str,
        key_rel: &str,
    ) -> Result<()> {
        let dir = env!("CARGO_MANIFEST_DIR");
        let acceptor =
            TlsSettings::intermediate(&format!("{dir}/{cert_rel}"), &format!("{dir}/{key_rel}"))
                .unwrap()
                .build();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let _ = acceptor.tls_handshake(server_io).await;
        });

        let options = ca_rel.map(|rel| {
            let mut opts = ConnectorOptions::new(1);
            opts.ca_file = Some(format!("{dir}/{rel}"));
            opts
        });
        let connector = Connector::new(options);
        let res = connect(client_io, peer, None, &connector.ctx)
            .await
            .map(|_| ());
        server.abort();
        res
    }

    #[tokio::test]
    async fn custom_peer_without_options_respects_skip_all_verification() {
        let default_peer = TraitDefaultPeer {
            addr: SocketAddr::Inet("127.0.0.1:443".parse().unwrap()),
            sni: "wrong.example".to_string(),
        };
        assert!(!default_peer.verify_cert());
        assert!(!default_peer.verify_hostname());
        assert!(default_peer.get_peer_options().is_none());

        connect_with_fixture(
            &default_peer,
            None,
            "tests/certs/verify-leaf.crt",
            "tests/certs/verify-leaf.key",
        )
        .await
        .unwrap();

        let custom_peer = CustomPeer::new("wrong.example", false, false);
        connect_with_fixture(
            &custom_peer,
            None,
            "tests/certs/verify-leaf.crt",
            "tests/certs/verify-leaf.key",
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn custom_peer_without_options_respects_skip_hostname() {
        let peer = CustomPeer::new("wrong.example", true, false);

        // Trusted CA + mismatched hostname succeeds via VerificationMode::SkipHostname.
        connect_with_fixture(
            &peer,
            Some("tests/certs/verify-ca.crt"),
            "tests/certs/verify-leaf.crt",
            "tests/certs/verify-leaf.key",
        )
        .await
        .unwrap();

        // Untrusted CA still fails when verify_cert() == true.
        connect_with_fixture(
            &peer,
            None,
            "tests/certs/verify-leaf.crt",
            "tests/certs/verify-leaf.key",
        )
        .await
        .unwrap_err();
    }

    #[tokio::test]
    async fn custom_peer_without_options_normalizes_leftmost_underscore_sni() {
        let peer = CustomPeer::new("sub_1.verify.test", true, true);
        let err = connect_with_fixture(
            &peer,
            Some("tests/certs/verify-ca.crt"),
            "tests/certs/verify-leaf.crt",
            "tests/certs/verify-leaf.key",
        )
        .await
        .unwrap_err();

        let msg = err.to_string();
        assert!(
            msg.contains("SNI: sub-1.verify.test"),
            "expected leftmost underscore to be normalized before handshake, got: {msg}"
        );
    }
}
