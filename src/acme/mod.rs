//! Automatic certificates (ACME, RFC 8555) for `server` blocks with `acme on;`.
//!
//! - Challenges: HTTP-01 (served by every plain-HTTP listener from the storage directory), TLS-ALPN-01 (RFC 8737,
//!   answered by every TLS listener when the client offers `acme-tls/1`) and DNS-01 (wildcards; providers in
//!   [`dns`]).
//! - Renewal: ACME Renewal Information (ARI, RFC 9773) when the CA offers it, otherwise `acme_renew_before` before
//!   expiry. Several CAs (`acme_ca`, in order) are tried in turn.
//! - Storage: one directory shared by every process of the host (`acme_storage`). Only the process that holds the
//!   storage lock talks to the CAs; every process reloads certificates written there (zero-downtime hand-over,
//!   several instances on one host).
//! - Until a certificate exists a self-signed placeholder is served for the names, so listeners start at once.

pub mod dns;
mod issue;
pub mod ondemand;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::conf::model::Http;
use crate::conf::parse::Directive;

pub use issue::run;

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const DEFAULT_STORAGE: &str = "/var/lib/hitechcloud-edge/acme";
const DEFAULT_RENEW_BEFORE: Duration = Duration::from_secs(30 * 86400);
/// ALPN protocol of TLS-ALPN-01 (RFC 8737 §6.2).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Challenge {
    Http01,
    TlsAlpn01,
    Dns01,
}

impl Challenge {
    fn parse(s: &str) -> Option<Challenge> {
        match s {
            "http-01" => Some(Challenge::Http01),
            "tls-alpn-01" => Some(Challenge::TlsAlpn01),
            "dns-01" => Some(Challenge::Dns01),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Challenge::Http01 => "http-01",
            Challenge::TlsAlpn01 => "tls-alpn-01",
            Challenge::Dns01 => "dns-01",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    EcdsaP256,
    EcdsaP384,
}

/// One ACME CA (`acme_ca`).
#[derive(Debug, Clone)]
pub struct Ca {
    pub url: String,
    /// PEM file with the root of the CA's own HTTPS certificate (test CAs).
    pub root: Option<String>,
    /// External account binding: key id and base64url HMAC key.
    pub eab: Option<(String, String)>,
}

impl Ca {
    /// File name of the account of this CA in `accounts/`.
    fn slug(&self) -> String {
        self.url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
            .collect()
    }
}

/// A DNS provider as configured (`acme_dns`), built when the configuration is loaded.
pub struct Dns {
    pub name: String,
    pub provider: Box<dyn edge_api::DnsProvider>,
    pub propagation: Option<Duration>,
}

impl std::fmt::Debug for Dns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dns").field("name", &self.name).field("propagation", &self.propagation).finish()
    }
}

/// One managed certificate (shared by every `server` with the same names).
#[derive(Debug)]
pub struct Managed {
    /// Directory name under `certificates/` (first name, `*` written as `_wildcard`).
    pub id: String,
    pub names: Vec<String>,
    pub challenges: Vec<Challenge>,
    pub dns: Option<Arc<Dns>>,
    pub slot: Arc<Slot>,
    pub orders_ok: AtomicU64,
    pub orders_failed: AtomicU64,
}

/// Facts about the certificate currently served from a slot.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub not_after: i64,
    pub not_before: i64,
    /// Leaf certificate (ARI identifier, `replaces`).
    pub leaf: CertificateDer<'static>,
    pub names: Vec<String>,
}

/// The certificate of one [`Managed`] entry: what the TLS listeners serve, swapped when a new one is written.
#[derive(Debug)]
pub struct Slot {
    dir: PathBuf,
    state: RwLock<SlotState>,
}

#[derive(Debug)]
struct SlotState {
    key: Arc<CertifiedKey>,
    mtime: Option<SystemTime>,
    info: Option<CertInfo>,
}

impl Slot {
    pub fn get(&self) -> Arc<CertifiedKey> {
        self.state.read().expect("slot").key.clone()
    }

    pub fn info(&self) -> Option<CertInfo> {
        self.state.read().expect("slot").info.clone()
    }

    fn cert_path(&self) -> PathBuf {
        self.dir.join("cert.pem")
    }

    /// Loads the stored certificate when it changed on disk. Ok(true) when a new one is now served.
    pub fn reload(&self) -> Result<bool, String> {
        let path = self.cert_path();
        let Ok(mtime) = std::fs::metadata(&path).and_then(|m| m.modified()) else { return Ok(false) };
        if self.state.read().expect("slot").mtime == Some(mtime) {
            return Ok(false);
        }
        let (key, info) = load(&self.dir)?;
        *self.state.write().expect("slot") = SlotState { key, mtime: Some(mtime), info: Some(info) };
        Ok(true)
    }
}

/// Stored certificate + key of one directory.
fn load(dir: &Path) -> Result<(Arc<CertifiedKey>, CertInfo), String> {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let key = crate::tls::load_key(&crate::tls::provider(), &cert.to_string_lossy(), &key.to_string_lossy())?;
    let leaf = key.cert.first().cloned().ok_or("no certificate")?;
    let info = cert_info(&leaf)?;
    Ok((key, info))
}

pub fn cert_info(leaf: &CertificateDer<'static>) -> Result<CertInfo, String> {
    let (_, c) = x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| format!("invalid certificate: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                names.push(d.to_ascii_lowercase());
            }
        }
    }
    names.sort();
    Ok(CertInfo { not_after: c.validity().not_after.timestamp(), not_before: c.validity().not_before.timestamp(), leaf: leaf.clone(), names })
}

/// Self-signed certificate for `names`, served until the CA issued the real one.
fn placeholder(names: &[String]) -> Result<Arc<CertifiedKey>, String> {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut p = rcgen::CertificateParams::new(names.to_vec()).map_err(|e| e.to_string())?;
    p.distinguished_name.push(rcgen::DnType::CommonName, "hitechcloud-edge ACME placeholder");
    let cert = p.self_signed(&kp).map_err(|e| e.to_string())?;
    let der = PrivateKeyDer::try_from(kp.serialize_der()).map_err(|e| e.to_string())?;
    let signing = crate::tls::provider().key_provider.load_private_key(der).map_err(|e| e.to_string())?;
    Ok(Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing)))
}

/// Everything ACME of one loaded configuration.
#[derive(Debug)]
pub struct Acme {
    pub cas: Vec<Ca>,
    pub email: Option<String>,
    pub storage: PathBuf,
    pub renew_before: Duration,
    pub key_type: KeyType,
    pub hook: Option<String>,
    pub managed: Vec<Arc<Managed>>,
    /// Managed certificate of each `server` (address of the `Arc<Server>`).
    by_server: HashMap<usize, Arc<Managed>>,
    /// 1 while this process holds the storage lock (issues and renews).
    pub issuer: AtomicU64,
    /// Cached TLS-ALPN-01 configurations (name → (file mtime, config)).
    alpn: Mutex<HashMap<String, (SystemTime, Arc<ServerConfig>)>>,
    /// `acme_on_demand on` servers (address of the `Arc<Server>`).
    on_demand: HashMap<usize, Arc<ondemand::OnDemand>>,
    /// Certificates obtained on demand.
    pub od_certs: Arc<ondemand::Certs>,
}

fn first<'a>(server: &'a [Directive], http: &'a [Directive], name: &str) -> Option<&'a Directive> {
    server.iter().find(|d| d.name == name).or_else(|| http.iter().find(|d| d.name == name))
}

fn err(d: &Directive, msg: impl std::fmt::Display) -> String {
    format!("{msg} in {}", d.at())
}

/// `key=value` parameters; a value `env:NAME` or `file:/path` is read from the environment / a file (secrets out of
/// the configuration).
pub fn params(d: &Directive, from: usize) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for a in d.args.iter().skip(from) {
        let Some((k, v)) = a.split_once('=') else { return Err(err(d, format!("invalid parameter \"{a}\" in \"{}\" (expected key=value)", d.name))) };
        let v = if let Some(var) = v.strip_prefix("env:") {
            std::env::var(var).map_err(|_| err(d, format!("environment variable \"{var}\" of \"{k}\" is not set")))?
        } else if let Some(p) = v.strip_prefix("file:") {
            let p = crate::util::conf_path(p);
            std::fs::read_to_string(&p).map_err(|e| err(d, format!("cannot read \"{p}\" of \"{k}\": {e}")))?.trim().to_string()
        } else {
            v.to_string()
        };
        out.push((k.to_string(), v));
    }
    Ok(out)
}

/// Names of a server for `acme on`: literal and wildcard `server_name`s (regex and `www.example.*` forms skipped).
fn server_names(server: &crate::conf::model::Server) -> Vec<String> {
    let n = &server.names;
    let mut out: Vec<String> = n.exact.iter().filter(|e| !e.is_empty() && *e != "_" && *e != "localhost").cloned().collect();
    out.extend(n.lead.iter().map(|l| format!("*{l}")));
    out.dedup();
    out
}

fn valid_name(n: &str) -> bool {
    let n = n.strip_prefix("*.").unwrap_or(n);
    n.contains('.') && n.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !l.starts_with('-'))
}

impl Acme {
    /// ACME of a configuration; `None` without any `acme` server. `dns_module`: DNS providers of the compiled-in
    /// modules.
    pub fn build(http: &Http, dns_module: dns::ModuleProviders<'_>) -> Result<Option<Acme>, String> {
        let hd = &http.directives;
        let mut cas = Vec::new();
        for d in hd.iter().filter(|d| d.name == "acme_ca") {
            let url = match d.arg(0).unwrap_or("") {
                "letsencrypt" => LETSENCRYPT.to_string(),
                "letsencrypt_staging" => LETSENCRYPT_STAGING.to_string(),
                u if u.starts_with("https://") || u.starts_with("http://") => u.to_string(),
                u => return Err(err(d, format!("invalid ACME directory \"{u}\" in \"acme_ca\" (URL, letsencrypt or letsencrypt_staging)"))),
            };
            let (mut root, mut kid, mut hmac) = (None, None, None);
            for (k, v) in params(d, 1)? {
                match k.as_str() {
                    "root" => root = Some(crate::util::conf_path(&v)),
                    "eab_kid" => kid = Some(v),
                    "eab_hmac_key" => hmac = Some(v),
                    _ => return Err(err(d, format!("unknown parameter \"{k}\" in \"acme_ca\""))),
                }
            }
            let eab = match (kid, hmac) {
                (Some(k), Some(h)) => Some((k, h)),
                (None, None) => None,
                _ => return Err(err(d, "\"acme_ca\" needs both eab_kid and eab_hmac_key")),
            };
            cas.push(Ca { url, root, eab });
        }
        if cas.is_empty() {
            cas.push(Ca { url: LETSENCRYPT.into(), root: None, eab: None });
        }
        let email = hd.iter().find(|d| d.name == "acme_email").and_then(|d| d.arg(0)).map(str::to_string);
        let storage = PathBuf::from(crate::util::conf_path(hd.iter().find(|d| d.name == "acme_storage").and_then(|d| d.arg(0)).unwrap_or(DEFAULT_STORAGE)));
        let renew_before = match hd.iter().find(|d| d.name == "acme_renew_before") {
            Some(d) => crate::proxy::upstream::parse_time(d.arg(0).unwrap_or("")).ok_or_else(|| err(d, "invalid time in \"acme_renew_before\""))?,
            None => DEFAULT_RENEW_BEFORE,
        };
        let key_type = match hd.iter().find(|d| d.name == "acme_key_type") {
            None => KeyType::EcdsaP256,
            Some(d) => match d.arg(0) {
                Some("ecdsa_p256") => KeyType::EcdsaP256,
                Some("ecdsa_p384") => KeyType::EcdsaP384,
                _ => return Err(err(d, "invalid value in \"acme_key_type\" (ecdsa_p256 or ecdsa_p384)")),
            },
        };
        let hook = hd.iter().find(|d| d.name == "acme_hook").and_then(|d| d.arg(0)).map(crate::util::conf_path);

        let mut managed: Vec<Arc<Managed>> = Vec::new();
        let mut by_server = HashMap::new();
        // DNS providers are built once per directive (shared by the servers that inherit it).
        let mut providers: HashMap<String, Arc<Dns>> = HashMap::new();
        let od_certs: Arc<ondemand::Certs> = Arc::default();
        let mut on_demand = HashMap::new();
        for s in &http.servers {
            if let Some(od) = ondemand::OnDemand::build(&s.directives, hd, &od_certs)? {
                on_demand.insert(Arc::as_ptr(s) as usize, Arc::new(od));
                continue;
            }
            let Some(d) = s.directives.iter().find(|d| d.name == "acme") else { continue };
            let mut names: Vec<String> = match d.arg(0) {
                Some("off") => continue,
                Some("on") if d.args.len() == 1 => server_names(s),
                _ => d.args.iter().map(|n| n.to_ascii_lowercase()).collect(),
            };
            if names.is_empty() {
                return Err(err(d, "\"acme on\" needs a server_name with a literal or wildcard name"));
            }
            if let Some(n) = names.iter().find(|n| !valid_name(n)) {
                return Err(err(d, format!("invalid name \"{n}\" for \"acme\"")));
            }
            if s.directives.iter().any(|x| x.name == "ssl_certificate") {
                return Err(err(d, "\"acme\" and \"ssl_certificate\" in the same server"));
            }
            let challenges = match first(&s.directives, hd, "acme_challenge") {
                Some(c) => c
                    .args
                    .iter()
                    .map(|a| Challenge::parse(a).ok_or_else(|| err(c, format!("invalid challenge \"{a}\" in \"acme_challenge\""))))
                    .collect::<Result<Vec<_>, _>>()?,
                None => vec![Challenge::Http01, Challenge::TlsAlpn01],
            };
            let dns = match first(&s.directives, hd, "acme_dns") {
                Some(dd) => {
                    let key = dd.at();
                    match providers.get(&key) {
                        Some(p) => Some(p.clone()),
                        None => {
                            let name = dd.arg(0).unwrap_or("").to_string();
                            let ps = params(dd, 1)?;
                            let provider = match dns::builtin(&name, &ps) {
                                Some(r) => r.map_err(|e| err(dd, e))?,
                                None => dns_module(&name, &ps)
                                    .ok_or_else(|| err(dd, format!("unknown DNS provider \"{name}\" in \"acme_dns\"")))?
                                    .map_err(|e| err(dd, e))?,
                            };
                            let propagation = match first(&s.directives, hd, "acme_dns_propagation") {
                                Some(p) => Some(
                                    crate::proxy::upstream::parse_time(p.arg(0).unwrap_or(""))
                                        .ok_or_else(|| err(p, "invalid time in \"acme_dns_propagation\""))?,
                                ),
                                None => None,
                            };
                            let p = Arc::new(Dns { name, provider, propagation });
                            providers.insert(key, p.clone());
                            Some(p)
                        }
                    }
                }
                None => None,
            };
            let wildcard = names.iter().any(|n| n.starts_with("*."));
            if (wildcard || challenges.contains(&Challenge::Dns01)) && dns.is_none() {
                return Err(err(d, "dns-01 (needed for wildcard names) requires \"acme_dns\""));
            }
            if wildcard && !challenges.contains(&Challenge::Dns01) && s.directives.iter().chain(hd.iter()).any(|x| x.name == "acme_challenge") {
                return Err(err(d, "wildcard names need the dns-01 challenge in \"acme_challenge\""));
            }
            let mut sorted = names.clone();
            sorted.sort();
            sorted.dedup();
            let id = names[0].replace('*', "_wildcard");
            let m = match managed.iter().find(|m| m.id == id) {
                Some(m) if m.names == sorted => m.clone(),
                Some(_) => return Err(err(d, format!("another \"acme\" server has a different set of names for \"{}\"", names[0]))),
                None => {
                    names = sorted;
                    let dir = storage.join("certificates").join(&id);
                    let key = match load(&dir) {
                        Ok((k, _)) => k,
                        Err(_) => placeholder(&names)?,
                    };
                    let slot = Arc::new(Slot { dir, state: RwLock::new(SlotState { key, mtime: None, info: None }) });
                    let _ = slot.reload();
                    let m = Arc::new(Managed { id, names, challenges, dns, slot, orders_ok: AtomicU64::new(0), orders_failed: AtomicU64::new(0) });
                    managed.push(m.clone());
                    m
                }
            };
            by_server.insert(Arc::as_ptr(s) as usize, m);
        }
        if managed.is_empty() && on_demand.is_empty() {
            return Ok(None);
        }
        Ok(Some(Acme {
            cas,
            email,
            storage,
            renew_before,
            key_type,
            hook,
            managed,
            by_server,
            issuer: AtomicU64::new(0),
            alpn: Mutex::default(),
            on_demand,
            od_certs,
        }))
    }

    /// The managed certificate of a server.
    pub fn slot(&self, server: &Arc<crate::conf::model::Server>) -> Option<Arc<Slot>> {
        self.by_server.get(&(Arc::as_ptr(server) as usize)).map(|m| m.slot.clone())
    }

    /// `acme_on_demand` of a server.
    pub fn on_demand(&self, server: &Arc<crate::conf::model::Server>) -> Option<Arc<ondemand::OnDemand>> {
        self.on_demand.get(&(Arc::as_ptr(server) as usize)).cloned()
    }

    /// Configured certificates, then those obtained on demand.
    pub fn all_managed(&self) -> Vec<Arc<Managed>> {
        let mut v = self.managed.clone();
        v.extend(self.od_certs.by_name.read().expect("on-demand").values().cloned());
        v
    }

    fn http01_dir(&self) -> PathBuf {
        self.storage.join("challenges").join("http-01")
    }

    fn alpn_dir(&self) -> PathBuf {
        self.storage.join("challenges").join("tls-alpn-01")
    }

    /// Key authorization for an HTTP-01 request path (`/.well-known/acme-challenge/<token>`).
    pub fn http01(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix("/.well-known/acme-challenge/")?;
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return None;
        }
        std::fs::read_to_string(self.http01_dir().join(token)).ok()
    }

    /// TLS configuration answering a TLS-ALPN-01 validation for `name` (RFC 8737), from the challenge certificate
    /// written by the issuing process.
    pub fn alpn_config(&self, name: &str) -> Option<Arc<ServerConfig>> {
        if !valid_name(name) {
            return None;
        }
        let path = self.alpn_dir().join(format!("{name}.pem"));
        let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
        if let Some((t, c)) = self.alpn.lock().expect("alpn").get(name) {
            if *t == mtime {
                return Some(c.clone());
            }
        }
        let pem = std::fs::read(&path).ok()?;
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem).collect::<Result<_, _>>().ok()?;
        let key = PrivateKeyDer::from_pem_slice(&pem).ok()?;
        let provider = crate::tls::provider();
        let signing = provider.key_provider.load_private_key(key).ok()?;
        let ck = Arc::new(CertifiedKey::new(chain, signing));
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .ok()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(ck)));
        cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let cfg = Arc::new(cfg);
        self.alpn.lock().expect("alpn").insert(name.to_string(), (mtime, cfg.clone()));
        Some(cfg)
    }

    /// Prometheus lines.
    pub fn metrics(&self, o: &mut String) {
        use std::fmt::Write;
        let all = self.all_managed();
        let _ = writeln!(o, "# TYPE hitechcloud_edge_acme_certificate_expiry_timestamp_seconds gauge");
        for m in &all {
            let exp = m.slot.info().map(|i| i.not_after).unwrap_or(0);
            let _ = writeln!(o, "hitechcloud_edge_acme_certificate_expiry_timestamp_seconds{{certificate=\"{}\"}} {exp}", m.id);
        }
        let _ = writeln!(o, "# TYPE hitechcloud_edge_acme_orders_total counter");
        for m in &all {
            let _ = writeln!(o, "hitechcloud_edge_acme_orders_total{{certificate=\"{}\",result=\"success\"}} {}", m.id, m.orders_ok.load(Ordering::Relaxed));
            let _ =
                writeln!(o, "hitechcloud_edge_acme_orders_total{{certificate=\"{}\",result=\"failure\"}} {}", m.id, m.orders_failed.load(Ordering::Relaxed));
        }
        if !self.on_demand.is_empty() {
            let c = &self.od_certs;
            let _ = writeln!(o, "# TYPE hitechcloud_edge_acme_on_demand_total counter");
            for (r, v) in [("issued", &c.issued), ("denied", &c.denied), ("rate_limited", &c.rate_limited), ("failed", &c.failed)] {
                let _ = writeln!(o, "hitechcloud_edge_acme_on_demand_total{{result=\"{r}\"}} {}", v.load(Ordering::Relaxed));
            }
        }
        let _ = writeln!(o, "# TYPE hitechcloud_edge_acme_issuer gauge");
        let _ = writeln!(o, "hitechcloud_edge_acme_issuer {}", self.issuer.load(Ordering::Relaxed));
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_validation() {
        assert!(valid_name("a.example.com") && valid_name("*.example.com"));
        assert!(!valid_name("localhost") && !valid_name("*.") && !valid_name("a..b") && !valid_name("-a.b") && !valid_name("a/b.c"));
        let ca = Ca { url: "https://acme.example.net:14000/dir".into(), root: None, eab: None };
        assert_eq!(ca.slug(), "acme.example.net_14000_dir");
    }

    #[test]
    fn placeholder_covers_names() {
        let k = placeholder(&["a.example.com".into(), "*.b.example.com".into()]).unwrap();
        let info = cert_info(&k.cert[0]).unwrap();
        assert_eq!(info.names, vec!["*.b.example.com", "a.example.com"]);
    }
}
