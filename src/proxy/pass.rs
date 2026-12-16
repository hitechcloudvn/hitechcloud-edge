//! `proxy_pass` semantics: target resolution, URI to send, request headers (proxy_set_header), response header
//! processing (default hidden headers, proxy_hide_header, proxy_redirect default/explicit, add_header).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pingora::http::{RequestHeader, ResponseHeader};

use super::upstream::{parse_time, Upstream};
use crate::conf::model::LocKind;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;

#[derive(Debug, Clone)]
pub struct Target {
    pub upstream: Arc<Upstream>,
    pub tls: bool,
    /// host[:port] as written in proxy_pass ($proxy_host).
    pub proxy_host: String,
    /// "http://host[:port]" prefix as written (for proxy_redirect default).
    pub url_prefix: String,
    /// URI part as written ("" when none).
    pub uri_part: String,
    /// Request target to send (path?query).
    pub request_uri: String,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub send_timeout: Duration,
    pub intercept_errors: bool,
    /// `proxy_buffering` (default on): off = the response is passed on without being held anywhere (compression
    /// flushes every chunk); `X-Accel-Buffering: no` from the upstream does the same for one response.
    pub buffering: bool,
    /// How many upstream body chunks (at most [READ_AHEAD_CHUNK] bytes each) may be read ahead of the client while
    /// it is slower than the upstream: `proxy_buffers <number> <size>` / 32 KiB with `proxy_buffering on`, never
    /// below the default pipe depth. Nothing is held back: each chunk is passed on as soon as the client takes it.
    pub read_ahead: usize,
    /// `proxy_read_ahead_limit <size>` (default 256m): total read-ahead all responses may hold at once; a response
    /// that would go over it keeps the default pipe depth.
    pub read_ahead_limit: u64,
    /// `proxy_header_timeout`: deadline for the upstream response header, counted from the end
    /// of the request (HTTP/1 upstreams). None = only proxy_read_timeout applies.
    pub header_timeout: Option<Duration>,
    /// `proxy_ssl_sigalgs` / `proxy_ssl_conf_command SignatureAlgorithms`: signature algorithms
    /// offered to TLS upstreams. None = TLS backend default (ed25519 and ML-DSA included).
    pub sigalgs: Option<String>,
    /// `proxy_ssl_trusted_public_key`: RFC 7250 raw public keys accepted from TLS upstreams.
    pub raw_public_keys: Option<Arc<Vec<Vec<u8>>>>,
    /// `proxy_ssl_verify on|off` (default on): verify the certificate chain and name of TLS upstreams.
    pub ssl_verify: bool,
    /// `proxy_ssl_trusted_certificate <file>`: CA certificates (PEM) for the verification instead of the
    /// system trust store; with its path (connection pool identity).
    pub ssl_ca: Option<(String, Arc<pingora::protocols::tls::CaType>)>,
    /// `proxy_ssl_name <name>`: name sent as SNI and verified (default: the host of proxy_pass).
    pub ssl_name: Option<String>,
    /// `proxy_ssl_certificate` + `proxy_ssl_certificate_key` (`grpc_ssl_…`): client certificate presented to TLS
    /// upstreams.
    pub client_cert: Option<Arc<pingora::utils::tls::CertKey>>,
    /// `proxy_bind` / `grpc_bind`: local address of upstream connections (evaluated) and `transparent`.
    pub bind: Option<(std::net::SocketAddr, bool)>,
    /// `proxy_next_upstream` / `_tries` / `_timeout`.
    pub next: NextUpstream,
    /// `grpc_pass`: HTTP/2 to the upstream (prior knowledge for `grpc://`, ALPN h2 for `grpcs://`), the
    /// `grpc_*` directives instead of `proxy_*`, gRPC errors instead of error pages.
    pub grpc: bool,
}

/// When a request is passed to the next peer (`proxy_next_upstream`, default `error timeout`).
#[derive(Debug, Clone, PartialEq)]
pub struct NextUpstream {
    /// connect / write / read error, connection closed before the response header
    pub error: bool,
    pub timeout: bool,
    /// malformed response header
    pub invalid_header: bool,
    /// http_500, http_502, ... statuses
    pub statuses: Vec<u16>,
    /// also POST / PATCH / LOCK once the request was sent
    pub non_idempotent: bool,
    /// `proxy_next_upstream_tries`: `None` = not set (default: the number of peers, at most
    /// [`DEFAULT_TRIES_CAP`]); `Some(0)` = unlimited (every peer once).
    pub tries: Option<u32>,
    /// `proxy_next_upstream_timeout` (None = unlimited). Not set: `proxy_read_timeout` (see [`NextUpstream::of`]).
    pub time: Option<Duration>,
}

impl Default for NextUpstream {
    fn default() -> Self {
        NextUpstream { error: true, timeout: true, invalid_header: false, statuses: Vec::new(), non_idempotent: false, tries: None, time: None }
    }
}

/// Attempts per request when `proxy_next_upstream_tries` is not set: the number of peers, at most this many
/// (a request is never sent to more than 3 peers by default, so a failing group does not multiply the load).
pub const DEFAULT_TRIES_CAP: u32 = 3;

/// Why another attempt was not started although the failure class allowed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// `proxy_next_upstream_tries` (or its default) reached.
    Tries,
    /// `proxy_next_upstream_timeout` (or its default, `proxy_read_timeout`) elapsed since the first attempt.
    Timeout,
    /// every peer of the group was tried.
    Peers,
    /// `circuit_breaker max_retries` of the group reached.
    CircuitBreaker,
}

impl Limit {
    pub const ALL: [Limit; 4] = [Limit::Tries, Limit::Timeout, Limit::Peers, Limit::CircuitBreaker];

    pub fn name(self) -> &'static str {
        match self {
            Limit::Tries => "tries",
            Limit::Timeout => "timeout",
            Limit::Peers => "peers",
            Limit::CircuitBreaker => "circuit_breaker",
        }
    }
}

/// How an upstream attempt failed (proxy_next_upstream classes).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Fail {
    Error,
    Timeout,
    InvalidHeader,
}

/// Request variable carrying the `sticky cookie` Set-Cookie of the chosen peer (not addressable from the
/// configuration).
pub const STICKY_VAR: &str = "\0sticky";

const NEXT_STATUSES: [u16; 7] = [500, 502, 503, 504, 403, 404, 429];

impl NextUpstream {
    fn parse(args: &[String]) -> Result<NextUpstream, String> {
        let mut n = NextUpstream { error: false, timeout: false, ..Default::default() };
        for a in args {
            match a.as_str() {
                "off" if args.len() == 1 => {}
                "error" => n.error = true,
                "timeout" => n.timeout = true,
                "invalid_header" => n.invalid_header = true,
                "non_idempotent" => n.non_idempotent = true,
                s => match s.strip_prefix("http_").and_then(|c| c.parse::<u16>().ok()).filter(|c| NEXT_STATUSES.contains(c)) {
                    Some(c) => n.statuses.push(c),
                    None => return Err(format!("invalid value \"{a}\"")),
                },
            }
        }
        Ok(n)
    }

    /// `read_timeout`: the `proxy_read_timeout` of the scope, default of `proxy_next_upstream_timeout` (an explicit
    /// `0` means unlimited).
    fn of(scope: &Scope, ctx: &Ctx, read_timeout: Duration, p: &str) -> NextUpstream {
        let mut n = scope.first(ctx, &format!("{p}next_upstream")).and_then(|d| Self::parse(&d.args).ok()).unwrap_or_default();
        n.tries = scope.first(ctx, &format!("{p}next_upstream_tries")).and_then(|d| d.arg(0)).and_then(|v| v.parse().ok());
        n.time = match scope.first(ctx, &format!("{p}next_upstream_timeout")).and_then(|d| d.arg(0)).and_then(parse_time) {
            Some(t) => Some(t).filter(|d| !d.is_zero()),
            None => Some(read_timeout).filter(|d| !d.is_zero()),
        };
        n
    }

    /// Attempts allowed for a group of `peers` peers.
    pub fn max_tries(&self, peers: usize) -> usize {
        match self.tries {
            None => peers.min(DEFAULT_TRIES_CAP as usize),
            Some(0) => peers,
            Some(n) => (n as usize).min(peers),
        }
    }

    /// Whether another attempt may start after `tried` attempts on a group of `peers` peers, the first of which
    /// started at `since`; `Err` names the limit that stops it.
    pub fn allow(&self, tried: usize, peers: usize, since: std::time::Instant) -> Result<(), Limit> {
        if tried >= peers {
            return Err(Limit::Peers);
        }
        if tried >= self.max_tries(peers) {
            return Err(Limit::Tries);
        }
        if self.time.is_some_and(|t| since.elapsed() >= t) {
            return Err(Limit::Timeout);
        }
        Ok(())
    }

    /// Whether an attempt that failed this way may be repeated on another peer. `sent`: the request reached the
    /// peer (a connect failure never did).
    pub fn retry_error(&self, f: Fail, sent: bool, method: &str) -> bool {
        let kind = match f {
            Fail::Error => self.error,
            Fail::Timeout => self.timeout,
            Fail::InvalidHeader => self.invalid_header,
        };
        kind && (!sent || self.non_idempotent || !matches!(method, "POST" | "PATCH" | "LOCK"))
    }

    pub fn retry_status(&self, status: u16, method: &str) -> bool {
        self.statuses.contains(&status) && (self.non_idempotent || !matches!(method, "POST" | "PATCH" | "LOCK"))
    }
}

/// CA certificates of `proxy_ssl_trusted_certificate` (cached per path).
fn load_ca(path: &str) -> Result<Arc<pingora::protocols::tls::CaType>, String> {
    use rustls_pki_types::pem::PemObject;
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type Ca = Arc<pingora::protocols::tls::CaType>;
    static CACHE: OnceLock<Mutex<HashMap<String, Ca>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(c) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(path) {
        return Ok(c.clone());
    }
    let full = crate::util::conf_path(path);
    let mut list = Vec::new();
    for c in rustls_pki_types::CertificateDer::pem_file_iter(&full).map_err(|e| format!("cannot load certificate \"{path}\": {e}"))? {
        let c = c.map_err(|e| format!("cannot load certificate \"{path}\": {e}"))?;
        list.push(pingora::utils::tls::WrappedX509::parse(c.as_ref().to_vec()).map_err(|e| format!("cannot load certificate \"{path}\": {e}"))?);
    }
    if list.is_empty() {
        return Err(format!("no certificates in \"{path}\""));
    }
    let ca: Ca = Arc::from(list);
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(path.to_string(), ca.clone());
    Ok(ca)
}

/// DER certificates of a chain, cached per path.
type ChainCache = std::sync::Mutex<std::collections::HashMap<String, Arc<Vec<Vec<u8>>>>>;

/// PEM certificate chain → DER certificates (cached per path).
fn load_chain(path: &str) -> Result<Arc<Vec<Vec<u8>>>, String> {
    use rustls_pki_types::pem::PemObject;
    use std::sync::OnceLock;
    static CACHE: OnceLock<ChainCache> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(c) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(path) {
        return Ok(c.clone());
    }
    let full = crate::util::conf_path(path);
    let mut list = Vec::new();
    for c in rustls_pki_types::CertificateDer::pem_file_iter(&full).map_err(|e| format!("cannot load certificate \"{path}\": {e}"))? {
        let c = c.map_err(|e| format!("cannot load certificate \"{path}\": {e}"))?;
        pingora::utils::tls::WrappedX509::parse(c.as_ref().to_vec()).map_err(|e| format!("cannot load certificate \"{path}\": {e}"))?;
        list.push(c.as_ref().to_vec());
    }
    if list.is_empty() {
        return Err(format!("no certificates in \"{path}\""));
    }
    let list = Arc::new(list);
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(path.to_string(), list.clone());
    Ok(list)
}

/// PEM private key (PKCS#8, PKCS#1 or SEC1) → DER (not cached: secrets stay in the client certificate only).
fn load_key(path: &str) -> Result<Vec<u8>, String> {
    use rustls_pki_types::pem::PemObject;
    let full = crate::util::conf_path(path);
    let k = rustls_pki_types::PrivateKeyDer::from_pem_file(&full).map_err(|e| format!("cannot load key \"{path}\": {e}"))?;
    Ok(k.secret_der().to_vec())
}

/// Client certificate of `cert` + `key` (cached per pair of paths; the key must match the certificate).
pub fn load_client_cert(cert: &str, key: &str) -> Result<Arc<pingora::utils::tls::CertKey>, String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type Ck = Arc<pingora::utils::tls::CertKey>;
    static CACHE: OnceLock<Mutex<HashMap<(String, String), Ck>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let id = (cert.to_string(), key.to_string());
    if let Some(c) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
        return Ok(c.clone());
    }
    let chain = load_chain(cert)?;
    let der = load_key(key)?;
    // the TLS client converts the key again for every handshake: check here that it can, and that it matches
    let pk = rustls_pki_types::PrivateKeyDer::try_from(der.clone()).map_err(|e| format!("cannot load key \"{key}\": {e}"))?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&pk).map_err(|e| format!("cannot load key \"{key}\": {e}"))?;
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> = chain.iter().map(|c| rustls_pki_types::CertificateDer::from(c.clone())).collect();
    rustls::sign::CertifiedKey::new(certs, signing).keys_match().map_err(|e| format!("key \"{key}\" does not match certificate \"{cert}\": {e}"))?;
    let ck: Ck = Arc::new(pingora::utils::tls::CertKey::new(chain.to_vec(), der));
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(id, ck.clone());
    Ok(ck)
}

/// `proxy_ssl_certificate` + `proxy_ssl_certificate_key` of the scope (`p` = "proxy_" or "grpc_"); variables are
/// evaluated per request. One without the other is an error (500, logged).
fn client_cert_of(scope: &Scope, ctx: &mut Ctx, p: &str) -> Result<Option<Arc<pingora::utils::tls::CertKey>>, String> {
    let cert = scope.first(ctx, &format!("{p}ssl_certificate")).and_then(|d| d.arg(0)).map(str::to_string);
    let key = scope.first(ctx, &format!("{p}ssl_certificate_key")).and_then(|d| d.arg(0)).map(str::to_string);
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(c), Some(k)) => {
            let (c, k) = (Template::new(&c).eval(ctx), Template::new(&k).eval(ctx));
            if c.is_empty() && k.is_empty() {
                return Ok(None);
            }
            load_client_cert(&c, &k).map(Some)
        }
        _ => Err(format!("\"{p}ssl_certificate\" and \"{p}ssl_certificate_key\" go together")),
    }
}

/// `proxy_bind` / `grpc_bind` of the scope, evaluated. None: off, not set, or an empty / invalid value.
fn bind_of(scope: &Scope, ctx: &mut Ctx, p: &str) -> Option<(std::net::SocketAddr, bool)> {
    let b = super::bind::parse(scope.first(ctx, &format!("{p}bind"))?).ok()??;
    let v = Template::new(&b.addr).eval(ctx);
    match super::bind::address(&v) {
        Some(a) => Some((a, b.transparent)),
        None => {
            if !v.is_empty() {
                log::warn!("{p}bind: \"{v}\" is not an address; connecting without bind");
            }
            None
        }
    }
}

/// Signature algorithm list of the scope (`proxy_ssl_sigalgs` wins over
/// `proxy_ssl_conf_command SignatureAlgorithms`).
fn sigalgs_of(scope: &Scope, ctx: &Ctx) -> Option<String> {
    if let Some(v) = scope.first(ctx, "proxy_ssl_sigalgs").and_then(|d| d.arg(0)) {
        return Some(v.to_string());
    }
    scope.get(ctx, "proxy_ssl_conf_command").into_iter().find(|d| d.arg(0).is_some_and(is_sigalgs_command)).and_then(|d| d.arg(1)).map(str::to_string)
}

fn is_sigalgs_command(name: &str) -> bool {
    name.eq_ignore_ascii_case("SignatureAlgorithms") || name.eq_ignore_ascii_case("Sigalgs")
}

/// DER SubjectPublicKeyInfo from a PEM `PUBLIC KEY` file (cached per path).
pub fn load_public_key(path: &str) -> Result<Arc<Vec<u8>>, String> {
    use rustls_pki_types::pem::PemObject;
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<Vec<u8>>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(k) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(path) {
        return Ok(k.clone());
    }
    let full = crate::util::conf_path(path);
    let spki = rustls_pki_types::SubjectPublicKeyInfoDer::from_pem_file(&full).map_err(|e| format!("cannot load public key \"{path}\": {e}"))?;
    let k = Arc::new(spki.as_ref().to_vec());
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(path.to_string(), k.clone());
    Ok(k)
}

fn raw_keys_of(scope: &Scope, ctx: &Ctx) -> Option<Arc<Vec<Vec<u8>>>> {
    let ds = scope.get(ctx, "proxy_ssl_trusted_public_key");
    if ds.is_empty() {
        return None;
    }
    let keys: Vec<Vec<u8>> = ds.iter().flat_map(|d| d.args.iter()).filter_map(|p| load_public_key(p).ok()).map(|k| k.to_vec()).collect();
    Some(Arc::new(keys))
}

/// Startup check of the upstream TLS / timeout directives added in 1.3.0 (so `-t` reports them).
pub fn validate(directives: &[crate::conf::parse::Directive]) -> Result<(), String> {
    for d in directives {
        // the grpc_ upstream directives share the syntax of their proxy_ counterparts
        let name = match d.name.strip_prefix("grpc_") {
            Some(
                r @ ("ssl_verify"
                | "ssl_trusted_certificate"
                | "ssl_name"
                | "next_upstream"
                | "next_upstream_tries"
                | "next_upstream_timeout"
                | "ssl_certificate"
                | "ssl_certificate_key"
                | "bind"
                | "intercept_errors"),
            ) => format!("proxy_{r}"),
            Some("pass") => {
                grpc_url(d.arg(0).unwrap_or("")).map_err(|e| format!("{e} in {}", d.at()))?;
                String::new()
            }
            Some("web") if !matches!(d.arg(0), Some("on" | "off")) || d.args.len() != 1 => {
                return Err(format!("invalid value in \"grpc_web\" (on or off) in {}", d.at()));
            }
            Some(r @ ("connect_timeout" | "read_timeout" | "send_timeout")) => {
                d.arg(0).and_then(parse_time).ok_or_else(|| format!("invalid grpc_{r} in {}", d.at()))?;
                String::new()
            }
            _ => d.name.clone(),
        };
        match name.as_str() {
            "proxy_ssl_sigalgs" => {
                let v = d.arg(0).ok_or_else(|| format!("proxy_ssl_sigalgs without value in {}", d.at()))?;
                pingora::connectors::tls_options::parse_sigalgs(v).map_err(|e| format!("{e} in {}", d.at()))?;
            }
            "proxy_ssl_conf_command" => {
                let (Some(n), Some(v)) = (d.arg(0), d.arg(1)) else {
                    return Err(format!("invalid number of arguments in \"proxy_ssl_conf_command\" in {}", d.at()));
                };
                if !is_sigalgs_command(n) {
                    return Err(format!("proxy_ssl_conf_command {n} is not supported (only SignatureAlgorithms) in {}", d.at()));
                }
                pingora::connectors::tls_options::parse_sigalgs(v).map_err(|e| format!("{e} in {}", d.at()))?;
            }
            "proxy_ssl_verify" => {
                if !matches!(d.arg(0), Some("on" | "off")) || d.args.len() != 1 {
                    return Err(format!("invalid value in \"proxy_ssl_verify\" (on or off) in {}", d.at()));
                }
            }
            "proxy_ssl_trusted_certificate" => {
                let p = d.arg(0).ok_or_else(|| format!("proxy_ssl_trusted_certificate without file in {}", d.at()))?;
                load_ca(p).map_err(|e| format!("{e} in {}", d.at()))?;
            }
            "proxy_ssl_name" => {
                let n = d.arg(0).ok_or_else(|| format!("proxy_ssl_name without name in {}", d.at()))?;
                if n.contains('$') {
                    return Err(format!("variables are not supported in \"proxy_ssl_name\" in {}", d.at()));
                }
            }
            "proxy_next_upstream" => {
                NextUpstream::parse(&d.args).map_err(|e| format!("{e} in \"proxy_next_upstream\" in {}", d.at()))?;
            }
            "proxy_next_upstream_tries" => {
                d.arg(0).and_then(|v| v.parse::<u32>().ok()).ok_or_else(|| format!("invalid proxy_next_upstream_tries in {}", d.at()))?;
            }
            "proxy_next_upstream_timeout" => {
                d.arg(0).and_then(parse_time).ok_or_else(|| format!("invalid proxy_next_upstream_timeout in {}", d.at()))?;
            }
            "proxy_header_timeout" => {
                d.arg(0).and_then(parse_time).ok_or_else(|| format!("invalid proxy_header_timeout in {}", d.at()))?;
            }
            "proxy_bind" => {
                super::bind::parse(d)?;
            }
            "limit_rate" | "limit_rate_after" | "proxy_limit_rate" => crate::limit::validate_rate(d)?,
            "proxy_method" => {
                let m = d.arg(0).filter(|_| d.args.len() == 1).ok_or_else(|| format!("invalid number of arguments in \"proxy_method\" in {}", d.at()))?;
                if !m.contains('$') && (m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))) {
                    return Err(format!("invalid method \"{m}\" in \"proxy_method\" in {}", d.at()));
                }
            }
            "proxy_set_body" if d.args.len() != 1 => {
                return Err(format!("invalid number of arguments in \"proxy_set_body\" in {}", d.at()));
            }
            "ssl_reject_handshake" if !matches!(d.arg(0), Some("on" | "off")) || d.args.len() != 1 => {
                return Err(format!("invalid value in \"ssl_reject_handshake\" (on or off) in {}", d.at()));
            }
            "h2c_upgrade" if !matches!(d.arg(0), Some("on" | "off")) || d.args.len() != 1 => {
                return Err(format!("invalid value in \"h2c_upgrade\" (on or off) in {}", d.at()));
            }
            "proxy_intercept_errors" if !matches!(d.arg(0), Some("on" | "off")) || d.args.len() != 1 => {
                return Err(format!("invalid value in \"{}\" (on or off) in {}", d.name, d.at()));
            }
            "proxy_ssl_certificate" | "proxy_ssl_certificate_key" => {
                let f = d.arg(0).filter(|_| d.args.len() == 1).ok_or_else(|| format!("invalid number of arguments in \"{}\" in {}", d.name, d.at()))?;
                if !f.contains('$') {
                    let r = if d.name.ends_with("_key") { load_key(f).map(|_| ()) } else { load_chain(f).map(|_| ()) };
                    r.map_err(|e| format!("{e} in {}", d.at()))?;
                }
            }
            "proxy_cookie_domain" | "proxy_cookie_path" | "proxy_cookie_flags" => super::cookie::validate(d)?,
            "autoindex_format" if !matches!(d.arg(0), Some("html" | "json")) || d.args.len() != 1 => {
                return Err(format!("invalid value in \"autoindex_format\" (html or json) in {}", d.at()));
            }
            "gzip_static" | "brotli_static" | "zstd_static" if !matches!(d.arg(0), Some("on" | "off" | "always")) || d.args.len() != 1 => {
                return Err(format!("invalid value in \"{}\" (on, off or always) in {}", d.name, d.at()));
            }
            "precompressed" => {
                if d.args.is_empty() || d.args.iter().any(|a| !matches!(a.as_str(), "br" | "zstd" | "zst" | "gzip")) {
                    return Err(format!("invalid value in \"precompressed\" (br, zstd, gzip) in {}", d.at()));
                }
            }
            "proxy_ssl_trusted_public_key" => {
                if d.args.is_empty() {
                    return Err(format!("proxy_ssl_trusted_public_key without file in {}", d.at()));
                }
                for p in &d.args {
                    load_public_key(p).map_err(|e| format!("{e} in {}", d.at()))?;
                }
            }
            _ => {}
        }
        validate(d.children())?;
    }
    Ok(())
}

/// Reference URI escaping: escapes controls, space, '#', '%', '?', and bytes >= 0x7f.
pub fn escape_uri(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b <= 0x20 || b >= 0x7f || matches!(b, b'#' | b'%' | b'?') {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn time_of(scope: &Scope, ctx: &Ctx, name: &str, default: u64) -> Duration {
    scope.first(ctx, name).and_then(|d| d.arg(0)).and_then(parse_time).unwrap_or(Duration::from_secs(default))
}

/// `grpc_pass` address: `grpc://host[:port]`, `grpcs://host[:port]` or `host[:port]` (= grpc://; an upstream
/// group name too). No URI part: the request URI is passed as is. → (tls, host).
pub fn grpc_url(url: &str) -> Result<(bool, &str), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("grpc://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("grpcs://") {
        (true, r)
    } else if url.contains("://") {
        return Err(format!("invalid URL prefix in grpc_pass \"{url}\" (grpc:// or grpcs://)"));
    } else {
        (false, url)
    };
    if rest.is_empty() {
        return Err("grpc_pass without address".into());
    }
    if rest.contains('/') && !rest.starts_with("unix:") {
        return Err(format!("grpc_pass \"{url}\" must not have a URI part"));
    }
    Ok((tls, rest))
}

/// Resolves the `proxy_pass` / `grpc_pass` of the scope. Err = 500 with the reason (logged).
pub fn target(ctx: &mut Ctx, scope: &Scope) -> Result<Option<Target>, String> {
    let is_pass = |d: &&crate::conf::parse::Directive| d.name == "proxy_pass" || d.name == "grpc_pass";
    let Some(d) = scope
        .chain
        .last()
        .and_then(|l| l.directives.iter().find(is_pass))
        .cloned()
        .or_else(|| scope.if_block.as_ref().and_then(|i| i.children().iter().find(is_pass).cloned()))
    else {
        return Ok(None);
    };
    let grpc = d.name == "grpc_pass";
    let p = if grpc { "grpc_" } else { "proxy_" };
    let raw = d.arg(0).ok_or_else(|| format!("{} without URL", d.name))?.to_string();
    let tpl = Template::new(&raw);
    let has_vars = !tpl.is_static();
    let url = tpl.eval(ctx);
    let (tls, rest) = if grpc {
        grpc_url(&url)?
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        return Err(format!("invalid URL prefix in proxy_pass \"{url}\""));
    };
    // `http://unix:/path/to.sock:/uri`: the socket path ends at the first ':' after "unix:"
    let (host, uri_part) = match rest.strip_prefix("unix:") {
        Some(p) => match p.find(':') {
            Some(i) => (&rest[..5 + i], &p[i + 1..]),
            None => (rest, ""),
        },
        None => match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        },
    };
    let rt = ctx.rt.clone();
    let upstream = rt.upstreams.get(host)?;
    let args_q = if ctx.args.is_empty() { String::new() } else { format!("?{}", ctx.args) };
    let loc = scope.location().cloned();
    let request_uri = if has_vars && !uri_part.is_empty() {
        // With variables, the URI part is used as is.
        uri_part.to_string()
    } else if uri_part.is_empty() {
        if !ctx.internal && ctx.uri_unchanged() {
            ctx.req.request_uri.clone()
        } else {
            format!("{}{args_q}", escape_uri(&ctx.uri))
        }
    } else {
        // Replace the matched location prefix with the URI part.
        let prefix =
            loc.as_ref().filter(|l| matches!(l.kind, LocKind::Prefix | LocKind::PrefixNoRegex | LocKind::Exact)).map(|l| l.pattern.as_str()).unwrap_or("");
        let tail = ctx.uri.strip_prefix(prefix).unwrap_or(&ctx.uri);
        format!("{uri_part}{}{args_q}", escape_uri(tail))
    };
    let client_cert = if tls { client_cert_of(scope, ctx, p)? } else { None };
    let bind = bind_of(scope, ctx, p);
    let off = |n: &str| scope.first(ctx, &format!("{p}{n}")).and_then(|d| d.arg(0)) == Some("off");
    let arg = |n: &str| scope.first(ctx, &format!("{p}{n}")).and_then(|d| d.arg(0));
    let read_timeout = time_of(scope, ctx, &format!("{p}read_timeout"), 60);
    let scheme = match (grpc, tls) {
        (false, false) => "http",
        (false, true) => "https",
        (true, false) => "grpc",
        (true, true) => "grpcs",
    };
    let t = Target {
        upstream,
        tls,
        proxy_host: host.to_string(),
        url_prefix: format!("{scheme}://{host}"),
        uri_part: uri_part.to_string(),
        request_uri,
        connect_timeout: time_of(scope, ctx, &format!("{p}connect_timeout"), 60),
        read_timeout,
        send_timeout: time_of(scope, ctx, &format!("{p}send_timeout"), 60),
        intercept_errors: scope.first(ctx, &format!("{p}intercept_errors")).and_then(|d| d.arg(0)) == Some("on"),
        buffering: !grpc && !off("buffering"),
        read_ahead: read_ahead_of(scope, ctx, !grpc && !off("buffering")),
        read_ahead_limit: scope
            .first(ctx, "proxy_read_ahead_limit")
            .and_then(|d| d.arg(0))
            .and_then(crate::content::parse_size)
            .unwrap_or(READ_AHEAD_LIMIT_DEFAULT),
        header_timeout: scope.first(ctx, "proxy_header_timeout").and_then(|d| d.arg(0)).and_then(parse_time).filter(|d| !d.is_zero()),
        sigalgs: sigalgs_of(scope, ctx),
        raw_public_keys: raw_keys_of(scope, ctx),
        ssl_verify: !off("ssl_verify"),
        ssl_ca: arg("ssl_trusted_certificate").and_then(|f| load_ca(f).ok().map(|c| (f.to_string(), c))),
        ssl_name: arg("ssl_name").map(str::to_string),
        client_cert,
        bind,
        next: NextUpstream::of(scope, ctx, read_timeout, p),
        grpc,
    };
    let port = if host.starts_with("unix:") {
        String::new()
    } else {
        host.rsplit_once(':').map(|(_, p)| p.to_string()).unwrap_or_else(|| if tls { "443".into() } else { "80".into() })
    };
    // classic: a unix socket upstream gets "Host: localhost"
    ctx.vars.insert("proxy_host".into(), if host.starts_with("unix:") { "localhost".into() } else { host.to_string() });
    ctx.vars.insert("proxy_port".into(), port);
    Ok(Some(t))
}

const HOP: &[&str] = &["connection", "keep-alive", "te", "transfer-encoding", "proxy-connection", "trailer"];

/// At most this many `Connection` options are honoured (bounded work per request).
const MAX_CONNECTION_OPTIONS: usize = 32;

/// Fields the client nominated as connection-specific in its `Connection` header (RFC 9110 §7.6.1): a
/// proxy must not forward them (upstream advisory GHSA-vx4q-2c55-cvmg). `upgrade` stays forwarded
/// (websocket handshakes without an explicit `proxy_set_header Upgrade`, as before); the standard
/// hop-by-hop fields are dropped anyway. Lowercase names.
fn connection_nominated(client: &RequestHeader) -> Vec<String> {
    client
        .headers
        .get_all("connection")
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(|t| String::from_utf8_lossy(t.trim_ascii()).to_ascii_lowercase())
        .filter(|t| !t.is_empty() && t != "upgrade" && t != "close" && !HOP.contains(&t.as_str()))
        .take(MAX_CONNECTION_OPTIONS)
        .collect()
}

/// Builds the upstream request from the client request header.
pub fn upstream_request(ctx: &mut Ctx, scope: &Scope, t: &Target, client: &RequestHeader) -> Result<RequestHeader, String> {
    // proxy_method: another method for the upstream (variables allowed; empty = the client's)
    let method = match scope.first(ctx, "proxy_method").and_then(|d| d.arg(0)).filter(|_| !t.grpc).map(str::to_string) {
        Some(m) => Some(Template::new(&m).eval(ctx)).filter(|m| !m.is_empty()).unwrap_or_else(|| ctx.method.clone()),
        None => ctx.method.clone(),
    };
    let mut req = RequestHeader::build(method.as_str(), t.request_uri.as_bytes(), None).map_err(|e| e.to_string())?;
    let p = if t.grpc { "grpc_" } else { "proxy_" };
    // proxy_set_header: configured list (innermost level) + defaults Host/Connection unless overridden.
    // grpc_set_header: the default :authority is the client's host; no Connection (HTTP/2).
    let mut sets: Vec<(String, String)> = Vec::new();
    for d in scope.get(ctx, &format!("{p}set_header")) {
        if let (Some(n), Some(v)) = (d.arg(0), d.arg(1)) {
            sets.push((n.to_string(), v.to_string()));
        }
    }
    if !sets.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
        sets.insert(0, ("Host".into(), if t.grpc { "$host" } else { "$proxy_host" }.into()));
    }
    if !t.grpc && !sets.iter().any(|(n, _)| n.eq_ignore_ascii_case("connection")) {
        sets.push(("Connection".into(), "close".into()));
    }
    let pass_headers = scope.first(ctx, &format!("{p}pass_request_headers")).and_then(|d| d.arg(0)) != Some("off");
    let mut evaluated = Vec::with_capacity(sets.len());
    for (n, v) in &sets {
        evaluated.push((n.clone(), Template::new(v).eval(ctx)));
    }
    for (n, v) in &evaluated {
        if !v.is_empty() {
            req.append_header(n.clone(), v.as_str()).map_err(|e| e.to_string())?;
        }
    }
    if pass_headers {
        let nominated = connection_nominated(client);
        // `Upgrade: h2c` is between the client and the edge (RFC 9113 §3.1): never asked of the upstream
        let h2c_only =
            client.headers.get_all("upgrade").iter().flat_map(|v| v.as_bytes().split(|b| *b == b',')).all(|t| t.trim_ascii().eq_ignore_ascii_case(b"h2c"));
        let mut cookie_done = false;
        for (name, value) in client.headers.iter() {
            let ln = name.as_str();
            if HOP.contains(&ln)
                || ln == "content-length"
                || ln == "http2-settings"
                || (ln == "upgrade" && h2c_only)
                || nominated.iter().any(|n| n == ln)
                || sets.iter().any(|(n, _)| n.eq_ignore_ascii_case(ln))
            {
                continue;
            }
            if ln == "cookie" {
                // HTTP/2 and HTTP/3 clients split cookies into several fields; an HTTP/1.1 upstream
                // must get one `Cookie` header joined with "; " (RFC 9113 §8.2.3, RFC 9114 §4.2.1;
                // upstream issues #892, #189).
                if !cookie_done {
                    cookie_done = true;
                    let all: Vec<&[u8]> = client.headers.get_all("cookie").iter().map(|v| v.as_bytes()).collect();
                    if all.len() == 1 {
                        req.append_header(name.clone(), value.clone()).map_err(|e| e.to_string())?;
                    } else {
                        let joined = all.join(&b"; "[..]);
                        let v = http::HeaderValue::from_bytes(&joined).map_err(|e| e.to_string())?;
                        req.append_header("Cookie", v).map_err(|e| e.to_string())?;
                    }
                }
                continue;
            }
            req.append_header(name.clone(), value.clone()).map_err(|e| e.to_string())?;
        }
    }
    // module request_header changes win over the client's fields and proxy_set_header (framing fields excepted)
    for (n, v) in &ctx.req_edits {
        if HOP.contains(&n.as_str()) || n == "content-length" || n == "host" {
            continue;
        }
        req.remove_header(n.as_str());
        if !v.is_empty() {
            req.append_header(n.clone(), v.as_str()).map_err(|e| e.to_string())?;
        }
    }
    // OpenTelemetry context injection (otel_trace_context inject / propagate): the edge's CLIENT span is the parent
    if let Some((tp, ts)) = crate::otel::upstream_traceparent(ctx) {
        req.remove_header("tracestate");
        req.insert_header("traceparent", tp).map_err(|e| e.to_string())?;
        if !ts.is_empty() {
            req.insert_header("tracestate", ts).map_err(|e| e.to_string())?;
        }
    }
    if let Some(cl) = client.headers.get("content-length") {
        req.insert_header("Content-Length", cl.clone()).map_err(|e| e.to_string())?;
    } else if client.headers.get("transfer-encoding").is_some() && !t.grpc {
        req.insert_header("Transfer-Encoding", "chunked").map_err(|e| e.to_string())?;
    }
    if t.grpc {
        // gRPC over HTTP/2 needs `TE: trailers` (a hop-by-hop field otherwise dropped)
        req.insert_header("TE", "trailers").map_err(|e| e.to_string())?;
    }
    Ok(req)
}

/// Largest upstream body chunk read at once (HTTP/1 read buffer; HTTP/2 DATA frames are smaller).
pub const READ_AHEAD_CHUNK: u64 = 32 * 1024;
/// Upper bound of the read-ahead (chunks): 1024 × 32 KiB = 32 MiB per response.
const READ_AHEAD_MAX: usize = 1024;

/// `proxy_buffering on` + `proxy_buffers <number> <size>`: the read-ahead depth in chunks (see [`Target::read_ahead`]).
fn read_ahead_of(scope: &Scope, ctx: &Ctx, buffering: bool) -> usize {
    let d = scope.first(ctx, "proxy_buffers").filter(|_| buffering);
    read_ahead(d.and_then(|d| Some((d.arg(0)?.parse::<u64>().ok()?, crate::content::parse_size(d.arg(1)?)?))))
}

/// Default `proxy_read_ahead_limit`: 256 MiB for the whole process.
pub const READ_AHEAD_LIMIT_DEFAULT: u64 = 256 << 20;
/// Read-ahead bytes granted to responses in flight (metric `hitechcloud_edge_proxy_read_ahead_bytes`).
pub static READ_AHEAD_RESERVED: AtomicU64 = AtomicU64::new(0);
/// Responses that kept the default depth because the budget was used up
/// (metric `hitechcloud_edge_proxy_read_ahead_limited_total`).
pub static READ_AHEAD_LIMITED: AtomicU64 = AtomicU64::new(0);

/// Read-ahead taken from the process-wide budget; given back when dropped (end of the request or a retry).
#[derive(Debug)]
pub struct ReadAheadGrant(u64);

impl Drop for ReadAheadGrant {
    fn drop(&mut self) {
        READ_AHEAD_RESERVED.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// The pipe depth for this response: `want` chunks if the extra bytes fit in the budget `limit`, else the default.
pub fn grant_read_ahead(want: usize, limit: u64) -> (usize, Option<ReadAheadGrant>) {
    let base = pingora::proxy::TASK_BUFFER_SIZE;
    if want <= base {
        return (base, None);
    }
    let bytes = (want - base) as u64 * READ_AHEAD_CHUNK;
    match READ_AHEAD_RESERVED.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(bytes).filter(|t| *t <= limit)) {
        Ok(_) => (want, Some(ReadAheadGrant(bytes))),
        Err(_) => {
            READ_AHEAD_LIMITED.fetch_add(1, Ordering::Relaxed);
            (base, None)
        }
    }
}

/// Read-ahead depth for `proxy_buffers <number> <size>` (None: off or not set → the default pipe depth).
fn read_ahead(buffers: Option<(u64, u64)>) -> usize {
    let base = pingora::proxy::TASK_BUFFER_SIZE;
    match buffers {
        Some((n, size)) => (n.saturating_mul(size).div_ceil(READ_AHEAD_CHUNK) as usize).clamp(base, READ_AHEAD_MAX),
        None => base,
    }
}

/// The response must not be held back: `proxy_buffering off`, `X-Accel-Buffering: no` from the upstream, or a
/// server-sent event stream. Set before the upstream headers are hidden; read by the compression module marker.
pub const UNBUFFERED_VAR: &str = "\0unbuffered";

const DEFAULT_HIDE: &[&str] = &["date", "server", "x-pad", "x-accel-expires", "x-accel-redirect", "x-accel-limit-rate", "x-accel-buffering", "x-accel-charset"];

/// `alt_svc auto | off | "<value>"` (default off): advertises HTTP/3 when the response has no `Alt-Svc` yet;
/// `auto` uses the port of the server's `quic` listen.
fn alt_svc(ctx: &Ctx, scope: &Scope, resp: &mut ResponseHeader) {
    let Some(v) = scope.first(ctx, "alt_svc").and_then(|d| d.arg(0)) else { return };
    if v == "off" || resp.headers.contains_key("alt-svc") {
        return;
    }
    let value = if v == "auto" {
        match ctx.server.listens.iter().find(|l| l.quic) {
            Some(l) => format!("h3=\":{}\"; ma=86400", l.addr.port()),
            None => return,
        }
    } else {
        v.to_string()
    };
    let _ = resp.insert_header("Alt-Svc", value);
}

/// Statuses for which add_header applies without "always".
fn add_header_status(s: u16) -> bool {
    matches!(s, 200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308)
}

/// Upstream response → client response headers.
pub fn upstream_response(ctx: &mut Ctx, scope: &Scope, t: &Target, resp: &mut ResponseHeader) {
    let accel_no = resp.headers.get("x-accel-buffering").and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("no"));
    if !t.buffering || accel_no {
        ctx.vars.insert(UNBUFFERED_VAR.into(), "1".into());
    }
    if let Some(c) = ctx.vars.remove(STICKY_VAR) {
        let _ = resp.append_header("Set-Cookie", c);
    }
    // X-Accel-Limit-Rate: limit_rate of this response (bytes per second), unless ignored
    if let Some(v) = resp.headers.get("x-accel-limit-rate").and_then(|v| v.to_str().ok()) {
        let ignored = scope
            .get(ctx, &format!("{}ignore_headers", if t.grpc { "grpc_" } else { "proxy_" }))
            .iter()
            .flat_map(|d| d.args.iter())
            .any(|a| a.eq_ignore_ascii_case("X-Accel-Limit-Rate"));
        if !ignored {
            ctx.upstream_limit_rate = if v.trim().eq_ignore_ascii_case("off") { Some(0) } else { v.trim().parse().ok() };
        }
    }
    ctx.resp.upstream_headers = resp.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let p = if t.grpc { "grpc_" } else { "proxy_" };
    let mut hide: Vec<String> = DEFAULT_HIDE.iter().map(|s| s.to_string()).collect();
    for d in scope.get(ctx, &format!("{p}hide_header")) {
        if let Some(h) = d.arg(0) {
            hide.push(h.to_ascii_lowercase());
        }
    }
    for d in scope.get(ctx, &format!("{p}pass_header")) {
        if let Some(h) = d.arg(0) {
            hide.retain(|x| !x.eq_ignore_ascii_case(h));
        }
    }
    for h in &hide {
        resp.remove_header(h.as_str());
    }
    // proxy_redirect
    if let Some(loc) = resp.headers.get("location").and_then(|v| v.to_str().ok()).map(str::to_string) {
        let rules: Vec<crate::conf::parse::Directive> = scope.get(ctx, "proxy_redirect").into_iter().cloned().collect();
        let mut out = None;
        if rules.is_empty() || rules.iter().any(|d| d.arg(0) == Some("default")) {
            let (pat, rep) = if t.uri_part.is_empty() {
                (format!("{}/", t.url_prefix), "/".to_string())
            } else {
                (format!("{}{}", t.url_prefix, t.uri_part), scope.location().map(|l| l.pattern.clone()).unwrap_or_default())
            };
            if let Some(rest) = loc.strip_prefix(&pat) {
                out = Some(format!("{rep}{rest}"));
            }
        }
        if out.is_none() && !rules.iter().any(|d| d.arg(0) == Some("off")) {
            for d in &rules {
                if let (Some(a), Some(b)) = (d.arg(0), d.arg(1)) {
                    let a = Template::new(a).eval(ctx);
                    if let Some(rest) = loc.strip_prefix(&a) {
                        out = Some(format!("{}{rest}", Template::new(b).eval(ctx)));
                        break;
                    }
                }
            }
        }
        if let Some(v) = out {
            let _ = resp.insert_header("Location", v);
        }
    }
    super::cookie::rewrite(ctx, scope, resp);
    finish_headers(ctx, scope, resp);
}

/// Headers classic adds to every response it sends (Server, Date) + add_header.
pub fn finish_headers(ctx: &mut Ctx, scope: &Scope, resp: &mut ResponseHeader) {
    if let Some(o) = ctx.status_override {
        let _ = resp.set_status(o);
    }
    for (n, v) in std::mem::take(&mut ctx.extra_headers) {
        let _ = resp.insert_header(n, v);
    }
    let _ = resp.insert_header("Server", "hitechcloud-edge");
    let _ = resp.insert_header("Date", httpdate::fmt_http_date(std::time::SystemTime::now()));
    let status = resp.status.as_u16();
    let adds: Vec<crate::conf::parse::Directive> = scope.get(ctx, "add_header").into_iter().cloned().collect();
    for d in adds {
        let (Some(n), Some(v)) = (d.arg(0), d.arg(1)) else { continue };
        let always = d.arg(2) == Some("always");
        if !always && !add_header_status(status) {
            continue;
        }
        let v = Template::new(v).eval(ctx);
        if v.is_empty() {
            continue;
        }
        // Framing headers are single-valued: a duplicate Content-Length breaks HTTP/2 (and is a smuggling risk).
        if n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding") {
            let _ = resp.insert_header(n.to_string(), v);
        } else {
            let _ = resp.append_header(n.to_string(), v);
        }
    }
    alt_svc(ctx, scope, resp);
    crate::ext::response_headers(ctx, scope, resp);
    // 1xx/204/304 carry no body: no Content-Length / Transfer-Encoding (RFC 9110 §8.6, RFC 9113 §8.1.1).
    if status == 204 || status == 304 || status < 200 {
        resp.remove_header("Content-Length");
        resp.remove_header("Transfer-Encoding");
    }
    // charset: append "; charset=X" to text types without one (classic charset_types defaults).
    if let Some(cs) = scope.first(ctx, "charset").and_then(|d| d.arg(0)).filter(|c| *c != "off").map(str::to_string) {
        if let Some(ct) = resp.headers.get("content-type").and_then(|v| v.to_str().ok()).map(str::to_string) {
            let base = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            let types: Vec<String> = scope.first(ctx, "charset_types").map(|d| d.args.clone()).unwrap_or_else(|| {
                ["text/html", "text/xml", "text/plain", "text/vnd.wap.wml", "application/javascript", "application/rss+xml"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            });
            if !ct.to_ascii_lowercase().contains("charset=") && types.iter().any(|t| t == "*" || *t == base) {
                let _ = resp.insert_header("Content-Type", format!("{ct}; charset={cs}"));
            }
        }
    }
    crate::waf_module::mark(ctx, resp);
    crate::subfilter::mark(ctx, scope, resp);
    crate::compress::mark(ctx, scope, resp);
    ctx.resp.status = status;
    ctx.resp.headers = resp.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_ahead_budget() {
        let base = pingora::proxy::TASK_BUFFER_SIZE;
        assert_eq!(grant_read_ahead(base, 0).0, base, "default depth needs no budget");
        let limit = READ_AHEAD_RESERVED.load(Ordering::Relaxed) + 100 * READ_AHEAD_CHUNK;
        let (d1, g1) = grant_read_ahead(base + 60, limit);
        assert_eq!(d1, base + 60);
        let (d2, g2) = grant_read_ahead(base + 60, limit);
        assert_eq!((d2, g2.is_none()), (base, true), "over the budget: default depth");
        drop(g1);
        let (d3, g3) = grant_read_ahead(base + 60, limit);
        assert_eq!(d3, base + 60, "budget given back on drop");
        drop(g3);
    }

    #[test]
    fn read_ahead_depth() {
        assert_eq!(read_ahead(None), 4);
        assert_eq!(read_ahead(Some((8, 4096))), 4, "classic default buffers: unchanged depth");
        assert_eq!(read_ahead(Some((128, 32 << 10))), 128, "4 MiB");
        assert_eq!(read_ahead(Some((147, 32 << 10))), 147);
        assert_eq!(read_ahead(Some((u64::MAX, 1 << 20))), READ_AHEAD_MAX);
    }

    #[test]
    fn next_upstream_policy() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let d = NextUpstream::default();
        assert!(d.retry_error(Fail::Error, true, "GET") && d.retry_error(Fail::Timeout, true, "GET") && !d.retry_error(Fail::InvalidHeader, true, "GET"));
        assert!(!d.retry_error(Fail::Error, true, "POST") && d.retry_error(Fail::Error, false, "POST"), "POST only before it was sent");
        assert!(!d.retry_status(502, "GET"));
        let n = NextUpstream::parse(&a(&["error", "http_502", "http_503", "non_idempotent"])).unwrap();
        assert!(!n.retry_error(Fail::Timeout, false, "GET") && n.retry_status(503, "POST") && !n.retry_status(500, "GET"));
        let off = NextUpstream::parse(&a(&["off"])).unwrap();
        assert!(!off.retry_error(Fail::Error, false, "GET"));
        assert!(NextUpstream::parse(&a(&["http_418"])).is_err() && NextUpstream::parse(&a(&["off", "error"])).is_err());
        let t = NextUpstream { tries: Some(2), time: Some(Duration::from_secs(60)), ..Default::default() };
        let now = std::time::Instant::now();
        assert!(t.allow(1, 7, now).is_ok() && t.allow(2, 7, now) == Err(Limit::Tries));
        let z = NextUpstream { time: Some(Duration::from_millis(1)), ..Default::default() };
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(z.allow(1, 7, now), Err(Limit::Timeout));
    }

    #[test]
    fn next_upstream_default_limits() {
        let now = std::time::Instant::now();
        let d = NextUpstream::default();
        // not set: the number of peers, at most 3 attempts
        assert_eq!((d.max_tries(1), d.max_tries(2), d.max_tries(7)), (1, 2, 3));
        assert!(d.allow(2, 7, now).is_ok() && d.allow(3, 7, now) == Err(Limit::Tries));
        assert_eq!(d.allow(2, 2, now), Err(Limit::Peers));
        // explicit 0: unlimited, i.e. every peer once
        let all = NextUpstream { tries: Some(0), ..Default::default() };
        assert!(all.allow(6, 7, now).is_ok() && all.allow(7, 7, now) == Err(Limit::Peers));
        // more tries than peers never sends a request twice to the same peer
        assert_eq!(NextUpstream { tries: Some(10), ..Default::default() }.max_tries(4), 4);
    }

    #[test]
    fn escaping() {
        assert_eq!(escape_uri("/a b/ü?#%"), "/a%20b/%C3%BC%3F%23%25");
        assert_eq!(escape_uri("/x-y_z.~:@!$&'()*+,;="), "/x-y_z.~:@!$&'()*+,;=");
    }

    #[test]
    fn connection_nominated_fields() {
        let mut c = RequestHeader::build("GET", b"/", None).unwrap();
        c.append_header("Connection", "keep-alive, X-Private-Hop").unwrap();
        c.append_header("Connection", " Upgrade ,x-other ,, close").unwrap();
        assert_eq!(connection_nominated(&c), vec!["x-private-hop".to_string(), "x-other".to_string()]);
        let mut many = RequestHeader::build("GET", b"/", None).unwrap();
        many.append_header("Connection", (0..100).map(|i| format!("x-{i}")).collect::<Vec<_>>().join(",")).unwrap();
        assert_eq!(connection_nominated(&many).len(), MAX_CONNECTION_OPTIONS);
    }
}
