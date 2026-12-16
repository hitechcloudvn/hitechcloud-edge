//! First-party module `http.auth.oidc`: OpenID Connect relying party (authorization code flow with PKCE).
//!
//! - `oidc_provider <name> issuer=<url> client_id=<id> client_secret_file=<file> [scopes="openid email profile"]
//!   [redirect_path=<path|url>] [logout_path=<path>] [post_logout_redirect=<url|path>] [session_ttl=8h]
//!   [cookie=<name>] [token_auth=client_secret_basic|client_secret_post] [extra_auth_params=<a=b&c=d>]
//!   [discovery=<url>] [leeway=60s];` (http) — a provider. Its discovery document (default
//!   `<issuer>/.well-known/openid-configuration`) is fetched at the first request that needs it, kept and refreshed
//!   every hour (the last good document is kept when a refresh fails); its `jwks_uri` goes through the key cache of
//!   the JWT module (rotation on unknown `kid`).
//! - `oidc_cookie_key_file <file>;` (http) — 32-byte key (raw or base64) of the encrypted cookies. Without it a
//!   random key per process is used (warning): sessions do not survive a restart nor span processes.
//! - `auth_oidc <provider> | off;` (http, server, location) — requires a session. Browser navigations (GET/HEAD
//!   accepting `text/html`) without a valid session are redirected to the provider (code flow, PKCE S256, `state`,
//!   `nonce`; the transaction is kept in a short-lived encrypted cookie); other requests get 401.
//! - `auth_oidc_claim_header <Header> <claim>;` — a claim of the session into a request header for the upstream
//!   (removed when the claim is missing, so a client cannot forge it).
//! - `auth_oidc_require <claim> <value>…;` — the claim (string, or array of strings) must equal / contain one of
//!   the values, else 403. Several directives must all hold.
//!
//! The redirect and logout paths are answered by the module wherever `auth_oidc` applies. The session is one
//! cookie holding a JWE (`dir` / `A256GCM`, see [`super::jwe`]) of a bounded set of claims and its expiry; the
//! session claims are also variables `$oidc_claim_<name>`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use edge_api::{
    async_trait, Arity, ConfigDirective, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response,
    Scope,
};
use serde_json::{json, Map, Value};

use super::jwe;
use super::jwt;

pub fn module() -> Box<dyn Module> {
    Box::new(Oidc)
}

struct Oidc;

const HSL: Contexts = Contexts::HTTP_SERVER_LOCATION;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("oidc_provider", Contexts::HTTP, Arity::AtLeast(4)),
    DirectiveSpec::new("oidc_cookie_key_file", Contexts::HTTP, Arity::Exact(1)),
    DirectiveSpec::new("auth_oidc", HSL, Arity::Exact(1)),
    DirectiveSpec::new("auth_oidc_claim_header", HSL, Arity::Exact(2)),
    DirectiveSpec::new("auth_oidc_require", HSL, Arity::AtLeast(2)),
];

/// Claims kept in the session, besides those named by `auth_oidc_claim_header` / `auth_oidc_require`.
const DEFAULT_CLAIMS: &[&str] = &["sub", "email", "email_verified", "name", "preferred_username", "groups", "roles"];
const DEFAULT_REDIRECT: &str = "/.well-known/hitechcloud-edge/oidc/callback";
const DEFAULT_LOGOUT: &str = "/.well-known/hitechcloud-edge/oidc/logout";
/// Lifetime of a login transaction (redirect to the provider and back).
const TX_TTL: u64 = 600;
/// Largest session payload (JSON) before encryption: the cookie stays under 4 KiB.
const MAX_SESSION_JSON: usize = 2800;
const MAX_CLAIM_STRING: usize = 256;
const MAX_CLAIM_ARRAY: usize = 64;
const DISCOVERY_REFRESH: Duration = Duration::from_secs(3600);
/// Least time between two discovery attempts while no document is known.
const DISCOVERY_RETRY: Duration = Duration::from_secs(10);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const TX_TYPE: &str = "oidc-tx";
const SESSION_TYPE: &str = "oidc-session";

impl Module for Oidc {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new("http.auth.oidc", env!("CARGO_PKG_VERSION"), "auth_oidc: OpenID Connect login (code flow + PKCE, encrypted session cookie)")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        let mut providers = HashMap::new();
        for d in cx.http.iter().filter(|d| d.name == "oidc_provider") {
            let p = parse_provider(d, cx.conf_dir)?;
            if providers.contains_key(&p.name) {
                return Err(d.error(format!("duplicate \"oidc_provider\" \"{}\"", p.name)));
            }
            providers.insert(p.name.clone(), Arc::new(p));
        }
        let key_file = cx.http.iter().rev().find(|d| d.name == "oidc_cookie_key_file");
        let key = match key_file {
            Some(d) => {
                if providers.is_empty() {
                    log::warn!("\"oidc_cookie_key_file\" has no effect without \"oidc_provider\" in {}:{}", d.file, d.line);
                }
                let p = d.arg(0).unwrap_or("");
                let full = if p.starts_with('/') { p.to_string() } else { format!("{}/{p}", cx.conf_dir) };
                load_cookie_key(&full).map_err(|e| d.error(e))?
            }
            None => {
                if !providers.is_empty() {
                    log::warn!(
                        "no \"oidc_cookie_key_file\": OpenID Connect sessions use a random key of this process (lost on restart, not shared between processes)"
                    );
                }
                *process_key()
            }
        };
        Ok(Box::new(OidcInstance { providers, key: Arc::new(key), warned: Mutex::new(HashSet::new()) }))
    }
}

// --- configuration -----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenAuth {
    Basic,
    Post,
}

/// A configured OpenID provider and its discovered metadata.
struct Provider {
    name: String,
    issuer: String,
    discovery_url: String,
    client_id: String,
    client_secret: String,
    scopes: String,
    /// path of the redirect URI, and the whole URI when configured as an absolute URL
    redirect_path: String,
    redirect_url: Option<String>,
    logout_path: String,
    post_logout_redirect: Option<String>,
    session_ttl: u64,
    cookie: String,
    token_auth: TokenAuth,
    extra_auth_params: String,
    leeway: u64,
    /// claims referenced by `auth_oidc_claim_header` / `auth_oidc_require` (kept in the session)
    referenced: RwLock<Vec<String>>,
    meta: RwLock<Option<Arc<Meta>>>,
    fetched: Mutex<Option<Instant>>,
    gate: tokio::sync::Mutex<()>,
}

/// What the discovery document provides.
struct Meta {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks: Arc<jwt::Remote>,
    end_session_endpoint: Option<String>,
}

/// Whether a host is the local machine (`http://` URLs are accepted only for these: tests and local providers).
fn is_loopback(host: &str) -> bool {
    matches!(host.trim_start_matches('[').trim_end_matches(']'), "127.0.0.1" | "localhost" | "::1")
}

/// An `https://` URL, or `http://` to a loopback host.
fn check_url(u: &str) -> Result<http::Uri, String> {
    let uri: http::Uri = u.parse().map_err(|_| format!("invalid URL \"{u}\""))?;
    let host = uri.host().ok_or_else(|| format!("invalid URL \"{u}\" (no host)"))?;
    match uri.scheme_str() {
        Some("https") => Ok(uri),
        Some("http") if is_loopback(host) => Ok(uri),
        Some("http") => Err(format!("\"{u}\": http:// is accepted for loopback hosts only (use https://)")),
        _ => Err(format!("invalid URL \"{u}\" (https:// expected)")),
    }
}

fn valid_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_provider(d: &ConfigDirective, conf_dir: &str) -> Result<Provider, ConfigError> {
    let name = d.arg(0).unwrap_or("").to_string();
    if !valid_token(&name) {
        return Err(d.error(format!("invalid provider name \"{name}\" in \"oidc_provider\" (letters, digits, _ and -)")));
    }
    let mut kv: HashMap<&str, &str> = HashMap::new();
    for a in &d.args[1..] {
        let (k, v) = a.split_once('=').ok_or_else(|| d.error(format!("invalid parameter \"{a}\" in \"oidc_provider\"")))?;
        const KNOWN: &[&str] = &[
            "issuer",
            "client_id",
            "client_secret_file",
            "scopes",
            "redirect_path",
            "logout_path",
            "post_logout_redirect",
            "session_ttl",
            "cookie",
            "token_auth",
            "extra_auth_params",
            "discovery",
            "leeway",
        ];
        if !KNOWN.contains(&k) || kv.insert(k, v).is_some() {
            return Err(d.error(format!("invalid or repeated parameter \"{k}\" in \"oidc_provider\"")));
        }
    }
    let need = |k: &str| kv.get(k).copied().filter(|v| !v.is_empty()).ok_or_else(|| d.error(format!("\"oidc_provider\" needs \"{k}=\"")));
    let err = |e: String| d.error(format!("{e} in \"oidc_provider\""));
    let issuer = need("issuer")?.to_string();
    check_url(&issuer).map_err(err)?;
    let discovery_url = match kv.get("discovery") {
        Some(u) => u.to_string(),
        None => format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/')),
    };
    check_url(&discovery_url).map_err(err)?;
    let client_id = need("client_id")?.to_string();
    let secret_path = need("client_secret_file")?;
    let full = if secret_path.starts_with('/') { secret_path.to_string() } else { format!("{conf_dir}/{secret_path}") };
    let client_secret = std::fs::read_to_string(&full).map_err(|e| err(format!("cannot read \"{full}\": {e}")))?.trim().to_string();
    if client_secret.is_empty() {
        return Err(err(format!("empty client secret in \"{full}\"")));
    }
    let scopes = kv.get("scopes").copied().unwrap_or("openid email profile").split_whitespace().collect::<Vec<_>>().join(" ");
    if !scopes.split(' ').any(|s| s == "openid") {
        return Err(err("\"scopes\" must contain \"openid\"".into()));
    }
    let (redirect_path, redirect_url) = match kv.get("redirect_path").copied().unwrap_or(DEFAULT_REDIRECT) {
        p if p.starts_with('/') => (p.to_string(), None),
        u => {
            let uri: http::Uri = u.parse().map_err(|_| err(format!("invalid \"redirect_path\" \"{u}\"")))?;
            let host = uri.host().ok_or_else(|| err(format!("invalid \"redirect_path\" \"{u}\"")))?.to_string();
            match uri.scheme_str() {
                Some("https") => {}
                Some("http") => {
                    if !is_loopback(&host) {
                        log::warn!(
                            "oidc_provider \"{name}\": redirect \"{u}\" is plain http: the session cookie is sent without the Secure flag in {}:{}",
                            d.file,
                            d.line
                        );
                    }
                }
                _ => return Err(err(format!("invalid \"redirect_path\" \"{u}\" (a path or an http(s) URL)"))),
            }
            (uri.path().to_string(), Some(u.to_string()))
        }
    };
    let logout_path = kv.get("logout_path").copied().unwrap_or(DEFAULT_LOGOUT).to_string();
    if !logout_path.starts_with('/') || logout_path == redirect_path {
        return Err(err(format!("invalid \"logout_path\" \"{logout_path}\"")));
    }
    let post_logout_redirect = match kv.get("post_logout_redirect") {
        None => None,
        Some(p) if p.starts_with('/') && !p.starts_with("//") => Some(p.to_string()),
        Some(u) => {
            let uri: http::Uri = u.parse().map_err(|_| err(format!("invalid \"post_logout_redirect\" \"{u}\"")))?;
            if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none() {
                return Err(err(format!("invalid \"post_logout_redirect\" \"{u}\"")));
            }
            Some(u.to_string())
        }
    };
    let time = |k: &str, default: u64| match kv.get(k) {
        None => Ok(default),
        Some(v) => crate::proxy::upstream::parse_time(v).map(|t| t.as_secs()).ok_or_else(|| err(format!("invalid \"{k}\" \"{v}\""))),
    };
    let session_ttl = time("session_ttl", 8 * 3600)?;
    if session_ttl == 0 {
        return Err(err("\"session_ttl\" must be at least 1s".into()));
    }
    let leeway = time("leeway", 60)?;
    let cookie = kv.get("cookie").map(|c| c.to_string()).unwrap_or_else(|| format!("edge_oidc_{name}"));
    if !valid_token(&cookie) {
        return Err(err(format!("invalid cookie name \"{cookie}\"")));
    }
    let token_auth = match kv.get("token_auth").copied() {
        None | Some("client_secret_basic") => TokenAuth::Basic,
        Some("client_secret_post") => TokenAuth::Post,
        Some(v) => return Err(err(format!("invalid \"token_auth\" \"{v}\" (client_secret_basic or client_secret_post)"))),
    };
    let extra_auth_params = kv.get("extra_auth_params").copied().unwrap_or("").to_string();
    for pair in extra_auth_params.split('&').filter(|p| !p.is_empty()) {
        const RESERVED: &[&str] = &["response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"];
        let k = pair.split('=').next().unwrap_or("");
        if !pair.contains('=') || RESERVED.contains(&k) || pair.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'#') {
            return Err(err(format!("invalid \"extra_auth_params\" entry \"{pair}\"")));
        }
    }
    Ok(Provider {
        name,
        issuer,
        discovery_url,
        client_id,
        client_secret,
        scopes,
        redirect_path,
        redirect_url,
        logout_path,
        post_logout_redirect,
        session_ttl,
        cookie,
        token_auth,
        extra_auth_params,
        leeway,
        referenced: RwLock::new(Vec::new()),
        meta: RwLock::new(None),
        fetched: Mutex::new(None),
        gate: tokio::sync::Mutex::new(()),
    })
}

/// 32 bytes, raw or base64 (standard or URL-safe alphabet).
fn load_cookie_key(path: &str) -> Result<[u8; 32], String> {
    let raw = std::fs::read(path).map_err(|e| format!("cannot read \"{path}\": {e}"))?;
    if let Ok(k) = <[u8; 32]>::try_from(raw.as_slice()) {
        return Ok(k);
    }
    let text = String::from_utf8_lossy(&raw);
    let text = text.trim();
    let decoded = base64::engine::general_purpose::STANDARD.decode(text).or_else(|_| jwt::b64(text)).unwrap_or_default();
    <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| format!("\"{path}\" must hold a 32-byte key (raw or base64)"))
}

/// The random cookie key used without `oidc_cookie_key_file` (one per process, kept across reloads).
fn process_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut k = [0u8; 32];
        if aws_lc_rs::rand::fill(&mut k).is_err() {
            // aws-lc's generator does not fail on supported platforms; refuse to run with a predictable key
            panic!("random generator failed");
        }
        k
    })
}

struct OidcInstance {
    providers: HashMap<String, Arc<Provider>>,
    key: Arc<[u8; 32]>,
    /// load-time warnings already given (hooks are built for every server and location)
    warned: Mutex<HashSet<String>>,
}

impl OidcInstance {
    fn warn_once(&self, at: &ConfigDirective, msg: String) {
        if self.warned.lock().unwrap_or_else(|e| e.into_inner()).insert(format!("{}:{}:{msg}", at.file, at.line)) {
            log::warn!("{msg} in {}:{}", at.file, at.line);
        }
    }
}

impl Instance for OidcInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let active = scope.get("auth_oidc").filter(|d| d.arg(0) != Some("off"));
        let Some(d) = active else {
            for o in scope.own().iter().filter(|o| o.name == "auth_oidc_claim_header" || o.name == "auth_oidc_require") {
                self.warn_once(o, format!("\"{}\" has no effect without \"auth_oidc\"", o.name));
            }
            return Ok(None);
        };
        let name = d.arg(0).unwrap_or("");
        let p = self.providers.get(name).ok_or_else(|| d.error(format!("unknown OpenID provider \"{name}\" in \"auth_oidc\"")))?.clone();
        let mut referenced = Vec::new();
        let headers = scope
            .all("auth_oidc_claim_header")
            .into_iter()
            .map(|c| {
                let (h, claim) = (c.arg(0).unwrap_or(""), c.arg(1).unwrap_or(""));
                http::HeaderName::from_bytes(h.as_bytes()).map_err(|_| c.error(format!("invalid header name \"{h}\"")))?;
                referenced.push(claim.to_string());
                Ok((h.to_string(), claim.to_string()))
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        let require = scope
            .all("auth_oidc_require")
            .into_iter()
            .map(|c| {
                referenced.push(c.args[0].clone());
                (c.args[0].clone(), c.args[1..].to_vec())
            })
            .collect();
        {
            let mut r = p.referenced.write().unwrap_or_else(|e| e.into_inner());
            for c in referenced {
                if !DEFAULT_CLAIMS.contains(&c.as_str()) && !r.contains(&c) {
                    r.push(c);
                }
            }
        }
        // without TLS and without an absolute https redirect the session cookie cannot be Secure
        let listens = scope.all("listen");
        let tls = listens.iter().any(|l| l.args.iter().any(|a| a == "ssl" || a == "quic"));
        let public = listens.iter().any(|l| {
            let addr = l.arg(0).unwrap_or("");
            let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(if addr.bytes().all(|b| b.is_ascii_digit()) { "*" } else { addr });
            !is_loopback(host)
        });
        if !tls && public && p.redirect_url.is_none() {
            self.warn_once(d, format!("\"auth_oidc {name}\" on a server without TLS: the session cookie is sent without the Secure flag"));
        }
        Ok(Some(Arc::new(OidcHooks { p, key: self.key.clone(), headers, require })))
    }
}

// --- metrics ------------------------------------------------------------------------------------------------------

static STARTED: AtomicU64 = AtomicU64::new(0);
static SUCCEEDED: AtomicU64 = AtomicU64::new(0);
static LOGOUTS: AtomicU64 = AtomicU64::new(0);
/// Login failures by [`Failure`].
static FAILED: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
/// Session checks: valid, missing, invalid, expired, forbidden.
static SESSIONS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
/// Fetch errors: discovery, JWKS.
static FETCH_ERRORS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

const FAILURE_NAMES: [&str; 6] = ["state", "provider_error", "token_endpoint", "id_token", "nonce", "discovery"];
const SESSION_NAMES: [&str; 5] = ["valid", "missing", "invalid", "expired", "forbidden"];

/// Prometheus lines of the module.
pub fn prometheus(o: &mut String) {
    use std::fmt::Write;
    let l = |a: &AtomicU64| a.load(Relaxed);
    let _ = writeln!(o, "# TYPE hitechcloud_edge_oidc_logins_started_total counter\nhitechcloud_edge_oidc_logins_started_total {}", l(&STARTED));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_oidc_logins_succeeded_total counter\nhitechcloud_edge_oidc_logins_succeeded_total {}", l(&SUCCEEDED));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_oidc_logins_failed_total counter");
    for (i, r) in FAILURE_NAMES.iter().enumerate() {
        let _ = writeln!(o, "hitechcloud_edge_oidc_logins_failed_total{{reason=\"{r}\"}} {}", l(&FAILED[i]));
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_oidc_sessions_total counter");
    for (i, r) in SESSION_NAMES.iter().enumerate() {
        let _ = writeln!(o, "hitechcloud_edge_oidc_sessions_total{{result=\"{r}\"}} {}", l(&SESSIONS[i]));
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_oidc_logouts_total counter\nhitechcloud_edge_oidc_logouts_total {}", l(&LOGOUTS));
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_oidc_fetch_errors_total counter\nhitechcloud_edge_oidc_fetch_errors_total{{kind=\"discovery\"}} {}\nhitechcloud_edge_oidc_fetch_errors_total{{kind=\"jwks\"}} {}",
        l(&FETCH_ERRORS[0]),
        l(&FETCH_ERRORS[1])
    );
}

/// Why a login failed (metrics label, response).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    State,
    ProviderError,
    TokenEndpoint,
    IdToken,
    Nonce,
    Discovery,
}

impl Failure {
    fn status(self) -> u16 {
        match self {
            Failure::State => 400,
            Failure::ProviderError | Failure::IdToken | Failure::Nonce => 401,
            Failure::TokenEndpoint | Failure::Discovery => 502,
        }
    }
}

// --- discovery ----------------------------------------------------------------------------------------------------

impl Provider {
    /// The discovery metadata: fetched when unknown or older than [`DISCOVERY_REFRESH`]; a failed refresh keeps the
    /// last good document.
    async fn meta(&self) -> Result<Arc<Meta>, String> {
        let current = self.meta.read().unwrap_or_else(|e| e.into_inner()).clone();
        let age = || self.fetched.lock().unwrap_or_else(|e| e.into_inner()).map(|t| t.elapsed());
        let due = |current: &Option<Arc<Meta>>| match age() {
            None => true,
            Some(a) => a >= DISCOVERY_REFRESH || (current.is_none() && a >= DISCOVERY_RETRY),
        };
        if !due(&current) {
            return current.ok_or_else(|| "discovery failed recently".into());
        }
        let _g = self.gate.lock().await;
        let current = self.meta.read().unwrap_or_else(|e| e.into_inner()).clone();
        if !due(&current) {
            return current.ok_or_else(|| "discovery failed recently".into());
        }
        *self.fetched.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        match self.fetch_meta().await {
            Ok(m) => {
                let m = Arc::new(m);
                *self.meta.write().unwrap_or_else(|e| e.into_inner()) = Some(m.clone());
                Ok(m)
            }
            Err(e) => {
                FETCH_ERRORS[0].fetch_add(1, Relaxed);
                log::error!("oidc_provider \"{}\": discovery {}: {e}", self.name, crate::httpc::redact(&self.discovery_url));
                current.ok_or(e)
            }
        }
    }

    async fn fetch_meta(&self) -> Result<Meta, String> {
        let client = crate::httpc::client()?;
        let req = http::Request::get(&self.discovery_url)
            .header("accept", "application/json")
            .header("user-agent", "hitechcloud-edge-oidc")
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .map_err(|e| e.to_string())?;
        let r = crate::httpc::send(client, req, FETCH_TIMEOUT, 512 << 10).await?;
        if r.status != 200 {
            return Err(format!("status {}", r.status));
        }
        let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("invalid JSON: {e}"))?;
        let s = |k: &str| v.get(k).and_then(Value::as_str);
        // OpenID Connect Discovery §4.3: the document's issuer must be the configured one exactly
        if s("issuer") != Some(self.issuer.as_str()) {
            return Err(format!("issuer {:?} does not match the configured issuer", s("issuer").unwrap_or("")));
        }
        let url = |k: &str| -> Result<String, String> {
            let u = s(k).ok_or_else(|| format!("no \"{k}\""))?;
            check_url(u)?;
            Ok(u.to_string())
        };
        let jwks_uri = url("jwks_uri")?;
        Ok(Meta {
            authorization_endpoint: url("authorization_endpoint")?,
            token_endpoint: url("token_endpoint")?,
            jwks: jwt::remote(&jwks_uri, DISCOVERY_REFRESH),
            end_session_endpoint: s("end_session_endpoint").map(|_| url("end_session_endpoint")).transpose()?,
        })
    }
}

// --- helpers -------------------------------------------------------------------------------------------------------

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A random base64url string of `n` bytes of entropy (state, nonce, PKCE verifier).
fn random_token(n: usize) -> Result<String, String> {
    let mut b = vec![0u8; n];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| "random generator failed".to_string())?;
    Ok(b64url(&b))
}

/// Percent-encoding of a URL query component (RFC 3986 unreserved characters kept).
fn pct(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Decoding of a form / query component (`+` is a space).
fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = |c: u8| (c as char).to_digit(16);
                match (hex(b[i + 1]), hex(b[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| unpct(k) == name).map(|(_, v)| unpct(v))
}

/// The page to return to after login: a same-origin path, never another site (`//host`, `/\host`, absolute URLs
/// and control characters give `/`).
fn safe_target(uri: &str) -> String {
    let ok = uri.starts_with('/')
        && !uri.starts_with("//")
        && !uri.starts_with("/\\")
        && uri.len() <= 2048
        && !uri.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'\\');
    if ok {
        uri.to_string()
    } else {
        "/".to_string()
    }
}

/// Values of the cookie `name` in every `Cookie` header field.
fn cookie_values(x: &dyn Exchange, name: &str) -> Vec<String> {
    x.request_headers()
        .into_iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| {
            v.split(';').map(str::trim).filter_map(|c| c.split_once('=')).filter(|(k, _)| *k == name).map(|(_, v)| v.to_string()).collect::<Vec<_>>()
        })
        .collect()
}

/// The `Cookie` header without the cookie `name` (the session is not passed to the upstream).
fn strip_cookie(x: &dyn Exchange, name: &str) -> Option<String> {
    let all: Vec<&str> = x.request_headers().into_iter().filter(|(n, _)| n.eq_ignore_ascii_case("cookie")).map(|(_, v)| v).collect();
    if all.is_empty() {
        return None;
    }
    let kept: Vec<&str> = all.iter().flat_map(|v| v.split(';')).map(str::trim).filter(|c| !c.is_empty() && c.split('=').next() != Some(name)).collect();
    Some(kept.join("; "))
}

/// A claim as text: strings as they are, arrays comma-joined, other values as JSON.
fn claim_text(v: &Value) -> Option<String> {
    jwt::claim(v, &[])
}

/// A claim made small for the session cookie: strings and array entries cut to [`MAX_CLAIM_STRING`] bytes, at most
/// [`MAX_CLAIM_ARRAY`] array entries, objects dropped (None).
fn bounded(v: &Value) -> Option<Value> {
    let cut = |s: &str| {
        let mut end = s.len().min(MAX_CLAIM_STRING);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        Value::String(s[..end].to_string())
    };
    match v {
        Value::String(s) => Some(cut(s)),
        Value::Number(_) | Value::Bool(_) => Some(v.clone()),
        Value::Array(a) => Some(Value::Array(
            a.iter()
                .filter_map(|x| match x {
                    Value::String(s) => Some(cut(s)),
                    Value::Number(_) | Value::Bool(_) => Some(x.clone()),
                    _ => None,
                })
                .take(MAX_CLAIM_ARRAY)
                .collect(),
        )),
        _ => None,
    }
}

/// The claims kept in a session, within [`MAX_SESSION_JSON`] bytes: the largest array is halved, then the largest
/// claim other than `sub` dropped, until it fits.
fn session_claims(claims: &Map<String, Value>, referenced: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for name in DEFAULT_CLAIMS.iter().copied().chain(referenced.iter().map(String::as_str)) {
        if let Some(v) = claims.get(name).and_then(bounded) {
            out.insert(name.to_string(), v);
        }
    }
    let size = |m: &Map<String, Value>| Value::Object(m.clone()).to_string().len();
    while size(&out) > MAX_SESSION_JSON {
        let largest = |arrays: bool| {
            out.iter()
                .filter(|(k, v)| *k != "sub" && (!arrays || v.as_array().is_some_and(|a| a.len() > 1)))
                .max_by_key(|(_, v)| v.to_string().len())
                .map(|(k, _)| k.clone())
        };
        if let Some(k) = largest(true) {
            if let Some(Value::Array(a)) = out.get_mut(&k) {
                a.truncate(a.len() / 2);
            }
        } else if let Some(k) = largest(false) {
            out.remove(&k);
        } else {
            break;
        }
    }
    out
}

/// Seals a payload into an encrypted cookie value of type `typ`.
fn seal(key: &[u8; 32], typ: &str, payload: &Value) -> Result<String, String> {
    let mut h = Map::new();
    h.insert("typ".into(), typ.into());
    jwe::encrypt(jwe::KeyAlg::Dir, jwe::Enc::A256Gcm, &jwe::Recipient::Oct(key), &h, payload.to_string().as_bytes())
}

/// Opens an encrypted cookie value of type `typ` for provider `provider`, not expired at `now`.
fn unseal(key: &[u8; 32], typ: &str, provider: &str, value: &str, now: u64) -> Result<Map<String, Value>, &'static str> {
    let k = jwe::DecryptKey { kid: None, alg: Some("dir".into()), secret: jwe::Secret::Oct(key.to_vec()) };
    let d = jwe::decrypt(value, &[k]).map_err(|_| "invalid")?;
    if d.header.get("typ").and_then(Value::as_str) != Some(typ) || d.header.get("enc").and_then(Value::as_str) != Some("A256GCM") {
        return Err("invalid");
    }
    let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(&d.plaintext) else { return Err("invalid") };
    if m.get("p").and_then(Value::as_str) != Some(provider) {
        return Err("invalid");
    }
    if m.get("exp").and_then(Value::as_u64).is_none_or(|e| now >= e) {
        return Err("expired");
    }
    Ok(m)
}

/// Whether a claim satisfies `auth_oidc_require`: equal to (string, number, boolean) or containing (array) a value.
fn satisfies(claim: Option<&Value>, values: &[String]) -> bool {
    let text = |v: &Value| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
    match claim {
        Some(Value::Array(a)) => a.iter().any(|x| values.contains(&text(x))),
        Some(v @ (Value::String(_) | Value::Number(_) | Value::Bool(_))) => values.contains(&text(v)),
        _ => false,
    }
}

fn text_response(status: u16, msg: &str) -> Response {
    Response::status(status).header("Content-Type", "text/plain; charset=utf-8").header("Cache-Control", "no-store").body(format!("{msg}\n"))
}

// --- request handling ----------------------------------------------------------------------------------------------

struct OidcHooks {
    p: Arc<Provider>,
    key: Arc<[u8; 32]>,
    headers: Vec<(String, String)>,
    require: Vec<(String, Vec<String>)>,
}

enum Session {
    Valid(Map<String, Value>),
    Missing,
    Invalid,
    Expired,
}

impl OidcHooks {
    /// `Set-Cookie` value of the module's cookie (empty value: removal).
    fn cookie(&self, x: &dyn Exchange, value: &str, max_age: u64) -> String {
        let secure = match &self.p.redirect_url {
            Some(u) => u.starts_with("https://"),
            None => x.scheme() == "https",
        };
        format!("{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{}", self.p.cookie, if secure { "; Secure" } else { "" })
    }

    /// `scheme://host` of the request (Host header with its port), or None when the Host is not a plain authority.
    fn origin(x: &dyn Exchange) -> Option<String> {
        let host = x.request_header("host").unwrap_or(x.host());
        let ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
        ok.then(|| format!("{}://{host}", x.scheme()))
    }

    fn redirect_uri(&self, x: &dyn Exchange) -> Option<String> {
        match &self.p.redirect_url {
            Some(u) => Some(u.clone()),
            None => Self::origin(x).map(|o| format!("{o}{}", self.p.redirect_path)),
        }
    }

    fn session(&self, x: &dyn Exchange, now: u64) -> Session {
        let values = cookie_values(x, &self.p.cookie);
        if values.is_empty() {
            return Session::Missing;
        }
        let mut state = Session::Invalid;
        for v in values {
            match unseal(&self.key, SESSION_TYPE, &self.p.name, &v, now) {
                Ok(m) => return Session::Valid(m.get("c").and_then(Value::as_object).cloned().unwrap_or_default()),
                Err("expired") => state = Session::Expired,
                Err(_) => {
                    // a login in progress is not an invalid session
                    if unseal(&self.key, TX_TYPE, &self.p.name, &v, now).is_ok() {
                        state = Session::Missing;
                    }
                }
            }
        }
        state
    }

    fn fail(&self, x: &dyn Exchange, why: Failure, detail: &str) -> Flow {
        FAILED[why as usize].fetch_add(1, Relaxed);
        log::info!("auth_oidc {}: login failed ({}): {detail}", self.p.name, FAILURE_NAMES[why as usize]);
        let r = text_response(why.status(), &format!("Sign-in failed ({}).", FAILURE_NAMES[why as usize]));
        Flow::Respond(r.header("Set-Cookie", self.cookie(x, "", 0)))
    }

    /// Redirect to the authorization endpoint, with the transaction in the cookie.
    async fn start_login(&self, x: &mut dyn Exchange) -> Flow {
        let meta = match self.p.meta().await {
            Ok(m) => m,
            Err(e) => return self.fail(x, Failure::Discovery, &e),
        };
        let Some(redirect_uri) = self.redirect_uri(x) else { return Flow::Respond(Response::status(400)) };
        let target = safe_target(&x.var("request_uri").unwrap_or_default());
        let (Ok(state), Ok(nonce), Ok(verifier)) = (random_token(32), random_token(32), random_token(32)) else {
            return Flow::Respond(Response::status(500));
        };
        let challenge = b64url(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref());
        let tx = json!({"p": self.p.name, "st": state, "n": nonce, "v": verifier, "u": target, "r": redirect_uri, "exp": now() + TX_TTL});
        let Ok(cookie) = seal(&self.key, TX_TYPE, &tx) else { return Flow::Respond(Response::status(500)) };
        let mut url = meta.authorization_endpoint.clone();
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&format!(
            "response_type=code&client_id={}&redirect_uri={}&scope={}&state={state}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256",
            pct(&self.p.client_id),
            pct(&redirect_uri),
            pct(&self.p.scopes)
        ));
        if !self.p.extra_auth_params.is_empty() {
            url.push('&');
            url.push_str(&self.p.extra_auth_params);
        }
        STARTED.fetch_add(1, Relaxed);
        Flow::Respond(Response::status(302).header("Location", url).header("Set-Cookie", self.cookie(x, &cookie, TX_TTL)).header("Cache-Control", "no-store"))
    }

    /// The redirect back from the provider: code exchange, ID token validation, session.
    async fn callback(&self, x: &mut dyn Exchange) -> Flow {
        let now = now();
        let query = x.query().to_string();
        let tx = cookie_values(x, &self.p.cookie).into_iter().find_map(|v| unseal(&self.key, TX_TYPE, &self.p.name, &v, now).ok());
        let Some(tx) = tx else { return self.fail(x, Failure::State, "no login transaction (cookie missing or expired)") };
        let field = |k: &str| tx.get(k).and_then(Value::as_str).filter(|v| !v.is_empty());
        let (Some(expected), Some(redirect_uri), Some(verifier), Some(target), Some(nonce)) = (field("st"), field("r"), field("v"), field("u"), field("n"))
        else {
            return self.fail(x, Failure::State, "incomplete login transaction");
        };
        let Some(state) = query_param(&query, "state") else { return self.fail(x, Failure::State, "no state") };
        if aws_lc_rs::constant_time::verify_slices_are_equal(state.as_bytes(), expected.as_bytes()).is_err() {
            return self.fail(x, Failure::State, "state mismatch");
        }
        if let Some(e) = query_param(&query, "error") {
            let e: String = e.chars().filter(|c| c.is_ascii_graphic()).take(64).collect();
            return self.fail(x, Failure::ProviderError, &e);
        }
        let Some(code) = query_param(&query, "code").filter(|c| !c.is_empty()) else {
            return self.fail(x, Failure::ProviderError, "no code");
        };
        let meta = match self.p.meta().await {
            Ok(m) => m,
            Err(e) => return self.fail(x, Failure::Discovery, &e),
        };
        let id_token = match self.exchange(&meta, &code, redirect_uri, verifier).await {
            Ok(t) => t,
            Err(e) => return self.fail(x, Failure::TokenEndpoint, &e),
        };
        let claims = match self.validate(&meta, &id_token, nonce, now).await {
            Ok(c) => c,
            Err((why, e)) => return self.fail(x, why, &e),
        };
        let referenced = self.p.referenced.read().unwrap_or_else(|e| e.into_inner()).clone();
        let session = json!({"p": self.p.name, "iat": now, "exp": now + self.p.session_ttl, "c": session_claims(&claims, &referenced)});
        let Ok(cookie) = seal(&self.key, SESSION_TYPE, &session) else { return Flow::Respond(Response::status(500)) };
        SUCCEEDED.fetch_add(1, Relaxed);
        Flow::Respond(
            Response::status(302)
                .header("Location", safe_target(target))
                .header("Set-Cookie", self.cookie(x, &cookie, self.p.session_ttl))
                .header("Cache-Control", "no-store"),
        )
    }

    /// Token request (authorization code grant with the PKCE verifier): the ID token.
    async fn exchange(&self, meta: &Meta, code: &str, redirect_uri: &str, verifier: &str) -> Result<String, String> {
        let mut body = format!("grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}", pct(code), pct(redirect_uri), pct(verifier));
        let mut req = http::Request::post(&meta.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .header("user-agent", "hitechcloud-edge-oidc");
        match self.p.token_auth {
            TokenAuth::Basic => {
                let cred = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", pct(&self.p.client_id), pct(&self.p.client_secret)));
                req = req.header("authorization", format!("Basic {cred}"));
            }
            TokenAuth::Post => body.push_str(&format!("&client_id={}&client_secret={}", pct(&self.p.client_id), pct(&self.p.client_secret))),
        }
        let req = req.body(http_body_util::Full::new(bytes::Bytes::from(body))).map_err(|e| e.to_string())?;
        let r = crate::httpc::send(crate::httpc::client()?, req, FETCH_TIMEOUT, 256 << 10).await?;
        if r.status != 200 {
            return Err(format!("token endpoint answered {}", r.status));
        }
        let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("token response: {e}"))?;
        v.get("id_token").and_then(Value::as_str).map(str::to_string).ok_or_else(|| "token response without id_token".into())
    }

    /// ID token checks (OpenID Connect Core §3.1.3.7): signature (provider keys, or the client secret for HS*),
    /// `iss`, `aud` containing the client id, `azp` when present, `exp`, `iat`, `nonce`.
    async fn validate(&self, meta: &Meta, token: &str, nonce: &str, now: u64) -> Result<Map<String, Value>, (Failure, String)> {
        let kid = token
            .split('.')
            .next()
            .and_then(|h| jwt::b64(h).ok())
            .and_then(|h| serde_json::from_slice::<Value>(&h).ok())
            .and_then(|h| h.get("kid").and_then(Value::as_str).map(str::to_string));
        let (remote, failed) = meta.jwks.keys_checked(kid.as_deref()).await;
        if failed {
            FETCH_ERRORS[1].fetch_add(1, Relaxed);
        }
        let mut keys: Vec<jwt::Key> = remote.iter().filter(|k| !matches!(k.data, jwt::KeyData::Hmac(_))).cloned().collect();
        keys.push(jwt::Key { kid: None, alg: None, data: jwt::KeyData::Hmac(self.p.client_secret.as_bytes().to_vec()) });
        let id = |e: String| (Failure::IdToken, e);
        let v = jwt::verify(token, &keys, &jwt::Alg::ALL, now, self.p.leeway, std::slice::from_ref(&self.p.issuer), std::slice::from_ref(&self.p.client_id))
            .map_err(id)?;
        let Value::Object(claims) = v.claims else { return Err(id("claims are not an object".into())) };
        if !claims.get("exp").is_some_and(Value::is_number) {
            return Err(id("no exp".into()));
        }
        match claims.get("iat").and_then(Value::as_f64) {
            Some(iat) if iat <= now.saturating_add(self.p.leeway) as f64 => {}
            _ => return Err(id("missing or future iat".into())),
        }
        if claims.get("azp").is_some_and(|a| a.as_str() != Some(self.p.client_id.as_str())) {
            return Err(id("azp is not the client id".into()));
        }
        let got = claims.get("nonce").and_then(Value::as_str).unwrap_or("");
        if nonce.is_empty() || aws_lc_rs::constant_time::verify_slices_are_equal(got.as_bytes(), nonce.as_bytes()).is_err() {
            return Err((Failure::Nonce, "nonce mismatch".into()));
        }
        Ok(claims)
    }

    async fn logout(&self, x: &mut dyn Exchange) -> Flow {
        let post = self.p.post_logout_redirect.as_ref().map(|p| {
            if p.starts_with('/') {
                Self::origin(x).map(|o| format!("{o}{p}")).unwrap_or(p.clone())
            } else {
                p.clone()
            }
        });
        let end = self.p.meta().await.ok().and_then(|m| m.end_session_endpoint.clone());
        let target = match end {
            Some(mut u) => {
                u.push(if u.contains('?') { '&' } else { '?' });
                u.push_str(&format!("client_id={}", pct(&self.p.client_id)));
                if let Some(p) = &post {
                    u.push_str(&format!("&post_logout_redirect_uri={}", pct(p)));
                }
                u
            }
            None => post.unwrap_or_else(|| "/".into()),
        };
        LOGOUTS.fetch_add(1, Relaxed);
        Flow::Respond(Response::status(302).header("Location", target).header("Set-Cookie", self.cookie(x, "", 0)).header("Cache-Control", "no-store"))
    }
}

#[async_trait]
impl Hooks for OidcHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        if x.uri() == self.p.redirect_path {
            return self.callback(x).await;
        }
        if x.uri() == self.p.logout_path {
            return self.logout(x).await;
        }
        let claims = match self.session(x, now()) {
            Session::Valid(c) => c,
            other => {
                let i = match other {
                    Session::Missing => 1,
                    Session::Invalid => 2,
                    _ => 3,
                };
                SESSIONS[i].fetch_add(1, Relaxed);
                let browser = matches!(x.method(), "GET" | "HEAD") && x.request_header("accept").is_some_and(|a| a.contains("text/html"));
                return if browser { self.start_login(x).await } else { Flow::Respond(Response::status(401)) };
            }
        };
        if !self.require.iter().all(|(c, values)| satisfies(claims.get(c), values)) {
            SESSIONS[4].fetch_add(1, Relaxed);
            return Flow::Respond(Response::status(403));
        }
        SESSIONS[0].fetch_add(1, Relaxed);
        for (k, v) in &claims {
            if valid_token(k) && !k.contains('-') {
                if let Some(t) = claim_text(v) {
                    x.set_var(&format!("oidc_claim_{k}"), &t);
                }
            }
        }
        for (h, c) in &self.headers {
            x.set_request_header(h, &claims.get(c).and_then(claim_text).unwrap_or_default());
        }
        if let Some(rest) = strip_cookie(x, &self.p.cookie) {
            x.set_request_header("cookie", &rest);
        }
        Flow::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directive(args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: "oidc_provider".into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn provider_parameters() {
        let dir = std::env::temp_dir().join(format!("edge-oidc-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("secret"), "s3cret\n").unwrap();
        let d = dir.to_str().unwrap();
        let p = parse_provider(&directive(&["idp", "issuer=https://idp.example.com", "client_id=app", "client_secret_file=secret"]), d).unwrap();
        assert_eq!(p.client_secret, "s3cret");
        assert_eq!(p.discovery_url, "https://idp.example.com/.well-known/openid-configuration");
        assert_eq!((p.redirect_path.as_str(), p.cookie.as_str(), p.session_ttl), (DEFAULT_REDIRECT, "edge_oidc_idp", 8 * 3600));
        let p = parse_provider(
            &directive(&[
                "idp",
                "issuer=http://127.0.0.1:9/",
                "client_id=app",
                "client_secret_file=secret",
                "redirect_path=https://app.example.com/cb",
                "scopes=openid  groups",
            ]),
            d,
        )
        .unwrap();
        assert_eq!((p.redirect_path.as_str(), p.redirect_url.as_deref(), p.scopes.as_str()), ("/cb", Some("https://app.example.com/cb"), "openid groups"));
        for bad in [
            vec!["idp", "issuer=http://idp.example.com", "client_id=app", "client_secret_file=secret"],
            vec!["idp", "issuer=https://idp.example.com", "client_id=app", "client_secret_file=missing"],
            vec!["idp", "issuer=https://idp.example.com", "client_id=app", "client_secret_file=secret", "scopes=email"],
            vec!["idp", "issuer=https://idp.example.com", "client_id=app", "client_secret_file=secret", "extra_auth_params=state=x"],
            vec!["idp", "issuer=https://idp.example.com", "client_id=app", "client_secret_file=secret", "token_auth=private_key_jwt"],
            vec!["idp", "issuer=https://idp.example.com", "client_id=app", "client_secret_file=secret", "bogus=1"],
            vec!["i p", "issuer=https://idp.example.com", "client_id=app", "client_secret_file=secret"],
        ] {
            assert!(parse_provider(&directive(&bad), d).is_err(), "{bad:?}");
        }
        std::fs::write(dir.join("key"), b64url(&[7u8; 32])).unwrap();
        assert_eq!(load_cookie_key(dir.join("key").to_str().unwrap()).unwrap(), [7u8; 32]);
        std::fs::write(dir.join("key"), [1u8; 31]).unwrap();
        assert!(load_cookie_key(dir.join("key").to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_redirects_are_refused() {
        assert_eq!(safe_target("/app/x?y=1"), "/app/x?y=1");
        for bad in ["//evil.example.com/", "/\\evil.example.com", "https://evil.example.com/", "", "/a\r\nb", "/a\\b"] {
            assert_eq!(safe_target(bad), "/", "{bad:?}");
        }
    }

    #[test]
    fn cookies_seal_and_tamper() {
        let key = [3u8; 32];
        let v = seal(&key, SESSION_TYPE, &json!({"p": "idp", "exp": 100, "c": {"sub": "u"}})).unwrap();
        assert!(unseal(&key, SESSION_TYPE, "idp", &v, 99).is_ok());
        assert_eq!(unseal(&key, SESSION_TYPE, "idp", &v, 100).unwrap_err(), "expired");
        assert!(unseal(&key, TX_TYPE, "idp", &v, 99).is_err(), "a session is not a login transaction");
        assert!(unseal(&key, SESSION_TYPE, "other", &v, 99).is_err(), "bound to its provider");
        assert!(unseal(&[4u8; 32], SESSION_TYPE, "idp", &v, 99).is_err());
        let mut b = v.into_bytes();
        let i = b.len() - 30;
        b[i] = if b[i] == b'A' { b'B' } else { b'A' };
        assert!(unseal(&key, SESSION_TYPE, "idp", std::str::from_utf8(&b).unwrap(), 99).is_err());
    }

    #[test]
    fn session_claims_are_bounded() {
        let groups: Vec<String> = (0..500).map(|i| format!("group-number-{i:04}")).collect();
        let claims = json!({"sub": "u1", "email": "a@example.com", "groups": groups, "org": {"id": 1}, "tenant": "t".repeat(1000), "x": 1});
        let m = session_claims(claims.as_object().unwrap(), &["tenant".into(), "org".into()]);
        assert!(Value::Object(m.clone()).to_string().len() <= MAX_SESSION_JSON);
        assert_eq!(m["sub"], "u1");
        assert!(m.get("org").is_none() && m.get("x").is_none());
        assert_eq!(m["tenant"].as_str().unwrap().len(), MAX_CLAIM_STRING);
        assert!(!m["groups"].as_array().unwrap().is_empty());
    }

    #[test]
    fn query_and_require() {
        assert_eq!(query_param("code=a%2Bb+c&state=x", "code").as_deref(), Some("a+b c"));
        assert_eq!(query_param("code=%zz%4", "code").as_deref(), Some("%zz%4"));
        assert_eq!(pct("a b/c"), "a%20b%2Fc");
        let groups = json!(["dev", "admin"]);
        assert!(satisfies(Some(&groups), &["admin".into()]));
        assert!(!satisfies(Some(&groups), &["ops".into()]));
        assert!(satisfies(Some(&json!(true)), &["true".into()]));
        assert!(!satisfies(None, &["x".into()]));
    }
}
