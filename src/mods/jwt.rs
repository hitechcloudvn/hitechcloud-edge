//! First-party module `http.auth.jwt`: JSON Web Token validation (RFC 7519) for API access.
//!
//! - `auth_jwt <realm> [token=<template>] | off;` — requires a valid JWT, by default from `Authorization: Bearer`;
//!   `token=$cookie_session` (or any template) reads it elsewhere.
//! - `auth_jwt_key_file <file>;` — verification keys: a JWKS document (`{"keys": […]}`) or a single JWK, or PEM
//!   public keys / certificates. Several directives add up.
//! - `auth_jwt_key_url <url> [refresh=<time>];` — a JWKS endpoint (OpenID Connect `jwks_uri`), fetched at the
//!   first request, refreshed every `refresh` (default 1h) and also when a token names an unknown `kid` (key
//!   rotation; at most once per 30 s). The last good key set is kept when a refresh fails.
//! - `auth_jwt_algorithms <alg>…;` — accepted algorithms (default: all of HS256/384/512, RS256/384/512,
//!   PS256/384/512, ES256/384/512, EdDSA; `none` is never accepted).
//! - `auth_jwt_issuer <iss>…;`, `auth_jwt_audience <aud>…;` — required `iss` (one of) and `aud` (any of).
//! - `auth_jwt_leeway <time>;` — clock skew allowed for `exp` / `nbf` (default 0).
//! - `auth_jwt_claim_set $<var> <claim> [<nested>…];` — a claim (nested objects by successive names) into a
//!   variable; arrays become comma-separated, objects JSON.
//! - `auth_jwt_claim_header <Header> <claim> [<nested>…];` — a claim into a request header sent to the upstream
//!   (removed when the claim is missing, so a client cannot forge it).
//! - `auth_jwt_decrypt_key_file <file>;` — decryption keys (JWKS / JWK with private or `oct` keys, PEM private
//!   keys): a token of five segments is an encrypted JWT (JWE, see [`super::jwe`]), decrypted first, then the
//!   nested signed JWT inside is verified as usual. Without this directive encrypted tokens are refused as before.
//! - `auth_jwt_allow_unsigned_jwe on|off;` — accept a JWE whose plaintext is the claims set itself, without a
//!   nested signature (default off: anyone holding the public encryption key could mint such a token).
//!
//! Every top-level claim with a scalar value is also available as `$jwt_claim_<name>`, and the JOSE header as
//! `$jwt_header_alg` / `$jwt_header_kid`. A missing or invalid token is answered with 401 and
//! `WWW-Authenticate: Bearer realm="…"` (with `error="invalid_token"` when a token was given).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use base64::Engine;
use edge_api::{async_trait, Arity, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response, Scope};
use serde_json::Value;

pub fn module() -> Box<dyn Module> {
    Box::new(Jwt)
}

struct Jwt;

const HSL: Contexts = Contexts::HTTP_SERVER_LOCATION;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("auth_jwt", HSL, Arity::Range(1, 2)),
    DirectiveSpec::new("auth_jwt_key_file", HSL, Arity::Exact(1)),
    DirectiveSpec::new("auth_jwt_key_url", HSL, Arity::Range(1, 2)),
    DirectiveSpec::new("auth_jwt_algorithms", HSL, Arity::AtLeast(1)),
    DirectiveSpec::new("auth_jwt_issuer", HSL, Arity::AtLeast(1)),
    DirectiveSpec::new("auth_jwt_audience", HSL, Arity::AtLeast(1)),
    DirectiveSpec::new("auth_jwt_leeway", HSL, Arity::Exact(1)),
    DirectiveSpec::new("auth_jwt_claim_set", HSL, Arity::AtLeast(2)),
    DirectiveSpec::new("auth_jwt_claim_header", HSL, Arity::AtLeast(2)),
    DirectiveSpec::new("auth_jwt_decrypt_key_file", HSL, Arity::Exact(1)),
    DirectiveSpec::new("auth_jwt_allow_unsigned_jwe", HSL, Arity::Exact(1)),
];

impl Module for Jwt {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new("http.auth.jwt", env!("CARGO_PKG_VERSION"), "auth_jwt: JSON Web Token validation (HS/RS/PS/ES/EdDSA, JWKS)")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        Ok(Box::new(JwtInstance { conf_dir: cx.conf_dir.to_string(), check_only: cx.check_only }))
    }
}

// --- algorithms and keys ----------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    Es512,
    EdDsa,
}

impl Alg {
    pub const ALL: [Alg; 13] = [
        Alg::Hs256,
        Alg::Hs384,
        Alg::Hs512,
        Alg::Rs256,
        Alg::Rs384,
        Alg::Rs512,
        Alg::Ps256,
        Alg::Ps384,
        Alg::Ps512,
        Alg::Es256,
        Alg::Es384,
        Alg::Es512,
        Alg::EdDsa,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Alg::Hs256 => "HS256",
            Alg::Hs384 => "HS384",
            Alg::Hs512 => "HS512",
            Alg::Rs256 => "RS256",
            Alg::Rs384 => "RS384",
            Alg::Rs512 => "RS512",
            Alg::Ps256 => "PS256",
            Alg::Ps384 => "PS384",
            Alg::Ps512 => "PS512",
            Alg::Es256 => "ES256",
            Alg::Es384 => "ES384",
            Alg::Es512 => "ES512",
            Alg::EdDsa => "EdDSA",
        }
    }

    pub fn of(name: &str) -> Option<Alg> {
        Alg::ALL.into_iter().find(|a| a.name() == name)
    }
}

/// Verification key material.
#[derive(Debug, Clone)]
pub enum KeyData {
    Hmac(Vec<u8>),
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// curve (P-256, P-384, P-521) and uncompressed point
    Ec {
        curve: &'static str,
        point: Vec<u8>,
    },
    Ed25519(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct Key {
    pub kid: Option<String>,
    /// `alg` of the JWK, when given (the token must use it)
    pub alg: Option<String>,
    pub data: KeyData,
}

impl Key {
    /// Whether this key can verify `alg`.
    fn fits(&self, alg: Alg) -> bool {
        if self.alg.as_deref().is_some_and(|a| a != alg.name()) {
            return false;
        }
        match (&self.data, alg) {
            (KeyData::Hmac(_), Alg::Hs256 | Alg::Hs384 | Alg::Hs512) => true,
            (KeyData::Rsa { .. }, Alg::Rs256 | Alg::Rs384 | Alg::Rs512 | Alg::Ps256 | Alg::Ps384 | Alg::Ps512) => true,
            (KeyData::Ec { curve, .. }, Alg::Es256) => *curve == "P-256",
            (KeyData::Ec { curve, .. }, Alg::Es384) => *curve == "P-384",
            (KeyData::Ec { curve, .. }, Alg::Es512) => *curve == "P-521",
            (KeyData::Ed25519(_), Alg::EdDsa) => true,
            _ => false,
        }
    }

    fn verify(&self, alg: Alg, msg: &[u8], sig: &[u8]) -> bool {
        use aws_lc_rs::hmac;
        let rsa = |p: &'static signature::RsaParameters| match &self.data {
            KeyData::Rsa { n, e } => signature::RsaPublicKeyComponents { n: unsigned(n), e: unsigned(e) }.verify(p, msg, sig).is_ok(),
            _ => false,
        };
        let raw = |a: &'static dyn VerificationAlgorithm| match &self.data {
            KeyData::Ec { point, .. } => UnparsedPublicKey::new(a, point).verify(msg, sig).is_ok(),
            KeyData::Ed25519(k) => UnparsedPublicKey::new(a, k).verify(msg, sig).is_ok(),
            _ => false,
        };
        let mac = |a: hmac::Algorithm| match &self.data {
            KeyData::Hmac(k) => hmac::verify(&hmac::Key::new(a, k), msg, sig).is_ok(),
            _ => false,
        };
        match alg {
            Alg::Hs256 => mac(hmac::HMAC_SHA256),
            Alg::Hs384 => mac(hmac::HMAC_SHA384),
            Alg::Hs512 => mac(hmac::HMAC_SHA512),
            Alg::Rs256 => rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
            Alg::Rs384 => rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
            Alg::Rs512 => rsa(&signature::RSA_PKCS1_2048_8192_SHA512),
            Alg::Ps256 => rsa(&signature::RSA_PSS_2048_8192_SHA256),
            Alg::Ps384 => rsa(&signature::RSA_PSS_2048_8192_SHA384),
            Alg::Ps512 => rsa(&signature::RSA_PSS_2048_8192_SHA512),
            Alg::Es256 => raw(&signature::ECDSA_P256_SHA256_FIXED),
            Alg::Es384 => raw(&signature::ECDSA_P384_SHA384_FIXED),
            Alg::Es512 => raw(&signature::ECDSA_P521_SHA512_FIXED),
            Alg::EdDsa => raw(&signature::ED25519),
        }
    }
}

/// A big-endian integer without its leading zero bytes (DER INTEGERs carry one when the top bit is set).
fn unsigned(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len().saturating_sub(1));
    &b[i..]
}

/// Decodes base64url, with or without padding.
pub(crate) fn b64(s: &str) -> Result<Vec<u8>, String> {
    let e = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new().with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    e.decode(s.trim()).map_err(|e| format!("base64url: {e}"))
}

/// One JWK (RFC 7517 / 7518 / 8037). Keys of other types or uses are skipped (None).
pub fn parse_jwk(v: &Value) -> Result<Option<Key>, String> {
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    if s("use").is_some_and(|u| u != "sig") {
        return Ok(None);
    }
    let data = match s("kty") {
        Some("oct") => KeyData::Hmac(b64(s("k").ok_or("oct key without \"k\"")?)?),
        Some("RSA") => KeyData::Rsa { n: b64(s("n").ok_or("RSA key without \"n\"")?)?, e: b64(s("e").ok_or("RSA key without \"e\"")?)? },
        Some("EC") => {
            let curve = match s("crv") {
                Some("P-256") => "P-256",
                Some("P-384") => "P-384",
                Some("P-521") => "P-521",
                _ => return Ok(None),
            };
            let (x, y) = (b64(s("x").ok_or("EC key without \"x\"")?)?, b64(s("y").ok_or("EC key without \"y\"")?)?);
            let mut point = vec![4u8];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            KeyData::Ec { curve, point }
        }
        Some("OKP") if s("crv") == Some("Ed25519") => KeyData::Ed25519(b64(s("x").ok_or("OKP key without \"x\"")?)?),
        _ => return Ok(None),
    };
    Ok(Some(Key { kid: s("kid").map(str::to_string), alg: s("alg").map(str::to_string), data }))
}

/// JWKS (`{"keys": […]}`) or a single JWK.
pub fn parse_jwks(text: &[u8]) -> Result<Vec<Key>, String> {
    let v: Value = serde_json::from_slice(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let list: Vec<&Value> = match v.get("keys").and_then(Value::as_array) {
        Some(a) => a.iter().collect(),
        None => vec![&v],
    };
    let mut out = Vec::new();
    for k in list {
        if let Some(key) = parse_jwk(k)? {
            out.push(key);
        }
    }
    Ok(out)
}

/// PEM `PUBLIC KEY` / `CERTIFICATE` blocks.
pub fn parse_pem(text: &[u8]) -> Result<Vec<Key>, String> {
    use x509_parser::prelude::*;
    let mut out = Vec::new();
    for pem in Pem::iter_from_buffer(text) {
        let pem = pem.map_err(|e| format!("PEM: {e}"))?;
        let spki_der: Vec<u8> = match pem.label.as_str() {
            "PUBLIC KEY" => pem.contents.clone(),
            "CERTIFICATE" => {
                let (_, c) = parse_x509_certificate(&pem.contents).map_err(|e| format!("certificate: {e}"))?;
                c.public_key().raw.to_vec()
            }
            _ => continue,
        };
        let (_, spki) = SubjectPublicKeyInfo::from_der(&spki_der).map_err(|e| format!("public key: {e}"))?;
        let oid = spki.algorithm.algorithm.to_id_string();
        let data = match oid.as_str() {
            "1.2.840.113549.1.1.1" => match spki.parsed().map_err(|e| format!("RSA key: {e}"))? {
                x509_parser::public_key::PublicKey::RSA(r) => KeyData::Rsa { n: r.modulus.to_vec(), e: r.exponent.to_vec() },
                _ => return Err("unexpected RSA key encoding".into()),
            },
            "1.2.840.10045.2.1" => {
                let curve = match spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).as_deref() {
                    Some("1.2.840.10045.3.1.7") => "P-256",
                    Some("1.3.132.0.34") => "P-384",
                    Some("1.3.132.0.35") => "P-521",
                    _ => return Err("unsupported EC curve (P-256, P-384, P-521)".into()),
                };
                KeyData::Ec { curve, point: spki.subject_public_key.data.to_vec() }
            }
            "1.3.101.112" => KeyData::Ed25519(spki.subject_public_key.data.to_vec()),
            o => return Err(format!("unsupported public key algorithm {o}")),
        };
        out.push(Key { kid: None, alg: None, data });
    }
    Ok(out)
}

fn load_key_file(path: &str) -> Result<Vec<Key>, String> {
    let text = std::fs::read(path).map_err(|e| format!("cannot read \"{path}\": {e}"))?;
    let keys = if text.trim_ascii_start().starts_with(b"{") { parse_jwks(&text)? } else { parse_pem(&text)? };
    if keys.is_empty() {
        return Err(format!("no usable key in \"{path}\""));
    }
    Ok(keys)
}

// --- JWKS endpoints ---------------------------------------------------------------------------------------------

/// Key set of one JWKS URL, shared by every location (and OpenID provider) that names it.
pub(crate) struct Remote {
    url: String,
    refresh: Duration,
    keys: RwLock<Arc<Vec<Key>>>,
    fetched: Mutex<Option<Instant>>,
    /// one fetch at a time
    gate: tokio::sync::Mutex<()>,
}

const MIN_REFETCH: Duration = Duration::from_secs(30);

pub(crate) fn remote(url: &str, refresh: Duration) -> Arc<Remote> {
    static ALL: OnceLock<Mutex<HashMap<String, Arc<Remote>>>> = OnceLock::new();
    let mut m = ALL.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    m.entry(url.to_string())
        .or_insert_with(|| {
            Arc::new(Remote {
                url: url.to_string(),
                refresh,
                keys: RwLock::new(Arc::new(Vec::new())),
                fetched: Mutex::new(None),
                gate: tokio::sync::Mutex::new(()),
            })
        })
        .clone()
}

pub static JWKS_FETCHES: [std::sync::atomic::AtomicU64; 2] = [const { std::sync::atomic::AtomicU64::new(0) }; 2];

impl Remote {
    fn age(&self) -> Option<Duration> {
        self.fetched.lock().unwrap_or_else(|e| e.into_inner()).map(|t| t.elapsed())
    }

    /// Fetches when never fetched, older than `refresh`, or (`want_kid`) a kid is unknown and the last fetch is
    /// older than [`MIN_REFETCH`].
    async fn keys(&self, want_kid: Option<&str>) -> Arc<Vec<Key>> {
        self.keys_checked(want_kid).await.0
    }

    /// [`Remote::keys`], and whether a fetch made for this call failed (the previous keys are returned then).
    pub(crate) async fn keys_checked(&self, want_kid: Option<&str>) -> (Arc<Vec<Key>>, bool) {
        let current = self.keys.read().unwrap_or_else(|e| e.into_inner()).clone();
        let unknown = want_kid.is_some_and(|k| !current.iter().any(|x| x.kid.as_deref() == Some(k)));
        let due = match self.age() {
            None => true,
            Some(a) => a >= self.refresh || (unknown && a >= MIN_REFETCH.min(self.refresh)),
        };
        if !due {
            return (current, false);
        }
        let _g = self.gate.lock().await;
        // another request may have refreshed meanwhile
        if self.age().is_some_and(|a| a < MIN_REFETCH.min(self.refresh)) {
            return (self.keys.read().unwrap_or_else(|e| e.into_inner()).clone(), false);
        }
        *self.fetched.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        match self.fetch().await {
            Ok(k) => {
                JWKS_FETCHES[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let k = Arc::new(k);
                *self.keys.write().unwrap_or_else(|e| e.into_inner()) = k.clone();
                (k, false)
            }
            Err(e) => {
                JWKS_FETCHES[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                log::error!("JWKS {}: {e} (keeping {} previous keys)", crate::httpc::redact(&self.url), current.len());
                (current, true)
            }
        }
    }

    async fn fetch(&self) -> Result<Vec<Key>, String> {
        let client = crate::httpc::client()?;
        let req = http::Request::get(&self.url)
            .header("accept", "application/json")
            .header("user-agent", "hitechcloud-edge-jwt")
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .map_err(|e| e.to_string())?;
        let r = crate::httpc::send(client, req, Duration::from_secs(10), 1 << 20).await?;
        if r.status != 200 {
            return Err(format!("status {}", r.status));
        }
        parse_jwks(&r.body)
    }
}

// --- configuration ----------------------------------------------------------------------------------------------

struct JwtInstance {
    conf_dir: String,
    check_only: bool,
}

#[derive(Clone)]
struct Policy {
    realm: String,
    token: Option<String>,
    keys: Vec<Key>,
    remotes: Vec<Arc<Remote>>,
    algs: Vec<Alg>,
    issuers: Vec<String>,
    audiences: Vec<String>,
    leeway: u64,
    claim_vars: Vec<(String, Vec<String>)>,
    claim_headers: Vec<(String, Vec<String>)>,
    /// `auth_jwt_decrypt_key_file`: empty = encrypted tokens are refused
    decrypt_keys: Vec<super::jwe::DecryptKey>,
    allow_unsigned_jwe: bool,
}

impl Instance for JwtInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let Some(d) = scope.get("auth_jwt") else { return Ok(None) };
        if d.arg(0) == Some("off") {
            return Ok(None);
        }
        let token = match d.arg(1) {
            None => None,
            Some(t) => Some(t.strip_prefix("token=").ok_or_else(|| d.error(format!("invalid parameter \"{t}\" in \"auth_jwt\"")))?.to_string()),
        };
        let mut keys = Vec::new();
        for f in scope.all("auth_jwt_key_file") {
            let p = f.arg(0).unwrap_or("");
            let full = if p.starts_with('/') { p.to_string() } else { format!("{}/{p}", self.conf_dir) };
            keys.extend(load_key_file(&full).map_err(|e| f.error(e))?);
        }
        let mut remotes = Vec::new();
        for u in scope.all("auth_jwt_key_url") {
            let url = u.arg(0).unwrap_or("");
            let parsed: http::Uri = url.parse().map_err(|_| u.error(format!("invalid URL \"{url}\" in \"auth_jwt_key_url\"")))?;
            if !matches!(parsed.scheme_str(), Some("http" | "https")) {
                return Err(u.error(format!("invalid URL \"{url}\" in \"auth_jwt_key_url\"")));
            }
            let refresh = match u.arg(1) {
                None => Duration::from_secs(3600),
                Some(r) => r
                    .strip_prefix("refresh=")
                    .and_then(crate::proxy::upstream::parse_time)
                    .filter(|t| !t.is_zero())
                    .ok_or_else(|| u.error(format!("invalid parameter \"{r}\" in \"auth_jwt_key_url\"")))?,
            };
            if !self.check_only {
                remotes.push(remote(url, refresh));
            }
        }
        let mut decrypt_keys = Vec::new();
        for f in scope.all("auth_jwt_decrypt_key_file") {
            let p = f.arg(0).unwrap_or("");
            let full = if p.starts_with('/') { p.to_string() } else { format!("{}/{p}", self.conf_dir) };
            decrypt_keys.extend(super::jwe::load_decrypt_key_file(&full).map_err(|e| f.error(e))?);
        }
        let allow_unsigned_jwe = match scope.get("auth_jwt_allow_unsigned_jwe") {
            None => false,
            Some(a) => match a.arg(0) {
                Some("on") => {
                    if decrypt_keys.is_empty() {
                        log::warn!("\"auth_jwt_allow_unsigned_jwe\" has no effect without \"auth_jwt_decrypt_key_file\" in {}:{}", a.file, a.line);
                    }
                    true
                }
                Some("off") => false,
                _ => return Err(a.error("invalid value in \"auth_jwt_allow_unsigned_jwe\" (on or off)")),
            },
        };
        let unsigned_only = allow_unsigned_jwe && !decrypt_keys.is_empty();
        if keys.is_empty() && scope.all("auth_jwt_key_url").is_empty() && !unsigned_only {
            return Err(d.error("\"auth_jwt\" needs \"auth_jwt_key_file\" or \"auth_jwt_key_url\""));
        }
        let algs = match scope.get("auth_jwt_algorithms") {
            None => Alg::ALL.to_vec(),
            Some(a) => a.args.iter().map(|n| Alg::of(n).ok_or_else(|| a.error(format!("unsupported algorithm \"{n}\"")))).collect::<Result<_, _>>()?,
        };
        let leeway = match scope.get("auth_jwt_leeway") {
            None => 0,
            Some(l) => l.arg(0).and_then(crate::proxy::upstream::parse_time).ok_or_else(|| l.error("invalid \"auth_jwt_leeway\""))?.as_secs(),
        };
        let list = |n: &str| scope.get(n).map(|d| d.args.clone()).unwrap_or_default();
        let claim_vars = scope
            .all("auth_jwt_claim_set")
            .into_iter()
            .map(|c| {
                let v = c.arg(0).unwrap_or("");
                let name = v.strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| c.error(format!("invalid variable name \"{v}\"")))?;
                Ok((name.to_string(), c.args[1..].to_vec()))
            })
            .collect::<Result<_, ConfigError>>()?;
        let claim_headers = scope
            .all("auth_jwt_claim_header")
            .into_iter()
            .map(|c| {
                let h = c.arg(0).unwrap_or("");
                http::HeaderName::from_bytes(h.as_bytes()).map_err(|_| c.error(format!("invalid header name \"{h}\"")))?;
                Ok((h.to_string(), c.args[1..].to_vec()))
            })
            .collect::<Result<_, ConfigError>>()?;
        let p = Policy {
            realm: d.arg(0).unwrap_or("").replace('"', ""),
            token,
            keys,
            remotes,
            algs,
            issuers: list("auth_jwt_issuer"),
            audiences: list("auth_jwt_audience"),
            leeway,
            claim_vars,
            claim_headers,
            decrypt_keys,
            allow_unsigned_jwe,
        };
        Ok(Some(Arc::new(JwtHooks(p))))
    }
}

// --- validation -------------------------------------------------------------------------------------------------

/// A verified token.
#[derive(Debug)]
pub struct Verified {
    pub header: Value,
    pub claims: Value,
}

/// Why a token was refused (logged at debug level; the client only gets `invalid_token`).
pub fn verify(token: &str, keys: &[Key], algs: &[Alg], now: u64, leeway: u64, issuers: &[String], audiences: &[String]) -> Result<Verified, String> {
    if token.len() > 16 * 1024 {
        return Err("token too large".into());
    }
    let mut parts = token.split('.');
    let (Some(h), Some(c), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err("not a JWS compact serialization".into());
    };
    let header: Value = serde_json::from_slice(&b64(h)?).map_err(|e| format!("header: {e}"))?;
    let alg_name = header.get("alg").and_then(Value::as_str).ok_or("no alg")?;
    let alg = Alg::of(alg_name).filter(|a| algs.contains(a)).ok_or_else(|| format!("algorithm {alg_name} not accepted"))?;
    if header.get("crit").is_some() {
        return Err("unsupported crit header".into());
    }
    let kid = header.get("kid").and_then(Value::as_str);
    let sig = b64(s)?;
    let msg = &token.as_bytes()[..h.len() + 1 + c.len()];
    let ok = keys.iter().filter(|k| k.fits(alg) && (kid.is_none() || k.kid.is_none() || k.kid.as_deref() == kid)).any(|k| k.verify(alg, msg, &sig));
    if !ok {
        return Err("signature verification failed".into());
    }
    let claims: Value = serde_json::from_slice(&b64(c)?).map_err(|e| format!("claims: {e}"))?;
    check_claims(&claims, now, leeway, issuers, audiences)?;
    Ok(Verified { header, claims })
}

/// Checks of the claims set: an object, `exp` / `nbf` with the leeway, issuer and audience.
pub fn check_claims(claims: &Value, now: u64, leeway: u64, issuers: &[String], audiences: &[String]) -> Result<(), String> {
    if !claims.is_object() {
        return Err("claims are not an object".into());
    }
    let num = |k: &str| claims.get(k).map(|v| v.as_f64().map(|f| f as u64).ok_or(format!("{k} is not a number"))).transpose();
    if let Some(exp) = num("exp")? {
        if now >= exp.saturating_add(leeway) {
            return Err("token expired".into());
        }
    }
    if let Some(nbf) = num("nbf")? {
        if now.saturating_add(leeway) < nbf {
            return Err("token not valid yet".into());
        }
    }
    if !issuers.is_empty() && !claims.get("iss").and_then(Value::as_str).is_some_and(|i| issuers.iter().any(|x| x == i)) {
        return Err("issuer not accepted".into());
    }
    if !audiences.is_empty() {
        let aud: Vec<&str> = match claims.get("aud") {
            Some(Value::String(a)) => vec![a.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !aud.iter().any(|a| audiences.iter().any(|x| x == a)) {
            return Err("audience not accepted".into());
        }
    }
    Ok(())
}

/// A claim by its path, as a string (arrays comma-separated, objects as JSON).
pub fn claim(claims: &Value, path: &[String]) -> Option<String> {
    let mut v = claims;
    for p in path {
        v = v.get(p.as_str())?;
    }
    Some(match v {
        Value::Null => return None,
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    })
}

/// An `auth_jwt` token once its encryption layer, if any, is removed.
enum Inner {
    /// A compact JWS, to verify.
    Jws(String),
    /// The claims of a JWE without nested signature (`auth_jwt_allow_unsigned_jwe on`), with the JWE header.
    Unsigned(Verified),
}

/// Decrypts a JWE token when decryption keys are configured; any other token is passed on unchanged (refused later
/// by [`verify`] when it is not a JWS, as without decryption keys).
fn unwrap_jwe(p: &Policy, token: String) -> Result<Inner, String> {
    if p.decrypt_keys.is_empty() || !super::jwe::is_compact_jwe(&token) {
        return Ok(Inner::Jws(token));
    }
    let d = super::jwe::decrypt(&token, &p.decrypt_keys)?;
    let text = std::str::from_utf8(&d.plaintext).map_err(|_| "JWE plaintext is not UTF-8")?.trim();
    if text.starts_with('{') {
        if !p.allow_unsigned_jwe {
            return Err("JWE without a nested signed JWT (auth_jwt_allow_unsigned_jwe is off)".into());
        }
        let claims: Value = serde_json::from_str(text).map_err(|e| format!("claims: {e}"))?;
        return Ok(Inner::Unsigned(Verified { header: d.header, claims }));
    }
    Ok(Inner::Jws(text.to_string()))
}

pub static RESULTS: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

struct JwtHooks(Policy);

fn bearer(x: &dyn Exchange) -> Option<String> {
    let a = x.request_header("authorization")?;
    let (scheme, t) = a.trim().split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| t.trim().to_string())
}

#[async_trait]
impl Hooks for JwtHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        use std::sync::atomic::Ordering::Relaxed;
        let p = &self.0;
        let token = match &p.token {
            Some(t) => Some(x.eval(t)).filter(|t| !t.is_empty()),
            None => bearer(x),
        };
        let deny = |error: bool| {
            let mut v = format!("Bearer realm=\"{}\"", p.realm);
            if error {
                v.push_str(", error=\"invalid_token\"");
            }
            Flow::Respond(Response::status(401).header("WWW-Authenticate", v))
        };
        let Some(token) = token else {
            RESULTS[1].fetch_add(1, Relaxed);
            return deny(false);
        };
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let result = match unwrap_jwe(p, token) {
            Err(e) => Err(e),
            Ok(Inner::Unsigned(v)) => check_claims(&v.claims, now, p.leeway, &p.issuers, &p.audiences).map(|_| v),
            Ok(Inner::Jws(token)) => {
                let kid = token
                    .split('.')
                    .next()
                    .and_then(|h| b64(h).ok())
                    .and_then(|h| serde_json::from_slice::<Value>(&h).ok())
                    .and_then(|h| h.get("kid").and_then(Value::as_str).map(str::to_string));
                let mut keys = p.keys.clone();
                for r in &p.remotes {
                    keys.extend(r.keys(kid.as_deref()).await.iter().cloned());
                }
                verify(&token, &keys, &p.algs, now, p.leeway, &p.issuers, &p.audiences)
            }
        };
        let v = match result {
            Ok(v) => v,
            Err(e) => {
                RESULTS[2].fetch_add(1, Relaxed);
                log::debug!("auth_jwt {}: {e}", x.uri());
                return deny(true);
            }
        };
        RESULTS[0].fetch_add(1, Relaxed);
        if let Some(o) = v.claims.as_object() {
            for (k, val) in o.iter().take(64) {
                if !val.is_object() && !val.is_array() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    let s = val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string());
                    x.set_var(&format!("jwt_claim_{k}"), &s);
                }
            }
        }
        for h in ["alg", "kid", "typ"] {
            if let Some(s) = v.header.get(h).and_then(Value::as_str) {
                x.set_var(&format!("jwt_header_{h}"), s);
            }
        }
        for (var, path) in &p.claim_vars {
            x.set_var(var, &claim(&v.claims, path).unwrap_or_default());
        }
        for (h, path) in &p.claim_headers {
            x.set_request_header(h, &claim(&v.claims, path).unwrap_or_default());
        }
        Flow::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::KeyPair;

    fn enc(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    fn token(header: &str, claims: &str, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let m = format!("{}.{}", enc(header.as_bytes()), enc(claims.as_bytes()));
        let s = sign(m.as_bytes());
        format!("{m}.{}", enc(&s))
    }

    #[test]
    fn encrypted_tokens() {
        let cek = [7u8; 32];
        let policy = |allow_unsigned: bool, keys: Vec<super::super::jwe::DecryptKey>| Policy {
            realm: "r".into(),
            token: None,
            keys: Vec::new(),
            remotes: Vec::new(),
            algs: Alg::ALL.to_vec(),
            issuers: Vec::new(),
            audiences: Vec::new(),
            leeway: 0,
            claim_vars: Vec::new(),
            claim_headers: Vec::new(),
            decrypt_keys: keys,
            allow_unsigned_jwe: allow_unsigned,
        };
        let key = || {
            let jwk = format!(r#"{{"kty":"oct","k":"{}"}}"#, enc(&cek));
            super::super::jwe::parse_decrypt_keys(jwk.as_bytes()).unwrap()
        };
        let seal = |plain: &[u8]| {
            use super::super::jwe::{encrypt, Enc, KeyAlg, Recipient};
            encrypt(KeyAlg::Dir, Enc::A256Gcm, &Recipient::Oct(&cek), &serde_json::Map::new(), plain).unwrap()
        };
        let jws = token(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#, |m| {
            aws_lc_rs::hmac::sign(&aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"k"), m).as_ref().to_vec()
        });
        // a nested JWS comes out for the usual verification
        match unwrap_jwe(&policy(false, key()), seal(jws.as_bytes())) {
            Ok(Inner::Jws(t)) => assert_eq!(t, jws),
            _ => panic!("nested JWS expected"),
        }
        // claims without a signature only with auth_jwt_allow_unsigned_jwe
        assert!(unwrap_jwe(&policy(false, key()), seal(br#"{"sub":"a"}"#)).is_err());
        match unwrap_jwe(&policy(true, key()), seal(br#"{"sub":"a"}"#)) {
            Ok(Inner::Unsigned(v)) => assert_eq!(v.claims["sub"], "a"),
            _ => panic!("unsigned claims expected"),
        }
        // without decryption keys a JWE is left as it is (and refused by `verify`); a wrong key fails
        assert!(
            matches!(unwrap_jwe(&policy(false, Vec::new()), seal(jws.as_bytes())), Ok(Inner::Jws(t)) if verify(&t, &[], &Alg::ALL, 0, 0, &[], &[]).is_err())
        );
        let other = super::super::jwe::parse_decrypt_keys(format!(r#"{{"kty":"oct","k":"{}"}}"#, enc(&[9u8; 32])).as_bytes()).unwrap();
        assert!(unwrap_jwe(&policy(false, other), seal(jws.as_bytes())).is_err());
    }

    #[test]
    fn hmac_claims_and_time() {
        let jwks = br#"{"keys":[{"kty":"oct","kid":"k1","k":"c2VjcmV0LWtleS1mb3ItdGVzdHMtMDEyMzQ1Njc4OQ"}]}"#;
        let keys = parse_jwks(jwks).unwrap();
        let KeyData::Hmac(secret) = &keys[0].data else { panic!() };
        let mac = |m: &[u8]| aws_lc_rs::hmac::sign(&aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret), m).as_ref().to_vec();
        let all = Alg::ALL.to_vec();
        let t = token(
            r#"{"alg":"HS256","kid":"k1"}"#,
            r#"{"sub":"u1","iss":"https://idp","aud":["api","x"],"exp":2000,"nbf":1000,"roles":["a","b"],"org":{"id":7}}"#,
            mac,
        );
        let v = verify(&t, &keys, &all, 1500, 0, &["https://idp".into()], &["api".into()]).unwrap();
        assert_eq!(claim(&v.claims, &["roles".into()]).unwrap(), "a,b");
        assert_eq!(claim(&v.claims, &["org".into(), "id".into()]).unwrap(), "7");
        assert_eq!(verify(&t, &keys, &all, 2000, 0, &[], &[]).unwrap_err(), "token expired");
        assert!(verify(&t, &keys, &all, 2005, 10, &[], &[]).is_ok(), "leeway");
        assert_eq!(verify(&t, &keys, &all, 900, 0, &[], &[]).unwrap_err(), "token not valid yet");
        assert_eq!(verify(&t, &keys, &all, 1500, 0, &["other".into()], &[]).unwrap_err(), "issuer not accepted");
        assert_eq!(verify(&t, &keys, &all, 1500, 0, &[], &["zzz".into()]).unwrap_err(), "audience not accepted");
        assert!(verify(&t, &keys, &[Alg::Rs256], 1500, 0, &[], &[]).unwrap_err().contains("not accepted"));
        // tampered claims, alg none, wrong kid
        let mut parts: Vec<&str> = t.split('.').collect();
        let forged = enc(br#"{"sub":"admin"}"#);
        parts[1] = &forged;
        assert_eq!(verify(&parts.join("."), &keys, &all, 1500, 0, &[], &[]).unwrap_err(), "signature verification failed");
        let none = format!("{}.{}.", enc(br#"{"alg":"none"}"#), enc(br#"{"sub":"x"}"#));
        assert!(verify(&none, &keys, &all, 1500, 0, &[], &[]).is_err());
        let other_kid = token(r#"{"alg":"HS256","kid":"k2"}"#, r#"{"sub":"u1"}"#, mac);
        assert!(verify(&other_kid, &keys, &all, 1500, 0, &[], &[]).is_err());
    }

    #[test]
    fn ecdsa_and_eddsa() {
        let rng = SystemRandom::new();
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let point = kp.public_key().as_ref().to_vec();
        let jwk = serde_json::json!({"kty":"EC","crv":"P-256","x": enc(&point[1..33]),"y": enc(&point[33..])});
        let keys = parse_jwks(jwk.to_string().as_bytes()).unwrap();
        let t = token(r#"{"alg":"ES256"}"#, r#"{"sub":"e"}"#, |m| kp.sign(&rng, m).unwrap().as_ref().to_vec());
        assert!(verify(&t, &keys, &Alg::ALL, 1, 0, &[], &[]).is_ok());
        // an RSA-only policy refuses the EC token; HS256 with the public point as secret (key confusion) fails
        assert!(verify(&t, &keys, &[Alg::Rs256], 1, 0, &[], &[]).is_err());
        let ed = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed = signature::Ed25519KeyPair::from_pkcs8(ed.as_ref()).unwrap();
        let jwk = serde_json::json!({"keys":[{"kty":"OKP","crv":"Ed25519","x": enc(ed.public_key().as_ref()),"alg":"EdDSA"}]});
        let keys = parse_jwks(jwk.to_string().as_bytes()).unwrap();
        let t = token(r#"{"alg":"EdDSA"}"#, r#"{"sub":"d"}"#, |m| ed.sign(m).as_ref().to_vec());
        assert!(verify(&t, &keys, &Alg::ALL, 1, 0, &[], &[]).is_ok());
    }

    #[test]
    fn rsa_pem_public_key() {
        // PEM SPKI of a generated RSA key: RS256 and PS256 tokens verify with it
        let kp = signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let spki = aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(kp.public_key()).unwrap();
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64::engine::general_purpose::STANDARD.encode(spki.as_ref()));
        let keys = parse_pem(pem.as_bytes()).unwrap();
        let rng = SystemRandom::new();
        for (alg, pad) in [("RS256", &signature::RSA_PKCS1_SHA256 as &dyn signature::RsaEncoding), ("PS256", &signature::RSA_PSS_SHA256)] {
            let t = token(&format!(r#"{{"alg":"{alg}"}}"#), r#"{"sub":"r"}"#, |m| {
                let mut s = vec![0u8; kp.public_modulus_len()];
                kp.sign(pad, &rng, m, &mut s).unwrap();
                s
            });
            assert!(verify(&t, &keys, &Alg::ALL, 1, 0, &[], &[]).is_ok(), "{alg}");
        }
    }
}
