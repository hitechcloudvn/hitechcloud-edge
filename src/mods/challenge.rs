//! First-party module `http.security.challenge`: a JavaScript / proof-of-work challenge in front of a scope.
//!
//! - `bot_challenge off | js | pow [difficulty=<bits>];` (http, server, location, if; default off) — a client
//!   without a valid clearance cookie gets a small HTML page (status `bot_challenge_status`, `Cache-Control:
//!   no-store`) whose inline script proves it runs JavaScript (`js`: it echoes a signed token) or does some work
//!   (`pow`: finds a nonce so that SHA-256(token ‖ nonce) starts with `difficulty` zero bits, default 16, 1 to 24),
//!   then opens [`VERIFY_PATH`]. That request is checked, sets the clearance cookie and redirects (303) back to the
//!   original path; the return path must be a local path (`/…`, not `//…`), anything else is refused with 400.
//!   Other methods than GET/HEAD, and requests whose `Accept` does not include `text/html`, get the status and a
//!   short text instead of the page.
//! - `bot_challenge_status <code>;` (http, server, location; default 403).
//! - `bot_challenge_ttl <time>;` (http, server, location; default 1h) — lifetime of the clearance cookie.
//! - `bot_challenge_secret_file <file>;` (http) — the HMAC key (32 bytes or more) signing tokens and cookies; every
//!   process and machine that must accept the same clearances needs the same file. Without it a random key is
//!   drawn by each process (warning: clearances do not survive a restart or reload and are valid in one process).
//! - `bot_challenge_exempt <template>…;` (http, server, location; repeatable like classic `*_bypass`) — no
//!   challenge when a value is not empty and not `0`.
//! - `bot_challenge_verified_ranges <file>…;` (http, server, location) — clients in these IP ranges (search engine
//!   crawlers) are exempt and get `$bot_verified` = `1`. Files hold the JSON published by the big crawlers
//!   (`{"prefixes":[{"ipv4Prefix":"…"},{"ipv6Prefix":"…"}]}`) or one CIDR per line (`#` comments). The
//!   User-Agent alone never exempts anyone.
//!
//! The clearance cookie (`hitechcloud_edge_clearance`, HttpOnly, SameSite=Lax, Path=/, Secure over https) is an
//! HMAC-SHA256 over its expiry, the level solved (0 for `js`, the difficulty for `pow`), the client's /24 (IPv4) or
//! /64 (IPv6) network, a hash of the User-Agent and the host: a stolen cookie is useless from another network,
//! browser or site. A `pow` scope accepts cookies of at least its difficulty. The client address is the one after
//! the real IP rules (`$remote_addr`).
//!
//! A client with a CrowdSec `captcha` decision (module `http.security.crowdsec`) must pass the challenge even when an
//! exemption applies.
//!
//! Variables: `$bot_challenge` (`passed`, `challenged`, `exempt`, else empty) and `$bot_verified` (`1` or empty).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{digest, hmac, rand};
use base64::Engine;
use edge_api::{
    async_trait, Arity, ConfigDirective, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response,
    Scope,
};

use super::ipset::{Net, NetMap};

pub fn module() -> Box<dyn Module> {
    Box::new(Challenge)
}

struct Challenge;

const HSL: Contexts = Contexts::HTTP_SERVER_LOCATION;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("bot_challenge", HSL.union(Contexts::IF), Arity::Range(1, 2)),
    DirectiveSpec::new("bot_challenge_status", HSL, Arity::Exact(1)),
    DirectiveSpec::new("bot_challenge_ttl", HSL, Arity::Exact(1)),
    DirectiveSpec::new("bot_challenge_secret_file", Contexts::HTTP, Arity::Exact(1)),
    DirectiveSpec::new("bot_challenge_exempt", HSL, Arity::AtLeast(1)),
    DirectiveSpec::new("bot_challenge_verified_ranges", HSL, Arity::AtLeast(1)),
];

/// Path of the verification request opened by the challenge page (handled in every scope where `bot_challenge` is
/// enabled).
pub const VERIFY_PATH: &str = "/.well-known/hitechcloud-edge/challenge";
/// Name of the clearance cookie.
pub const COOKIE: &str = "hitechcloud_edge_clearance";
/// Seconds a challenge token can be solved in.
const TOKEN_LIFETIME: u64 = 300;
/// Largest return path accepted by the verification request.
const MAX_RETURN: usize = 4096;
/// Largest verified ranges file.
const MAX_RANGES_FILE: u64 = 16 << 20;

/// Challenge pages / denials sent, proofs accepted, bad proofs or cookies, exempted requests.
pub static ISSUED: AtomicU64 = AtomicU64::new(0);
pub static SOLVED: AtomicU64 = AtomicU64::new(0);
pub static FAILED: AtomicU64 = AtomicU64::new(0);
pub static EXEMPT: AtomicU64 = AtomicU64::new(0);

/// Prometheus lines of the challenge.
pub fn prometheus(o: &mut String) {
    use std::fmt::Write;
    let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let _ = writeln!(
        o,
        "# HELP hitechcloud_edge_bot_challenge_total Bot challenge outcomes.\n# TYPE hitechcloud_edge_bot_challenge_total counter\nhitechcloud_edge_bot_challenge_total{{result=\"issued\"}} {}\nhitechcloud_edge_bot_challenge_total{{result=\"solved\"}} {}\nhitechcloud_edge_bot_challenge_total{{result=\"failed\"}} {}\nhitechcloud_edge_bot_challenge_total{{result=\"exempt\"}} {}",
        l(&ISSUED),
        l(&SOLVED),
        l(&FAILED),
        l(&EXEMPT)
    );
}

impl Module for Challenge {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new(
            "http.security.challenge",
            env!("CARGO_PKG_VERSION"),
            "bot_challenge: JavaScript / proof-of-work challenge with a signed clearance cookie",
        )
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        let (secret, ephemeral) = match cx.http.iter().rfind(|d| d.name == "bot_challenge_secret_file") {
            Some(d) => (read_secret(d, cx.conf_dir)?, false),
            None => {
                let mut k = [0u8; 32];
                rand::fill(&mut k).map_err(|_| ConfigError("bot_challenge: cannot draw a random key".into()))?;
                (k.to_vec(), true)
            }
        };
        Ok(Box::new(ChInstance {
            key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &secret)),
            ephemeral,
            warned: AtomicBool::new(false),
            conf_dir: cx.conf_dir.to_string(),
            ranges: Mutex::new(HashMap::new()),
        }))
    }
}

fn full_path(conf_dir: &str, p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("{conf_dir}/{p}")
    }
}

fn read_secret(d: &ConfigDirective, conf_dir: &str) -> Result<Vec<u8>, ConfigError> {
    let path = full_path(conf_dir, d.arg(0).unwrap_or(""));
    let raw = std::fs::read(&path).map_err(|e| d.error(format!("cannot read \"{path}\": {e}")))?;
    let secret = raw.trim_ascii().to_vec();
    if secret.len() < 32 {
        return Err(d.error(format!("\"{path}\" must hold at least 32 bytes")));
    }
    Ok(secret)
}

/// IP ranges of a verified ranges file: crawler JSON (`prefixes[].ipv4Prefix / ipv6Prefix`) or one CIDR per line.
fn parse_ranges(text: &str, into: &mut NetMap<()>) -> Result<usize, String> {
    let mut n = 0;
    if text.trim_start().starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let list = v.get("prefixes").and_then(|p| p.as_array()).ok_or("no \"prefixes\" array")?;
        for p in list {
            let Some(s) = p.get("ipv4Prefix").or_else(|| p.get("ipv6Prefix")).and_then(|s| s.as_str()) else { continue };
            into.entry(Net::parse(s).ok_or_else(|| format!("invalid prefix \"{s}\""))?, || ());
            n += 1;
        }
    } else {
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            into.entry(Net::parse(line).ok_or_else(|| format!("invalid range \"{line}\" on line {}", i + 1))?, || ());
            n += 1;
        }
    }
    Ok(n)
}

struct ChInstance {
    key: Arc<hmac::Key>,
    /// Random per-process key (no `bot_challenge_secret_file`).
    ephemeral: bool,
    warned: AtomicBool,
    conf_dir: String,
    /// Verified ranges by list of files, shared by the scopes naming the same files.
    ranges: Mutex<HashMap<Vec<String>, Arc<NetMap<()>>>>,
}

impl ChInstance {
    fn verified(&self, scope: &Scope) -> Result<Option<Arc<NetMap<()>>>, ConfigError> {
        let Some(d) = scope.get("bot_challenge_verified_ranges") else { return Ok(None) };
        let files: Vec<String> = d.args.iter().map(|f| full_path(&self.conf_dir, f)).collect();
        let mut cache = self.ranges.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = cache.get(&files) {
            return Ok(Some(r.clone()));
        }
        let mut set = NetMap::default();
        for f in &files {
            let meta = std::fs::metadata(f).map_err(|e| d.error(format!("cannot read \"{f}\": {e}")))?;
            if meta.len() > MAX_RANGES_FILE {
                return Err(d.error(format!("\"{f}\" is larger than 16 MiB")));
            }
            let text = std::fs::read_to_string(f).map_err(|e| d.error(format!("cannot read \"{f}\": {e}")))?;
            let n = parse_ranges(&text, &mut set).map_err(|e| d.error(format!("\"{f}\": {e}")))?;
            if n == 0 {
                log::warn!("bot_challenge_verified_ranges: \"{f}\" holds no range in {}:{}", d.file, d.line);
            }
        }
        let set = Arc::new(set);
        cache.insert(files, set.clone());
        Ok(Some(set))
    }
}

impl Instance for ChInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let Some(d) = scope.get("bot_challenge") else { return Ok(None) };
        let level = match (d.arg(0), d.arg(1)) {
            (Some("off"), None) => return Ok(None),
            (Some("js"), None) => 0,
            (Some("pow"), None) => 16,
            (Some("pow"), Some(p)) => p
                .strip_prefix("difficulty=")
                .and_then(|v| v.parse::<u8>().ok())
                .filter(|b| (1..=24).contains(b))
                .ok_or_else(|| d.error(format!("invalid parameter \"{p}\" in \"bot_challenge\" (difficulty=1 to 24)")))?,
            _ => return Err(d.error("invalid value in \"bot_challenge\" (off, js or pow [difficulty=<bits>])")),
        };
        let status = match scope.get("bot_challenge_status") {
            None => 403,
            Some(s) => s
                .arg(0)
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|c| (400..=599).contains(c) && *c != 444)
                .ok_or_else(|| s.error("invalid status in \"bot_challenge_status\" (400 to 599, not 444)"))?,
        };
        let ttl = match scope.get("bot_challenge_ttl") {
            None => 3600,
            Some(t) => t
                .arg(0)
                .and_then(crate::proxy::upstream::parse_time)
                .map(|t| t.as_secs())
                .filter(|s| *s >= 1)
                .ok_or_else(|| t.error("invalid time in \"bot_challenge_ttl\""))?,
        };
        let exempt = scope.all("bot_challenge_exempt").iter().flat_map(|d| d.args.iter().cloned()).collect();
        let verified = self.verified(scope)?;
        if self.ephemeral && !self.warned.swap(true, Ordering::Relaxed) {
            log::warn!(
                "bot_challenge without \"bot_challenge_secret_file\" in {}:{}: a random key is used; clearances do not survive a restart or reload and are valid in this process only",
                d.file,
                d.line
            );
        }
        Ok(Some(Arc::new(ChHooks { key: self.key.clone(), level, status, ttl, exempt, verified })))
    }
}

struct ChHooks {
    key: Arc<hmac::Key>,
    /// Required level: 0 = `js`, else the `pow` difficulty in bits.
    level: u8,
    status: u16,
    /// Clearance lifetime in seconds.
    ttl: u64,
    exempt: Vec<String>,
    verified: Option<Arc<NetMap<()>>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// What a token or cookie is bound to: client network, User-Agent hash, host.
fn binding(ip: IpAddr, ua: &str, host: &str) -> String {
    let ua = digest::digest(&digest::SHA256, ua.as_bytes());
    format!("{}|{}|{}", Net::client_prefix(ip), b64(&ua.as_ref()[..16]), host.to_ascii_lowercase())
}

/// Number of leading zero bits.
fn leading_zeros(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b != 0 {
            return n + b.leading_zeros();
        }
        n += 8;
    }
    n
}

/// Whether SHA-256(token ‖ nonce) starts with `bits` zero bits.
pub fn proof_ok(token: &str, nonce: &str, bits: u8) -> bool {
    let mut c = digest::Context::new(&digest::SHA256);
    c.update(token.as_bytes());
    c.update(nonce.as_bytes());
    leading_zeros(c.finish().as_ref()) >= u32::from(bits)
}

/// Value of a query parameter, percent-decoded.
fn query_param(q: &str, name: &str) -> Option<String> {
    let raw = q.split('&').find_map(|kv| kv.strip_prefix(name).and_then(|r| r.strip_prefix('=')))?;
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |c: u8| (c as char).to_digit(16);
            let (hi, lo) = (hex(*b.get(i + 1)?)?, hex(*b.get(i + 2)?)?);
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A local path to send the client back to (no scheme, no `//host`, no backslash, no control characters).
fn safe_return(r: &str) -> bool {
    r.len() <= MAX_RETURN && r.starts_with('/') && !r.starts_with("//") && !r.bytes().any(|b| b == b'\\' || b <= b' ' || b == 0x7f)
}

impl ChHooks {
    fn sign(&self, what: &str) -> String {
        b64(hmac::sign(&self.key, what.as_bytes()).as_ref())
    }

    fn verify_mac(&self, what: &str, mac: &str) -> bool {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(mac).is_ok_and(|m| hmac::verify(&self.key, what.as_bytes(), &m).is_ok())
    }

    /// A new challenge token: `expiry.level.ttl.random.mac`.
    fn token(&self, bind: &str) -> String {
        let mut r = [0u8; 12];
        // a failing system RNG leaves zeros: the token stays bound and signed, only less unique
        let _ = rand::fill(&mut r);
        let payload = format!("{}.{}.{}.{}", now() + TOKEN_LIFETIME, self.level, self.ttl, b64(&r));
        let mac = self.sign(&format!("t|{payload}|{bind}"));
        format!("{payload}.{mac}")
    }

    /// Checks a solved token; returns (level, ttl) for the cookie.
    fn check_token(&self, token: &str, nonce: &str, bind: &str) -> Option<(u8, u64)> {
        let (payload, mac) = token.rsplit_once('.')?;
        let mut p = payload.split('.');
        let (exp, level, ttl) = (p.next()?.parse::<u64>().ok()?, p.next()?.parse::<u8>().ok()?, p.next()?.parse::<u64>().ok()?);
        if p.next().is_none() || p.next().is_some() || !self.verify_mac(&format!("t|{payload}|{bind}"), mac) || exp < now() {
            return None;
        }
        if nonce.len() > 20 || !nonce.bytes().all(|b| b.is_ascii_digit()) || (level > 0 && !proof_ok(token, nonce, level)) {
            return None;
        }
        Some((level, ttl))
    }

    fn cookie_value(&self, exp: u64, level: u8, bind: &str) -> String {
        format!("{exp}.{level}.{}", self.sign(&format!("c|{exp}.{level}|{bind}")))
    }

    /// Some(true) = a valid clearance of at least the required level; Some(false) = a forged or broken cookie;
    /// None = no cookie, or an expired / lower-level one.
    fn clearance(&self, cookie: &str, bind: &str) -> Option<bool> {
        if cookie.is_empty() {
            return None;
        }
        let parsed = cookie.split_once('.').and_then(|(e, rest)| rest.split_once('.').map(|(l, m)| (e, l, m)));
        let Some((e, l, mac)) = parsed else { return Some(false) };
        let (Ok(exp), Ok(level)) = (e.parse::<u64>(), l.parse::<u8>()) else { return Some(false) };
        if !self.verify_mac(&format!("c|{exp}.{level}|{bind}"), mac) {
            return Some(false);
        }
        (exp >= now() && level >= self.level).then_some(true)
    }

    fn verify(&self, x: &mut dyn Exchange, bind: &str) -> Flow {
        let q = x.query().to_string();
        let ret = query_param(&q, "r").unwrap_or_default();
        if !safe_return(&ret) {
            FAILED.fetch_add(1, Ordering::Relaxed);
            return Flow::Respond(text(400, "invalid return path\n"));
        }
        let (token, nonce) = (query_param(&q, "t").unwrap_or_default(), query_param(&q, "n").unwrap_or_default());
        let Some((level, ttl)) = self.check_token(&token, &nonce, bind) else {
            FAILED.fetch_add(1, Ordering::Relaxed);
            return Flow::Respond(text(403, "challenge failed: reload the page\n"));
        };
        SOLVED.fetch_add(1, Ordering::Relaxed);
        let exp = now() + ttl;
        let secure = if x.scheme() == "https" { "; Secure" } else { "" };
        let cookie = format!("{COOKIE}={}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax{secure}", self.cookie_value(exp, level, bind));
        Flow::Respond(Response::status(303).header("Location", ret).header("Set-Cookie", cookie).header("Cache-Control", "no-store"))
    }

    fn exempt(&self, x: &mut dyn Exchange) -> bool {
        if self.verified.as_ref().is_some_and(|v| v.contains(x.client_addr().ip())) {
            x.set_var("bot_verified", "1");
            return true;
        }
        self.exempt.iter().any(|t| {
            let v = x.eval(t);
            !v.is_empty() && v != "0"
        })
    }
}

fn text(status: u16, body: &str) -> Response {
    Response::status(status).header("Content-Type", "text/plain; charset=utf-8").header("Cache-Control", "no-store").body(body)
}

#[async_trait]
impl Hooks for ChHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        let bind = binding(x.client_addr().ip(), x.request_header("user-agent").unwrap_or(""), x.host());
        if x.uri() == VERIFY_PATH {
            return self.verify(x, &bind);
        }
        let captcha = x.var("crowdsec_decision").as_deref() == Some("captcha");
        if !captcha && self.exempt(x) {
            EXEMPT.fetch_add(1, Ordering::Relaxed);
            x.set_var("bot_challenge", "exempt");
            return Flow::Continue;
        }
        let cookie = x.var(&format!("cookie_{COOKIE}")).unwrap_or_default();
        match self.clearance(&cookie, &bind) {
            Some(true) => {
                x.set_var("bot_challenge", "passed");
                return Flow::Continue;
            }
            Some(false) => {
                FAILED.fetch_add(1, Ordering::Relaxed);
            }
            None => {}
        }
        x.set_var("bot_challenge", "challenged");
        ISSUED.fetch_add(1, Ordering::Relaxed);
        let page = matches!(x.method(), "GET" | "HEAD") && x.request_header("accept").is_some_and(|a| a.contains("text/html"));
        if !page {
            return Flow::Respond(text(self.status, "this resource requires a browser check: open it in a browser with JavaScript enabled\n"));
        }
        Flow::Respond(
            Response::status(self.status)
                .header("Content-Type", "text/html; charset=utf-8")
                .header("Cache-Control", "no-store")
                .header("X-Robots-Tag", "noindex")
                .body(page_html(&self.token(&bind), self.level)),
        )
    }
}

/// The challenge page. `token` only holds `[0-9A-Za-z._-]`.
fn page_html(token: &str, level: u8) -> String {
    PAGE.replace("__TOKEN__", token).replace("__BITS__", &level.to_string()).replace("__PATH__", VERIFY_PATH)
}

/// Inline script: SHA-256 with `crypto.subtle` (secure contexts), else a small JavaScript implementation (plain
/// http); hashes are tried in batches.
const PAGE: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checking your browser</title>
<style>body{font-family:system-ui,sans-serif;max-width:36em;margin:4em auto;padding:0 1em;color:#222}</style></head>
<body><h1>Checking your browser…</h1><p>This takes a moment and happens once.</p>
<noscript><p>JavaScript is required to continue.</p></noscript>
<script>
(function(){
var T="__TOKEN__",B=__BITS__,P="__PATH__",E=new TextEncoder();
function go(n){location.replace(P+"?t="+encodeURIComponent(T)+"&n="+n+"&r="+encodeURIComponent(location.pathname+location.search));}
function lz(h){var c=0;for(var i=0;i<h.length;i++){if(h[i]===0){c+=8;continue}return c+Math.clz32(h[i])-24}return c}
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function sha(m){var l=m.length,n=((l+72)>>6)<<6,b=new Uint8Array(n),w=new Array(64),H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],i,o;
b.set(m);b[l]=128;var L=l*8;b[n-4]=L>>>24;b[n-3]=L>>>16;b[n-2]=L>>>8;b[n-1]=L;
for(o=0;o<n;o+=64){for(i=0;i<16;i++)w[i]=b[o+4*i]<<24|b[o+4*i+1]<<16|b[o+4*i+2]<<8|b[o+4*i+3];
for(i=16;i<64;i++){var x=w[i-15],y=w[i-2];w[i]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+w[i-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+w[i-16])|0}
var a=H[0],c=H[1],d=H[2],e=H[3],f=H[4],g=H[5],h=H[6],k=H[7];
for(i=0;i<64;i++){var t1=(k+((f>>>6|f<<26)^(f>>>11|f<<21)^(f>>>25|f<<7))+((f&g)^(~f&h))+K[i]+w[i])|0,t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&c)^(a&d)^(c&d)))|0;k=h;h=g;g=f;f=(e+t1)|0;e=d;d=c;c=a;a=(t1+t2)|0}
H[0]=H[0]+a|0;H[1]=H[1]+c|0;H[2]=H[2]+d|0;H[3]=H[3]+e|0;H[4]=H[4]+f|0;H[5]=H[5]+g|0;H[6]=H[6]+h|0;H[7]=H[7]+k|0}
var r=new Uint8Array(32);for(i=0;i<8;i++){r[4*i]=H[i]>>>24;r[4*i+1]=H[i]>>>16;r[4*i+2]=H[i]>>>8;r[4*i+3]=H[i]}return r}
if(B===0){go(0);return}
var S=typeof crypto!=="undefined"&&crypto.subtle;
if(S){(async function(){for(var n=0;;n+=256){var p=[];for(var j=0;j<256;j++)p.push(S.digest("SHA-256",E.encode(T+(n+j))));var hs=await Promise.all(p);for(j=0;j<256;j++)if(lz(new Uint8Array(hs[j]))>=B)return go(n+j)}})();return}
setTimeout(function run(){for(var n=0;;n++){if(lz(sha(E.encode(T+n)))>=B)return go(n)}},0);
})();
</script></body></html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn hooks(level: u8) -> ChHooks {
        ChHooks { key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &[7u8; 32])), level, status: 403, ttl: 60, exempt: vec![], verified: None }
    }

    fn solve(token: &str, bits: u8) -> String {
        (0u64..).map(|n| n.to_string()).find(|n| proof_ok(token, n, bits)).unwrap()
    }

    #[test]
    fn token_and_cookie() {
        let h = hooks(8);
        let bind = binding("192.0.2.10".parse().unwrap(), "Mozilla/5.0", "Example.com");
        assert_eq!(bind, binding("192.0.2.99".parse().unwrap(), "Mozilla/5.0", "example.com"), "same /24");
        let t = h.token(&bind);
        let n = solve(&t, 8);
        assert_eq!(h.check_token(&t, &n, &bind), Some((8, 60)));
        assert!(h.check_token(&t, &n, &binding("198.51.100.1".parse().unwrap(), "Mozilla/5.0", "example.com")).is_none(), "other network");
        assert!(h.check_token(&t, &format!("{n}x"), &bind).is_none(), "not a number");
        assert!(h.check_token(&t.replacen('.', ".9", 1), &n, &bind).is_none(), "tampered level");
        let c = h.cookie_value(now() + 60, 8, &bind);
        assert_eq!(h.clearance(&c, &bind), Some(true));
        assert_eq!(hooks(9).clearance(&c, &bind), None, "a lower level does not clear a harder scope");
        assert_eq!(hooks(0).clearance(&c, &bind), Some(true));
        assert_eq!(h.clearance(&h.cookie_value(now() - 1, 8, &bind), &bind), None, "expired");
        assert_eq!(h.clearance(&c.replace(".8.", ".9."), &bind), Some(false), "tampered");
        assert_eq!(h.clearance("garbage", &bind), Some(false));
        assert_eq!(h.clearance("", &bind), None);
    }

    #[test]
    fn return_paths_and_query() {
        assert!(safe_return("/a/b?c=d") && safe_return("/"));
        for bad in ["", "//evil.example", "/\\evil.example", "https://evil.example/", "evil", "/a b", "/a\r\nX: y"] {
            assert!(!safe_return(bad), "{bad:?}");
        }
        assert_eq!(query_param("t=a.b&r=%2Fx%3Fy%3D1&n=5", "r").as_deref(), Some("/x?y=1"));
        assert_eq!(query_param("nn=1&n=2", "n").as_deref(), Some("2"));
        assert!(query_param("r=%zz", "r").is_none() && query_param("r=%2", "r").is_none() && query_param("a=1", "r").is_none());
    }

    #[test]
    fn verified_ranges_files() {
        let mut m = NetMap::default();
        let json = r#"{"creationTime":"x","prefixes":[{"ipv6Prefix":"2001:db8:4801::/48"},{"ipv4Prefix":"192.0.2.0/27"},{"other":1}]}"#;
        assert_eq!(parse_ranges(json, &mut m), Ok(2));
        assert_eq!(parse_ranges("# crawlers\n198.51.100.0/24 # x\n\n203.0.113.5\n", &mut m), Ok(2));
        assert!(m.contains("192.0.2.31".parse().unwrap()) && !m.contains("192.0.2.32".parse().unwrap()));
        assert!(m.contains("2001:db8:4801::1".parse().unwrap()) && m.contains("203.0.113.5".parse().unwrap()));
        assert!(parse_ranges("not-a-range\n", &mut m).is_err() && parse_ranges("{\"x\":1}", &mut m).is_err());
    }

    /// The page's JavaScript SHA-256 (fallback and `crypto.subtle`) finds proofs the edge accepts. Needs `node`.
    #[test]
    fn page_script_solves() {
        if std::process::Command::new("node").arg("--version").output().is_err() {
            return;
        }
        let h = hooks(10);
        let bind = binding("192.0.2.1".parse().unwrap(), "", "example.com");
        let html = page_html(&h.token(&bind), 10);
        let script = html.split("<script>").nth(1).and_then(|s| s.split("</script>").next()).unwrap();
        for subtle in [false, true] {
            let stub = if subtle { "" } else { "Object.defineProperty(globalThis,'crypto',{value:undefined});" };
            let js = format!(
                "{stub}globalThis.location={{pathname:'/p',search:'?q=1',replace:function(u){{console.log(u)}}}};globalThis.setTimeout=function(f){{f()}};{script}"
            );
            let out = std::process::Command::new("node").arg("-e").arg(&js).output().unwrap();
            let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let q = url.split_once('?').map(|(_, q)| q).unwrap_or_default();
            let (t, n, r) = (query_param(q, "t").unwrap(), query_param(q, "n").unwrap(), query_param(q, "r").unwrap());
            assert_eq!(r, "/p?q=1", "{url} {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(h.check_token(&t, &n, &bind), Some((10, 60)), "subtle={subtle} {url}");
        }
    }
}
