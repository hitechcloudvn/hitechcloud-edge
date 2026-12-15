//! First-party module `http.auth.forward`: delegates the access decision to an external HTTP service.
//!
//! `forward_auth <url> [copy_headers=<Name>,…] [cache=<time>] [cache_key=<template>] [timeout=<time>];`
//! (http, server, location; `forward_auth off;` disables an inherited one)
//!
//! Every request of the scope is first sent as `GET <url>` to the service with the client's header fields (except
//! hop-by-hop and framing fields) plus `X-Forwarded-Method`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
//! `X-Forwarded-Uri` and `X-Forwarded-For`. A 2xx answer lets the request through; the fields named in
//! `copy_headers` are copied from that answer onto the request (seen by the upstream and as `$http_…`; a field
//! missing in the answer is removed from the request, so a client cannot forge it). Any other answer is sent to the
//! client as it is (status, `Location`, `WWW-Authenticate`, `Set-Cookie`, content type and body) — a login redirect
//! works. An unreachable service gives 502 (timeout: 504).
//!
//! `cache=<time>` keeps allowed answers for that long, per `cache_key` (default: method, host, URI, `Authorization`
//! and `Cookie`); denials are never cached.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use edge_api::{
    async_trait, Arity, ConfigDirective, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response,
    Scope,
};

pub fn module() -> Box<dyn Module> {
    Box::new(ForwardAuth)
}

struct ForwardAuth;

const DIRECTIVES: &[DirectiveSpec] = &[DirectiveSpec::new("forward_auth", Contexts::HTTP_SERVER_LOCATION, Arity::AtLeast(1))];

impl Module for ForwardAuth {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new("http.auth.forward", env!("CARGO_PKG_VERSION"), "forward_auth: access decided by an external HTTP service")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, _cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        Ok(Box::new(FaInstance))
    }
}

/// Request fields never forwarded to the auth service.
const SKIP: &[&str] = &["host", "connection", "keep-alive", "te", "transfer-encoding", "content-length", "upgrade", "proxy-connection", "trailer", "expect"];
/// Answer fields passed to the client with a denial.
const PASS_BACK: &[&str] = &["location", "www-authenticate", "set-cookie", "content-type", "cache-control", "retry-after"];
const MAX_CACHE: usize = 10_000;

/// An allowed answer: expiry and the headers to copy (`None` = remove).
type Cached = (Instant, Vec<(String, Option<String>)>);

#[derive(Debug, Clone)]
struct Config {
    url: String,
    uri: http::Uri,
    copy: Vec<String>,
    cache: Option<Duration>,
    cache_key: String,
    timeout: Duration,
}

fn parse(d: &ConfigDirective) -> Result<Config, ConfigError> {
    let url = d.arg(0).unwrap_or("").to_string();
    let uri: http::Uri = url.parse().map_err(|_| d.error(format!("invalid URL \"{url}\" in \"forward_auth\"")))?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none() {
        return Err(d.error(format!("invalid URL \"{url}\" in \"forward_auth\" (http:// or https:// with a host)")));
    }
    let mut c = Config {
        url,
        uri,
        copy: Vec::new(),
        cache: None,
        cache_key: "$request_method|$host|$request_uri|$http_authorization|$http_cookie".into(),
        timeout: Duration::from_secs(5),
    };
    let time = |v: &str| crate::proxy::upstream::parse_time(v).ok_or_else(|| d.error(format!("invalid time \"{v}\" in \"forward_auth\"")));
    for a in &d.args[1..] {
        if let Some(v) = a.strip_prefix("copy_headers=") {
            c.copy = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            if c.copy.iter().any(|h| http::HeaderName::from_bytes(h.as_bytes()).is_err()) {
                return Err(d.error(format!("invalid header name in \"{a}\" in \"forward_auth\"")));
            }
        } else if let Some(v) = a.strip_prefix("cache=") {
            c.cache = Some(time(v)?).filter(|t| !t.is_zero());
        } else if let Some(v) = a.strip_prefix("cache_key=") {
            c.cache_key = v.to_string();
        } else if let Some(v) = a.strip_prefix("timeout=") {
            c.timeout = time(v)?;
        } else {
            return Err(d.error(format!("invalid parameter \"{a}\" in \"forward_auth\"")));
        }
    }
    Ok(c)
}

struct FaInstance;

impl Instance for FaInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let Some(d) = scope.get("forward_auth") else { return Ok(None) };
        if d.arg(0) == Some("off") && d.args.len() == 1 {
            return Ok(None);
        }
        Ok(Some(Arc::new(FaHooks { c: parse(d)?, cache: Mutex::new(HashMap::new()) })))
    }
}

struct FaHooks {
    c: Config,
    /// key → (expiry, copied fields)
    cache: Mutex<HashMap<u64, Cached>>,
}

fn key_hash(s: &str) -> u64 {
    crate::proxy::upstream::fnv64(s.as_bytes())
}

impl FaHooks {
    fn cached(&self, key: u64) -> Option<Vec<(String, Option<String>)>> {
        let m = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&key).filter(|(exp, _)| *exp > Instant::now()).map(|(_, v)| v.clone())
    }

    fn store(&self, key: u64, ttl: Duration, v: Vec<(String, Option<String>)>) {
        let mut m = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX_CACHE {
            let now = Instant::now();
            m.retain(|_, (exp, _)| *exp > now);
            if m.len() >= MAX_CACHE {
                m.clear();
            }
        }
        m.insert(key, (Instant::now() + ttl, v));
    }

    fn request(&self, x: &mut dyn Exchange) -> Result<http::Request<http_body_util::Full<Bytes>>, String> {
        let mut b = http::Request::builder().method("GET").uri(self.c.uri.clone());
        for (n, v) in x.request_headers() {
            if SKIP.contains(&n) || n.starts_with("x-forwarded-") {
                continue;
            }
            b = b.header(n, v);
        }
        let uri = if x.query().is_empty() { x.uri().to_string() } else { format!("{}?{}", x.uri(), x.query()) };
        let xff = match x.request_header("x-forwarded-for") {
            Some(prev) => format!("{prev}, {}", x.client_addr().ip()),
            None => x.client_addr().ip().to_string(),
        };
        b = b
            .header("X-Forwarded-Method", x.method())
            .header("X-Forwarded-Proto", x.scheme())
            .header("X-Forwarded-Host", x.host())
            .header("X-Forwarded-Uri", uri)
            .header("X-Forwarded-For", xff);
        b.body(http_body_util::Full::new(Bytes::new())).map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Hooks for FaHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        let key = self.c.cache.map(|_| key_hash(&x.eval(&self.c.cache_key)));
        if let Some(hit) = key.and_then(|k| self.cached(k)) {
            apply(x, &hit);
            return Flow::Continue;
        }
        let req = match self.request(x) {
            Ok(r) => r,
            Err(e) => {
                log::error!("forward_auth {}: {e}", crate::httpc::redact(&self.c.url));
                return Flow::Respond(Response::status(500));
            }
        };
        let client = match crate::httpc::client() {
            Ok(c) => c,
            Err(e) => {
                log::error!("forward_auth: {e}");
                return Flow::Respond(Response::status(500));
            }
        };
        let resp = match crate::httpc::send(client, req, self.c.timeout, 64 * 1024).await {
            Ok(r) => r,
            Err(e) => {
                log::error!("forward_auth {e}");
                return Flow::Respond(Response::status(if e.contains("timed out") { 504 } else { 502 }));
            }
        };
        if (200..300).contains(&resp.status) {
            let copied: Vec<(String, Option<String>)> =
                self.c.copy.iter().map(|n| (n.clone(), resp.headers.get(n.as_str()).and_then(|v| v.to_str().ok()).map(str::to_string))).collect();
            apply(x, &copied);
            if let (Some(k), Some(ttl)) = (key, self.c.cache) {
                self.store(k, ttl, copied);
            }
            return Flow::Continue;
        }
        let mut r = Response::status(resp.status).body(resp.body.to_vec());
        for (n, v) in resp.headers.iter() {
            if PASS_BACK.contains(&n.as_str()) {
                if let Ok(v) = v.to_str() {
                    r = r.header(n.as_str(), v);
                }
            }
        }
        Flow::Respond(r)
    }
}

/// Copies the auth answer's fields onto the request (a missing field removes the client's one).
fn apply(x: &mut dyn Exchange, fields: &[(String, Option<String>)]) {
    for (n, v) in fields {
        x.set_request_header(n, v.as_deref().unwrap_or(""));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: "forward_auth".into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn parameters() {
        let c = parse(&d(&["http://127.0.0.1:9000/verify", "copy_headers=X-User, X-Email", "cache=30s", "timeout=2s"])).unwrap();
        assert_eq!(c.copy, ["X-User", "X-Email"]);
        assert_eq!((c.cache, c.timeout), (Some(Duration::from_secs(30)), Duration::from_secs(2)));
        assert!(parse(&d(&["ftp://x/"])).is_err());
        assert!(parse(&d(&["/relative"])).is_err());
        assert!(parse(&d(&["http://a/", "bogus=1"])).is_err());
        assert!(parse(&d(&["http://a/", "copy_headers=Bad Name"])).is_err());
    }
}
