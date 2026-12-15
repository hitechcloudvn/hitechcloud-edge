//! First-party module `http.middleware.headers` (built on `edge-api`): response and request header rules, CORS and
//! a set of security headers.
//!
//! - `header [+|-|?]<name> [<value>];` — response header for every status: set (replace), `+` append, `-` remove,
//!   `?` set only when the response does not have it. Values may contain variables.
//! - `request_header [-]<name> [<value>];` — request header seen by the rest of the processing and sent to the
//!   upstream / FastCGI application; `-` (or an empty value) removes it.
//! - `cors <origin>… [credentials] [methods=<list>] [headers=<list>|*] [expose=<list>] [max_age=<seconds>];` —
//!   answers preflight requests and adds `Access-Control-*` headers for allowed origins (`*`, exact origins, or
//!   `https://*.example.com`).
//! - `security_headers [strict] [hsts=<seconds>|off] [hsts_subdomains] [hsts_preload];` — adds the usual security
//!   headers when the response does not already carry them.

use std::sync::Arc;

use edge_api::{
    async_trait, Arity, ConfigDirective, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response,
    ResponseHeaders, Scope,
};

pub fn module() -> Box<dyn Module> {
    Box::new(Headers)
}

struct Headers;

const HSL: Contexts = Contexts::HTTP_SERVER_LOCATION;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("header", HSL, Arity::Range(1, 2)),
    DirectiveSpec::new("request_header", HSL, Arity::Range(1, 2)),
    DirectiveSpec::new("cors", HSL, Arity::AtLeast(1)),
    DirectiveSpec::new("security_headers", HSL, Arity::Any),
];

impl Module for Headers {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new("http.middleware.headers", env!("CARGO_PKG_VERSION"), "header, request_header, cors, security_headers")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, _cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        Ok(Box::new(HeadersInstance))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Set,
    Append,
    Remove,
    Default,
}

#[derive(Debug, Clone)]
struct Rule {
    op: Op,
    name: String,
    value: String,
}

fn rule(d: &ConfigDirective, request: bool) -> Result<Rule, ConfigError> {
    let raw = d.arg(0).unwrap_or("");
    if request && (raw.starts_with('+') || raw.starts_with('?')) {
        return Err(d.error(format!("invalid header name \"{raw}\" in \"{}\"", d.name)));
    }
    let (op, name) = match raw.as_bytes().first() {
        Some(b'+') if !request => (Op::Append, &raw[1..]),
        Some(b'?') if !request => (Op::Default, &raw[1..]),
        Some(b'-') => (Op::Remove, &raw[1..]),
        _ => (Op::Set, raw),
    };
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_!#$%&'*+.^`|~".contains(&b)) {
        return Err(d.error(format!("invalid header name \"{raw}\" in \"{}\"", d.name)));
    }
    let value = d.arg(1).unwrap_or("").to_string();
    if op != Op::Remove && d.args.len() != 2 {
        return Err(d.error(format!("\"{}\" {raw} needs a value", d.name)));
    }
    if op == Op::Remove && d.args.len() != 1 {
        return Err(d.error(format!("\"{}\" -{name} takes no value", d.name)));
    }
    Ok(Rule { op, name: name.to_string(), value })
}

#[derive(Debug, Clone, Default)]
struct Cors {
    any: bool,
    exact: Vec<String>,
    /// `https://*.example.com` → ("https://", ".example.com")
    wildcard: Vec<(String, String)>,
    credentials: bool,
    methods: String,
    /// None = echo the requested headers
    headers: Option<String>,
    expose: Option<String>,
    max_age: Option<u64>,
}

impl Cors {
    fn parse(d: &ConfigDirective) -> Result<Cors, ConfigError> {
        let mut c = Cors { methods: "GET, POST, PUT, PATCH, DELETE, OPTIONS".into(), headers: None, ..Default::default() };
        for a in &d.args {
            if let Some(v) = a.strip_prefix("methods=") {
                c.methods = list(v);
            } else if let Some(v) = a.strip_prefix("headers=") {
                c.headers = (v != "*").then(|| list(v));
            } else if let Some(v) = a.strip_prefix("expose=") {
                c.expose = Some(list(v));
            } else if let Some(v) = a.strip_prefix("max_age=") {
                c.max_age = Some(v.parse().map_err(|_| d.error(format!("invalid max_age \"{v}\" in \"cors\"")))?);
            } else if a == "credentials" {
                c.credentials = true;
            } else if a == "*" {
                c.any = true;
            } else if let Some((scheme, rest)) = a.split_once("://") {
                match rest.strip_prefix('*') {
                    Some(suffix) if suffix.starts_with('.') => c.wildcard.push((format!("{scheme}://"), suffix.to_ascii_lowercase())),
                    _ => c.exact.push(a.to_ascii_lowercase()),
                }
            } else {
                return Err(d.error(format!("invalid origin \"{a}\" in \"cors\" (expected *, scheme://host[:port] or scheme://*.domain)")));
            }
        }
        if !c.any && c.exact.is_empty() && c.wildcard.is_empty() {
            return Err(d.error("\"cors\" needs at least one origin"));
        }
        Ok(c)
    }

    fn allows(&self, origin: &str) -> bool {
        let o = origin.to_ascii_lowercase();
        self.any
            || self.exact.contains(&o)
            || self.wildcard.iter().any(|(s, suf)| o.strip_prefix(s.as_str()).is_some_and(|h| host_part(h).ends_with(suf.as_str())))
    }

    /// `Access-Control-Allow-Origin` for an allowed origin: `*` only without credentials.
    fn allow_origin(&self, origin: &str) -> String {
        if self.any && !self.credentials {
            "*".into()
        } else {
            origin.to_string()
        }
    }
}

/// Host of `host[:port]`.
fn host_part(h: &str) -> &str {
    h.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map(|(h, _)| h).unwrap_or(h)
}

fn list(v: &str) -> String {
    v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", ")
}

#[derive(Debug, Clone)]
struct Security {
    strict: bool,
    hsts: Option<String>,
}

impl Security {
    fn parse(d: &ConfigDirective) -> Result<Security, ConfigError> {
        let (mut strict, mut age, mut sub, mut preload, mut off) = (false, 31_536_000u64, false, false, false);
        for a in &d.args {
            match a.as_str() {
                "strict" => strict = true,
                "hsts_subdomains" => sub = true,
                "hsts_preload" => preload = true,
                "hsts=off" => off = true,
                _ => match a.strip_prefix("hsts=").and_then(|v| v.parse().ok()) {
                    Some(n) => age = n,
                    None => return Err(d.error(format!("invalid parameter \"{a}\" in \"security_headers\""))),
                },
            }
        }
        let hsts = (!off).then(|| format!("max-age={age}{}{}", if sub { "; includeSubDomains" } else { "" }, if preload { "; preload" } else { "" }));
        Ok(Security { strict, hsts })
    }
}

struct HeadersInstance;

impl Instance for HeadersInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let response: Vec<Rule> = scope.all("header").into_iter().map(|d| rule(d, false)).collect::<Result<_, _>>()?;
        let request: Vec<Rule> = scope.all("request_header").into_iter().map(|d| rule(d, true)).collect::<Result<_, _>>()?;
        let cors = scope.get("cors").map(Cors::parse).transpose()?;
        let security = scope.get("security_headers").map(Security::parse).transpose()?;
        if response.is_empty() && request.is_empty() && cors.is_none() && security.is_none() {
            return Ok(None);
        }
        Ok(Some(Arc::new(HeaderHooks { response, request, cors, security })))
    }
}

struct HeaderHooks {
    response: Vec<Rule>,
    request: Vec<Rule>,
    cors: Option<Cors>,
    security: Option<Security>,
}

#[async_trait]
impl Hooks for HeaderHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        for r in &self.request {
            let v = if r.op == Op::Remove { String::new() } else { x.eval(&r.value) };
            x.set_request_header(&r.name, &v);
        }
        if let Some(c) = &self.cors {
            let preflight = x.method() == "OPTIONS" && x.request_header("access-control-request-method").is_some();
            if let (true, Some(origin)) = (preflight, x.request_header("origin").map(str::to_string)) {
                let mut resp = Response::status(204).header("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
                if c.allows(&origin) {
                    resp = resp.header("Access-Control-Allow-Origin", c.allow_origin(&origin)).header("Access-Control-Allow-Methods", c.methods.clone());
                    let headers = match &c.headers {
                        Some(h) => Some(h.clone()),
                        None => x.request_header("access-control-request-headers").map(str::to_string),
                    };
                    if let Some(h) = headers.filter(|h| !h.is_empty()) {
                        resp = resp.header("Access-Control-Allow-Headers", h);
                    }
                    if c.credentials {
                        resp = resp.header("Access-Control-Allow-Credentials", "true");
                    }
                    if let Some(a) = c.max_age {
                        resp = resp.header("Access-Control-Max-Age", a.to_string());
                    }
                }
                return Flow::Respond(resp);
            }
        }
        Flow::Continue
    }

    fn on_response_headers(&self, x: &mut dyn Exchange, resp: &mut dyn ResponseHeaders) {
        for r in &self.response {
            match r.op {
                Op::Remove => resp.remove(&r.name),
                Op::Default if resp.get(&r.name).is_some() => {}
                op => {
                    let v = x.eval(&r.value);
                    if v.is_empty() {
                        continue;
                    }
                    if op == Op::Append {
                        resp.append(&r.name, &v);
                    } else {
                        resp.set(&r.name, &v);
                    }
                }
            }
        }
        if let Some(c) = &self.cors {
            if let Some(origin) = x.request_header("origin").map(str::to_string) {
                if c.allows(&origin) && resp.get("access-control-allow-origin").is_none() {
                    resp.set("Access-Control-Allow-Origin", &c.allow_origin(&origin));
                    if c.credentials {
                        resp.set("Access-Control-Allow-Credentials", "true");
                    }
                    if let Some(e) = &c.expose {
                        resp.set("Access-Control-Expose-Headers", e);
                    }
                }
            }
            if !(c.any && !c.credentials) {
                resp.append("Vary", "Origin");
            }
        }
        if let Some(s) = &self.security {
            let mut add = |n: &str, v: &str| {
                if resp.get(n).is_none() {
                    resp.set(n, v);
                }
            };
            add("X-Content-Type-Options", "nosniff");
            add("Referrer-Policy", "strict-origin-when-cross-origin");
            add("X-Frame-Options", if s.strict { "DENY" } else { "SAMEORIGIN" });
            if s.strict {
                add("Cross-Origin-Opener-Policy", "same-origin");
                add("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
            }
            if let Some(h) = s.hsts.as_deref().filter(|_| x.scheme() == "https") {
                add("Strict-Transport-Security", h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str, args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: name.into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn header_rules() {
        assert_eq!(rule(&d("header", &["+Link", "</a>"]), false).unwrap().op, Op::Append);
        assert_eq!(rule(&d("header", &["?X-A", "1"]), false).unwrap().op, Op::Default);
        assert_eq!(rule(&d("header", &["-Server"]), false).unwrap().op, Op::Remove);
        assert!(rule(&d("header", &["X-A"]), false).is_err(), "value required");
        assert!(rule(&d("header", &["-X-A", "v"]), false).is_err(), "no value for removal");
        assert!(rule(&d("header", &["Bad Name", "v"]), false).is_err());
        assert_eq!(rule(&d("request_header", &["+X-A", "v"]), true).unwrap_err().to_string(), "invalid header name \"+X-A\" in \"request_header\" in t:1");
    }

    #[test]
    fn cors_origins() {
        let c = Cors::parse(&d("cors", &["https://app.example.com", "https://*.example.org", "credentials", "max_age=600"])).unwrap();
        assert!(c.allows("https://APP.example.com") && c.allows("https://a.b.example.org:8443") && !c.allows("https://example.org"));
        assert!(!c.allows("http://app.example.com") && !c.allows("https://evil.com"));
        assert_eq!(c.allow_origin("https://app.example.com"), "https://app.example.com");
        let any = Cors::parse(&d("cors", &["*"])).unwrap();
        assert_eq!(any.allow_origin("https://x"), "*");
        assert!(Cors::parse(&d("cors", &["credentials"])).is_err() && Cors::parse(&d("cors", &["example.com"])).is_err());
    }

    #[test]
    fn security_parameters() {
        assert_eq!(Security::parse(&d("security_headers", &[])).unwrap().hsts.unwrap(), "max-age=31536000");
        let s = Security::parse(&d("security_headers", &["strict", "hsts=600", "hsts_subdomains"])).unwrap();
        assert!(s.strict && s.hsts.unwrap() == "max-age=600; includeSubDomains");
        assert!(Security::parse(&d("security_headers", &["hsts=off"])).unwrap().hsts.is_none());
        assert!(Security::parse(&d("security_headers", &["x"])).is_err());
    }
}
