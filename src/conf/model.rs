//! Compiled configuration model: http block, servers (listen + server_name), nested locations.
//!
//! Matching follows classic (the reference parser / the reference implementation):
//! - server_name: exact → longest leading wildcard (`*.a.b`, `.a.b`) → longest trailing wildcard (`a.*`) → regex in
//!   order of appearance → the `default_server` of the listen socket (else the first server on it);
//! - location: `=` exact; else the longest prefix (case-sensitive); a `^~` prefix stops there; otherwise regex
//!   locations are tried — the ones nested in the matched prefix (deepest first), then the enclosing levels in order of
//!   appearance — and the first match wins; without a regex match the longest prefix is used.
//!
//! Directives other than server/location stay as raw [`Directive`]s on their level; [`Scope`] resolves inheritance.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use super::pattern::Pattern;

use super::parse::Directive;

#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn cerr<T>(d: &Directive, msg: impl std::fmt::Display) -> Result<T, ConfigError> {
    Err(ConfigError(format!("{msg} in {}", d.at())))
}

/// `listen` of one server.
#[derive(Debug, Clone, PartialEq)]
pub struct Listen {
    pub addr: SocketAddr,
    /// `*:port` / bare port: bound on all IPv4 addresses (classic does not add [::] implicitly).
    pub wildcard: bool,
    pub ssl: bool,
    pub http2: bool,
    pub quic: bool,
    pub default_server: bool,
    pub proxy_protocol: bool,
}

impl Listen {
    fn parse(d: &Directive) -> Result<Listen, ConfigError> {
        let Some(a) = d.arg(0) else { return cerr(d, "invalid number of arguments in \"listen\"") };
        let (addr, wildcard) = parse_listen_addr(a).ok_or_else(|| ConfigError(format!("invalid listen \"{a}\" in {}", d.at())))?;
        let mut l = Listen { addr, wildcard, ssl: false, http2: false, quic: false, default_server: false, proxy_protocol: false };
        for o in &d.args[1..] {
            match o.as_str() {
                "ssl" => l.ssl = true,
                "http2" => l.http2 = true,
                "quic" => l.quic = true,
                "default_server" | "default" => l.default_server = true,
                "proxy_protocol" => l.proxy_protocol = true,
                _ => {} // reuseport, backlog=, ipv6only=, so_keepalive=, fastopen=…: socket options (listener layer)
            }
        }
        Ok(l)
    }

    /// Key of the listening socket this server is attached to (quic listens are UDP: a different socket).
    pub fn socket_key(&self) -> (SocketAddr, bool) {
        (self.addr, self.quic)
    }
}

fn parse_listen_addr(a: &str) -> Option<(SocketAddr, bool)> {
    if let Ok(port) = a.parse::<u16>() {
        return Some((SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port), true));
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (ip, port) = rest.split_once(']')?;
        let ip: Ipv6Addr = ip.parse().ok()?;
        let port = port.strip_prefix(':').map(|p| p.parse().ok()).unwrap_or(Some(80))?;
        return Some((SocketAddr::new(IpAddr::V6(ip), port), ip.is_unspecified()));
    }
    let (host, port) = a.rsplit_once(':').map(|(h, p)| (h, p.parse::<u16>().ok())).unwrap_or((a, Some(80)));
    let port = port?;
    if host == "*" {
        return Some((SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port), true));
    }
    let ip: IpAddr = host.parse().ok()?;
    Some((SocketAddr::new(ip, port), ip.is_unspecified()))
}

/// server_name entries of one server.
#[derive(Debug, Default)]
pub struct ServerNames {
    pub exact: Vec<String>,
    /// `*.example.com` / `.example.com` stored as the suffix ".example.com"; `.example.com` also adds the exact name.
    pub lead: Vec<String>,
    /// `www.example.*` stored as the prefix "www.example.".
    pub trail: Vec<String>,
    pub regex: Vec<Pattern>,
}

impl ServerNames {
    fn add(&mut self, d: &Directive, n: &str) -> Result<(), ConfigError> {
        let n = n.to_ascii_lowercase();
        if let Some(re) = n.strip_prefix('~') {
            // classic compiles server_name regexes case-insensitively.
            let r = Pattern::new(re, true).or_else(|e| cerr(d, format!("server_name regex \"{re}\": {e}")))?;
            self.regex.push(r);
        } else if let Some(s) = n.strip_prefix("*.") {
            self.lead.push(format!(".{s}"));
        } else if let Some(s) = n.strip_prefix('.') {
            self.exact.push(s.to_string());
            self.lead.push(format!(".{s}"));
        } else if let Some(p) = n.strip_suffix(".*") {
            self.trail.push(format!("{p}."));
        } else {
            self.exact.push(n);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocKind {
    Exact,
    /// `^~`: longest-prefix match that disables regex checking.
    PrefixNoRegex,
    Prefix,
    Regex,
    RegexCaseless,
    Named,
}

#[derive(Debug)]
pub struct Location {
    pub kind: LocKind,
    pub pattern: String,
    pub regex: Option<Pattern>,
    /// Plain directives of this location (no nested location blocks).
    pub directives: Vec<Directive>,
    pub children: Vec<Arc<Location>>,
    /// `internal;`: only reachable by internal redirects.
    pub internal: bool,
    /// The `location` directive itself (diagnostics and tests).
    #[allow(dead_code)]
    pub decl: Arc<Directive>,
}

impl Location {
    fn build(d: &Directive) -> Result<Location, ConfigError> {
        let (kind, pattern) = match d.args.as_slice() {
            [m, p] if m == "=" => (LocKind::Exact, p.clone()),
            [m, p] if m == "^~" => (LocKind::PrefixNoRegex, p.clone()),
            [m, p] if m == "~" => (LocKind::Regex, p.clone()),
            [m, p] if m == "~*" => (LocKind::RegexCaseless, p.clone()),
            [p] if p.starts_with('@') => (LocKind::Named, p.clone()),
            [p] if p.starts_with('=') && p.len() > 1 => (LocKind::Exact, p[1..].to_string()),
            [p] if p.starts_with("~*") && p.len() > 2 => (LocKind::RegexCaseless, p[2..].to_string()),
            [p] if p.starts_with('~') && p.len() > 1 => (LocKind::Regex, p[1..].to_string()),
            [p] if p.starts_with("^~") && p.len() > 2 => (LocKind::PrefixNoRegex, p[2..].to_string()),
            [p] => (LocKind::Prefix, p.clone()),
            _ => return cerr(d, "invalid number of arguments in \"location\""),
        };
        let regex = match kind {
            LocKind::Regex => Some(Pattern::new(&pattern, false).or_else(|e| cerr(d, e))?),
            LocKind::RegexCaseless => Some(Pattern::new(&pattern, true).or_else(|e| cerr(d, e))?),
            _ => None,
        };
        let mut directives = Vec::new();
        let mut children = Vec::new();
        let mut internal = false;
        for c in d.children() {
            match c.name.as_str() {
                "location" => {
                    let child = Location::build(c)?;
                    if kind == LocKind::Named || child.kind == LocKind::Named {
                        return cerr(c, "named location cannot be nested / contain locations");
                    }
                    children.push(Arc::new(child));
                }
                "internal" => internal = true,
                _ => directives.push(c.clone()),
            }
        }
        let mut decl = d.clone();
        decl.block = None;
        Ok(Location { kind, pattern, regex, directives, children, internal, decl: Arc::new(decl) })
    }

    fn is_prefix(&self) -> bool {
        matches!(self.kind, LocKind::Prefix | LocKind::PrefixNoRegex)
    }
}

#[derive(Debug)]
pub struct Server {
    pub listens: Vec<Listen>,
    pub names: ServerNames,
    /// First server_name (classic $server_name).
    pub primary_name: String,
    pub directives: Vec<Directive>,
    pub locations: Vec<Arc<Location>>,
    pub named: HashMap<String, Arc<Location>>,
    pub decl: Arc<Directive>,
}

impl Server {
    fn build(d: &Directive) -> Result<Server, ConfigError> {
        let mut s = Server {
            listens: Vec::new(),
            names: ServerNames::default(),
            primary_name: String::new(),
            directives: Vec::new(),
            locations: Vec::new(),
            named: HashMap::new(),
            decl: Arc::new(Directive { block: None, ..d.clone() }),
        };
        for c in d.children() {
            match c.name.as_str() {
                "listen" => s.listens.push(Listen::parse(c)?),
                "server_name" => {
                    for n in &c.args {
                        if s.primary_name.is_empty() {
                            s.primary_name = n.clone();
                        }
                        s.names.add(c, n)?;
                    }
                }
                "location" => {
                    let l = Arc::new(Location::build(c)?);
                    if l.kind == LocKind::Named {
                        s.named.insert(l.pattern.clone(), l);
                    } else {
                        s.locations.push(l);
                    }
                }
                _ => s.directives.push(c.clone()),
            }
        }
        if s.listens.is_empty() {
            // classic default: listen *:80 (or 8000 when not root) — production configs always declare listen.
            s.listens.push(Listen {
                addr: "0.0.0.0:80".parse().expect("static addr"),
                wildcard: true,
                ssl: false,
                http2: false,
                quic: false,
                default_server: false,
                proxy_protocol: false,
            });
        }
        Ok(s)
    }

    /// Finds the location for `uri` (already normalized). Returns the chain from outermost to the matched location
    /// (inheritance path) — empty when nothing matches (classic then uses the server level: 404 for static content).
    pub fn find_location(&self, uri: &str) -> Vec<Arc<Location>> {
        let mut chain = Vec::new();
        find_in(&self.locations, uri, &mut chain);
        chain
    }
}

/// One level of the reference implementation: static (exact/prefix) lookup, recurse into the matched prefix's nested
/// locations, then this level's regexes (unless `^~` or `=`).
fn find_in(locs: &[Arc<Location>], uri: &str, chain: &mut Vec<Arc<Location>>) -> bool {
    if let Some(e) = locs.iter().find(|l| l.kind == LocKind::Exact && l.pattern == uri) {
        chain.push(e.clone());
        return true; // exact: no further search
    }
    let best = locs.iter().filter(|l| l.is_prefix() && uri.starts_with(l.pattern.as_str())).max_by_key(|l| l.pattern.len());
    let depth = chain.len();
    let mut noregex = false;
    if let Some(p) = best {
        chain.push(p.clone());
        noregex = p.kind == LocKind::PrefixNoRegex;
        if !p.children.is_empty() {
            let before = chain.len();
            if find_in(&p.children, uri, chain) {
                // A nested exact or regex match is final; a nested prefix match falls through to this level's regexes
                // only if it did not end with a regex (classic returns  for nested regex matches).
                let last = chain.last().expect("pushed");
                if matches!(last.kind, LocKind::Exact | LocKind::Regex | LocKind::RegexCaseless) {
                    return true;
                }
                noregex |= last.kind == LocKind::PrefixNoRegex;
            } else {
                chain.truncate(before);
            }
        }
    }
    if !noregex {
        for l in locs.iter().filter(|l| l.regex.is_some()) {
            if l.regex.as_ref().expect("regex").is_match(uri) {
                chain.truncate(depth);
                chain.push(l.clone());
                // nested locations of a regex location (rare): search them too.
                if !l.children.is_empty() {
                    find_in(&l.children, uri, chain);
                }
                return true;
            }
        }
    }
    chain.len() > depth
}

/// Top-level `http { … }` model.
#[derive(Debug)]
pub struct Http {
    pub directives: Vec<Directive>,
    pub servers: Vec<Arc<Server>>,
    /// Main-context directives (worker_processes, pid, error_log, load_module…).
    pub main: Vec<Directive>,
}

impl Http {
    pub fn build(tree: &[Directive]) -> Result<Http, ConfigError> {
        let mut main = Vec::new();
        let mut http = None;
        for d in tree {
            match d.name.as_str() {
                "http" => {
                    if http.is_some() {
                        return cerr(d, "\"http\" directive is duplicate");
                    }
                    http = Some(d);
                }
                _ => main.push(d.clone()),
            }
        }
        let Some(h) = http else { return Err(ConfigError("no \"http\" block".into())) };
        let mut directives = Vec::new();
        let mut servers = Vec::new();
        for c in h.children() {
            match c.name.as_str() {
                "server" => servers.push(Arc::new(Server::build(c)?)),
                _ => directives.push(c.clone()),
            }
        }
        Ok(Http { directives, servers, main })
    }

    /// Servers grouped by listening socket, preserving declaration order.
    pub fn sockets(&self) -> Vec<(Listen, Vec<Arc<Server>>)> {
        let mut out: Vec<(Listen, Vec<Arc<Server>>)> = Vec::new();
        for s in &self.servers {
            for l in &s.listens {
                match out.iter_mut().find(|(k, _)| k.socket_key() == l.socket_key()) {
                    Some((k, v)) => {
                        k.ssl |= l.ssl;
                        k.http2 |= l.http2;
                        k.proxy_protocol |= l.proxy_protocol;
                        v.push(s.clone());
                    }
                    None => out.push((l.clone(), vec![s.clone()])),
                }
            }
        }
        out
    }
}

/// Virtual-host table of one listening socket.
#[derive(Debug)]
pub struct VirtualHosts {
    pub servers: Vec<Arc<Server>>,
    pub default: Arc<Server>,
}

impl VirtualHosts {
    pub fn new(addr: SocketAddr, quic: bool, servers: Vec<Arc<Server>>) -> Option<VirtualHosts> {
        let default =
            servers.iter().find(|s| s.listens.iter().any(|l| l.socket_key() == (addr, quic) && l.default_server)).or_else(|| servers.first())?.clone();
        Some(VirtualHosts { servers, default })
    }

    /// Reference behaviour for `host` (lowercased, port stripped, trailing dot removed).
    pub fn find(&self, host: &str) -> &Arc<Server> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return &self.default;
        }
        if let Some(s) = self.servers.iter().find(|s| s.names.exact.contains(&host)) {
            return s;
        }
        let lead = self
            .servers
            .iter()
            .filter_map(|s| s.names.lead.iter().filter(|w| host.ends_with(w.as_str())).map(|w| w.len()).max().map(|n| (n, s)))
            .max_by_key(|(n, _)| *n);
        if let Some((_, s)) = lead {
            return s;
        }
        let trail = self
            .servers
            .iter()
            .filter_map(|s| s.names.trail.iter().filter(|w| host.starts_with(w.as_str())).map(|w| w.len()).max().map(|n| (n, s)))
            .max_by_key(|(n, _)| *n);
        if let Some((_, s)) = trail {
            return s;
        }
        for s in &self.servers {
            if s.names.regex.iter().any(|r| r.is_match(&host)) {
                return s;
            }
        }
        &self.default
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse::parse_text;
    use super::*;

    fn http(src: &str) -> Http {
        Http::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()).unwrap()
    }

    fn loc(h: &Http, uri: &str) -> String {
        h.servers[0].find_location(uri).last().map(|l| l.decl.args.join(" ")).unwrap_or_default()
    }

    #[test]
    fn location_order() {
        let h = http(
            "http { server { listen 80;
               location = / { }
               location / { }
               location /api/ { location ~ \\.json$ { } }
               location ^~ /static/ { }
               location ~* \\.(png|jpg)$ { }
               location /images/ { }
             } }",
        );
        assert_eq!(loc(&h, "/"), "= /");
        assert_eq!(loc(&h, "/x"), "/");
        assert_eq!(loc(&h, "/api/a"), "/api/");
        assert_eq!(loc(&h, "/api/a.json"), "~ \\.json$");
        assert_eq!(loc(&h, "/static/a.png"), "^~ /static/");
        assert_eq!(loc(&h, "/images/a.PNG"), "~* \\.(png|jpg)$");
        assert_eq!(loc(&h, "/images/a.txt"), "/images/");
    }

    #[test]
    fn server_selection() {
        let h = http(
            "http {
               server { listen 80; server_name a.com; }
               server { listen 80 default_server; server_name _; }
               server { listen 80; server_name *.a.com; }
               server { listen 80; server_name *.b.a.com; }
               server { listen 80; server_name www.c.*; }
               server { listen 80; server_name ~^(?<sub>.+)\\.d\\.com$; }
             }",
        );
        let (l, servers) = h.sockets().remove(0);
        let vh = VirtualHosts::new(l.addr, false, servers).unwrap();
        let name = |host: &str| vh.find(host).primary_name.clone();
        assert_eq!(name("A.com"), "a.com");
        assert_eq!(name("x.a.com"), "*.a.com");
        assert_eq!(name("x.b.a.com"), "*.b.a.com");
        assert_eq!(name("www.c.net"), "www.c.*");
        assert_eq!(name("q.d.com"), "~^(?<sub>.+)\\.d\\.com$");
        assert_eq!(name("zzz"), "_");
    }

    #[test]
    fn listen_forms() {
        let h = http("http { server { listen [::]:443 ssl default_server; listen 443 quic reuseport; listen 10.0.0.1:8080; } }");
        let l = &h.servers[0].listens;
        assert!(l[0].addr.is_ipv6() && l[0].ssl && l[0].default_server && l[0].wildcard);
        assert!(l[1].quic && l[1].addr.port() == 443);
        assert_eq!(l[2].addr.to_string(), "10.0.0.1:8080");
    }
}
