//! `stream { }`: TCP and UDP proxy (layer 4).
//!
//! ```text
//! stream {
//!     log_format l4 '$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time "$upstream_addr"';
//!     access_log /var/log/hitechcloud-edge/stream.log l4;
//!     limit_conn_zone $binary_remote_addr zone=per_ip:10m;
//!     upstream db { hash $remote_addr consistent; server 10.0.0.1:5432; server 10.0.0.2:5432; health_check interval=5s; }
//!     map $ssl_preread_server_name $tls_backend { hostnames; app.example.com app_tls; default other_tls; }
//!     server { listen 5432; proxy_pass db; limit_conn per_ip 20; }
//!     server { listen 443 reuseport; ssl_preread on; proxy_pass $tls_backend; proxy_protocol on; }
//!     server { listen 53 udp reuseport; proxy_pass dns; proxy_responses 1; proxy_timeout 5s; }
//! }
//! ```
//!
//! Upstream groups use the HTTP load balancer (round robin, least_conn, hash [consistent], random [two], weights,
//! backup, max_fails/fail_timeout, max_conns, slow_start, TCP health checks, `resolve`) and the admin API changes
//! peers of both kinds. One server per listening socket (no name-based virtual hosts at layer 4: use
//! `ssl_preread` + `map` to route TLS by server name).

pub mod preread;
pub mod tcp;
pub mod udp;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::conf::parse::Directive;
use crate::engine::vars::Cidr;
use crate::proxy::upstream::{parse_time, Upstreams};

fn err(d: &Directive, msg: impl std::fmt::Display) -> String {
    format!("{msg} in {}", d.at())
}

/// One `listen` of a stream server.
#[derive(Debug, Clone, PartialEq)]
pub struct Listen {
    pub addr: SocketAddr,
    pub udp: bool,
    /// TLS termination (`listen … ssl` + `ssl_certificate`).
    pub ssl: bool,
    pub reuseport: bool,
    /// The client sends a PROXY protocol header first (TCP only).
    pub proxy_protocol: bool,
}

impl Listen {
    fn parse(d: &Directive) -> Result<Listen, String> {
        let a = d.arg(0).ok_or_else(|| err(d, "invalid number of arguments in \"listen\""))?;
        let addr = parse_addr(a).ok_or_else(|| err(d, format!("invalid listen \"{a}\"")))?;
        let mut l = Listen { addr, udp: false, ssl: false, reuseport: false, proxy_protocol: false };
        for o in &d.args[1..] {
            match o.as_str() {
                "udp" => l.udp = true,
                "ssl" => l.ssl = true,
                "reuseport" => l.reuseport = true,
                "proxy_protocol" => l.proxy_protocol = true,
                o if o.starts_with("backlog=") || o.starts_with("so_keepalive=") || o.starts_with("ipv6only=") || o == "bind" || o == "fastopen" => {}
                _ => return Err(err(d, format!("invalid parameter \"{o}\" of \"listen\" in a stream server"))),
            }
        }
        if l.udp && (l.ssl || l.proxy_protocol) {
            return Err(err(d, "\"ssl\" and \"proxy_protocol\" cannot be used with \"udp\""));
        }
        Ok(l)
    }
}

/// `port`, `addr:port`, `[v6]:port`, `*:port`.
fn parse_addr(a: &str) -> Option<SocketAddr> {
    if let Ok(port) = a.parse::<u16>() {
        return Some(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port));
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (ip, port) = rest.split_once("]:")?;
        return Some(SocketAddr::new(IpAddr::V6(ip.parse().ok()?), port.parse().ok()?));
    }
    let (host, port) = a.rsplit_once(':')?;
    let ip: IpAddr = if host == "*" { IpAddr::from([0, 0, 0, 0]) } else { host.parse().ok()? };
    Some(SocketAddr::new(ip, port.parse().ok()?))
}

/// `allow` / `deny` rule.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub allow: bool,
    /// None = `all`.
    pub net: Option<Cidr>,
}

/// `limit_conn_zone KEY zone=NAME:size` of the stream level.
#[derive(Debug)]
pub struct ConnZone {
    pub name: String,
    pub key: String,
    counts: Mutex<HashMap<String, u64>>,
    pub rejected: AtomicU64,
}

/// One held slot of a connection limit; released on drop.
pub struct ConnGuard(Vec<(Arc<ConnZone>, String)>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        for (z, k) in &self.0 {
            let mut m = z.counts.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = m.get_mut(k) {
                *n -= 1;
                if *n == 0 {
                    m.remove(k);
                }
            }
        }
    }
}

/// `map $source $var { … }` of the stream level (`hostnames`, exact, `.suffix` / `*.suffix`, `prefix.*`, `~regex`,
/// `~*regex`, `default`).
#[derive(Debug)]
pub struct Map {
    pub source: String,
    exact: HashMap<String, String>,
    lead: Vec<(String, String)>,
    trail: Vec<(String, String)>,
    regex: Vec<(regex::Regex, String)>,
    default: String,
}

impl Map {
    fn build(d: &Directive) -> Result<(String, Map), String> {
        let (src, var) = match d.args.as_slice() {
            [s, v] if v.starts_with('$') => (s.clone(), v.trim_start_matches('$').to_string()),
            _ => return Err(err(d, "invalid number of arguments in \"map\"")),
        };
        let mut m = Map { source: src, exact: HashMap::new(), lead: Vec::new(), trail: Vec::new(), regex: Vec::new(), default: String::new() };
        let hostnames = d.children().iter().any(|c| c.name == "hostnames" && c.args.is_empty());
        for c in d.children() {
            let key = c.name.as_str();
            if key == "hostnames" && c.args.is_empty() {
                continue;
            }
            let [val] = c.args.as_slice() else { return Err(err(c, "invalid number of arguments in a map entry")) };
            if key == "default" {
                m.default = val.clone();
            } else if let Some(re) = key.strip_prefix("~*") {
                let r = regex::RegexBuilder::new(re).case_insensitive(true).build().map_err(|e| err(c, e))?;
                m.regex.push((r, val.clone()));
            } else if let Some(re) = key.strip_prefix('~') {
                m.regex.push((regex::Regex::new(re).map_err(|e| err(c, e))?, val.clone()));
            } else if hostnames && (key.starts_with("*.") || key.starts_with('.')) {
                let suffix = format!(".{}", key.trim_start_matches('*').trim_start_matches('.').to_ascii_lowercase());
                if key.starts_with('.') {
                    m.exact.insert(suffix[1..].to_string(), val.clone());
                }
                m.lead.push((suffix, val.clone()));
            } else if hostnames && key.ends_with(".*") {
                m.trail.push((key[..key.len() - 1].to_ascii_lowercase(), val.clone()));
            } else {
                let k = if hostnames { key.to_ascii_lowercase() } else { key.to_string() };
                m.exact.insert(k, val.clone());
            }
        }
        // longest wildcard first
        m.lead.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
        m.trail.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
        Ok((var, m))
    }

    /// Value for an evaluated source.
    pub fn lookup(&self, v: &str) -> &str {
        if let Some(x) = self.exact.get(v).or_else(|| self.exact.get(&v.to_ascii_lowercase())) {
            return x;
        }
        let lv = v.to_ascii_lowercase();
        if let Some((_, x)) = self.lead.iter().find(|(s, _)| lv.ends_with(s.as_str())) {
            return x;
        }
        if let Some((_, x)) = self.trail.iter().find(|(p, _)| lv.starts_with(p.as_str())) {
            return x;
        }
        if let Some((_, x)) = self.regex.iter().find(|(r, _)| r.is_match(v)) {
            return x;
        }
        &self.default
    }
}

/// `geo [$source] $var { default …; 10.0.0.0/8 …; }` of the stream level: the value of the longest network that
/// contains the source address (default `$remote_addr`).
#[derive(Debug)]
pub struct Geo {
    pub source: String,
    nets: Vec<(Cidr, String)>,
    default: String,
}

impl Geo {
    fn build(d: &Directive) -> Result<(String, Geo), String> {
        let (src, dst) = match d.args.as_slice() {
            [dst] => ("$remote_addr", dst.as_str()),
            [src, dst] => (src.as_str(), dst.as_str()),
            _ => return Err(err(d, "invalid number of arguments in \"geo\"")),
        };
        let name = dst.strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| err(d, format!("invalid variable name \"{dst}\"")))?;
        let mut g = Geo { source: src.to_string(), nets: Vec::new(), default: String::new() };
        for e in d.children() {
            match (e.name.as_str(), e.args.as_slice()) {
                ("default", [v]) => g.default = v.clone(),
                ("proxy" | "proxy_recursive" | "ranges" | "delete" | "include", _) => return Err(err(e, format!("geo \"{}\" is not supported", e.name))),
                (k, [v]) => g.nets.push((Cidr::parse(k).ok_or_else(|| err(e, format!("invalid network \"{k}\"")))?, v.clone())),
                _ => return Err(err(e, "invalid number of the geo parameters")),
            }
        }
        // longest prefix first; the first of equal networks wins
        g.nets.sort_by_key(|n| std::cmp::Reverse(n.0.prefix_len()));
        Ok((name.to_string(), g))
    }

    /// Value for an evaluated source address.
    pub fn lookup(&self, addr: &str) -> &str {
        match addr.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            Ok(ip) => self.nets.iter().find(|(c, _)| c.contains(ip)).map(|(_, v)| v.as_str()).unwrap_or(&self.default),
            Err(_) => &self.default,
        }
    }
}

/// Counters of one stream server (metrics).
#[derive(Debug, Default)]
pub struct Stats {
    pub connections: AtomicU64,
    pub active: AtomicU64,
    pub received: AtomicU64,
    pub sent: AtomicU64,
    /// By status: 200, 400, 403, 500, 502, 503.
    pub status: [AtomicU64; 6],
}

pub const STATUSES: [u16; 6] = [200, 400, 403, 500, 502, 503];

impl Stats {
    pub fn finish(&self, status: u16, received: u64, sent: u64) {
        self.received.fetch_add(received, Ordering::Relaxed);
        self.sent.fetch_add(sent, Ordering::Relaxed);
        let i = STATUSES.iter().position(|s| *s == status).unwrap_or(3);
        self.status[i].fetch_add(1, Ordering::Relaxed);
    }
}

/// One stream `server { }`.
pub struct Server {
    /// `listen` of the first line (metrics label, messages).
    pub name: String,
    pub listens: Vec<Listen>,
    /// `proxy_pass` argument (group name, `host:port`, `unix:/path` or a `$variable`).
    pub pass: Option<String>,
    /// `return TEXT`: sends the text and closes.
    pub ret: Option<String>,
    pub preread: bool,
    pub preread_timeout: Duration,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    /// `proxy_protocol on` + `proxy_protocol_version 1|2`.
    pub send_proxy_protocol: Option<u8>,
    pub next_upstream: bool,
    /// 0 = every peer once.
    pub tries: usize,
    pub next_timeout: Duration,
    /// UDP: responses expected per client datagram session before it is closed.
    pub responses: Option<u64>,
    pub limits: Vec<(Arc<ConnZone>, u64)>,
    pub rules: Vec<Rule>,
    /// (path, format text) of every `access_log` (none = no stream log).
    pub logs: Vec<(String, Arc<String>)>,
    /// TLS termination configuration (`listen … ssl`).
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// TLS to the upstream (`proxy_ssl on`).
    pub upstream_tls: Option<UpstreamTls>,
    /// `proxy_bind` (address template, `transparent`).
    pub bind: Option<crate::proxy::bind::Bind>,
    /// `proxy_upload_rate` / `proxy_download_rate` (size templates, evaluated per session).
    pub upload_rate: Option<String>,
    pub download_rate: Option<String>,
    /// Stream hooks of the compiled-in modules (edge-api `StreamHooks`).
    pub hooks: Option<crate::ext::StreamPipeline>,
    pub stats: Stats,
}

/// `proxy_ssl on` settings of a stream server.
#[derive(Debug)]
pub struct UpstreamTls {
    pub config: Arc<rustls::ClientConfig>,
    /// `proxy_ssl_name` (a template; None = the host of `proxy_pass`).
    pub name: Option<String>,
}

fn upstream_tls(ds: &[Directive], stream: &[Directive]) -> Result<Option<UpstreamTls>, String> {
    if !on_off(&pick(ds, stream, "proxy_ssl"), false)? {
        return Ok(None);
    }
    let arg = |name: &str| pick(ds, stream, name).last().and_then(|d| d.arg(0)).map(str::to_string);
    let cert = arg("proxy_ssl_certificate");
    let key = arg("proxy_ssl_certificate_key");
    let client_cert = match (cert, key) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => {
            let d = pick(ds, stream, "proxy_ssl_certificate").into_iter().chain(pick(ds, stream, "proxy_ssl_certificate_key")).next().expect("one of them");
            return Err(err(d, "\"proxy_ssl_certificate\" and \"proxy_ssl_certificate_key\" go together"));
        }
    };
    let opts = crate::tlsclient::Opts {
        // verified by default, like proxy_ssl_verify of the HTTP proxy
        verify: on_off(&pick(ds, stream, "proxy_ssl_verify"), true)?,
        trusted: arg("proxy_ssl_trusted_certificate"),
        client_cert,
        protocols: pick(ds, stream, "proxy_ssl_protocols").last().map(|d| d.args.clone()).unwrap_or_default(),
        alpn: Vec::new(),
        sni: on_off(&pick(ds, stream, "proxy_ssl_server_name"), true)?,
    };
    let at = pick(ds, stream, "proxy_ssl").last().map(|d| d.at()).unwrap_or_default();
    let config = crate::tlsclient::config(&opts).map_err(|e| format!("{e} in {at}"))?;
    Ok(Some(UpstreamTls { config, name: arg("proxy_ssl_name") }))
}

/// `proxy_upload_rate` / `proxy_download_rate`: a size (`0` = no limit) or a variable.
fn rate(ds: &[&Directive]) -> Result<Option<String>, String> {
    match ds.last() {
        None => Ok(None),
        Some(d) => {
            let v = d.arg(0).ok_or_else(|| err(d, format!("invalid \"{}\"", d.name)))?;
            if !v.contains('$') && crate::content::parse_size(v).is_none() {
                return Err(err(d, format!("invalid value \"{v}\" in \"{}\"", d.name)));
            }
            Ok(Some(v.to_string()).filter(|v| v != "0"))
        }
    }
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamServer").field("name", &self.name).field("pass", &self.pass).finish()
    }
}

/// The compiled `stream { }` blocks.
#[derive(Debug)]
pub struct Stream {
    pub servers: Vec<Arc<Server>>,
    pub upstreams: Arc<Upstreams>,
    pub maps: HashMap<String, Map>,
    pub geos: HashMap<String, Geo>,
    pub zones: HashMap<String, Arc<ConnZone>>,
    pub hostname: String,
}

/// Directive of the server level, else of the stream level.
fn pick<'a>(server: &'a [Directive], stream: &'a [Directive], name: &str) -> Vec<&'a Directive> {
    let s: Vec<&Directive> = server.iter().filter(|d| d.name == name).collect();
    if s.is_empty() {
        stream.iter().filter(|d| d.name == name).collect()
    } else {
        s
    }
}

fn time(ds: &[&Directive], default: Duration) -> Result<Duration, String> {
    match ds.last() {
        Some(d) => d.arg(0).and_then(parse_time).ok_or_else(|| err(d, format!("invalid value in \"{}\"", d.name))),
        None => Ok(default),
    }
}

fn on_off(ds: &[&Directive], default: bool) -> Result<bool, String> {
    match ds.last() {
        Some(d) => match d.arg(0) {
            Some("on") => Ok(true),
            Some("off") => Ok(false),
            _ => Err(err(d, format!("invalid value in \"{}\" (expected on or off)", d.name))),
        },
        None => Ok(default),
    }
}

impl Stream {
    /// Builds every `stream` block of the main level. Ok(None) without any.
    pub fn build(main: &[Directive], hostname: &str, ext: &crate::ext::Extensions) -> Result<Option<Stream>, String> {
        let blocks: Vec<&Directive> = main.iter().filter(|d| d.name == "stream").collect();
        if blocks.is_empty() {
            return Ok(None);
        }
        let all: Vec<Directive> = blocks.iter().flat_map(|b| b.children().iter().cloned()).collect();
        let upstreams = Arc::new(Upstreams::build(&all)?);
        let mut maps = HashMap::new();
        let mut geos = HashMap::new();
        let mut formats: HashMap<String, Arc<String>> = HashMap::new();
        formats.insert("basic".into(), Arc::new("$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $session_time".into()));
        let mut zones = HashMap::new();
        for d in &all {
            match d.name.as_str() {
                "map" => {
                    let (var, m) = Map::build(d)?;
                    maps.insert(var, m);
                }
                "geo" => {
                    let (var, g) = Geo::build(d)?;
                    geos.insert(var, g);
                }
                "log_format" => {
                    let name = d.arg(0).ok_or_else(|| err(d, "invalid number of arguments in \"log_format\""))?;
                    let text: Vec<&str> = d.args[1..].iter().filter(|a| !a.starts_with("escape=")).map(String::as_str).collect();
                    formats.insert(name.to_string(), Arc::new(text.concat()));
                }
                "limit_conn_zone" => {
                    let key = d.arg(0).ok_or_else(|| err(d, "invalid number of arguments in \"limit_conn_zone\""))?;
                    let name = d
                        .args
                        .iter()
                        .find_map(|a| a.strip_prefix("zone="))
                        .map(|z| z.split(':').next().unwrap_or(z).to_string())
                        .ok_or_else(|| err(d, "\"limit_conn_zone\" needs zone=NAME:size"))?;
                    zones.insert(name.clone(), Arc::new(ConnZone { name, key: key.to_string(), counts: Mutex::default(), rejected: AtomicU64::new(0) }));
                }
                _ => {}
            }
        }
        let mut servers = Vec::new();
        let mut bound: HashMap<(SocketAddr, bool), String> = HashMap::new();
        for s in all.iter().filter(|d| d.name == "server") {
            let mut srv = Self::server(s, &all, &formats, &zones, &upstreams)?;
            srv.hooks = ext.stream_pipeline(s, &all)?;
            for l in &srv.listens {
                if let Some(other) = bound.insert((l.addr, l.udp), srv.name.clone()) {
                    return Err(err(s, format!("duplicate stream listen {}{} (also in the server of {other})", l.addr, if l.udp { " udp" } else { "" })));
                }
            }
            servers.push(Arc::new(srv));
        }
        Ok(Some(Stream { servers, upstreams, maps, geos, zones, hostname: hostname.to_string() }))
    }

    fn server(
        s: &Directive,
        stream: &[Directive],
        formats: &HashMap<String, Arc<String>>,
        zones: &HashMap<String, Arc<ConnZone>>,
        upstreams: &Upstreams,
    ) -> Result<Server, String> {
        let ds = s.children();
        let listens = ds.iter().filter(|d| d.name == "listen").map(Listen::parse).collect::<Result<Vec<_>, _>>()?;
        if listens.is_empty() {
            return Err(err(s, "no \"listen\" is defined for the stream server"));
        }
        let pass = ds.iter().rfind(|d| d.name == "proxy_pass").map(|d| d.arg(0).map(str::to_string).ok_or_else(|| err(d, "invalid \"proxy_pass\"")));
        let pass = pass.transpose()?;
        let ret = ds.iter().rfind(|d| d.name == "return").map(|d| d.args.join(" "));
        if pass.is_none() && ret.is_none() {
            return Err(err(s, "stream server without \"proxy_pass\" or \"return\""));
        }
        if let Some(p) = pass.as_deref().filter(|p| !p.contains('$')) {
            // a group of this stream block, or an address that resolves now
            if !upstreams.named.contains_key(p) {
                upstreams.get(p).map_err(|e| err(s, format!("proxy_pass \"{p}\": {e}")))?;
            }
        }
        let next = pick(ds, stream, "proxy_next_upstream_tries");
        let tries = match next.last() {
            Some(d) => d.arg(0).and_then(|v| v.parse().ok()).ok_or_else(|| err(d, "invalid proxy_next_upstream_tries"))?,
            None => 0,
        };
        let send_pp = if on_off(&pick(ds, stream, "proxy_protocol"), false)? {
            let v = pick(ds, stream, "proxy_protocol_version");
            Some(match v.last() {
                None => 1,
                Some(d) => match d.arg(0) {
                    Some("1") => 1,
                    Some("2") => 2,
                    _ => return Err(err(d, "invalid proxy_protocol_version (expected 1 or 2)")),
                },
            })
        } else {
            None
        };
        let responses = match pick(ds, stream, "proxy_responses").last() {
            Some(d) => Some(d.arg(0).and_then(|v| v.parse().ok()).ok_or_else(|| err(d, "invalid proxy_responses"))?),
            None => None,
        };
        let mut limits = Vec::new();
        for d in pick(ds, stream, "limit_conn") {
            let (Some(z), Some(n)) = (d.arg(0), d.arg(1).and_then(|v| v.parse::<u64>().ok()).filter(|n| *n > 0)) else {
                return Err(err(d, "invalid \"limit_conn\""));
            };
            let zone = zones.get(z).ok_or_else(|| err(d, format!("zero size shared memory zone \"{z}\"")))?;
            limits.push((zone.clone(), n));
        }
        let mut rules = Vec::new();
        let rule_level: &[Directive] = if ds.iter().any(|d| d.name == "allow" || d.name == "deny") { ds } else { stream };
        for d in rule_level.iter().filter(|d| d.name == "allow" || d.name == "deny") {
            let a = d.arg(0).ok_or_else(|| err(d, format!("invalid \"{}\"", d.name)))?;
            let net = if a == "all" { None } else { Some(Cidr::parse(a).ok_or_else(|| err(d, format!("invalid address \"{a}\"")))?) };
            rules.push(Rule { allow: d.name == "allow", net });
        }
        let mut logs = Vec::new();
        for d in pick(ds, stream, "access_log") {
            let p = d.arg(0).ok_or_else(|| err(d, "invalid \"access_log\""))?;
            if p == "off" {
                logs.clear();
                continue;
            }
            let f = d.arg(1).filter(|a| !a.contains('=')).unwrap_or("basic");
            let fmt = formats.get(f).ok_or_else(|| err(d, format!("unknown log format \"{f}\"")))?;
            logs.push((crate::util::conf_path(p), fmt.clone()));
        }
        let tls = if listens.iter().any(|l| l.ssl) {
            Some(tls_config(&pick(ds, stream, "ssl_certificate"), &pick(ds, stream, "ssl_certificate_key"), &pick(ds, stream, "ssl_protocols"), s)?)
        } else {
            None
        };
        let upstream_tls = upstream_tls(ds, stream)?;
        if upstream_tls.is_some() && listens.iter().any(|l| l.udp) {
            return Err(err(s, "\"proxy_ssl\" cannot be used with \"listen … udp\" (no DTLS)"));
        }
        let name = format!("{}{}", listens[0].addr, if listens[0].udp { "/udp" } else { "" });
        Ok(Server {
            name,
            listens,
            pass,
            ret,
            preread: on_off(&pick(ds, stream, "ssl_preread"), false)?,
            preread_timeout: time(&pick(ds, stream, "preread_timeout"), Duration::from_secs(30))?,
            connect_timeout: time(&pick(ds, stream, "proxy_connect_timeout"), Duration::from_secs(60))?,
            timeout: time(&pick(ds, stream, "proxy_timeout"), Duration::from_secs(600))?,
            send_proxy_protocol: send_pp,
            next_upstream: on_off(&pick(ds, stream, "proxy_next_upstream"), true)?,
            tries,
            next_timeout: time(&pick(ds, stream, "proxy_next_upstream_timeout"), Duration::ZERO)?,
            responses,
            limits,
            rules,
            logs,
            tls,
            upstream_tls,
            bind: match pick(ds, stream, "proxy_bind").last() {
                Some(d) => crate::proxy::bind::parse(d)?,
                None => None,
            },
            upload_rate: rate(&pick(ds, stream, "proxy_upload_rate"))?,
            download_rate: rate(&pick(ds, stream, "proxy_download_rate"))?,
            hooks: None,
            stats: Stats::default(),
        })
    }
}

/// Active checks of the stream groups that have a `health_check` line (TCP connect, or HTTP with `uri=`), each at
/// its own interval. Groups without one rely on passive checks (`max_fails` / `fail_timeout`).
pub async fn health_loop(ups: Arc<Upstreams>) {
    let groups: Vec<Arc<crate::proxy::upstream::Upstream>> = ups.named.values().filter(|u| u.health_configured).cloned().collect();
    if groups.is_empty() {
        return std::future::pending().await;
    }
    let mut next: Vec<tokio::time::Instant> = vec![tokio::time::Instant::now(); groups.len()];
    loop {
        let now = tokio::time::Instant::now();
        for (u, at) in groups.iter().zip(next.iter_mut()) {
            if *at <= now {
                *at = now + u.health.interval;
                crate::proxy::health::check_group(u).await;
            }
        }
        let soonest = *next.iter().min().expect("non-empty");
        tokio::time::sleep_until(soonest).await;
    }
}

/// Certificate resolver of a stream TLS server: the first pair whose key fits the client's signature schemes.
#[derive(Debug)]
struct Certs(Vec<Arc<rustls::sign::CertifiedKey>>);

impl rustls::server::ResolvesServerCert for Certs {
    fn resolve(&self, ch: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let schemes = ch.signature_schemes();
        self.0.iter().find(|k| k.key.choose_scheme(schemes).is_some()).or_else(|| self.0.first()).cloned()
    }
}

fn tls_config(certs: &[&Directive], keys: &[&Directive], protocols: &[&Directive], s: &Directive) -> Result<Arc<rustls::ServerConfig>, String> {
    if certs.is_empty() {
        return Err(err(s, "no \"ssl_certificate\" is defined for the stream server with \"listen … ssl\""));
    }
    let provider = crate::tls::provider();
    let mut ck = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let k = keys.get(i).or(keys.last()).ok_or_else(|| err(c, "no \"ssl_certificate_key\" for \"ssl_certificate\""))?;
        ck.push(crate::tls::load_key(&provider, &crate::tls::abs(c.arg(0).unwrap_or("")), &crate::tls::abs(k.arg(0).unwrap_or("")))?);
    }
    let names: Vec<String> = protocols.last().map(|d| d.args.clone()).unwrap_or_else(|| vec!["TLSv1.2".into(), "TLSv1.3".into()]);
    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    if names.iter().any(|p| p == "TLSv1.3") {
        versions.push(&rustls::version::TLS13);
    }
    if names.iter().any(|p| p == "TLSv1.2") {
        versions.push(&rustls::version::TLS12);
    }
    if versions.is_empty() {
        return Err(err(s, "no supported ssl_protocols (TLSv1.2/TLSv1.3) for the stream server"));
    }
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Certs(ck)));
    Ok(Arc::new(cfg))
}

/// What a session knows for its variables.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: u64,
    pub udp: bool,
    pub client: SocketAddr,
    pub local: SocketAddr,
    pub proxy_protocol: Option<crate::proxyproto::ProxyAddr>,
    pub start: SystemTime,
    pub status: u16,
    /// From the client / to the client.
    pub received: u64,
    pub sent: u64,
    pub hello: Option<preread::Hello>,
    pub ssl_server_name: String,
    pub ssl_protocol: String,
    pub ssl_cipher: String,
    pub upstream_addr: Vec<String>,
    pub upstream_connect_ms: Vec<u128>,
    pub upstream_sent: u64,
    pub upstream_received: u64,
    /// Variables set by module hooks.
    pub vars: HashMap<String, String>,
}

impl Session {
    pub fn new(id: u64, udp: bool, client: SocketAddr, local: SocketAddr) -> Session {
        Session {
            id,
            udp,
            client,
            local,
            proxy_protocol: None,
            start: SystemTime::now(),
            status: 200,
            received: 0,
            sent: 0,
            hello: None,
            ssl_server_name: String::new(),
            ssl_protocol: String::new(),
            ssl_cipher: String::new(),
            upstream_addr: Vec::new(),
            upstream_connect_ms: Vec::new(),
            upstream_sent: 0,
            upstream_received: 0,
            vars: HashMap::new(),
        }
    }
}

/// Variables of a stream session (maps included; depth guards map loops).
pub fn var(st: &Stream, s: &Session, name: &str, depth: u8) -> String {
    let hello = |f: fn(&preread::Hello) -> &String| s.hello.as_ref().map(|h| f(h).clone()).unwrap_or_default();
    match name {
        "remote_addr" => s.client.ip().to_string(),
        "remote_port" => s.client.port().to_string(),
        "binary_remote_addr" => match s.client.ip() {
            IpAddr::V4(v) => String::from_utf8_lossy(&v.octets()).into_owned(),
            IpAddr::V6(v) => String::from_utf8_lossy(&v.octets()).into_owned(),
        },
        "server_addr" => s.local.ip().to_string(),
        "server_port" => s.local.port().to_string(),
        "protocol" => if s.udp { "UDP" } else { "TCP" }.into(),
        "status" => s.status.to_string(),
        "bytes_received" => s.received.to_string(),
        "bytes_sent" => s.sent.to_string(),
        "session_time" => {
            let d = s.start.elapsed().unwrap_or_default();
            format!("{}.{:03}", d.as_secs(), d.subsec_millis())
        }
        "connection" => s.id.to_string(),
        "hostname" => st.hostname.clone(),
        "pid" => std::process::id().to_string(),
        "time_local" => crate::util::time_local(SystemTime::now()),
        "time_iso8601" => crate::util::time_iso8601(SystemTime::now()),
        "msec" => {
            let d = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
            format!("{}.{:03}", d.as_secs(), d.subsec_millis())
        }
        "ssl_preread_server_name" => hello(|h| &h.server_name),
        "ssl_preread_alpn_protocols" => hello(|h| &h.alpn),
        "ssl_preread_protocol" => hello(|h| &h.protocol),
        "ssl_server_name" => s.ssl_server_name.clone(),
        "ssl_protocol" => s.ssl_protocol.clone(),
        "ssl_cipher" => s.ssl_cipher.clone(),
        "upstream_addr" => s.upstream_addr.join(", "),
        "upstream_connect_time" => s.upstream_connect_ms.iter().map(|ms| format!("{}.{:03}", ms / 1000, ms % 1000)).collect::<Vec<_>>().join(", "),
        "upstream_bytes_sent" => s.upstream_sent.to_string(),
        "upstream_bytes_received" => s.upstream_received.to_string(),
        "proxy_protocol_addr" => s.proxy_protocol.map(|p| p.src.ip().to_string()).unwrap_or_default(),
        "proxy_protocol_port" => s.proxy_protocol.map(|p| p.src.port().to_string()).unwrap_or_default(),
        "proxy_protocol_server_addr" => s.proxy_protocol.map(|p| p.dst.ip().to_string()).unwrap_or_default(),
        "proxy_protocol_server_port" => s.proxy_protocol.map(|p| p.dst.port().to_string()).unwrap_or_default(),
        _ if s.vars.contains_key(name) => s.vars[name].clone(),
        _ => match st.maps.get(name) {
            Some(m) if depth < 8 => {
                let v = render(&m.source, &mut |n| var(st, s, n, depth + 1));
                let out = m.lookup(&v);
                if out.contains('$') {
                    render(out, &mut |n| var(st, s, n, depth + 1))
                } else {
                    out.to_string()
                }
            }
            _ => match st.geos.get(name) {
                Some(g) if depth < 8 => {
                    let src = render(&g.source, &mut |n| var(st, s, n, depth + 1));
                    let out = g.lookup(&src);
                    if out.contains('$') {
                        render(out, &mut |n| var(st, s, n, depth + 1))
                    } else {
                        out.to_string()
                    }
                }
                _ => String::new(),
            },
        },
    }
}

/// [`edge_api::StreamSession`] over a session.
pub struct Hooked<'a> {
    pub st: &'a Stream,
    pub s: &'a mut Session,
}

impl edge_api::StreamSession for Hooked<'_> {
    fn client_addr(&self) -> SocketAddr {
        self.s.client
    }
    fn local_addr(&self) -> SocketAddr {
        self.s.local
    }
    fn protocol(&self) -> &str {
        if self.s.udp {
            "UDP"
        } else {
            "TCP"
        }
    }
    fn server_name(&self) -> &str {
        match &self.s.hello {
            Some(h) if !h.server_name.is_empty() => &h.server_name,
            _ => &self.s.ssl_server_name,
        }
    }
    fn var(&mut self, name: &str) -> Option<String> {
        Some(var(self.st, self.s, name.trim_start_matches('$'), 0))
    }
    fn set_var(&mut self, name: &str, value: &str) {
        self.s.vars.insert(name.trim_start_matches('$').to_string(), value.to_string());
    }
}

/// Expands `$name` / `${name}` in `tpl`.
pub fn render(tpl: &str, var: &mut dyn FnMut(&str) -> String) -> String {
    let b = tpl.as_bytes();
    let mut out = String::with_capacity(tpl.len() + 32);
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' && i + 1 < b.len() {
            let (name, next) = if b[i + 1] == b'{' {
                match tpl[i + 2..].find('}') {
                    Some(e) => (&tpl[i + 2..i + 2 + e], i + 3 + e),
                    None => ("", i + 1),
                }
            } else {
                let e = tpl[i + 1..].find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).map(|e| i + 1 + e).unwrap_or(tpl.len());
                (&tpl[i + 1..e], e)
            };
            if !name.is_empty() {
                out.push_str(&var(name));
                i = next;
                continue;
            }
        }
        let ch = tpl[i..].chars().next().expect("char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

impl Server {
    /// `allow` / `deny`: the first matching rule decides; no rule = allowed.
    pub fn allowed(&self, ip: IpAddr) -> bool {
        self.rules.iter().find(|r| r.net.is_none_or(|n| n.contains(ip))).is_none_or(|r| r.allow)
    }

    /// Takes one connection slot of every `limit_conn`; None = over a limit (the zone counts the rejection).
    pub fn acquire(&self, st: &Stream, s: &Session) -> Option<ConnGuard> {
        let mut g = ConnGuard(Vec::new());
        for (z, max) in &self.limits {
            let key = render(&z.key, &mut |n| var(st, s, n, 0));
            if key.is_empty() {
                continue;
            }
            let mut m = z.counts.lock().unwrap_or_else(|e| e.into_inner());
            let n = m.entry(key.clone()).or_insert(0);
            if *n >= *max {
                drop(m);
                z.rejected.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            *n += 1;
            drop(m);
            g.0.push((z.clone(), key));
        }
        Some(g)
    }

    /// Access log lines of a finished session.
    pub fn log(&self, st: &Stream, s: &Session) {
        for (path, fmt) in &self.logs {
            let line = render(fmt, &mut |n| {
                let v = var(st, s, n, 0);
                if v.is_empty() && n != "status" {
                    "-".into()
                } else {
                    escape(&v)
                }
            });
            crate::log::write_line(path, line);
        }
    }
}

/// Log escaping of the default format (`"` `\` and non-printable bytes as \xHH).
fn escape(v: &str) -> String {
    let mut o = String::with_capacity(v.len());
    for b in v.bytes() {
        if b == b'"' || b == b'\\' || !(0x20..0x7f).contains(&b) {
            o.push_str(&format!("\\x{b:02X}"));
        } else {
            o.push(b as char);
        }
    }
    o
}

/// Prometheus lines of the stream servers (connections, active, bytes, statuses, limit rejections).
pub fn metrics(st: &Stream, o: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(o, "# TYPE hitechcloud_edge_stream_connections_total counter");
    for s in &st.servers {
        let l = format!("server=\"{}\"", s.name);
        let _ = writeln!(o, "hitechcloud_edge_stream_connections_total{{{l}}} {}", s.stats.connections.load(Ordering::Relaxed));
        let _ = writeln!(o, "hitechcloud_edge_stream_active{{{l}}} {}", s.stats.active.load(Ordering::Relaxed));
        let _ = writeln!(o, "hitechcloud_edge_stream_received_bytes_total{{{l}}} {}", s.stats.received.load(Ordering::Relaxed));
        let _ = writeln!(o, "hitechcloud_edge_stream_sent_bytes_total{{{l}}} {}", s.stats.sent.load(Ordering::Relaxed));
        for (i, code) in STATUSES.iter().enumerate() {
            let _ = writeln!(o, "hitechcloud_edge_stream_sessions_total{{{l},status=\"{code}\"}} {}", s.stats.status[i].load(Ordering::Relaxed));
        }
    }
    let mut zs: Vec<_> = st.zones.values().collect();
    zs.sort_by(|a, b| a.name.cmp(&b.name));
    for z in zs {
        let _ = writeln!(o, "hitechcloud_edge_stream_limit_conn_rejected_total{{zone=\"{}\"}} {}", z.name, z.rejected.load(Ordering::Relaxed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn build(src: &str) -> Result<Option<Stream>, String> {
        let tree = crate::conf::parse::parse_text(src, "t", Path::new("/tmp")).map_err(|e| e.to_string())?;
        Stream::build(&tree, "h", &crate::ext::Extensions::default())
    }

    #[test]
    fn config_and_inheritance() {
        let st = build(
            "stream { proxy_timeout 5s; limit_conn_zone $binary_remote_addr zone=ip:1m;
               upstream db { hash $remote_addr consistent; server 127.0.0.1:5432; server 127.0.0.1:5433 backup; }
               server { listen 127.0.0.1:15432 reuseport; proxy_pass db; limit_conn ip 2; deny 192.0.2.0/24; allow all; }
               server { listen 127.0.0.1:1053 udp; proxy_pass 127.0.0.1:53; proxy_responses 1; proxy_timeout 1s; proxy_protocol off; }
               server { listen 127.0.0.1:18443; ssl_preread on; proxy_pass $b; proxy_protocol on; proxy_protocol_version 2; }
               map $ssl_preread_server_name $b { hostnames; a.example.com db; .example.org db; default 127.0.0.1:1; } }",
        )
        .unwrap()
        .unwrap();
        assert_eq!(st.servers.len(), 3);
        let s0 = &st.servers[0];
        assert_eq!(s0.timeout, Duration::from_secs(5));
        assert!(s0.listens[0].reuseport && !s0.listens[0].udp);
        assert!(!s0.allowed("192.0.2.9".parse().unwrap()) && s0.allowed("198.51.100.1".parse().unwrap()));
        assert_eq!(st.upstreams.named["db"].hash_key_src.as_deref(), Some("$remote_addr"));
        let s1 = &st.servers[1];
        assert!(s1.listens[0].udp && s1.responses == Some(1) && s1.timeout == Duration::from_secs(1));
        assert_eq!(st.servers[2].send_proxy_protocol, Some(2));
        let mut sess = Session::new(1, false, "192.0.2.7:4000".parse().unwrap(), "127.0.0.1:18443".parse().unwrap());
        sess.hello = Some(preread::Hello { server_name: "x.example.org".into(), ..Default::default() });
        assert_eq!(var(&st, &sess, "b", 0), "db");
        sess.hello = Some(preread::Hello { server_name: "other.test".into(), ..Default::default() });
        assert_eq!(var(&st, &sess, "b", 0), "127.0.0.1:1");
        assert_eq!(render("$remote_addr:${remote_port} $protocol", &mut |n| var(&st, &sess, n, 0)), "192.0.2.7:4000 TCP");
        // connection limit per key
        let g1 = s0.acquire(&st, &sess).unwrap();
        let _g2 = s0.acquire(&st, &sess).unwrap();
        assert!(s0.acquire(&st, &sess).is_none());
        drop(g1);
        assert!(s0.acquire(&st, &sess).is_some());
    }

    #[test]
    fn errors() {
        assert!(build("stream { server { proxy_pass 127.0.0.1:1; } }").is_err());
        assert!(build("stream { server { listen 1234; } }").is_err());
        assert!(build("stream { server { listen 1234 udp ssl; proxy_pass 127.0.0.1:1; } }").is_err());
        assert!(build("stream { server { listen 1234; proxy_pass nope_group; } }").is_err());
        assert!(build("stream { server { listen 1234; proxy_pass 127.0.0.1:1; } server { listen 1234; return x; } }").is_err());
        assert!(build("stream { server { listen 1234; proxy_pass 127.0.0.1:1; limit_conn nozone 1; } }").is_err());
        assert!(build("stream { server { listen 1234; proxy_pass 127.0.0.1:1; proxy_protocol on; proxy_protocol_version 3; } }").is_err());
        assert!(build("stream { server { listen 1234 ssl; proxy_pass 127.0.0.1:1; } }").is_err());
        assert!(build("http { }").unwrap().is_none());
    }
}
