//! Per-request context: request facts, classic built-in variables, user variables (`set`, map, geo), captures.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use super::vars::Resolver;
use super::Runtime;
use crate::conf::model::Server;
use crate::conf::pattern::Caps;

/// TLS facts of the client connection.
#[derive(Debug, Clone, Default)]
pub struct TlsInfo {
    pub protocol: String,
    pub cipher: String,
    pub server_name: String,
    /// "SUCCESS", "FAILED:reason" or "NONE" (ssl_verify_client optional).
    pub client_verify: String,
    pub client_s_dn: String,
    pub early_data: bool,
    /// negotiated key exchange group ("X25519MLKEM768", "X25519", …).
    pub group: Option<String>,
}

/// Facts about the request as received (before rewrites).
#[derive(Debug, Clone)]
pub struct ReqInfo {
    pub method: String,
    pub https: bool,
    /// "HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0".
    pub protocol: String,
    /// Raw request target path + query as received ($request_uri).
    pub request_uri: String,
    /// Header (lowercase name, value) in arrival order.
    pub headers: Vec<(String, String)>,
    /// TCP/UDP peer (before real_ip).
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub tls: Option<TlsInfo>,
    pub request_id: String,
    pub started: Instant,
    /// Wall-clock start of the request (Debug/diagnostics).
    #[allow(dead_code)]
    pub started_wall: SystemTime,
    pub connection: u64,
    pub connection_requests: u64,
    /// Client / destination announced by a PROXY protocol header (`listen ... proxy_protocol`).
    pub proxy_protocol: Option<crate::proxyproto::ProxyAddr>,
    /// JA4 fingerprint of the TLS ClientHello (only read when the configuration uses `$ja4` / `$ja4_r`).
    pub ja4: Option<Arc<crate::ja4::Fingerprint>>,
}

impl ReqInfo {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// Response facts filled while/after serving (for $status, $sent_http_*, $upstream_*, logging).
#[derive(Debug, Clone, Default)]
pub struct RespInfo {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_bytes_sent: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub upstream_addr: Option<String>,
    pub upstream_status: Option<String>,
    pub upstream_response_time: Option<String>,
    pub upstream_connect_time: Option<String>,
    pub upstream_header_time: Option<String>,
    pub upstream_headers: Vec<(String, String)>,
    pub upstream_cache_status: Option<String>,
    pub request_body: Option<String>,
}

/// Request state during processing.
pub struct Ctx {
    pub rt: Arc<Runtime>,
    pub req: ReqInfo,
    pub server: Arc<Server>,
    /// Client address after real_ip ($remote_addr / $remote_port).
    pub remote: SocketAddr,
    /// Current (decoded, normalized) URI: $uri — changes with rewrites / internal redirects.
    pub uri: String,
    /// Current query string without "?": $args.
    pub args: String,
    pub method: String,
    pub host: String,
    /// `set` variables of this request.
    pub vars: HashMap<String, String>,
    /// Cached non-volatile map/geo results.
    pub cache: HashMap<String, String>,
    /// Captures of the last successful regex (location, rewrite, if, server_name).
    pub caps: Option<Caps>,
    pub resp: RespInfo,
    /// Document root of the current location (root/alias resolution) for $document_root / $request_filename.
    pub document_root: String,
    pub request_filename: String,
    /// FastCGI split_path_info results.
    pub fastcgi_script_name: String,
    pub fastcgi_path_info: String,
    pub remote_user: String,
    pub internal: bool,
    pub redirects: u8,
    /// error_page status to send instead of the served page's own ("error_page 404 /404.html").
    pub status_override: Option<u16>,
    /// Configuration scope where the last rewrite-phase decision was taken (for error_page/add_header).
    pub scope_hint: Option<super::phase::Scope>,
    /// Extra response headers set by handlers (WWW-Authenticate, …).
    pub extra_headers: Vec<(String, String)>,
    /// Request header changes made by modules (`request_header`): lowercase name and new value (empty = removed),
    /// applied to the upstream request on top of the client's headers.
    pub req_edits: Vec<(String, String)>,
    /// ModSecurity transaction of this request.
    pub waf: Option<Arc<std::sync::Mutex<crate::waf::Tx>>>,
    /// Request body already read in full (WAF inspection); handlers consume it before the session.
    pub prebody: Option<bytes::Bytes>,
    /// Static file identity (path|mtime|size) for the compressed-variant cache.
    pub static_key: Option<String>,
    /// OpenTelemetry trace of this request (`otel_trace`).
    pub otel: Option<Box<crate::otel::Trace>>,
    /// Per-request storage of modules (edge-api `Exchange::slot`), keyed by module id.
    pub module_slots: Vec<(&'static str, Option<Box<dyn std::any::Any + Send + Sync>>)>,
    /// `limit_rate` / `proxy_limit_rate` pacing of the response body (set up with the first chunk).
    pub pacing: Option<crate::limit::Pacing>,
    /// `X-Accel-Limit-Rate` of the upstream response (when not ignored).
    pub upstream_limit_rate: Option<u64>,
    orig_uri: String,
    orig_args: String,
}

impl Ctx {
    pub fn new(rt: Arc<Runtime>, req: ReqInfo, server: Arc<Server>, remote: SocketAddr) -> Ctx {
        let (path, query) = match req.request_uri.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (req.request_uri.clone(), String::new()),
        };
        let host = req
            .header("host")
            .map(normalize_host)
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| server.primary_name.trim_start_matches(['*', '.', '~']).to_string());
        let uri = normalize_uri(&path).unwrap_or(path);
        let mut c = Ctx {
            rt,
            method: req.method.clone(),
            req,
            server,
            remote,
            uri,
            args: query,
            host,
            vars: HashMap::new(),
            cache: HashMap::new(),
            caps: None,
            resp: RespInfo::default(),
            document_root: String::new(),
            request_filename: String::new(),
            fastcgi_script_name: String::new(),
            fastcgi_path_info: String::new(),
            remote_user: String::new(),
            internal: false,
            redirects: 0,
            status_override: None,
            scope_hint: None,
            extra_headers: Vec::new(),
            req_edits: Vec::new(),
            waf: None,
            prebody: None,
            pacing: None,
            upstream_limit_rate: None,
            static_key: None,
            otel: None,
            module_slots: Vec::new(),
            orig_uri: String::new(),
            orig_args: String::new(),
        };
        c.orig_uri = c.uri.clone();
        c.orig_args = c.args.clone();
        c
    }

    /// True while neither rewrite nor internal redirect changed $uri/$args (classic passes the unparsed URI then).
    pub fn uri_unchanged(&self) -> bool {
        self.uri == self.orig_uri && self.args == self.orig_args
    }

    pub fn scheme(&self) -> &'static str {
        if self.req.https {
            "https"
        } else {
            "http"
        }
    }

    fn builtin(&mut self, name: &str) -> Option<String> {
        if let Some(rest) = name.strip_prefix("http_") {
            let h = rest.replace('_', "-");
            // classic joins repeated Cookie with "; " and X-Forwarded-For with ", "; others: first value.
            let vals: Vec<&str> = self.req.headers.iter().filter(|(n, _)| *n == h).map(|(_, v)| v.as_str()).collect();
            if vals.is_empty() {
                return None;
            }
            return Some(match h.as_str() {
                "cookie" => vals.join("; "),
                "x-forwarded-for" => vals.join(", "),
                _ => vals[0].to_string(),
            });
        }
        if let Some(arg) = name.strip_prefix("arg_") {
            return self
                .args
                .split('&')
                .filter_map(|kv| kv.split_once('=').or(Some((kv, ""))))
                .find(|(k, _)| k.eq_ignore_ascii_case(arg))
                .map(|(_, v)| v.to_string());
        }
        if let Some(c) = name.strip_prefix("cookie_") {
            let all = self.builtin("http_cookie")?;
            return all.split(';').map(str::trim).filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == c).map(|(_, v)| v.to_string());
        }
        if let Some(h) = name.strip_prefix("sent_http_") {
            let h = h.replace('_', "-");
            return self.resp.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(&h)).map(|(_, v)| v.clone());
        }
        if let Some(h) = name.strip_prefix("upstream_http_") {
            let h = h.replace('_', "-");
            return self.resp.upstream_headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(&h)).map(|(_, v)| v.clone());
        }
        if name.len() == 1 && name.as_bytes()[0].is_ascii_digit() {
            let i = (name.as_bytes()[0] - b'0') as usize;
            return self.caps.as_ref().and_then(|c| c.groups.get(i).cloned().flatten());
        }
        let v = match name {
            "host" => self.host.clone(),
            "hostname" => self.rt.hostname.clone(),
            "scheme" => self.scheme().to_string(),
            "https" => {
                if self.req.https {
                    "on".into()
                } else {
                    String::new()
                }
            }
            "uri" | "document_uri" => self.uri.clone(),
            "request_uri" => self.req.request_uri.clone(),
            "otel_trace_id" | "otel_span_id" | "otel_parent_id" | "otel_parent_sampled" => crate::otel::var(self, name).unwrap_or_default(),
            "edge_accept_encoding" => crate::compress::best_accepted(self.req.header("accept-encoding")).to_string(),
            "args" | "query_string" => self.args.clone(),
            "is_args" => {
                if self.args.is_empty() {
                    String::new()
                } else {
                    "?".into()
                }
            }
            "request_method" => self.method.clone(),
            "request" => format!("{} {} {}", self.req.method, self.req.request_uri, self.req.protocol),
            // $request with the values of sensitive query parameters replaced by *** (data minimisation in logs).
            "edge_request_masked" => format!("{} {} {}", self.req.method, mask_query(&self.req.request_uri), self.req.protocol),
            "server_protocol" => self.req.protocol.clone(),
            "remote_addr" => self.remote.ip().to_string(),
            "remote_port" => self.remote.port().to_string(),
            "binary_remote_addr" => match self.remote.ip() {
                IpAddr::V4(v) => String::from_utf8_lossy(&v.octets()).into_owned(),
                IpAddr::V6(v) => String::from_utf8_lossy(&v.octets()).into_owned(),
            },
            "realip_remote_addr" => self.req.peer.ip().to_string(),
            "ja4" => self.req.ja4.as_ref().map(|f| f.ja4.clone()).unwrap_or_default(),
            "ja4_r" => self.req.ja4.as_ref().map(|f| f.ja4_r.clone()).unwrap_or_default(),
            "proxy_protocol_addr" => self.req.proxy_protocol.map(|p| p.src.ip().to_string()).unwrap_or_default(),
            "proxy_protocol_port" => self.req.proxy_protocol.map(|p| p.src.port().to_string()).unwrap_or_default(),
            "proxy_protocol_server_addr" => self.req.proxy_protocol.map(|p| p.dst.ip().to_string()).unwrap_or_default(),
            "proxy_protocol_server_port" => self.req.proxy_protocol.map(|p| p.dst.port().to_string()).unwrap_or_default(),
            // CDN lists (/etc/hitechcloud-edge/cdn-ips.d): TCP peer is a known CDN/WAF node.
            "edge_cdn" => {
                if self.vars.contains_key("\0edge_cdn") {
                    "1".into()
                } else {
                    String::new()
                }
            }
            "edge_fw_rule" => self.vars.get("\0edge_fw_rule").cloned().unwrap_or_default(),
            "edge_cdn_name" => self.vars.get("\0edge_cdn").cloned().unwrap_or_default(),
            "realip_remote_port" => self.req.peer.port().to_string(),
            "server_addr" => self.req.local.ip().to_string(),
            "server_port" => self.req.local.port().to_string(),
            "server_name" => self.server.primary_name.clone(),
            "proxy_add_x_forwarded_for" => match self.builtin("http_x_forwarded_for") {
                Some(x) => format!("{x}, {}", self.remote.ip()),
                None => self.remote.ip().to_string(),
            },
            "content_type" => self.req.header("content-type").unwrap_or_default().to_string(),
            "content_length" => self.req.header("content-length").unwrap_or_default().to_string(),
            "document_root" | "realpath_root" => self.document_root.clone(),
            "request_filename" => self.request_filename.clone(),
            "fastcgi_script_name" => self.fastcgi_script_name.clone(),
            "fastcgi_path_info" => self.fastcgi_path_info.clone(),
            "remote_user" => self.remote_user.clone(),
            "request_id" => self.req.request_id.clone(),
            "connection" => self.req.connection.to_string(),
            "connection_requests" => self.req.connection_requests.to_string(),
            "edge_version" => env!("CARGO_PKG_VERSION").into(),
            "pid" => std::process::id().to_string(),
            "msec" => {
                let d = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
                format!("{}.{:03}", d.as_secs(), d.subsec_millis())
            }
            "request_time" | "session_time" => {
                let d = self.req.started.elapsed();
                format!("{}.{:03}", d.as_secs(), d.subsec_millis())
            }
            "time_local" => crate::util::time_local(SystemTime::now()),
            "time_iso8601" => crate::util::time_iso8601(SystemTime::now()),
            "status" => {
                if self.resp.status == 0 {
                    "000".into()
                } else {
                    self.resp.status.to_string()
                }
            }
            "body_bytes_sent" => self.resp.body_bytes_sent.to_string(),
            "bytes_sent" => self.resp.bytes_sent.to_string(),
            "bytes_received" => self.resp.bytes_received.to_string(),
            "request_length" => self.resp.bytes_received.to_string(),
            "request_body" => self.resp.request_body.clone().unwrap_or_default(),
            "upstream_addr" => self.resp.upstream_addr.clone().unwrap_or_default(),
            "upstream_status" => self.resp.upstream_status.clone().unwrap_or_default(),
            "upstream_response_time" => self.resp.upstream_response_time.clone().unwrap_or_default(),
            "upstream_connect_time" => self.resp.upstream_connect_time.clone().unwrap_or_default(),
            "upstream_header_time" => self.resp.upstream_header_time.clone().unwrap_or_default(),
            "upstream_cache_status" => self.resp.upstream_cache_status.clone().unwrap_or_default(),
            "ssl_protocol" => self.req.tls.as_ref()?.protocol.clone(),
            "ssl_cipher" => self.req.tls.as_ref()?.cipher.clone(),
            "ssl_server_name" => self.req.tls.as_ref()?.server_name.clone(),
            // OpenSSL names: X25519MLKEM768, X25519, prime256v1, secp384r1.
            "ssl_curve" => self.req.tls.as_ref()?.group.as_deref().map(|g| match g {
                "secp256r1" | "SECP256R1" => "prime256v1".to_string(),
                "secp384r1" | "SECP384R1" => "secp384r1".to_string(),
                other => other.to_string(),
            })?,
            "ssl_client_verify" => self.req.tls.as_ref().map(|t| t.client_verify.clone()).unwrap_or_else(|| "NONE".into()),
            "ssl_client_s_dn" => self.req.tls.as_ref()?.client_s_dn.clone(),
            "ssl_early_data" => {
                if self.req.tls.as_ref().is_some_and(|t| t.early_data) {
                    "1".into()
                } else {
                    String::new()
                }
            }
            "http2" => match self.req.protocol.as_str() {
                "HTTP/2.0" => {
                    if self.req.https {
                        "h2".into()
                    } else {
                        "h2c".into()
                    }
                }
                _ => String::new(),
            },
            "http3" => {
                if self.req.protocol == "HTTP/3.0" {
                    "h3".into()
                } else {
                    String::new()
                }
            }
            "protocol" => {
                if self.req.protocol == "HTTP/3.0" {
                    "UDP".into()
                } else {
                    "TCP".into()
                }
            }
            _ => return None,
        };
        Some(v)
    }
}

impl Resolver for Ctx {
    fn var(&mut self, name: &str) -> Option<String> {
        if let Some(v) = self.vars.get(name) {
            return Some(v.clone());
        }
        if let Some(v) = self.cache.get(name) {
            return Some(v.clone());
        }
        let rt = self.rt.clone();
        if let Some(m) = rt.tables.maps.get(name) {
            let key = m.source.eval(self);
            let hit = m.lookup(&key);
            // Captures of a regex map key are visible to its value only (classic evaluates the value right away).
            let next = hit.caps.clone().or_else(|| self.caps.clone());
            let saved = std::mem::replace(&mut self.caps, next);
            let v = hit.value.eval(self);
            self.caps = saved;
            if !m.volatile {
                self.cache.insert(name.to_string(), v.clone());
            }
            return Some(v);
        }
        if let Some(g) = rt.tables.geos.get(name) {
            let addr = g.source.eval(self);
            let v = g.lookup(&addr).eval(self);
            self.cache.insert(name.to_string(), v.clone());
            return Some(v);
        }
        if let Some(sp) = rt.tables.splits.get(name) {
            let key = sp.source.eval(self);
            let v = sp.lookup(&key).map(|t| t.eval(self)).unwrap_or_default();
            self.cache.insert(name.to_string(), v.clone());
            return Some(v);
        }
        if let Some(caps) = &self.caps {
            if let Some((_, v)) = caps.named.iter().find(|(n, _)| n == name) {
                return v.clone();
            }
        }
        if let Some(v) = rt.geoip.as_ref().and_then(|g| g.var(name, self.remote.ip())) {
            return Some(v);
        }
        self.builtin(name)
    }
}

/// Host header → classic $host: lowercase, port stripped, trailing dot removed; IPv6 literal keeps brackets.
pub fn normalize_host(h: &str) -> String {
    let h = h.trim();
    let host = if h.starts_with('[') {
        match h.find(']') {
            Some(i) => &h[..=i],
            None => h,
        }
    } else {
        h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(a, _)| a).unwrap_or(h)
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Reference behaviour: percent-decode, merge slashes, resolve "." and ".." segments.
/// None when the URI escapes the root ("/../") — classic answers 400.
pub fn normalize_uri(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut dec = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(a), Some(b)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                dec.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
        }
        dec.push(bytes[i]);
        i += 1;
    }
    let s = String::from_utf8_lossy(&dec).into_owned();
    if !s.starts_with('/') {
        return None;
    }
    let mut out: Vec<&str> = Vec::new();
    let segs: Vec<&str> = s.split('/').collect();
    let trailing = s.ends_with('/') || s.ends_with("/.") || s.ends_with("/..");
    for seg in segs.iter().skip(1) {
        match *seg {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            x => out.push(x),
        }
    }
    let mut r = String::from("/");
    r.push_str(&out.join("/"));
    if trailing && r.len() > 1 {
        r.push('/');
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_normalization() {
        assert_eq!(normalize_uri("/a//b/./c/../d").as_deref(), Some("/a/b/d"));
        assert_eq!(normalize_uri("/a%20b/").as_deref(), Some("/a b/"));
        assert_eq!(normalize_uri("/x/..").as_deref(), Some("/"));
        assert_eq!(normalize_uri("/../etc/passwd"), None);
        assert_eq!(normalize_uri("/").as_deref(), Some("/"));
    }

    #[test]
    fn host_normalization() {
        assert_eq!(normalize_host("Example.COM:443"), "example.com");
        assert_eq!(normalize_host("[::1]:8080"), "[::1]");
        assert_eq!(normalize_host("a.vn."), "a.vn");
    }
}

/// Query parameters whose values never reach the logs (tokens, one-time codes, credentials, contact data).
const SENSITIVE_PARAMS: &[&str] = &[
    "code",
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "sig",
    "signature",
    "otp",
    "password",
    "pass",
    "passwd",
    "secret",
    "key",
    "api_key",
    "apikey",
    "email",
    "phone",
    "cccd",
    "session",
    "sid",
    "auth",
    "ticket",
    "hash",
];

/// Replaces the values of sensitive query parameters (case-insensitive names, also inside the path's own `?`).
pub fn mask_query(uri: &str) -> String {
    let Some((path, query)) = uri.split_once('?') else { return uri.to_string() };
    let masked: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if !v.is_empty() => {
                let name = k.to_ascii_lowercase();
                let name = name.trim_end_matches("%5b%5d").trim_end_matches("[]");
                if SENSITIVE_PARAMS.contains(&name) {
                    format!("{k}=***")
                } else {
                    pair.to_string()
                }
            }
            _ => pair.to_string(),
        })
        .collect();
    format!("{path}?{}", masked.join("&"))
}

#[cfg(test)]
mod mask_tests {
    use super::mask_query;

    #[test]
    fn masks_sensitive_values_only() {
        assert_eq!(mask_query("/a"), "/a");
        assert_eq!(mask_query("/cb?code=abc&state=x&Token=t1"), "/cb?code=***&state=x&Token=***");
        assert_eq!(mask_query("/r?email=a%40b.vn&page=2&flag&otp="), "/r?email=***&page=2&flag&otp=");
    }
}
