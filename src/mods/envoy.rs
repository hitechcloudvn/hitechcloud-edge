//! Shared parts of the Envoy-compatible external services (`ext_authz`, `ext_proc`): the service address, gRPC
//! details (deadline header, status), the Envoy header messages and how their mutations are applied, and the
//! metrics of both modules.
//!
//! Message and field numbers come from the Envoy API (github.com/envoyproxy/envoy, directory `api/`):
//! `envoy/config/core/v3/base.proto` (HeaderValue, HeaderValueOption, HeaderMap, QueryParameter),
//! `envoy/type/v3/http_status.proto` (HttpStatus) and `google/rpc/status.proto` (Status).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use edge_api::{ConfigDirective, ConfigError, Exchange, ResponseHeaders};

use super::pb::{self, Enc};

/// A gRPC service of a directive: `grpc://host:port` (HTTP/2 with prior knowledge) or `grpcs://host[:port]` (TLS,
/// verified against the system trust store).
#[derive(Debug, Clone)]
pub struct Service {
    /// URI of the method called.
    pub uri: http::Uri,
}

impl Service {
    /// Parses the address argument of `directive` for `method` (`/package.Service/Method`).
    pub fn parse(d: &ConfigDirective, v: &str, method: &str) -> Result<Service, ConfigError> {
        let bad = || d.error(format!("invalid address \"{v}\" in \"{}\" (grpc://host:port or grpcs://host[:port])", d.name));
        let (scheme, rest) = match v.split_once("://") {
            Some(("grpc", r)) => ("http", r),
            Some(("grpcs", r)) => ("https", r),
            _ => return Err(bad()),
        };
        if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
            return Err(bad());
        }
        let uri: http::Uri = format!("{scheme}://{rest}{method}").parse().map_err(|_| bad())?;
        if uri.host().is_none_or(str::is_empty) || (scheme == "http" && uri.port_u16().is_none()) {
            return Err(bad());
        }
        Ok(Service { uri })
    }
}

/// Parses `name=on|off`.
pub fn on_off(d: &ConfigDirective, a: &str, v: &str) -> Result<bool, ConfigError> {
    match v {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(d.error(format!("invalid value in \"{a}\" in \"{}\" (on or off)", d.name))),
    }
}

/// Parses a time parameter (`200ms`, `1s`); zero is refused.
pub fn time(d: &ConfigDirective, a: &str, v: &str) -> Result<Duration, ConfigError> {
    crate::proxy::upstream::parse_time(v).filter(|t| !t.is_zero()).ok_or_else(|| d.error(format!("invalid time in \"{a}\" in \"{}\"", d.name)))
}

/// Parses a size parameter (`8k`, `1m`).
pub fn size(d: &ConfigDirective, a: &str, v: &str) -> Result<usize, ConfigError> {
    crate::content::parse_size(v)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n > 0 && *n <= MAX_BODY_LIMIT)
        .ok_or_else(|| d.error(format!("invalid size in \"{a}\" in \"{}\" (1 byte to 64m)", d.name)))
}

/// Largest body an external service may be given (or give back).
pub const MAX_BODY_LIMIT: usize = 64 << 20;

/// `grpc-timeout` header value (gRPC over HTTP/2: at most 8 digits and a unit).
pub fn grpc_timeout(t: Duration) -> String {
    let ms = t.as_millis();
    if ms < 100_000_000 {
        format!("{}m", ms.max(1))
    } else {
        format!("{}S", t.as_secs().min(99_999_999))
    }
}

/// gRPC status of a response: `grpc-status` / `grpc-message` of the header (Trailers-Only) or of the trailers.
pub fn grpc_status(headers: &http::HeaderMap, trailers: Option<&http::HeaderMap>) -> Option<(u32, String)> {
    [Some(headers), trailers].into_iter().flatten().find_map(|h| {
        let code = h.get("grpc-status")?.to_str().ok()?.trim().parse().ok()?;
        let msg = h.get("grpc-message").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        Some((code, msg))
    })
}

/// How a header value option is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Add a value (keep the existing ones).
    Append,
    /// Replace every value, or add.
    Set,
    /// Add only when the field is absent.
    AddIfAbsent,
    /// Replace only when the field is present.
    OverwriteIfExists,
}

/// A decoded `HeaderValueOption`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderOpt {
    /// Lowercase name.
    pub name: String,
    pub value: String,
    pub op: Op,
}

/// `HeaderValue` (base.proto): key = 1, value = 2, raw_value = 3 (preferred when not empty, like Envoy).
fn decode_header_value(buf: &[u8]) -> Result<(String, String), String> {
    let (mut key, mut value, mut raw) = (String::new(), String::new(), None);
    pb::each(buf, |n, v| {
        match n {
            1 => key = v.string(),
            2 => value = v.string(),
            3 => raw = Some(v.string()),
            _ => {}
        }
        Ok(())
    })?;
    Ok((key.to_ascii_lowercase(), raw.filter(|r| !r.is_empty()).unwrap_or(value)))
}

/// How `append_action` / `append` are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendRule {
    /// `append` (BoolValue) only: true = append, else set (Envoy: ext_authz request headers and denied responses,
    /// ext_proc mutations).
    AppendFlag,
    /// `append` when present, else `append_action` (Envoy: ext_authz `response_headers_to_add`).
    AppendAction,
}

/// `HeaderValueOption` (base.proto): header = 1, append = 2 (google.protobuf.BoolValue: value = 1),
/// append_action = 3 (APPEND_IF_EXISTS_OR_ADD 0, ADD_IF_ABSENT 1, OVERWRITE_IF_EXISTS_OR_ADD 2,
/// OVERWRITE_IF_EXISTS 3).
pub fn decode_option(buf: &[u8], rule: AppendRule) -> Result<HeaderOpt, String> {
    let (mut hv, mut append, mut action) = (None, None, 0u64);
    pb::each(buf, |n, v| {
        match n {
            1 => hv = Some(decode_header_value(v.bytes())?),
            2 => {
                let mut b = false;
                pb::each(v.bytes(), |n, v| {
                    if n == 1 {
                        b = v.uint() != 0;
                    }
                    Ok(())
                })?;
                append = Some(b);
            }
            3 => action = v.uint(),
            _ => {}
        }
        Ok(())
    })?;
    let (name, value) = hv.ok_or("HeaderValueOption without header")?;
    let op = match (append, rule) {
        (Some(true), _) => Op::Append,
        (Some(false), _) | (None, AppendRule::AppendFlag) => Op::Set,
        (None, AppendRule::AppendAction) => match action {
            0 => Op::Append,
            1 => Op::AddIfAbsent,
            2 => Op::Set,
            3 => Op::OverwriteIfExists,
            a => return Err(format!("invalid append_action {a}")),
        },
    };
    Ok(HeaderOpt { name, value, op })
}

/// A header mutation: options to apply and names to remove.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mutation {
    pub set: Vec<HeaderOpt>,
    pub remove: Vec<String>,
}

/// `HeaderMutation` (ext_proc external_processor.proto): set_headers = 1, remove_headers = 2.
pub fn decode_mutation(buf: &[u8]) -> Result<Mutation, String> {
    let mut m = Mutation::default();
    pb::each(buf, |n, v| {
        match n {
            1 => m.set.push(decode_option(v.bytes(), AppendRule::AppendFlag)?),
            2 => m.remove.push(v.string().to_ascii_lowercase()),
            _ => {}
        }
        Ok(())
    })?;
    Ok(m)
}

/// `HttpStatus` (http_status.proto): code = 1; 0 or out of range = `default`.
pub fn decode_http_status(buf: &[u8], default: u16) -> Result<u16, String> {
    let mut code = 0u64;
    pb::each(buf, |n, v| {
        if n == 1 {
            code = v.uint();
        }
        Ok(())
    })?;
    Ok(u16::try_from(code).ok().filter(|c| (100..=599).contains(c)).unwrap_or(default))
}

/// `google.rpc.Status` (google/rpc/status.proto): code = 1, message = 2.
pub fn decode_rpc_status(buf: &[u8]) -> Result<(i32, String), String> {
    let (mut code, mut msg) = (0i32, String::new());
    pb::each(buf, |n, v| {
        match n {
            1 => code = v.uint() as i32,
            2 => msg = v.string(),
            _ => {}
        }
        Ok(())
    })?;
    Ok((code, msg))
}

/// Fields an external service may not change: pseudo-header fields and `host` (the routing of the request), like
/// Envoy's default header mutation rules. Invalid names and values are refused too.
fn refused(name: &str, value: &str) -> bool {
    name.starts_with(':') || name == "host" || http::HeaderName::from_bytes(name.as_bytes()).is_err() || http::HeaderValue::from_str(value).is_err()
}

/// Applies a mutation to the request (seen by the upstream and as `$http_…`). Returns the number of refused
/// changes. An appended value is joined to the existing ones with `, `.
pub fn apply_request(x: &mut dyn Exchange, m: &Mutation) -> u64 {
    let mut rejected = 0;
    for n in &m.remove {
        if refused(n, "") {
            rejected += 1;
        } else {
            x.set_request_header(n, "");
        }
    }
    for o in &m.set {
        if refused(&o.name, &o.value) {
            rejected += 1;
            continue;
        }
        let cur = x.request_header(&o.name).map(str::to_string);
        let v = match (o.op, cur) {
            (Op::Append, Some(c)) if !c.is_empty() => format!("{c}, {}", o.value),
            (Op::AddIfAbsent, Some(_)) | (Op::OverwriteIfExists, None) => continue,
            _ => o.value.clone(),
        };
        if !v.is_empty() {
            x.set_request_header(&o.name, &v);
        }
    }
    rejected
}

/// Applies a mutation to a response header. Returns the number of refused changes.
pub fn apply_response(r: &mut dyn ResponseHeaders, m: &Mutation) -> u64 {
    let mut rejected = 0;
    for n in &m.remove {
        if refused(n, "") {
            rejected += 1;
        } else {
            r.remove(n);
        }
    }
    for o in m.set.iter().filter(|o| !o.value.is_empty()) {
        if refused(&o.name, &o.value) {
            rejected += 1;
            continue;
        }
        let present = r.get(&o.name).is_some();
        match o.op {
            Op::Append => r.append(&o.name, &o.value),
            Op::Set => r.set(&o.name, &o.value),
            Op::AddIfAbsent if !present => r.append(&o.name, &o.value),
            Op::OverwriteIfExists if present => r.set(&o.name, &o.value),
            _ => {}
        }
    }
    rejected
}

/// The fields of a response the edge produces (denial, immediate response), refused ones dropped.
pub fn response_fields(opts: &[HeaderOpt]) -> Vec<(String, String)> {
    opts.iter().filter(|o| !refused(&o.name, &o.value)).map(|o| (o.name.clone(), o.value.clone())).collect()
}

/// `HTTP/1.0`, `HTTP/1.1`, `HTTP/2` or `HTTP/3`, as Envoy names the protocols.
pub fn protocol(x: &mut dyn Exchange) -> String {
    match x.var("server_protocol").unwrap_or_default().as_str() {
        "HTTP/2.0" => "HTTP/2".into(),
        "HTTP/3.0" => "HTTP/3".into(),
        p => p.to_string(),
    }
}

/// The request header as Envoy presents it: the pseudo-header fields `:authority`, `:method`, `:path` (as received,
/// with the query string) and `:scheme`, then the other fields with lowercase names (`host` becomes `:authority`).
pub fn request_fields(x: &mut dyn Exchange) -> Vec<(String, String)> {
    let authority = x.request_header("host").map(str::to_string).unwrap_or_else(|| x.host().to_string());
    let path = x.var("request_uri").unwrap_or_default();
    let mut out = vec![
        (":authority".to_string(), authority),
        (":method".to_string(), x.method().to_string()),
        (":path".to_string(), path),
        (":scheme".to_string(), x.scheme().to_string()),
    ];
    out.extend(x.request_headers().into_iter().filter(|(n, _)| !n.eq_ignore_ascii_case("host")).map(|(n, v)| (n.to_ascii_lowercase(), v.to_string())));
    out
}

/// Whether the request has no body (no `Content-Length` above 0, no `Transfer-Encoding`).
pub fn request_without_body(x: &dyn Exchange) -> bool {
    x.request_header("transfer-encoding").is_none() && x.request_header("content-length").is_none_or(|v| v.trim() == "0")
}

/// `HeaderMap` (base.proto: headers = 1) of `HeaderValue` {key = 1, raw_value = 3}, as Envoy sends it.
pub fn encode_header_map(fields: &[(String, String)]) -> Enc {
    let mut m = Enc::new();
    for (k, v) in fields {
        let mut hv = Enc::new();
        hv.str(1, k).bytes(3, v.as_bytes());
        m.msg(1, &hv);
    }
    m
}

/// Counters of `ext_authz` (`hitechcloud_edge_ext_authz_*`).
pub struct AuthzMetrics {
    /// ok, denied, error, failure_mode_allowed
    pub results: [AtomicU64; 4],
    /// Sum of the call durations (microseconds) and number of calls.
    pub latency_us: AtomicU64,
    pub calls: AtomicU64,
}

/// Counters of `ext_proc` (`hitechcloud_edge_ext_proc_*`).
pub struct ProcMetrics {
    pub streams: AtomicU64,
    pub sent: AtomicU64,
    pub received: AtomicU64,
    pub immediate: AtomicU64,
    pub errors: AtomicU64,
    pub failure_mode_allowed: AtomicU64,
    pub rejected_mutations: AtomicU64,
}

pub static AUTHZ: AuthzMetrics = AuthzMetrics { results: [const { AtomicU64::new(0) }; 4], latency_us: AtomicU64::new(0), calls: AtomicU64::new(0) };
pub static PROC: ProcMetrics = ProcMetrics {
    streams: AtomicU64::new(0),
    sent: AtomicU64::new(0),
    received: AtomicU64::new(0),
    immediate: AtomicU64::new(0),
    errors: AtomicU64::new(0),
    failure_mode_allowed: AtomicU64::new(0),
    rejected_mutations: AtomicU64::new(0),
};

/// Prometheus text of both modules.
pub fn prometheus(o: &mut String) {
    let l = |a: &AtomicU64| a.load(Relaxed);
    let _ = writeln!(o, "# HELP hitechcloud_edge_ext_authz_total ext_authz decisions.\n# TYPE hitechcloud_edge_ext_authz_total counter");
    for (i, r) in ["ok", "denied", "error", "failure_mode_allowed"].iter().enumerate() {
        let _ = writeln!(o, "hitechcloud_edge_ext_authz_total{{result=\"{r}\"}} {}", l(&AUTHZ.results[i]));
    }
    let _ = writeln!(
        o,
        "# HELP hitechcloud_edge_ext_authz_duration_seconds Duration of the Check calls.\n# TYPE hitechcloud_edge_ext_authz_duration_seconds summary\nhitechcloud_edge_ext_authz_duration_seconds_sum {:.6}\nhitechcloud_edge_ext_authz_duration_seconds_count {}",
        l(&AUTHZ.latency_us) as f64 / 1e6,
        l(&AUTHZ.calls)
    );
    let _ = writeln!(o, "# TYPE hitechcloud_edge_ext_proc_streams_total counter\nhitechcloud_edge_ext_proc_streams_total {}", l(&PROC.streams));
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_ext_proc_messages_total counter\nhitechcloud_edge_ext_proc_messages_total{{direction=\"sent\"}} {}\nhitechcloud_edge_ext_proc_messages_total{{direction=\"received\"}} {}",
        l(&PROC.sent),
        l(&PROC.received)
    );
    for (name, a) in [
        ("immediate_responses", &PROC.immediate),
        ("errors", &PROC.errors),
        ("failure_mode_allowed", &PROC.failure_mode_allowed),
        ("rejected_mutations", &PROC.rejected_mutations),
    ] {
        let _ = writeln!(o, "# TYPE hitechcloud_edge_ext_proc_{name}_total counter\nhitechcloud_edge_ext_proc_{name}_total {}", l(a));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str) -> ConfigDirective {
        ConfigDirective { name: name.into(), args: vec![], children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn service_addresses() {
        let m = "/envoy.service.auth.v3.Authorization/Check";
        assert_eq!(Service::parse(&d("x"), "grpc://127.0.0.1:9000", m).unwrap().uri.to_string(), format!("http://127.0.0.1:9000{m}"));
        assert_eq!(Service::parse(&d("x"), "grpcs://authz.example.com", m).unwrap().uri.to_string(), format!("https://authz.example.com{m}"));
        for bad in ["http://a:1", "grpc://a", "grpc://", "grpc://a:1/x", "grpc://u@a:1", "a:1"] {
            assert!(Service::parse(&d("x"), bad, m).is_err(), "{bad}");
        }
    }

    #[test]
    fn deadlines_and_status() {
        assert_eq!(grpc_timeout(Duration::from_millis(200)), "200m");
        assert_eq!(grpc_timeout(Duration::from_micros(10)), "1m");
        assert_eq!(grpc_timeout(Duration::from_secs(200_000)), "200000S");
        let mut h = http::HeaderMap::new();
        let mut t = http::HeaderMap::new();
        assert_eq!(grpc_status(&h, Some(&t)), None);
        t.insert("grpc-status", "7".parse().unwrap());
        t.insert("grpc-message", "no".parse().unwrap());
        assert_eq!(grpc_status(&h, Some(&t)), Some((7, "no".into())));
        h.insert("grpc-status", "0".parse().unwrap());
        assert_eq!(grpc_status(&h, None), Some((0, String::new())));
    }

    fn option(key: &str, value: &[u8], raw: bool, append: Option<bool>, action: u64) -> Enc {
        let mut hv = Enc::new();
        hv.str(1, key);
        if raw {
            hv.bytes(3, value);
        } else {
            hv.bytes(2, value);
        }
        let mut o = Enc::new();
        o.msg(1, &hv);
        if let Some(a) = append {
            let mut b = Enc::new();
            b.bool(1, a);
            o.msg(2, &b);
        }
        o.uint(3, action);
        o
    }

    #[test]
    fn header_options() {
        let o = decode_option(option("X-A", b"1", true, None, 2).as_slice(), AppendRule::AppendFlag).unwrap();
        assert_eq!(o, HeaderOpt { name: "x-a".into(), value: "1".into(), op: Op::Set }, "append_action ignored, append defaults to false");
        let o = decode_option(option("x-a", b"1", false, Some(true), 0).as_slice(), AppendRule::AppendFlag).unwrap();
        assert_eq!(o.op, Op::Append);
        let ops: Vec<Op> = (0..4).map(|a| decode_option(option("x", b"v", false, None, a).as_slice(), AppendRule::AppendAction).unwrap().op).collect();
        assert_eq!(ops, [Op::Append, Op::AddIfAbsent, Op::Set, Op::OverwriteIfExists]);
        assert_eq!(decode_option(option("x", b"v", false, Some(false), 0).as_slice(), AppendRule::AppendAction).unwrap().op, Op::Set);
        assert!(decode_option(option("x", b"v", false, None, 9).as_slice(), AppendRule::AppendAction).is_err());
        assert!(decode_option(&[], AppendRule::AppendFlag).is_err());
        let mut m = Enc::new();
        m.msg(1, &option("x-b", b"2", true, None, 0)).str(2, "X-Gone");
        let m = decode_mutation(m.as_slice()).unwrap();
        assert_eq!((m.set.len(), m.remove.as_slice()), (1, ["x-gone".to_string()].as_slice()));
    }

    #[test]
    fn statuses() {
        let mut s = Enc::new();
        s.uint(1, 401);
        assert_eq!(decode_http_status(s.as_slice(), 403).unwrap(), 401);
        assert_eq!(decode_http_status(&[], 403).unwrap(), 403);
        let mut r = Enc::new();
        r.uint(1, 7).str(2, "denied");
        assert_eq!(decode_rpc_status(r.as_slice()).unwrap(), (7, "denied".into()));
    }

    struct Headers(Vec<(String, String)>);
    impl ResponseHeaders for Headers {
        fn status(&self) -> u16 {
            200
        }
        fn get(&self, name: &str) -> Option<String> {
            self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
        }
        fn set(&mut self, name: &str, value: &str) {
            self.remove(name);
            self.append(name, value);
        }
        fn append(&mut self, name: &str, value: &str) {
            self.0.push((name.into(), value.into()));
        }
        fn remove(&mut self, name: &str) {
            self.0.retain(|(n, _)| n != name);
        }
    }

    #[test]
    fn response_mutations() {
        let mut h = Headers(vec![("a".into(), "1".into()), ("b".into(), "2".into()), ("c".into(), "3".into())]);
        let o = |n: &str, v: &str, op| HeaderOpt { name: n.into(), value: v.into(), op };
        let m = Mutation {
            set: vec![
                o("a", "x", Op::Append),
                o("b", "y", Op::Set),
                o("d", "z", Op::AddIfAbsent),
                o("a", "no", Op::AddIfAbsent),
                o("e", "no", Op::OverwriteIfExists),
                o(":status", "500", Op::Set),
                o("bad", "a\nb", Op::Set),
            ],
            remove: vec!["c".into(), "host".into()],
        };
        assert_eq!(apply_response(&mut h, &m), 3);
        let got: Vec<String> = h.0.iter().map(|(n, v)| format!("{n}={v}")).collect();
        assert_eq!(got, ["a=1", "a=x", "b=y", "d=z"]);
        assert_eq!(response_fields(&m.set).len(), 5);
    }

    #[test]
    fn header_map_encoding() {
        let m = encode_header_map(&[(":method".into(), "GET".into())]);
        let (n, v) = pb::fields(m.as_slice()).next().unwrap().unwrap();
        assert_eq!(n, 1);
        assert_eq!(decode_header_value(v.bytes()).unwrap(), (":method".into(), "GET".into()));
    }
}
