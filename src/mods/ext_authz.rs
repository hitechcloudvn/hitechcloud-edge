//! First-party module `http.auth.ext_authz`: the access decision of an Envoy-compatible external authorization
//! service (`envoy.service.auth.v3.Authorization/Check`, unary gRPC).
//!
//! `ext_authz grpc://host:port | grpcs://host[:port] | http[s]://host[:port][/prefix] | off [timeout=<time>]
//! [failure_mode_allow=on|off] [with_request_body=<size>] [include_peer_certificate=off]
//! [allowed_upstream_headers=<name>,…];` and `ext_authz_context <key> <template>;` (http, server, location; the
//! innermost level with the directive applies).
//!
//! With an `http://` / `https://` address the service is called like Envoy's HTTP authorization service: the
//! request goes to `<prefix><request URI>` with the client's method and header fields (hop-by-hop fields
//! removed; the body only with `with_request_body`). A 200 answer allows the request, and its header fields named
//! by `allowed_upstream_headers` are set on the request sent upstream; any other status denies it and is sent to
//! the client with the service's header fields and body. `ext_authz_context` applies to gRPC services only.
//!
//! Every request of the scope sends a `CheckRequest` describing it (addresses, method, header fields with the
//! pseudo-header fields, path, host, scheme, protocol, size, optionally the body, the `ext_authz_context` values,
//! the TLS server name). The answer:
//! - `status.code` 0: allowed; `ok_response` changes the request header (`headers`, `headers_to_remove`) and adds
//!   `response_headers_to_add` to the response sent to the client;
//! - another code: denied; `denied_response` (status, default 403; header fields; body) is sent to the client;
//! - `error_response`, a transport error, a timeout or a gRPC status other than OK: 403 (or `error_response`), or —
//!   with `failure_mode_allow=on` — the request goes on with `x-envoy-auth-failure-mode-allowed: true`.
//!
//! Messages and field numbers: `envoy/service/auth/v3/external_auth.proto` and
//! `envoy/service/auth/v3/attribute_context.proto` (Envoy API), `envoy/config/core/v3/address.proto`
//! (Address, SocketAddress), `google/protobuf/timestamp.proto`; the shared ones are listed in [`super::envoy`].

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use edge_api::{
    async_trait, Arity, ConfigDirective, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response,
    ResponseHeaders, Scope,
};

use super::envoy::{self, AppendRule, HeaderOpt, Mutation, Service, AUTHZ};
use super::pb::{self, Enc};

const ID: &str = "http.auth.ext_authz";
const METHOD: &str = "/envoy.service.auth.v3.Authorization/Check";
/// Largest CheckResponse accepted.
const MAX_RESPONSE: usize = 1 << 20;

pub fn module() -> Box<dyn Module> {
    Box::new(ExtAuthz)
}

struct ExtAuthz;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("ext_authz", Contexts::HTTP_SERVER_LOCATION, Arity::AtLeast(1)),
    DirectiveSpec::new("ext_authz_context", Contexts::HTTP_SERVER_LOCATION, Arity::Exact(2)),
];

impl Module for ExtAuthz {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new(ID, env!("CARGO_PKG_VERSION"), "ext_authz: access decided by an Envoy-compatible gRPC authorization service")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, _cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        Ok(Box::new(AuthzInstance))
    }
}

#[derive(Debug, Clone)]
struct Config {
    service: Service,
    timeout: Duration,
    failure_mode_allow: bool,
    /// `with_request_body`: the body (at most this size) is read and sent.
    with_body: Option<usize>,
    /// `ext_authz_context`: key and template.
    context: Vec<(String, String)>,
    /// HTTP service (`http[s]://`): base URL (scheme, authority, path prefix without the trailing slash).
    http_base: Option<String>,
    /// HTTP service: header fields of an allowing answer copied to the request (lowercase).
    allowed_upstream: Vec<String>,
}

fn parse(d: &ConfigDirective, context: Vec<(String, String)>) -> Result<Config, ConfigError> {
    let addr = d.arg(0).unwrap_or("");
    let (service, http_base) = if addr.starts_with("http://") || addr.starts_with("https://") {
        let base = addr.trim_end_matches('/').to_string();
        let uri: http::Uri = base.parse().map_err(|_| d.error(format!("invalid address \"{addr}\" in \"ext_authz\"")))?;
        if uri.host().is_none_or(str::is_empty) || uri.query().is_some() || addr.contains(['#', '@']) {
            return Err(d.error(format!("invalid address \"{addr}\" in \"ext_authz\" (http[s]://host[:port][/prefix], no query)")));
        }
        (Service { uri }, Some(base))
    } else {
        (Service::parse(d, addr, METHOD)?, None)
    };
    if http_base.is_some() && !context.is_empty() {
        return Err(d.error("\"ext_authz_context\" needs a gRPC service (grpc:// or grpcs://)"));
    }
    let mut c =
        Config { service, timeout: Duration::from_millis(200), failure_mode_allow: false, with_body: None, context, http_base, allowed_upstream: Vec::new() };
    for a in &d.args[1..] {
        let (k, v) = a.split_once('=').ok_or_else(|| d.error(format!("invalid parameter \"{a}\" in \"ext_authz\"")))?;
        match k {
            "timeout" => c.timeout = envoy::time(d, a, v)?,
            "failure_mode_allow" => c.failure_mode_allow = envoy::on_off(d, a, v)?,
            "with_request_body" => c.with_body = Some(envoy::size(d, a, v)?),
            "allowed_upstream_headers" if c.http_base.is_some() => {
                for n in v.split(',').filter(|n| !n.is_empty()) {
                    if http::HeaderName::from_bytes(n.as_bytes()).is_err() {
                        return Err(d.error(format!("invalid header name \"{n}\" in \"ext_authz\"")));
                    }
                    c.allowed_upstream.push(n.to_ascii_lowercase());
                }
            }
            "include_peer_certificate" => {
                if envoy::on_off(d, a, v)? {
                    return Err(
                        d.error("\"include_peer_certificate=on\" is not supported in \"ext_authz\": the client certificate is not available to modules")
                    );
                }
            }
            _ => return Err(d.error(format!("invalid parameter \"{a}\" in \"ext_authz\""))),
        }
    }
    Ok(c)
}

struct AuthzInstance;

impl Instance for AuthzInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let ctx: Vec<(String, String)> = scope.all("ext_authz_context").iter().map(|d| (d.args[0].clone(), d.args[1].clone())).collect();
        let Some(d) = scope.get("ext_authz") else {
            return match scope.own().iter().find(|d| d.name == "ext_authz_context") {
                Some(d) => Err(d.error("\"ext_authz_context\" without \"ext_authz\"")),
                None => Ok(None),
            };
        };
        if d.arg(0) == Some("off") {
            if d.args.len() > 1 {
                return Err(d.error("\"ext_authz off\" takes no parameters"));
            }
            return Ok(None);
        }
        Ok(Some(Arc::new(AuthzHooks { c: parse(d, ctx)? })))
    }
}

struct AuthzHooks {
    c: Config,
}

/// Response fields to add once the response is known (`response_headers_to_add`), kept in the request's slot.
struct Pending(Vec<HeaderOpt>);

/// Outcome of a Check call.
#[derive(Debug, PartialEq)]
enum Decision {
    Allow {
        request: Mutation,
        response: Vec<HeaderOpt>,
        query_changes: bool,
    },
    Deny(Response),
    /// The service failed; `error_response` when it sent one.
    Error(String, Option<Response>),
}

impl AuthzHooks {
    async fn check(&self, x: &mut dyn Exchange, body: Option<&[u8]>) -> Flow {
        let started = Instant::now();
        let d = match &self.c.http_base {
            Some(base) => self.call_http(x, base, body).await,
            None => {
                let req = check_request(x, &self.c.context, body);
                self.call(req).await
            }
        };
        AUTHZ.latency_us.fetch_add(started.elapsed().as_micros() as u64, Relaxed);
        AUTHZ.calls.fetch_add(1, Relaxed);
        match d {
            Decision::Allow { request, response, query_changes } => {
                AUTHZ.results[0].fetch_add(1, Relaxed);
                envoy::apply_request(x, &request);
                if query_changes {
                    warn_query_once();
                }
                if !response.is_empty() {
                    if let Some(slot) = x.slot(ID) {
                        *slot = Some(Box::new(Pending(response)));
                    }
                }
                Flow::Continue
            }
            Decision::Deny(r) => {
                AUTHZ.results[1].fetch_add(1, Relaxed);
                Flow::Respond(r)
            }
            Decision::Error(why, custom) => {
                AUTHZ.results[2].fetch_add(1, Relaxed);
                log::error!("ext_authz {}: {why}", crate::httpc::redact(&self.c.service.uri.to_string()));
                if self.c.failure_mode_allow {
                    AUTHZ.results[3].fetch_add(1, Relaxed);
                    x.set_request_header("x-envoy-auth-failure-mode-allowed", "true");
                    Flow::Continue
                } else {
                    Flow::Respond(custom.unwrap_or_else(|| Response::status(403)))
                }
            }
        }
    }

    /// Envoy's HTTP authorization service: the client's request (method, URI, header fields) is replayed to it.
    async fn call_http(&self, x: &mut dyn Exchange, base: &str, body: Option<&[u8]>) -> Decision {
        let client = match crate::httpc::client() {
            Ok(c) => c,
            Err(e) => return Decision::Error(e, None),
        };
        let uri = format!("{base}{}", x.var("request_uri").unwrap_or_default());
        let mut req = http::Request::builder().method(x.method()).uri(uri);
        for (n, v) in x.request_headers() {
            let n = n.to_ascii_lowercase();
            if !HOP_BY_HOP.contains(&n.as_str()) && n != "content-length" {
                req = req.header(n, v);
            }
        }
        if let Some(b) = body {
            req = req.header("content-length", b.len());
        }
        let req = match req.body(http_body_util::Full::new(bytes::Bytes::copy_from_slice(body.unwrap_or_default()))) {
            Ok(r) => r,
            Err(e) => return Decision::Error(e.to_string(), None),
        };
        let resp = match crate::httpc::send(client, req, self.c.timeout, MAX_RESPONSE).await {
            Ok(r) => r,
            Err(e) => return Decision::Error(e, None),
        };
        if resp.status == 200 {
            let set = self
                .c
                .allowed_upstream
                .iter()
                .filter_map(|n| {
                    let v = resp.headers.get(n.as_str())?.to_str().ok()?;
                    Some(HeaderOpt { name: n.clone(), value: v.to_string(), op: envoy::Op::Set })
                })
                .collect();
            return Decision::Allow { request: Mutation { set, remove: Vec::new() }, response: Vec::new(), query_changes: false };
        }
        let mut r = Response::status(resp.status);
        for (n, v) in resp.headers.iter() {
            let n = n.as_str();
            if !HOP_BY_HOP.contains(&n) && !matches!(n, "content-length" | "date" | "server") {
                if let Ok(v) = v.to_str() {
                    r = r.header(n, v);
                }
            }
        }
        r.body = resp.body.to_vec();
        Decision::Deny(r)
    }

    async fn call(&self, msg: Vec<u8>) -> Decision {
        let client = match crate::httpc::h2_client() {
            Ok(c) => c,
            Err(e) => return Decision::Error(e, None),
        };
        let req = http::Request::post(self.c.service.uri.clone())
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("grpc-timeout", envoy::grpc_timeout(self.c.timeout))
            .body(http_body_util::Full::new(pb::frame(&msg)));
        let req = match req {
            Ok(r) => r,
            Err(e) => return Decision::Error(e.to_string(), None),
        };
        let resp = match crate::httpc::send(client, req, self.c.timeout, MAX_RESPONSE + 5).await {
            Ok(r) => r,
            Err(e) => return Decision::Error(e, None),
        };
        if resp.status != 200 {
            return Decision::Error(format!("HTTP status {}", resp.status), None);
        }
        match envoy::grpc_status(&resp.headers, resp.trailers.as_ref()) {
            Some((0, _)) => {}
            Some((c, m)) => return Decision::Error(format!("grpc-status {c}: {m}"), None),
            None => return Decision::Error("no grpc-status".into(), None),
        }
        let mut d = pb::Deframer::new(MAX_RESPONSE);
        d.push(&resp.body);
        match d.next_message() {
            Ok(Some(m)) => decode_check_response(&m).unwrap_or_else(|e| Decision::Error(format!("invalid CheckResponse: {e}"), None)),
            Ok(None) => Decision::Error("no CheckResponse message".into(), None),
            Err(e) => Decision::Error(e, None),
        }
    }
}

/// Header fields never replayed to an HTTP authorization service nor copied from its answer.
const HOP_BY_HOP: &[&str] = &["connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "host"];

/// Logs once per process that query parameter changes are not applied.
fn warn_query_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        log::warn!("ext_authz: query_parameters_to_set / query_parameters_to_remove of an OkHttpResponse are not supported and were not applied")
    });
}

#[async_trait]
impl Hooks for AuthzHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        if self.c.with_body.is_some() {
            // the decision waits for the body (on_request_body)
            return Flow::Continue;
        }
        self.check(x, None).await
    }

    fn request_body_limit(&self) -> Option<usize> {
        self.c.with_body
    }

    async fn on_request_body(&self, x: &mut dyn Exchange, body: &mut Vec<u8>) -> Flow {
        self.check(x, Some(body)).await
    }

    fn on_response_headers(&self, x: &mut dyn Exchange, resp: &mut dyn ResponseHeaders) {
        let Some(slot) = x.slot(ID) else { return };
        let Some(p) = slot.take().and_then(|b| b.downcast::<Pending>().ok()) else { return };
        envoy::apply_response(resp, &Mutation { set: p.0, remove: Vec::new() });
    }
}

/// `Address` {socket_address = 1: `SocketAddress` {address = 2, port_value = 3}} wrapped in `Peer` {address = 1}.
fn peer(ip: &str, port: u16) -> Enc {
    let mut sa = Enc::new();
    sa.str(2, ip).uint(3, u64::from(port));
    let mut addr = Enc::new();
    addr.msg(1, &sa);
    let mut p = Enc::new();
    p.msg(1, &addr);
    p
}

/// The encoded `CheckRequest` {attributes = 1: `AttributeContext`}.
fn check_request(x: &mut dyn Exchange, context: &[(String, String)], body: Option<&[u8]>) -> Vec<u8> {
    // HttpRequest: id 1, method 2, headers 3 (map), path 4, host 5, scheme 6, size 9, protocol 10, body 11,
    // raw_body 12
    let mut h = Enc::new();
    h.str(1, &x.var("request_id").unwrap_or_default()).str(2, x.method());
    // header fields joined by "," when repeated, like Envoy's map
    let mut fields: Vec<(String, String)> = Vec::new();
    for (n, v) in envoy::request_fields(x) {
        match fields.iter_mut().find(|(k, _)| *k == n) {
            Some((_, cur)) => {
                cur.push(',');
                cur.push_str(&v);
            }
            None => fields.push((n, v)),
        }
    }
    if body.is_some() {
        fields.push(("x-envoy-auth-partial-body".into(), "false".into()));
    }
    for (n, v) in &fields {
        h.map_entry(3, n, v);
    }
    let size = match body {
        Some(b) => b.len() as i64,
        None => x.request_header("content-length").and_then(|v| v.trim().parse().ok()).unwrap_or(if envoy::request_without_body(x) { 0 } else { -1 }),
    };
    h.str(4, &x.var("request_uri").unwrap_or_default()).str(5, x.host()).str(6, x.scheme()).int(9, size).str(10, &envoy::protocol(x));
    if let Some(b) = body {
        if let Ok(s) = std::str::from_utf8(b) {
            h.str(11, s);
        }
        h.bytes(12, b);
    }
    // Request: time 1 (Timestamp: seconds 1, nanos 2), http 2
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let mut ts = Enc::new();
    ts.int(1, now.as_secs() as i64).int(2, i64::from(now.subsec_nanos()));
    let mut r = Enc::new();
    r.msg(1, &ts).msg(2, &h);
    // AttributeContext: source 1, destination 2, request 4, context_extensions 10 (map), tls_session 12 {sni 1}
    let client = x.client_addr();
    let server_ip = x.var("server_addr").unwrap_or_default();
    let server_port = x.var("server_port").and_then(|p| p.parse().ok()).unwrap_or(0);
    let mut a = Enc::new();
    a.msg(1, &peer(&client.ip().to_string(), client.port())).msg(2, &peer(&server_ip, server_port)).msg(4, &r);
    for (k, t) in context {
        let v = x.eval(t);
        a.map_entry(10, k, &v);
    }
    if x.scheme() == "https" {
        let mut tls = Enc::new();
        tls.str(1, &x.var("ssl_server_name").unwrap_or_default());
        a.msg(12, &tls);
    }
    let mut req = Enc::new();
    req.msg(1, &a);
    req.into_vec()
}

/// `DeniedHttpResponse`: status 1 (HttpStatus), headers 2 (HeaderValueOption), body 3.
fn denied(buf: &[u8]) -> Result<Response, String> {
    let mut r = Response::status(403);
    let mut opts = Vec::new();
    pb::each(buf, |n, v| {
        match n {
            1 => r.status = envoy::decode_http_status(v.bytes(), 403)?,
            2 => opts.push(envoy::decode_option(v.bytes(), AppendRule::AppendFlag)?),
            3 => r.body = v.bytes().to_vec(),
            _ => {}
        }
        Ok(())
    })?;
    r.headers = envoy::response_fields(&opts);
    Ok(r)
}

/// `CheckResponse`: status 1 (google.rpc.Status), denied_response 2, ok_response 3, error_response 5.
/// `OkHttpResponse`: headers 2, headers_to_remove 5, response_headers_to_add 6, query_parameters_to_set 7,
/// query_parameters_to_remove 8.
fn decode_check_response(buf: &[u8]) -> Result<Decision, String> {
    let (mut code, mut deny, mut ok, mut error) = (0i32, None, None, None);
    pb::each(buf, |n, v| {
        match n {
            1 => code = envoy::decode_rpc_status(v.bytes())?.0,
            2 => deny = Some(v.bytes()),
            3 => ok = Some(v.bytes()),
            5 => error = Some(v.bytes()),
            _ => {}
        }
        Ok(())
    })?;
    if let Some(e) = error {
        return Ok(Decision::Error(format!("error_response (status {code})"), Some(denied(e)?)));
    }
    if code != 0 {
        return Ok(Decision::Deny(match deny {
            Some(b) => denied(b)?,
            None => Response::status(403),
        }));
    }
    let (mut request, mut response, mut query_changes) = (Mutation::default(), Vec::new(), false);
    if let Some(b) = ok {
        pb::each(b, |n, v| {
            match n {
                2 => request.set.push(envoy::decode_option(v.bytes(), AppendRule::AppendFlag)?),
                5 => request.remove.push(v.string().to_ascii_lowercase()),
                6 => response.push(envoy::decode_option(v.bytes(), AppendRule::AppendAction)?),
                7 | 8 => query_changes = true,
                _ => {}
            }
            Ok(())
        })?;
    }
    Ok(Decision::Allow { request, response, query_changes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mods::envoy::Op;

    fn d(args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: "ext_authz".into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn parameters() {
        let c = parse(&d(&["grpc://127.0.0.1:9000", "timeout=1s", "failure_mode_allow=on", "with_request_body=8k", "include_peer_certificate=off"]), vec![])
            .unwrap();
        assert_eq!((c.timeout, c.failure_mode_allow, c.with_body), (Duration::from_secs(1), true, Some(8192)));
        assert_eq!(c.service.uri.path(), METHOD);
        let c = parse(&d(&["grpcs://authz.example.com"]), vec![]).unwrap();
        assert_eq!((c.timeout, c.failure_mode_allow, c.with_body), (Duration::from_millis(200), false, None));
        // HTTP service: base URL without the trailing slash, header names lowercased
        let c = parse(&d(&["http://127.0.0.1:9002/authz/", "allowed_upstream_headers=X-User,x-roles"]), vec![]).unwrap();
        assert_eq!(
            (c.http_base.as_deref(), c.allowed_upstream.as_slice()),
            (Some("http://127.0.0.1:9002/authz"), &["x-user".to_string(), "x-roles".to_string()][..])
        );
        assert!(parse(&d(&["https://authz.example.com"]), vec![]).unwrap().allowed_upstream.is_empty());
        assert!(parse(&d(&["http://127.0.0.1:1"]), vec![("k".into(), "v".into())]).is_err(), "context needs gRPC");
        for bad in [
            &["ftp://127.0.0.1:1"][..],
            &["http://127.0.0.1:1/x?q=1"],
            &["http://u@127.0.0.1:1"],
            &["http://127.0.0.1:1", "allowed_upstream_headers=bad header"],
            &["grpc://127.0.0.1:1", "allowed_upstream_headers=x-user"],
            &["grpc://127.0.0.1:1", "timeout=0"],
            &["grpc://127.0.0.1:1", "failure_mode_allow=yes"],
            &["grpc://127.0.0.1:1", "with_request_body=0"],
            &["grpc://127.0.0.1:1", "include_peer_certificate=on"],
            &["grpc://127.0.0.1:1", "bogus"],
        ] {
            assert!(parse(&d(bad), vec![]).is_err(), "{bad:?}");
        }
    }

    fn hvo(k: &str, v: &str, append: Option<bool>, action: u64) -> Enc {
        let mut hv = Enc::new();
        hv.str(1, k).str(2, v);
        let mut o = Enc::new();
        o.msg(1, &hv).uint(3, action);
        if let Some(a) = append {
            let mut b = Enc::new();
            b.bool(1, a);
            o.msg(2, &b);
        }
        o
    }

    #[test]
    fn responses() {
        // allowed with mutations
        let mut ok = Enc::new();
        ok.msg(2, &hvo("x-user", "alice", None, 0)).str(5, "Authorization").msg(6, &hvo("x-r", "1", None, 1)).msg(7, &Enc::new());
        let mut st = Enc::new();
        st.uint(1, 0);
        let mut r = Enc::new();
        r.msg(1, &st).msg(3, &ok);
        let Decision::Allow { request, response, query_changes } = decode_check_response(r.as_slice()).unwrap() else { panic!() };
        assert_eq!(request.set, [HeaderOpt { name: "x-user".into(), value: "alice".into(), op: Op::Set }]);
        assert_eq!(request.remove, ["authorization"]);
        assert_eq!(response[0].op, Op::AddIfAbsent);
        assert!(query_changes);
        // denied with a body
        let mut status = Enc::new();
        status.uint(1, 401);
        let mut dr = Enc::new();
        dr.msg(1, &status).msg(2, &hvo("www-authenticate", "Bearer", None, 0)).str(3, "no");
        let mut st = Enc::new();
        st.uint(1, 7);
        let mut r = Enc::new();
        r.msg(1, &st).msg(2, &dr);
        assert_eq!(decode_check_response(r.as_slice()).unwrap(), Decision::Deny(Response::status(401).header("www-authenticate", "Bearer").body("no")));
        // denied without details, error response, empty message = allowed
        let mut r = Enc::new();
        r.msg(1, &st);
        assert_eq!(decode_check_response(r.as_slice()).unwrap(), Decision::Deny(Response::status(403)));
        let mut r = Enc::new();
        r.msg(5, &Enc::new());
        assert!(matches!(decode_check_response(r.as_slice()).unwrap(), Decision::Error(_, Some(_))));
        assert!(matches!(decode_check_response(&[]).unwrap(), Decision::Allow { .. }));
        assert!(decode_check_response(&[0x1a, 0x05]).is_err());
    }
}
