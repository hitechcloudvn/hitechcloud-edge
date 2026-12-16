//! The Pingora service: one per listening socket, running the classic phases for every request.
//!
//! Content handlers:
//! - `proxy_pass` → Pingora's proxy pipeline (streaming, websocket upgrade, upstream keepalive pool);
//!   when `proxy_intercept_errors on` → [`Edge::proxy_buffered`] (request body buffered so an intercepted
//!   status can be re-served through `error_page` — the classic server's `error_page 418 502 = @backend` delegate pattern).
//! - `return` / redirects / error pages → written directly.
//! - static files and FastCGI → [`crate::content`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use pingora::connectors::http::Connector;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::protocols::http::client::HttpSession as ClientSession;
use pingora::protocols::http::HttpTask;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorSource, ErrorType};

use crate::conf::model::VirtualHosts;
use crate::engine::phase::{self, Decision, Scope};
use crate::engine::request::{normalize_host, Ctx, ReqInfo, TlsInfo};
use crate::engine::Runtime;
use crate::proxy::pass::{self, Fail, Target};
use crate::proxy::upstream::{parse_time, NoPeer, Peer, Pick, RetryReason, Upstream};

pub struct Edge {
    pub rt: Arc<Runtime>,
    pub vhosts: Arc<VirtualHosts>,
    /// Socket is TLS (or served as https in --plain-tls test mode).
    pub https: bool,
    pub connector: Arc<Connector>,
    pub conn_seq: Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Default)]
pub struct State {
    pub ctx: Option<Ctx>,
    pub scope: Scope,
    pub target: Option<Target>,
    pub tried: Vec<SocketAddr>,
    /// `circuit_breaker max_retries`: the retry slot this request holds (released when the request ends).
    pub retry_slot: Option<crate::proxy::outlier::RetrySlot>,
    /// start of the first upstream attempt (proxy_next_upstream_timeout)
    pub first_try: Option<Instant>,
    /// the upstream connection reached keepalive_requests / keepalive_time: send `Connection: close`
    pub last_use: bool,
    pub peer: Option<Arc<Peer>>,
    pub close: bool,
    pub upstream_start: Option<Instant>,
    pub body_buf: Option<Bytes>,
    /// limit_req/limit_conn ran (once per main request, like the classic server).
    pub limited: bool,
    pub conn_guard: Option<crate::limit::ConnGuard>,
    /// counted in the in-flight gauge (released in logging()).
    pub counted: bool,
    /// custom firewall rules ran (once per main request).
    pub fw_done: bool,
    /// `mirror` copies were made (once per main request).
    pub mirrored: bool,
    /// `grpc_pass` request: gRPC-Web bridge and the call's status.
    pub grpc: Option<crate::proxy::grpc::Call>,
    /// read-ahead taken from the `proxy_read_ahead_limit` budget for the current upstream attempt.
    pub read_ahead: Option<crate::proxy::pass::ReadAheadGrant>,
}

/// the classic server's built-in error page (server_tokens off).
pub fn error_body(status: u16) -> Option<String> {
    let reason = reason(status);
    if status < 300 || status == 304 || reason.is_empty() {
        return None;
    }
    Some(format!(
        "<html>\r\n<head><title>{status} {reason}</title></head>\r\n<body>\r\n<center><h1>{status} {reason}</h1></center>\r\n<hr><center>hitechcloud-edge</center>\r\n</body>\r\n</html>\r\n"
    ))
}

pub fn reason(status: u16) -> &'static str {
    match status {
        494 => "Request Header Or Cookie Too Large",
        495 => "The SSL certificate error",
        496 => "No required SSL certificate was sent",
        497 => "The plain HTTP request was sent to HTTPS port",
        _ => http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or(""),
    }
}

fn err(status: u16, why: impl Into<String>) -> Box<Error> {
    let mut e = Error::explain(ErrorType::HTTPStatus(status), why.into());
    e.esource = ErrorSource::Internal;
    e
}

impl Edge {
    fn request_info(&self, session: &Session) -> ReqInfo {
        let h = session.req_header();
        let protocol = match h.version {
            http::Version::HTTP_10 => "HTTP/1.0",
            http::Version::HTTP_2 => "HTTP/2.0",
            http::Version::HTTP_3 => "HTTP/3.0",
            _ => "HTTP/1.1",
        };
        let request_uri = h.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let headers = h.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect::<Vec<_>>();
        let mut headers = headers;
        // HTTP/2 carries the host in :authority.
        if !headers.iter().any(|(n, _)| n == "host") {
            if let Some(a) = h.uri.authority() {
                headers.push(("host".into(), a.as_str().to_string()));
            }
        }
        let inet =
            |a: Option<&pingora::protocols::l4::socket::SocketAddr>| a.and_then(|a| a.as_inet().copied()).unwrap_or_else(|| "0.0.0.0:0".parse().expect("addr"));
        let tls = session.digest().and_then(|d| d.ssl_digest.as_ref()).map(|s| TlsInfo {
            protocol: crate::tls::protocol_name(&s.version),
            cipher: crate::tls::cipher_name(&s.cipher),
            server_name: s.sni.clone().unwrap_or_default(),
            client_verify: if s.cert_digest.is_empty() { "NONE".into() } else { "SUCCESS".into() },
            client_s_dn: s.organization.clone().unwrap_or_default(),
            early_data: false,
            group: s.extension.get::<pingora::protocols::tls::digest::KxGroup>().map(|g| g.0.clone()),
        });
        ReqInfo {
            method: h.method.as_str().to_string(),
            https: self.https,
            protocol: protocol.into(),
            request_uri,
            headers,
            peer: inet(session.client_addr()),
            local: inet(session.server_addr()),
            tls,
            request_id: format!("{:032x}", rand_id()),
            started: Instant::now(),
            started_wall: SystemTime::now(),
            connection: self.conn_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            connection_requests: 1,
            proxy_protocol: session
                .digest()
                .and_then(|d| d.socket_digest.as_ref())
                .and_then(|s| s.extensions.get::<crate::proxyproto::ProxyAddr>())
                .map(|a| *a),
            ja4: session.digest().and_then(|d| d.socket_digest.as_ref()).and_then(|s| s.extensions.get::<crate::ja4::Fingerprint>()),
        }
    }

    /// Writes a complete response (direct return / error page).
    async fn respond(&self, session: &mut Session, st: &mut State, status: u16, body: Option<String>, location: Option<String>) -> Result<()> {
        let ctx = st.ctx.as_mut().expect("ctx");
        let mut resp = ResponseHeader::build(status, None)?;
        let body = match body {
            Some(b) => Some((b, false)),
            None => error_body(status).map(|mut b| {
                // msie_padding on: classic pads error pages for MSIE and Chrome (friendly error pages).
                let ua = ctx.req.header("user-agent").unwrap_or("");
                if status >= 400 && (ua.contains("MSIE ") || ua.contains("Chrome/")) {
                    for _ in 0..6 {
                        b.push_str("<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n");
                    }
                }
                (b, true)
            }),
        };
        if let Some(l) = location {
            // Relative redirects become absolute like the classic server (absolute_redirect on).
            let l = if l.starts_with('/') { format!("{}://{}{l}", ctx.scheme(), ctx.host) } else { l };
            resp.insert_header("Location", l)?;
        }
        let ct = if body.as_ref().is_some_and(|(_, builtin)| *builtin) {
            "text/html".to_string()
        } else {
            // classic : by the extension of $uri, else default_type.
            let uri = ctx.uri.clone();
            crate::content::mime(ctx, &st.scope, &uri)
        };
        if body.is_some() {
            resp.insert_header("Content-Type", ct)?;
        }
        let bytes = body.map(|(b, _)| Bytes::from(b)).unwrap_or_default();
        resp.insert_header("Content-Length", bytes.len().to_string())?;
        pass::finish_headers(ctx, &st.scope, &mut resp);
        let head = ctx.method == "HEAD";
        ctx.resp.body_bytes_sent = if head { 0 } else { bytes.len() as u64 };
        session.write_response_header(Box::new(resp), head || bytes.is_empty()).await?;
        if !head && !bytes.is_empty() {
            session.write_response_body(Some(bytes), true).await?;
        }
        Ok(())
    }

    /// Runs decisions until something is served. Ok(true) = response written; Ok(false) = proceed with the
    /// Pingora proxy pipeline to `st.target`.
    async fn serve(&self, session: &mut Session, st: &mut State, mut decision: Decision, mut status_override: Option<u16>) -> Result<bool> {
        loop {
            match decision {
                Decision::Close => {
                    st.close = true;
                    return Err(Error::explain(ErrorType::ConnectionClosed, "return 444"));
                }
                Decision::Respond { status, body, location } => {
                    let ctx = st.ctx.as_mut().expect("ctx");
                    if let Some(s) = ctx.scope_hint.take() {
                        st.scope = s;
                        // `return` / redirect of a location script: the module access hooks of that location still
                        // run (proxy-wasm, forward auth…); nothing happens where the location has no module hooks
                        if let Some(r) = crate::ext::access(ctx, &st.scope).await {
                            decision = hook_response(ctx, r);
                            continue;
                        }
                    }
                    crate::otel::start(ctx, &st.scope);
                    if body.is_none() && location.is_none() && status >= 400 {
                        let scope = st.scope.clone();
                        if let Some((over, d)) = phase::error_page(ctx, &scope, status) {
                            if let Decision::Content(s) = &d {
                                st.scope = s.clone();
                            }
                            status_override = over;
                            ctx.status_override = over.filter(|o| *o >= 400 || *o < 300);
                            decision = d;
                            continue;
                        }
                    }
                    let status = status_override.filter(|_| !(300..400).contains(&status)).unwrap_or(status);
                    self.respond(session, st, status, body, location).await?;
                    return Ok(true);
                }
                Decision::Content(scope) => {
                    st.scope = scope;
                    let ctx = st.ctx.as_mut().expect("ctx");
                    crate::otel::start(ctx, &st.scope);
                    if !st.fw_done && !ctx.internal {
                        st.fw_done = true;
                        if let crate::firewall::Verdict::Block(code) = crate::firewall::check(ctx) {
                            decision = if code == 444 { Decision::Close } else { Decision::Respond { status: code, body: None, location: None } };
                            continue;
                        }
                    }
                    let ctx = st.ctx.as_mut().expect("ctx");
                    if ctx.waf.is_none() && !ctx.internal {
                        if let Some(i) = self.waf_request(session, ctx, &st.scope).await? {
                            decision = i;
                            continue;
                        }
                    }
                    let ctx = st.ctx.as_mut().expect("ctx");
                    if !st.limited {
                        st.limited = true;
                        match crate::limit::check(ctx, &st.scope).await {
                            crate::limit::Verdict::Reject(code) => {
                                decision = Decision::Respond { status: code, body: None, location: None };
                                continue;
                            }
                            crate::limit::Verdict::Pass { delay, guard } => {
                                st.conn_guard = guard;
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                            }
                        }
                    }
                    let ctx = st.ctx.as_mut().expect("ctx");
                    if let Some(code) = crate::content::access(ctx, &st.scope) {
                        decision = Decision::Respond { status: code, body: None, location: None };
                        continue;
                    }
                    if let Some(d) = self.auth_request(session, ctx, &st.scope).await? {
                        decision = d;
                        continue;
                    }
                    let ctx = st.ctx.as_mut().expect("ctx");
                    // module access hooks (forward auth, JWT, …): after the built-in checks, before the content
                    if let Some(r) = crate::ext::access(ctx, &st.scope).await {
                        decision = hook_response(ctx, r);
                        continue;
                    }
                    // proxy_cache_purge / fastcgi_cache_purge (after the access checks)
                    if let Some(code) = crate::cache::purge_request(ctx, &st.scope) {
                        decision = Decision::Respond { status: code, body: None, location: None };
                        continue;
                    }
                    // hooks that want the whole request body (proxy-wasm `body=request`): read it now, let them
                    // change it, then pass it upstream through the buffered path (Content-Length recomputed)
                    if let Some(limit) = crate::ext::request_body_limit(ctx, &st.scope) {
                        let mut buf = ctx.prebody.take().map(|b| b.to_vec()).unwrap_or_default();
                        let mut over = buf.len() > limit;
                        while !over {
                            match session.read_request_body().await? {
                                Some(c) => {
                                    buf.extend_from_slice(&c);
                                    over = buf.len() > limit;
                                }
                                None => break,
                            }
                        }
                        if over {
                            decision = Decision::Respond { status: 413, body: None, location: None };
                            continue;
                        }
                        if let Some(r) = crate::ext::request_body(ctx, &st.scope, &mut buf).await {
                            decision = hook_response(ctx, r);
                            continue;
                        }
                        // the body is now complete and fixed: $content_length (FastCGI CONTENT_LENGTH) follows it
                        if !buf.is_empty() || ctx.req.header("content-length").is_some() || ctx.req.header("transfer-encoding").is_some() {
                            ctx.req.headers.retain(|(k, _)| k != "content-length" && k != "transfer-encoding");
                            ctx.req.headers.push(("content-length".into(), buf.len().to_string()));
                        }
                        ctx.prebody = Some(Bytes::from(buf));
                    }
                    if !st.mirrored && !ctx.internal {
                        st.mirrored = true;
                        self.mirror(session, ctx, &st.scope).await?;
                    }
                    if let Some(o) = crate::content::try_files(ctx, &st.scope) {
                        decision = match o {
                            crate::content::Outcome::Status(s) => Decision::Respond { status: s, body: None, location: None },
                            crate::content::Outcome::Internal(uri) => {
                                ctx.redirects += 1;
                                ctx.internal = true;
                                if uri.starts_with('@') {
                                    phase::process_named(ctx, &uri)
                                } else {
                                    let (p, q) = uri.split_once('?').map(|(p, q)| (p.to_string(), q.to_string())).unwrap_or((uri, ctx.args.clone()));
                                    ctx.uri = p;
                                    ctx.args = q;
                                    phase::process(ctx)
                                }
                            }
                            _ => Decision::Respond { status: 500, body: None, location: None },
                        };
                        continue;
                    }
                    match pass::target(ctx, &st.scope) {
                        Err(e) => {
                            log::error!("{e}");
                            decision = Decision::Respond { status: 500, body: None, location: None };
                            continue;
                        }
                        Ok(Some(t)) => {
                            // proxy_cache is served by the buffered path only.
                            let cached = st.scope.first(ctx, "proxy_cache").and_then(|d| d.arg(0)).is_some_and(|z| z != "off");
                            // proxy_next_upstream http_*: the status is seen before anything is sent to the client
                            let next_status = !t.next.statuses.is_empty() && session.req_header().headers.get("upgrade").is_none();
                            let buffered = if t.grpc {
                                // gRPC streams both ways with trailers: only a body already read (WAF) is buffered,
                                // or with grpc_intercept_errors (the status is seen before anything is sent)
                                ctx.prebody.is_some() || t.intercept_errors || crate::ext::wants_upstream_response(ctx, &st.scope)
                            } else {
                                t.intercept_errors
                                    || status_override.is_some()
                                    || ctx.internal
                                    || ctx.prebody.is_some()
                                    || cached
                                    || next_status
                                    || st.scope.first(ctx, "proxy_set_body").is_some()
                                    || crate::ext::wants_upstream_response(ctx, &st.scope)
                            };
                            st.target = Some(t);
                            if !buffered {
                                return Ok(false);
                            }
                            match self.proxy_buffered(session, st, status_override).await? {
                                None => return Ok(true),
                                Some((over, d)) => {
                                    status_override = over;
                                    if let Some(c) = st.ctx.as_mut() {
                                        c.status_override = over.filter(|o| *o >= 400 || *o < 300);
                                    }
                                    decision = d;
                                    continue;
                                }
                            }
                        }
                        Ok(None) => {
                            let ctx = st.ctx.as_mut().expect("ctx");
                            match crate::content::serve(ctx, &st.scope, session).await? {
                                crate::content::Outcome::Done => return Ok(true),
                                crate::content::Outcome::Status(s) => {
                                    decision = Decision::Respond { status: s, body: None, location: None };
                                    continue;
                                }
                                crate::content::Outcome::Redirect(s, l) => {
                                    decision = Decision::Respond { status: s, body: None, location: Some(l) };
                                    continue;
                                }
                                crate::content::Outcome::Internal(uri) => {
                                    let ctx = st.ctx.as_mut().expect("ctx");
                                    ctx.redirects += 1;
                                    if ctx.redirects > 10 {
                                        decision = Decision::Respond { status: 500, body: None, location: None };
                                        continue;
                                    }
                                    ctx.internal = true;
                                    if let Some(n) = uri.strip_prefix('@') {
                                        decision = phase::process_named(ctx, &format!("@{n}"));
                                    } else {
                                        let (p, q) = uri.split_once('?').map(|(p, q)| (p.to_string(), q.to_string())).unwrap_or((uri, ctx.args.clone()));
                                        ctx.uri = p;
                                        ctx.args = q;
                                        decision = phase::process(ctx);
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// A `grpc_pass` request whose upstream failed before the response started: HTTP 200 with
    /// `grpc-status` 14 (UNAVAILABLE) or 4 (DEADLINE_EXCEEDED) in the trailers (gRPC-Web: in the trailer frame).
    /// None = not applicable (the response already started, or not a gRPC request).
    async fn grpc_fail(&self, session: &mut Session, e: &Error, st: &mut State) -> Option<FailToProxy> {
        if session.response_written().is_some() || !st.target.as_ref().is_some_and(|t| t.grpc) {
            return None;
        }
        let http = match e.etype() {
            ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => 504,
            _ => 502,
        };
        if let Some(p) = &st.peer {
            p.report_failure();
        }
        self.grpc_answer(session, http, st).await;
        Some(FailToProxy { error_code: 200, can_reuse_downstream: false })
    }

    /// Writes the gRPC error answer for an upstream failure the edge would have answered with HTTP `http`
    /// (502, 503, 504): HTTP 200, `grpc-status` in the trailers (gRPC-Web: in the trailer frame).
    async fn grpc_answer(&self, session: &mut Session, http: u16, st: &mut State) {
        use crate::proxy::grpc;
        let (code, msg) = grpc::status_for(http);
        let call = st.grpc.get_or_insert_with(|| {
            // the upstream request was never built: detect gRPC-Web from the client request
            let ct = session.req_header().headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
            let on = st.ctx.as_ref().and_then(|c| st.scope.first(c, "grpc_web")).and_then(|d| d.arg(0)) == Some("on");
            grpc::Call { web: grpc::web_kind(ct).filter(|_| on).map(grpc::Web::new), status: None }
        });
        call.status = Some(code);
        let trailers = grpc::error_trailers(code, msg);
        let Ok(mut resp) = ResponseHeader::build(200, None) else { return };
        let tasks = match &call.web {
            Some(w) => {
                let frame = w.trailer_frame(&trailers);
                let _ = resp.insert_header("Content-Type", w.client_type.clone());
                let _ = resp.insert_header("Content-Length", frame.len().to_string());
                vec![HttpTask::Header(Box::new(resp), false), HttpTask::Body(Some(frame), true)]
            }
            None => {
                let _ = resp.insert_header("Content-Type", "application/grpc");
                vec![HttpTask::Header(Box::new(resp), false), HttpTask::Trailer(Some(Box::new(trailers)))]
            }
        };
        if let Some(ctx) = st.ctx.as_mut() {
            ctx.resp.upstream_status = Some(http.to_string());
        }
        if let Err(e2) = session.write_response_tasks(tasks).await {
            log::error!("gRPC error answer failed: {e2}");
        }
    }

    fn make_peer(t: &Target, p: &Peer) -> HttpPeer {
        let sni = match &t.ssl_name {
            Some(n) => n.clone(),
            None => t.proxy_host.rsplit_once(':').map(|(h, _)| h).unwrap_or(&t.proxy_host).trim_matches(['[', ']']).to_string(),
        };
        let mut peer = match crate::proxy::upstream::unix_path(&p.addr).map(|path| HttpPeer::new_uds(&path, t.tls, sni.clone())) {
            Some(Ok(peer)) => peer,
            Some(Err(e)) => {
                log::error!("upstream {}: {e}", p.label());
                HttpPeer::new(p.addr, t.tls, sni)
            }
            None => HttpPeer::new(p.addr, t.tls, sni),
        };
        peer.options.connection_timeout = Some(t.connect_timeout);
        peer.options.read_timeout = Some(t.read_timeout);
        peer.options.write_timeout = Some(t.send_timeout);
        peer.options.idle_timeout = Some(t.upstream.keepalive_timeout);
        // proxy_ssl_verify (default on): chain + name against the system trust store or
        // proxy_ssl_trusted_certificate. Pinned raw public keys (proxy_ssl_trusted_public_key) replace it.
        let verify = t.tls && t.ssl_verify && t.raw_public_keys.is_none();
        peer.options.verify_cert = verify;
        peer.options.verify_hostname = verify;
        // the CA and the bind address are not part of Pingora's pool key (upstream issue #1056): keep pools
        // apart per CA file and per source address
        let mut group = None;
        if let Some((path, ca)) = &t.ssl_ca {
            peer.options.ca = Some(ca.clone());
            group = Some(path.clone());
        }
        if let Some((addr, transparent)) = t.bind.filter(|_| crate::proxy::upstream::unix_path(&p.addr).is_none()) {
            let mut b = pingora::connectors::l4::BindTo::default();
            b.addr = Some(addr);
            b.transparent = transparent;
            peer.options.bind_to = Some(b);
            group = Some(format!("{}\0{addr}\0{transparent}", group.unwrap_or_default()));
        }
        if let Some(g) = group {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            g.hash(&mut h);
            peer.group_key = h.finish();
        }
        if t.tls {
            peer.client_cert_key = t.client_cert.clone();
        }
        peer.options.response_header_timeout = t.header_timeout;
        peer.options.sigalgs = t.sigalgs.clone().map(Into::into);
        peer.options.server_raw_public_keys = t.raw_public_keys.clone();
        if t.grpc {
            // HTTP/2 only: prior knowledge (h2c) for grpc://, ALPN h2 for grpcs://; streams share connections
            peer.options.alpn = pingora::protocols::ALPN::H2;
            peer.options.max_h2_streams = 100;
        }
        peer
    }

    /// `mirror <uri>…` (precontent, main requests only): a background copy of the request to each `<uri>`
    /// location; see [`crate::proxy::mirror`].
    async fn mirror(&self, session: &mut Session, ctx: &mut Ctx, scope: &Scope) -> Result<()> {
        use crate::proxy::mirror::{self, Result as M};
        let ds = scope.get(ctx, "mirror");
        if ds.iter().any(|d| d.arg(0) == Some("off")) {
            return Ok(());
        }
        let uris: Vec<String> = ds.iter().filter_map(|d| d.arg(0)).map(str::to_string).collect();
        if uris.is_empty() {
            return Ok(());
        }
        let with_body = scope.first(ctx, "mirror_request_body").and_then(|d| d.arg(0)) != Some("off");
        let h = session.req_header();
        let length = h.headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
        let has_body = length.is_some_and(|n| n > 0) || h.headers.contains_key("transfer-encoding");
        let mut body = Bytes::new();
        if with_body && has_body {
            if length.is_some_and(|n| n > mirror::MAX_BODY as u64) {
                uris.iter().for_each(|_| mirror::count(M::Skipped));
                return Ok(());
            }
            if ctx.prebody.is_none() {
                // like the classic module: the body is read before the request goes on (then replayed from memory)
                let mut buf = Vec::new();
                while let Some(c) = session.read_request_body().await? {
                    buf.extend_from_slice(&c);
                }
                ctx.prebody = Some(Bytes::from(buf));
            }
            body = ctx.prebody.clone().unwrap_or_default();
            if body.len() > mirror::MAX_BODY {
                uris.iter().for_each(|_| mirror::count(M::Skipped));
                return Ok(());
            }
        }
        // the copies are resolved on the request's context: keep what they may change
        let saved = (ctx.uri.clone(), ctx.args.clone(), ctx.internal, ctx.caps.clone(), ctx.scope_hint.take(), ctx.resp.clone());
        let saved_vars = (ctx.vars.get("proxy_host").cloned(), ctx.vars.get("proxy_port").cloned());
        for uri in uris {
            let uri = crate::engine::vars::Template::new(&uri).eval(ctx);
            let (p, q) = uri.split_once('?').map(|(p, q)| (p.to_string(), q.to_string())).unwrap_or((uri.clone(), saved.1.clone()));
            ctx.uri = p;
            ctx.args = q;
            ctx.internal = true;
            ctx.caps = saved.3.clone();
            match self.mirror_prepare(session, ctx, &body) {
                Ok(job) => mirror::spawn(job),
                Err((m, why)) => {
                    if !why.is_empty() {
                        log::warn!("mirror \"{uri}\": {why}");
                    }
                    mirror::count(m);
                }
            }
        }
        let (uri0, args0, internal0, caps0, hint0, resp0) = saved;
        ctx.uri = uri0;
        ctx.args = args0;
        ctx.internal = internal0;
        ctx.caps = caps0;
        ctx.scope_hint = hint0;
        ctx.resp = resp0;
        for (k, v) in [("proxy_host", saved_vars.0), ("proxy_port", saved_vars.1)] {
            match v {
                Some(v) => ctx.vars.insert(k.into(), v),
                None => ctx.vars.remove(k),
            };
        }
        Ok(())
    }

    /// Resolves the mirror location of `ctx.uri` into a ready copy of the request.
    fn mirror_prepare(
        &self,
        session: &Session,
        ctx: &mut Ctx,
        body: &Bytes,
    ) -> std::result::Result<crate::proxy::mirror::Job, (crate::proxy::mirror::Result, String)> {
        use crate::proxy::mirror::Result as M;
        let Decision::Content(scope) = phase::process(ctx) else { return Err((M::Skipped, String::new())) };
        let t = match pass::target(ctx, &scope) {
            Ok(Some(t)) => t,
            Ok(None) => return Err((M::Skipped, "the location has no proxy_pass".into())),
            Err(e) => return Err((M::Error, e)),
        };
        let mut req = pass::upstream_request(ctx, &scope, &t, session.req_header()).map_err(|e| (M::Error, e.to_string()))?;
        req.remove_header("Transfer-Encoding");
        if body.is_empty() {
            req.remove_header("Content-Length");
        } else {
            let _ = req.insert_header("Content-Length", body.len().to_string());
        }
        if t.upstream.circuit_open() {
            return Err((M::Dropped, String::new()));
        }
        let (key, route) = pick_attrs(ctx, &t.upstream);
        let pk = Pick { client: ctx.remote.ip(), key: key.as_deref(), route: route.as_deref() };
        let p = t.upstream.select(&pk, &[]).ok_or((M::Error, "no live upstreams".to_string()))?;
        Ok(crate::proxy::mirror::Job {
            connector: self.connector.clone(),
            peer: Self::make_peer(&t, &p),
            upstream_peer: p,
            req,
            body: body.clone(),
            timeout: t.connect_timeout + t.read_timeout,
            keepalive: Some(t.upstream.keepalive_timeout),
        })
    }

    /// `auth_request <uri>`: a subrequest to `<uri>` (usually an `internal` location with `proxy_pass`, or one that
    /// answers with `return`) decides on access — 2xx allows, 401 and 403 are passed to the client (401 with the
    /// subrequest's `WWW-Authenticate`), anything else is a 500. `auth_request_set $var <value>` evaluates values
    /// with the subrequest's response (`$upstream_http_*`, `$upstream_status`) into variables of the request.
    /// Some(decision) = deny.
    async fn auth_request(&self, session: &Session, ctx: &mut Ctx, scope: &Scope) -> Result<Option<Decision>> {
        let Some(uri) = scope.first(ctx, "auth_request").and_then(|d| d.arg(0)).filter(|u| *u != "off").map(str::to_string) else { return Ok(None) };
        let uri = crate::engine::vars::Template::new(&uri).eval(ctx);
        let sets: Vec<(String, String)> = scope
            .get(ctx, "auth_request_set")
            .into_iter()
            .filter_map(|d| Some((d.arg(0)?.trim_start_matches('$').to_string(), d.arg(1)?.to_string())))
            .collect();
        // the subrequest runs on the request's context: keep what it may change
        let saved = (ctx.uri.clone(), ctx.args.clone(), ctx.internal, ctx.caps.clone(), ctx.scope_hint.take(), ctx.resp.clone());
        let saved_vars = (ctx.vars.get("proxy_host").cloned(), ctx.vars.get("proxy_port").cloned());
        let (p, q) = uri.split_once('?').map(|(p, q)| (p.to_string(), q.to_string())).unwrap_or((uri.clone(), String::new()));
        ctx.uri = p;
        ctx.args = q;
        ctx.internal = true;
        let outcome = self.subrequest(session, ctx).await;
        let (status, headers) = match outcome {
            Ok(x) => x,
            Err(e) => {
                log::error!("auth request \"{uri}\" failed: {e}");
                (500, Vec::new())
            }
        };
        let (uri0, args0, internal0, caps0, hint0, resp0) = saved;
        ctx.uri = uri0;
        ctx.args = args0;
        ctx.internal = internal0;
        ctx.caps = caps0;
        ctx.scope_hint = hint0;
        // auth_request_set sees the subrequest's response
        ctx.resp.upstream_headers = headers.clone();
        ctx.resp.upstream_status = Some(status.to_string());
        for (var, value) in &sets {
            let v = crate::engine::vars::Template::new(value).eval(ctx);
            ctx.vars.insert(var.clone(), v);
        }
        ctx.resp = resp0;
        for (k, v) in [("proxy_host", saved_vars.0), ("proxy_port", saved_vars.1)] {
            match v {
                Some(v) => ctx.vars.insert(k.into(), v),
                None => ctx.vars.remove(k),
            };
        }
        crate::metrics::auth_request(status);
        Ok(match status {
            200..=299 => None,
            401 => {
                for (n, v) in headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("www-authenticate")) {
                    ctx.extra_headers.push((n.clone(), v.clone()));
                }
                Some(Decision::Respond { status: 401, body: None, location: None })
            }
            403 => Some(Decision::Respond { status: 403, body: None, location: None }),
            s => {
                log::error!("auth request \"{uri}\" unexpected status {s}");
                Some(Decision::Respond { status: 500, body: None, location: None })
            }
        })
    }

    /// Runs `ctx.uri` as a subrequest without a body: (status, response headers). The location may answer with
    /// `return` or pass the request with `proxy_pass` (one attempt; the response body is discarded).
    async fn subrequest(&self, session: &Session, ctx: &mut Ctx) -> std::result::Result<(u16, Vec<(String, String)>), String> {
        let scope = match phase::process(ctx) {
            Decision::Content(s) => s,
            Decision::Respond { status, location, .. } => {
                let h = location.map(|l| vec![("location".to_string(), l)]).unwrap_or_default();
                return Ok((status, h));
            }
            Decision::Close => return Err("the auth location closed the connection".into()),
        };
        let Some(t) = pass::target(ctx, &scope)? else { return Err("the auth location has neither proxy_pass nor return".into()) };
        let mut req = pass::upstream_request(ctx, &scope, &t, session.req_header())?;
        req.remove_header("Transfer-Encoding");
        if req.headers.contains_key("content-length") {
            let _ = req.insert_header("Content-Length", "0");
        }
        let (key, route) = pick_attrs(ctx, &t.upstream);
        let pk = Pick { client: ctx.remote.ip(), key: key.as_deref(), route: route.as_deref() };
        let p = t.upstream.select_wait(&pk, &[]).await.map_err(|e| e.to_string())?;
        let peer = Self::make_peer(&t, &p);
        p.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let started = Instant::now();
        let attempt = async {
            let (mut s, _) = self.connector.get_http_session(&peer).await?;
            s.write_request_header(Box::new(req)).await?;
            s.finish_request_body().await?;
            s.read_response_header().await?;
            while s.response_header().is_some_and(|h| h.status.is_informational()) {
                s.read_response_header().await?;
            }
            let h = s.response_header().cloned().ok_or_else(|| err(502, "no response header"))?;
            // drain a small body so the connection can be reused
            let mut drained = 0usize;
            let mut reusable = true;
            while !s.response_done() {
                match s.read_response_body().await? {
                    Some(b) => {
                        drained += b.len();
                        if drained > 64 * 1024 {
                            reusable = false;
                            break;
                        }
                    }
                    None => break,
                }
            }
            Ok::<_, Box<Error>>((s, h, reusable))
        };
        match tokio::time::timeout(t.read_timeout + t.connect_timeout, attempt).await {
            Ok(Ok((s, h, reusable))) => {
                p.report_success();
                p.outcome(crate::proxy::outlier::Outcome::Status(h.status.as_u16()));
                p.observe_header(started.elapsed());
                if reusable {
                    self.connector.release_http_session(s, &peer, Some(t.upstream.keepalive_timeout)).await;
                }
                let headers = h.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
                Ok((h.status.as_u16(), headers))
            }
            Ok(Err(e)) => {
                p.report_failure();
                p.outcome(crate::proxy::outlier::Outcome::Failure);
                Err(format!("upstream {}: {e}", p.label()))
            }
            Err(_) => {
                p.report_failure();
                p.outcome(crate::proxy::outlier::Outcome::Failure);
                Err(format!("upstream {}: timed out", p.label()))
            }
        }
    }

    /// ModSecurity request phases (connection, URI, headers, body). Some(decision) = intervention.
    async fn waf_request(&self, session: &mut Session, ctx: &mut Ctx, scope: &Scope) -> Result<Option<Decision>> {
        let hdr = session.req_header().clone();
        let Some((mut tx, mut it)) = crate::waf::begin(ctx, scope, &hdr) else { return Ok(None) };
        if it.is_none() {
            // read the body completely (bounded by client_max_body_size, checked by the caller) before upstream.
            let mut buf = Vec::new();
            while let Some(c) = session.read_request_body().await? {
                buf.extend_from_slice(&c);
            }
            it = crate::waf::request_body(&mut tx, &buf);
            ctx.prebody = Some(Bytes::from(buf));
        }
        ctx.waf = Some(Arc::new(std::sync::Mutex::new(tx)));
        Ok(it.map(|i| match i {
            crate::waf::Intervention::Status(s) => Decision::Respond { status: s, body: None, location: None },
            crate::waf::Intervention::Redirect(s, u) => Decision::Respond { status: s, body: None, location: Some(u) },
        }))
    }

    /// Proxies with a buffered request body; intercepted error statuses go through error_page.
    /// Ok(None) = response written; Ok(Some(decision)) = error_page redirect to run.
    async fn proxy_buffered(&self, session: &mut Session, st: &mut State, status_override: Option<u16>) -> Result<Option<(Option<u16>, Decision)>> {
        // Buffer the client body once (kept for replays).
        let ctx = st.ctx.as_mut().expect("ctx");
        if ctx.resp.request_body.is_none() {
            let mut buf = Vec::new();
            while let Some(chunk) = crate::content::next_body_chunk(ctx, session).await? {
                buf.extend_from_slice(&chunk);
            }
            ctx.resp.request_body = Some(String::from_utf8_lossy(&buf).into_owned());
            ctx.vars.insert("\0body".into(), String::new());
            st.body_buf = Some(Bytes::from(buf));
        }
        let mut body = st.body_buf.clone().unwrap_or_default();
        let t = st.target.clone().expect("target");
        let client = session.req_header().clone();
        let mut req = pass::upstream_request(ctx, &st.scope, &t, &client).map_err(|e| err(500, e))?;
        if t.grpc {
            // gRPC with the request body already read (WAF, grpc_intercept_errors): HTTP/2 to the upstream, the
            // gRPC-Web bridge on the whole body, trailers passed on at the end
            use crate::proxy::grpc;
            req.set_version(http::Version::HTTP_2);
            let mut call = grpc::Call::default();
            let ct = req.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            if let Some(text) = grpc::web_kind(&ct).filter(|_| st.scope.first(ctx, "grpc_web").and_then(|d| d.arg(0)) == Some("on")) {
                req.insert_header("Content-Type", grpc::to_grpc_type(&ct))?;
                let mut w = grpc::Web::new(text);
                if text {
                    body = w.request_chunk(&body, true).map_err(|e| err(400, e))?;
                }
                call.web = Some(w);
            }
            st.grpc = Some(call);
        }
        // proxy_set_body: the upstream gets this body instead of the client's (variables allowed)
        if let Some(v) = st.scope.first(ctx, "proxy_set_body").and_then(|d| d.arg(0)).filter(|_| !t.grpc).map(str::to_string) {
            body = Bytes::from(crate::engine::vars::Template::new(&v).eval(ctx));
            req.remove_header("Transfer-Encoding");
            req.insert_header("Content-Length", body.len().to_string())?;
        } else if ctx.method == "GET" || ctx.method == "HEAD" {
            if body.is_empty() {
                req.remove_header("Content-Length");
                req.remove_header("Transfer-Encoding");
            }
        } else {
            req.remove_header("Transfer-Encoding");
            req.insert_header("Content-Length", body.len().to_string())?;
        }
        // proxy_cache: GET/HEAD without a request body and without an error_page status override only.
        let pol = if status_override.is_none() && body.is_empty() { crate::cache::Policy::of(ctx, &st.scope, "proxy") } else { None };
        let mut stale: Option<Arc<crate::cache::Entry>> = None;
        let mut _fill: Option<Fill> = None;
        let mut label = "MISS";
        if let Some(pol) = &pol {
            if pol.bypass {
                label = "BYPASS";
            } else {
                if let Some(e) = pol.zone.lookup_accepting(&pol.hash, ctx.req.header("accept-encoding")) {
                    if e.fresh() {
                        if send_cached(ctx, &st.scope, &t, session, &pol.zone, &e, "HIT").await? {
                            return Ok(None);
                        }
                    } else if pol.stale_ok("updating") {
                        if pol.zone.begin_update(&pol.hash) {
                            _fill = Some(Fill { zone: pol.zone.clone(), hash: pol.hash, update: true });
                        } else if send_cached(ctx, &st.scope, &t, session, &pol.zone, &e, "UPDATING").await? {
                            return Ok(None);
                        }
                    }
                    stale = Some(e);
                    label = "EXPIRED";
                } else if pol.lock {
                    match pol.zone.lock(&pol.hash) {
                        None => _fill = Some(Fill { zone: pol.zone.clone(), hash: pol.hash, update: false }),
                        Some(n) => {
                            // Register before re-checking, so an unlock in between is not missed.
                            let waiter = n.notified();
                            tokio::pin!(waiter);
                            waiter.as_mut().enable();
                            if pol.zone.locked(&pol.hash, &n)
                                && pol.zone.lookup_accepting(&pol.hash, ctx.req.header("accept-encoding")).filter(|e| e.fresh()).is_none()
                            {
                                let _ = tokio::time::timeout(pol.lock_timeout, waiter).await;
                            }
                            if let Some(e) = pol.zone.lookup_accepting(&pol.hash, ctx.req.header("accept-encoding")).filter(|e| e.fresh()) {
                                if send_cached(ctx, &st.scope, &t, session, &pol.zone, &e, "HIT").await? {
                                    return Ok(None);
                                }
                            }
                        }
                    }
                }
                pol.zone.misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            ctx.resp.upstream_cache_status = Some(label.into());
        }
        // proxy_cache_revalidate: an expired entry with a validator is revalidated with a conditional request
        // carrying the entry's validators only (the client's own conditional headers are not passed on).
        let revalidating = match (&pol, &stale) {
            (Some(pol), Some(e)) if pol.revalidate && ctx.method == "GET" => {
                let (etag, lm) = e.validators();
                if etag.is_some() || lm.is_some() {
                    for h in ["if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range"] {
                        req.remove_header(h);
                    }
                    if let Some(v) = etag {
                        req.insert_header("If-None-Match", v)?;
                    }
                    if let Some(v) = lm {
                        req.insert_header("If-Modified-Since", v)?;
                    }
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        let mut tried = Vec::new();
        let mut stale_retries = 0u32;
        let since = Instant::now();
        let (key, route) = pick_attrs(ctx, &t.upstream);
        let (mut up, peer, p, started) = loop {
            let pk = Pick { client: ctx.remote.ip(), key: key.as_deref(), route: route.as_deref() };
            let p = match t.upstream.reserve(&pk, &tried).await {
                Ok(p) => p,
                Err(why) => {
                    let scope = st.scope.clone();
                    let status = why.status();
                    return Ok(Some(match phase::error_page(ctx, &scope, status) {
                        Some(x) => x,
                        None if t.grpc => {
                            self.grpc_answer(session, status, st).await;
                            return Ok(None);
                        }
                        None => (None, Decision::Respond { status, body: None, location: None }),
                    }));
                }
            };
            tried.push(p.addr);
            sticky_cookie(ctx, &t.upstream, &p, route.as_deref());
            // counted against max_conns (slot taken by `reserve`) until the request ends (released in `logging`)
            if let Some(old) = st.peer.replace(p.clone()) {
                old.release();
            }
            let peer = Self::make_peer(&t, &p);
            let started = Instant::now();
            let reused_flag = std::sync::atomic::AtomicBool::new(false);
            let sent_flag = std::sync::atomic::AtomicBool::new(false);
            let attempt = async {
                let (mut s, reused) = self.connector.get_http_session(&peer).await?;
                reused_flag.store(reused, std::sync::atomic::Ordering::Relaxed);
                sent_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                let mut req = req.clone();
                if last_use(&t.upstream, s.digest()) {
                    close_upstream(&mut req);
                }
                s.write_request_header(Box::new(req)).await?;
                if !body.is_empty() {
                    s.write_request_body(body.clone(), true).await?;
                }
                s.finish_request_body().await?;
                s.read_response_header().await?;
                // 1xx interim responses (100 Continue, 103 Early Hints) are not the response:
                // skip them (101 is final).
                while s.response_header().is_some_and(|h| h.status.is_informational() && h.status != 101) {
                    s.read_response_header().await?;
                }
                Ok::<ClientSession, Box<Error>>(s)
            };
            p.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match attempt.await {
                Ok(mut s) => {
                    let status = s.response_header().map(|h| h.status.as_u16()).unwrap_or(0);
                    p.outcome(crate::proxy::outlier::Outcome::Status(status));
                    if t.next.retry_status(status, &ctx.method) && next_attempt(&t, tried.len(), since, RetryReason::Status, &mut st.retry_slot) {
                        // proxy_next_upstream http_*: 500/502/503/504/429 also count as a peer failure
                        if matches!(status, 500 | 502 | 503 | 504 | 429) {
                            p.report_failure();
                        } else {
                            p.report_success();
                        }
                        log::warn!("upstream {} answered {status}: passing the request to the next peer", p.label());
                        s.shutdown().await;
                        continue;
                    }
                    p.report_success();
                    p.observe_header(started.elapsed());
                    if let Some(h) = s.response_header() {
                        sticky_learn(&t.upstream, &p, h);
                    }
                    ctx.resp.upstream_addr = Some(match ctx.resp.upstream_addr.take() {
                        Some(prev) => format!("{prev}, {}", p.label()),
                        None => p.label(),
                    });
                    ctx.resp.upstream_header_time = Some(format!("{:.3}", started.elapsed().as_secs_f64()));
                    break (s, peer, p, started);
                }
                Err(e) => {
                    let timeout = matches!(e.etype(), ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout);
                    let sent = sent_flag.load(std::sync::atomic::Ordering::Relaxed);
                    // A pooled keepalive connection the upstream already closed (idle timeout): not a peer failure.
                    // Retry on another connection (stale ones are dropped, so a fresh one follows) — reference
                    // behaviour; never for non-idempotent methods once the request was written.
                    let idempotent = !matches!(ctx.method.as_str(), "POST" | "PATCH" | "LOCK");
                    if reused_flag.load(std::sync::atomic::Ordering::Relaxed) && !timeout && idempotent && stale_retries < 8 {
                        stale_retries += 1;
                        tried.pop();
                        t.upstream.retries.retried(RetryReason::StaleConnection);
                        log::debug!("upstream {}: reused connection failed ({e}), retrying", p.label());
                        continue;
                    }
                    p.report_failure();
                    p.outcome(crate::proxy::outlier::Outcome::Failure);
                    log::error!("upstream {} failed: {e}", p.label());
                    ctx.resp.upstream_addr = Some(match ctx.resp.upstream_addr.take() {
                        Some(prev) => format!("{prev}, {}", p.label()),
                        None => p.label(),
                    });
                    let more = t.next.retry_error(fail_kind(&e), sent, &ctx.method)
                        && next_attempt(&t, tried.len(), since, RetryReason::of(fail_kind(&e)), &mut st.retry_slot);
                    if !more {
                        let code = if timeout { 504 } else { 502 };
                        ctx.resp.upstream_status = Some(code.to_string());
                        if let (Some(pol), Some(e)) = (&pol, &stale) {
                            if stale_for(pol, code) && send_cached(ctx, &st.scope, &t, session, &pol.zone, e, "STALE").await? {
                                return Ok(None);
                            }
                        }
                        let scope = st.scope.clone();
                        return Ok(Some(match phase::error_page(ctx, &scope, code) {
                            Some(x) => x,
                            None if t.grpc => {
                                self.grpc_answer(session, code, st).await;
                                return Ok(None);
                            }
                            None => (None, Decision::Respond { status: code, body: None, location: None }),
                        }));
                    }
                }
            }
        };
        let mut resp = up.response_header().cloned().ok_or_else(|| err(502, "no upstream header"))?;
        let status = resp.status.as_u16();
        ctx.resp.upstream_status = Some(status.to_string());
        if revalidating && status == 304 {
            if let (Some(pol), Some(e)) = (&pol, &stale) {
                // still valid: the entry gets the 304's fields and a new lifetime (proxy_cache_valid of the entry's
                // status, or the 304's own expiry headers); the client gets the cached response
                let raw: Vec<(String, String)> =
                    resp.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
                let merged = crate::cache::merge_304(&e.headers, &raw, CACHE_SKIP_HEADERS);
                let fresh = match pol.validity(e.status, &merged) {
                    Some(valid) => pol.zone.refresh(e, merged, valid).await.map_err(|x| log::error!("cache {} refresh failed: {x}", pol.zone.name)).ok(),
                    None => None,
                };
                drop(_fill.take());
                while !up.response_done() {
                    if up.read_response_body().await?.is_none() {
                        break;
                    }
                }
                p.observe_last_byte(started.elapsed());
                self.connector.release_http_session(up, &peer, Some(t.upstream.keepalive_timeout)).await;
                let entry = fresh.unwrap_or_else(|| e.clone());
                pol.zone.revalidated.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if send_cached(ctx, &st.scope, &t, session, &pol.zone, &entry, "REVALIDATED").await? {
                    ctx.resp.upstream_status = Some("304".into());
                    return Ok(None);
                }
                return Ok(Some((None, Decision::Respond { status: 502, body: None, location: None })));
            }
        }
        if let (Some(pol), Some(e)) = (&pol, &stale) {
            if status >= 500 && stale_for(pol, status) && send_cached(ctx, &st.scope, &t, session, &pol.zone, e, "STALE").await? {
                up.shutdown().await;
                return Ok(None);
            }
        }
        if t.intercept_errors && status >= 300 {
            let scope = st.scope.clone();
            if let Some(x) = phase::error_page(ctx, &scope, status) {
                up.shutdown().await;
                let _ = p;
                return Ok(Some(x));
            }
        }
        // module hooks on the upstream response (ext_proc): may change its header or answer instead
        if let Some(r) = crate::ext::upstream_response(ctx, &st.scope, &mut resp).await {
            up.shutdown().await;
            return Ok(Some((None, hook_response(ctx, r))));
        }
        if let Some(o) = status_override {
            resp.set_status(o)?;
        }
        let head = ctx.method == "HEAD";
        // proxy_cache store: GET only (HEAD has no body), not bypassed, cacheable per proxy_cache_valid / headers.
        let raw: Vec<(String, String)> =
            resp.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
        let valid = pol.as_ref().filter(|p| !p.bypass && ctx.method == "GET").and_then(|p| p.validity(status, &raw));
        if pol.is_some() {
            ctx.extra_headers.push(("X-Cache".into(), label.into()));
        }
        if let (Some(pol), Some(valid)) = (&pol, valid) {
            // Read the whole body (up to CACHE_MAX_BODY), store it, then send it with a Content-Length.
            let mut buf = bytes::BytesMut::new();
            let mut complete = up.response_done();
            while !complete && buf.len() <= CACHE_MAX_BODY {
                match up.read_response_body().await? {
                    Some(b) => buf.extend_from_slice(&b),
                    None => complete = true,
                }
            }
            let buf = buf.freeze();
            if complete {
                let headers: Vec<(String, String)> = raw.into_iter().filter(|(n, _)| !CACHE_SKIP_HEADERS.contains(&n.to_ascii_lowercase().as_str())).collect();
                if let Err(e) = pol.zone.store(&pol.key, status, headers, &buf, valid) {
                    log::error!("cache {} store failed: {e}", pol.zone.name);
                }
                drop(_fill.take());
                resp.remove_header("Transfer-Encoding");
                resp.insert_header("Content-Length", buf.len().to_string())?;
            }
            pass::upstream_response(ctx, &st.scope, &t, &mut resp);
            let mut sent = buf.len() as u64;
            session.write_response_header(Box::new(resp), complete && buf.is_empty()).await?;
            if !buf.is_empty() {
                session.write_response_body(Some(buf), complete).await?;
            }
            // Too large to cache: stream the rest.
            while !complete {
                match up.read_response_body().await? {
                    Some(b) => {
                        crate::limit::pace(ctx, &st.scope, b.len(), true).await;
                        sent += b.len() as u64;
                        session.write_response_body(Some(b), false).await?;
                    }
                    None => {
                        session.write_response_body(None, true).await?;
                        complete = true;
                    }
                }
            }
            ctx.resp.body_bytes_sent = sent;
            ctx.resp.upstream_response_time = ctx.resp.upstream_header_time.clone();
            p.observe_last_byte(started.elapsed());
            self.connector.release_http_session(up, &peer, Some(t.upstream.keepalive_timeout)).await;
            return Ok(None);
        }
        drop(_fill.take());
        pass::upstream_response(ctx, &st.scope, &t, &mut resp);
        if let Some(call) = st.grpc.as_mut() {
            call.response_header(&mut resp);
        }
        let mut done = up.response_done() || head;
        session.write_response_header(Box::new(resp), done).await?;
        let mut sent = 0u64;
        while !done {
            match up.read_response_body().await? {
                Some(b) => {
                    let b = match st.grpc.as_ref().and_then(|c| c.web.as_ref()) {
                        Some(w) => w.response_chunk(&b),
                        None => b,
                    };
                    crate::limit::pace(ctx, &st.scope, b.len(), true).await;
                    sent += b.len() as u64;
                    session.write_response_body(Some(b), false).await?;
                }
                None => {
                    // HTTP/2 upstream (gRPC): the trailers end the response
                    let trailers = match &mut up {
                        ClientSession::H2(h2) => h2.read_trailers().await?,
                        _ => None,
                    };
                    match (trailers, st.grpc.as_mut()) {
                        (Some(tr), Some(call)) => {
                            if let Some(s) = crate::proxy::grpc::status_of(&tr) {
                                call.status = Some(s);
                            }
                            match &call.web {
                                Some(w) => {
                                    let f = w.trailer_frame(&tr);
                                    sent += f.len() as u64;
                                    session.write_response_body(Some(f), true).await?;
                                }
                                None => {
                                    session.write_response_tasks(vec![HttpTask::Trailer(Some(Box::new(tr)))]).await?;
                                }
                            }
                        }
                        (Some(tr), None) => {
                            session.write_response_tasks(vec![HttpTask::Trailer(Some(Box::new(tr)))]).await?;
                        }
                        (None, _) => session.write_response_body(None, true).await?,
                    }
                    done = true;
                }
            }
        }
        ctx.resp.body_bytes_sent = sent;
        ctx.resp.upstream_response_time = Some(format!("{:.3}", started.elapsed().as_secs_f64()));
        p.observe_last_byte(started.elapsed());
        self.connector.release_http_session(up, &peer, Some(t.upstream.keepalive_timeout)).await;
        Ok(None)
    }
}

/// Largest response body proxy_cache keeps (bigger ones are streamed, not stored).
const CACHE_MAX_BODY: usize = 8 << 20;
/// Upstream headers never stored with a cached response (framing, hop-by-hop, per-response).
const CACHE_SKIP_HEADERS: &[&str] =
    &["connection", "keep-alive", "transfer-encoding", "content-length", "proxy-connection", "te", "trailer", "upgrade", "date", "set-cookie"];

/// Releases a proxy_cache fill (cache lock or stale-update mark) when the filling request ends, however it ends.
struct Fill {
    zone: Arc<crate::cache::Zone>,
    hash: [u8; 16],
    update: bool,
}

impl Drop for Fill {
    fn drop(&mut self) {
        if self.update {
            self.zone.end_update(&self.hash);
        } else {
            self.zone.unlock(&self.hash);
        }
    }
}

fn stale_for(pol: &crate::cache::Policy, code: u16) -> bool {
    match code {
        504 => pol.stale_ok("timeout"),
        502 => pol.stale_ok("error") || pol.stale_ok("invalid_header") || pol.stale_ok("http_502"),
        s => pol.stale_ok(&format!("http_{s}")),
    }
}

/// Sends a proxy_cache entry (headers through the location's usual header processing). false = body unreadable (entry dropped).
async fn send_cached(
    ctx: &mut Ctx,
    scope: &Scope,
    t: &Target,
    session: &mut Session,
    zone: &crate::cache::Zone,
    e: &crate::cache::Entry,
    label: &str,
) -> Result<bool> {
    let Ok(body) = zone.read_body(e).await else {
        zone.remove(&e.hash);
        return Ok(false);
    };
    zone.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut resp = ResponseHeader::build(e.status, Some(e.headers.len() + 4))?;
    for (n, v) in &e.headers {
        resp.append_header(n.clone(), v.as_str())?;
    }
    resp.insert_header("Content-Length", body.len().to_string())?;
    ctx.resp.upstream_cache_status = Some(label.into());
    ctx.resp.upstream_status = None;
    ctx.resp.upstream_addr = None;
    ctx.extra_headers.push(("X-Cache".into(), label.into()));
    pass::upstream_response(ctx, scope, t, &mut resp);
    let head = ctx.method == "HEAD";
    ctx.resp.body_bytes_sent = if head { 0 } else { body.len() as u64 };
    session.write_response_header(Box::new(resp), head || body.is_empty()).await?;
    if !head && !body.is_empty() {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(true)
}

fn rand_id() -> u128 {
    use std::hash::{BuildHasher, Hasher};
    let a = std::collections::hash_map::RandomState::new().build_hasher().finish() as u128;
    let b = std::collections::hash_map::RandomState::new().build_hasher().finish() as u128;
    (a << 64) | b
}

#[async_trait]
impl ProxyHttp for Edge {
    type CTX = State;

    fn new_ctx(&self) -> State {
        State::default()
    }

    fn init_downstream_modules(&self, modules: &mut pingora::modules::http::HttpModules) {
        // per-response compression (gzip, brotli, zstd) instead of Pingora's default module.
        modules.add_module(Box::new(crate::waf_module::WafBuilder));
        modules.add_module(Box::new(crate::ext::BodyModuleBuilder));
        modules.add_module(Box::new(crate::subfilter::SubFilterBuilder));
        modules.add_module(Box::new(crate::compress::EdgeCompressBuilder));
    }

    async fn request_filter(&self, session: &mut Session, st: &mut State) -> Result<bool> {
        crate::metrics::ACTIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        st.counted = true;
        let info = self.request_info(session);
        let host = info.header("host").map(normalize_host).unwrap_or_default();
        let server = self.vhosts.find(&host).clone();
        let remote = info.peer;
        let mut info = info;
        // classic: with `underscores_in_headers off` (default) and `ignore_invalid_headers on` (default),
        // request headers whose name contains "_" are dropped — not visible as $http_*, not proxied.
        let flag = |name: &str, def: bool| {
            server.directives.iter().chain(self.rt.http.directives.iter()).find(|d| d.name == name).and_then(|d| d.arg(0)).map(|v| v == "on").unwrap_or(def)
        };
        if !flag("underscores_in_headers", false) && flag("ignore_invalid_headers", true) {
            let bad: Vec<String> = session.req_header().headers.keys().map(|k| k.as_str().to_string()).filter(|k| k.contains('_')).collect();
            for k in &bad {
                session.req_header_mut().remove_header(k.as_str());
            }
            if !bad.is_empty() {
                info.headers.retain(|(n, _)| !n.contains('_'));
            }
        }
        // classic client_body_timeout / send_timeout (server, then http level; default 60s): the
        // deadline between two reads of the request body and between two writes of the response,
        // HTTP/1.1 and HTTP/2 (upstream issues #1029, #1031: a silent HTTP/2 stream no longer
        // parks its task and keeps the connection active forever).
        let timeout_of = |name: &str| {
            server
                .directives
                .iter()
                .chain(self.rt.http.directives.iter())
                .find(|d| d.name == name)
                .and_then(|d| d.arg(0))
                .and_then(parse_time)
                .unwrap_or(std::time::Duration::from_secs(60))
        };
        // Upgrade (websocket) requests keep the previous 60 s downstream read timeout of the tunnel.
        if session.req_header().headers.get("upgrade").is_none() {
            session.set_read_timeout(Some(timeout_of("client_body_timeout")));
        }
        session.set_write_timeout(Some(timeout_of("send_timeout")));
        let mut ctx = Ctx::new(self.rt.clone(), info, server, remote);
        crate::content::real_ip(&mut ctx);
        // client_max_body_size (server/http level; location level checked again in content).
        let limit = crate::content::body_limit(&ctx, &Scope::default());
        st.ctx = Some(ctx);
        let ctx = st.ctx.as_mut().expect("ctx");
        if let Some(cl) = ctx.req.header("content-length").and_then(|v| v.parse::<u64>().ok()) {
            if limit > 0 && cl > limit {
                return self.serve(session, st, Decision::Respond { status: 413, body: None, location: None }, None).await;
            }
        }
        if crate::engine::request::normalize_uri(&ctx.uri).is_none() {
            return self.serve(session, st, Decision::Respond { status: 400, body: None, location: None }, None).await;
        }
        // ACME HTTP-01 validations answer before rewrites and redirects (port 80 often only redirects)
        if let Some(a) = &ctx.rt.acme {
            if let Some(body) = ctx.uri.starts_with("/.well-known/acme-challenge/").then(|| a.http01(&ctx.uri)).flatten() {
                ctx.extra_headers.push(("Content-Type".into(), "text/plain".into()));
                return self.serve(session, st, Decision::Respond { status: 200, body: Some(body), location: None }, None).await;
            }
        }
        let d = phase::process(ctx);
        if let Decision::Content(s) = &d {
            st.scope = s.clone();
            let l = crate::content::body_limit(st.ctx.as_ref().expect("ctx"), s);
            let ctx = st.ctx.as_ref().expect("ctx");
            if let Some(cl) = ctx.req.header("content-length").and_then(|v| v.parse::<u64>().ok()) {
                if l > 0 && cl > l {
                    return self.serve(session, st, Decision::Respond { status: 413, body: None, location: None }, None).await;
                }
            }
        }
        self.serve(session, st, d, None).await
    }

    async fn upstream_peer(&self, session: &mut Session, st: &mut State) -> Result<Box<HttpPeer>> {
        let t = st.target.clone().ok_or_else(|| err(500, "no target"))?;
        let t = &t;
        st.read_ahead = None;
        let (depth, grant) = crate::proxy::pass::grant_read_ahead(t.read_ahead, t.read_ahead_limit);
        session.upstream_read_ahead = depth;
        st.read_ahead = grant;
        let ctx = st.ctx.as_mut().expect("ctx");
        let (key, route) = pick_attrs(ctx, &t.upstream);
        let pk = Pick { client: ctx.remote.ip(), key: key.as_deref(), route: route.as_deref() };
        let p = t.upstream.reserve(&pk, &st.tried).await.map_err(|why| {
            let kind = if why == NoPeer::CircuitOpen { ErrorType::HTTPStatus(503) } else { ErrorType::ConnectNoRoute };
            let mut e = Error::explain(kind, why.to_string());
            e.esource = ErrorSource::Upstream;
            e
        })?;
        st.tried.push(p.addr);
        st.first_try.get_or_insert_with(Instant::now);
        sticky_cookie(ctx, &t.upstream, &p, route.as_deref());
        p.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let peer = Self::make_peer(t, &p);
        let a = p.label();
        if let Some(old) = st.peer.replace(p) {
            old.release();
        }
        st.upstream_start = Some(Instant::now());
        let ctx = st.ctx.as_mut().expect("ctx");
        // `early_hints`: 1xx interim responses of the upstream (103 Early Hints) are passed to the
        // client only when every argument is non-empty and not "0". Without the directive they are
        // passed (HTTP/1.1 and HTTP/2), as before.
        if let Some(d) = st.scope.first(ctx, "early_hints").cloned() {
            let pass = !d.args.is_empty()
                && d.args.iter().all(|a| {
                    let v = crate::engine::vars::Template::new(a).eval(ctx);
                    !v.is_empty() && v != "0"
                });
            session.set_ignore_info_resp(!pass);
        }
        ctx.resp.upstream_addr = Some(match ctx.resp.upstream_addr.take() {
            Some(prev) => format!("{prev}, {a}"),
            None => a,
        });
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(&self, session: &mut Session, upstream_request: &mut RequestHeader, st: &mut State) -> Result<()> {
        let t = st.target.clone().ok_or_else(|| err(500, "no target"))?;
        let ctx = st.ctx.as_mut().expect("ctx");
        *upstream_request = pass::upstream_request(ctx, &st.scope, &t, session.req_header()).map_err(|e| err(500, e))?;
        if t.grpc {
            // the HTTP/2 upstream path expects an HTTP/2 request header (Pingora set it before this filter)
            upstream_request.set_version(http::Version::HTTP_2);
            let web_on = st.scope.first(ctx, "grpc_web").and_then(|d| d.arg(0)) == Some("on");
            let mut call = crate::proxy::grpc::Call::default();
            let ct = upstream_request.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            if let Some(text) = crate::proxy::grpc::web_kind(&ct).filter(|_| web_on) {
                let _ = upstream_request.insert_header("Content-Type", crate::proxy::grpc::to_grpc_type(&ct));
                if text {
                    // the decoded body is shorter
                    upstream_request.remove_header("content-length");
                }
                // END_STREAM on an empty DATA frame when the body is empty (gRPC framing)
                upstream_request.set_send_end_stream(false);
                call.web = Some(crate::proxy::grpc::Web::new(text));
            }
            st.grpc = Some(call);
            return Ok(());
        }
        if std::mem::take(&mut st.last_use) {
            close_upstream(upstream_request);
        }
        Ok(())
    }

    async fn request_body_filter(&self, _session: &mut Session, body: &mut Option<Bytes>, end: bool, st: &mut State) -> Result<()> {
        if let Some(w) = st.grpc.as_mut().and_then(|c| c.web.as_mut()).filter(|w| w.text) {
            let data = body.take().unwrap_or_default();
            let out = w.request_chunk(&data, end).map_err(|e| {
                let mut e = Error::explain(ErrorType::InvalidHTTPHeader, e);
                e.esource = ErrorSource::Downstream;
                e
            })?;
            *body = Some(out);
        }
        Ok(())
    }

    fn response_body_filter(&self, _session: &mut Session, body: &mut Option<Bytes>, _end: bool, st: &mut State) -> Result<Option<Duration>> {
        if let (Some(w), Some(b)) = (st.grpc.as_ref().and_then(|c| c.web.as_ref()).filter(|w| w.text), body.as_mut()) {
            *b = w.response_chunk(b);
        }
        // limit_rate / proxy_limit_rate: Pingora waits this long before the next chunk
        match (st.ctx.as_mut(), body.as_ref()) {
            (Some(ctx), Some(b)) if !b.is_empty() => Ok(crate::limit::body_delay(ctx, &st.scope, b.len(), true)),
            _ => Ok(None),
        }
    }

    async fn response_trailer_filter(&self, _session: &mut Session, trailers: &mut http::HeaderMap, st: &mut State) -> Result<Option<Bytes>> {
        let Some(call) = st.grpc.as_mut() else { return Ok(None) };
        if let Some(s) = crate::proxy::grpc::status_of(trailers) {
            call.status = Some(s);
        }
        Ok(call.web.as_ref().map(|w| w.trailer_frame(trailers)))
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        _reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&pingora::protocols::Digest>,
        st: &mut State,
    ) -> Result<()> {
        if let Some(t) = &st.target {
            st.last_use = last_use(&t.upstream, digest);
        }
        Ok(())
    }

    async fn upstream_response_filter(&self, _session: &mut Session, resp: &mut ResponseHeader, st: &mut State) -> Result<()> {
        if let (Some(p), Some(t)) = (&st.peer, &st.target) {
            sticky_learn(&t.upstream, p, resp);
        }
        if let Some(p) = &st.peer {
            p.report_success();
            p.outcome(crate::proxy::outlier::Outcome::Status(resp.status.as_u16()));
            if let Some(s) = st.upstream_start {
                p.observe_header(s.elapsed());
            }
        }
        let ctx = st.ctx.as_mut().expect("ctx");
        ctx.resp.upstream_status = Some(resp.status.as_u16().to_string());
        if let Some(s) = st.upstream_start {
            ctx.resp.upstream_header_time = Some(format!("{:.3}", s.elapsed().as_secs_f64()));
        }
        let t = st.target.clone().expect("target");
        pass::upstream_response(ctx, &st.scope, &t, resp);
        if let Some(call) = st.grpc.as_mut() {
            call.response_header(resp);
        }
        Ok(())
    }

    fn fail_to_connect(&self, _session: &mut Session, _peer: &HttpPeer, st: &mut State, mut e: Box<Error>) -> Box<Error> {
        if let Some(p) = &st.peer {
            p.report_failure();
            p.outcome(crate::proxy::outlier::Outcome::Failure);
        }
        // the request was not sent: any method may go to the next peer
        if let Some(t) = &st.target {
            let method = st.ctx.as_ref().map(|c| c.method.clone()).unwrap_or_default();
            let since = st.first_try.unwrap_or_else(Instant::now);
            let more =
                t.next.retry_error(fail_kind(&e), false, &method) && next_attempt(t, st.tried.len(), since, RetryReason::of(fail_kind(&e)), &mut st.retry_slot);
            e.set_retry(more);
        }
        e
    }

    fn error_while_proxy(&self, peer: &HttpPeer, session: &mut Session, e: Box<Error>, st: &mut State, client_reused: bool) -> Box<Error> {
        let mut e = e.more_context(format!("Peer: {peer}"));
        let truncated = session.as_ref().retry_buffer_truncated();
        // Pingora's default: a pooled connection the peer had closed is retried for idempotent requests
        if !session.req_header().method.is_idempotent() || truncated {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        // proxy_next_upstream: errors / timeouts before anything was sent to the client
        if !e.retry() && !truncated && session.response_written().is_none() && e.esource() == &ErrorSource::Upstream {
            if let (Some(t), Some(p)) = (&st.target, &st.peer) {
                let method = session.req_header().method.as_str();
                let since = st.first_try.unwrap_or_else(Instant::now);
                if t.next.retry_error(fail_kind(&e), true, method) && next_attempt(t, st.tried.len(), since, RetryReason::of(fail_kind(&e)), &mut st.retry_slot)
                {
                    p.report_failure();
                    p.outcome(crate::proxy::outlier::Outcome::Failure);
                    e.set_retry(true);
                }
            }
        }
        e
    }

    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, st: &mut State) -> FailToProxy {
        if st.close {
            return FailToProxy { error_code: 0, can_reuse_downstream: false };
        }
        if st.target.as_ref().is_some_and(|t| t.grpc) && e.esource() == &ErrorSource::Upstream {
            if let Some(r) = self.grpc_fail(session, e, st).await {
                return r;
            }
        }
        let code = match e.etype() {
            ErrorType::HTTPStatus(c) => *c,
            ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout if e.esource() == &ErrorSource::Upstream => 504,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                    // client_body_timeout (classic: 408)
                    ErrorType::ReadTimedout => 408,
                    _ => 400,
                },
                _ => 500,
            },
        };
        if let Some(p) = &st.peer {
            if code == 502 || code == 504 {
                p.report_failure();
                p.outcome(crate::proxy::outlier::Outcome::Failure);
            }
        }
        if code > 0 && st.ctx.is_some() && session.response_written().is_none() {
            if let Some(ctx) = st.ctx.as_mut() {
                if code >= 502 {
                    ctx.resp.upstream_status = Some(code.to_string());
                }
            }
            let r = self.serve(session, st, Decision::Respond { status: code, body: None, location: None }, None).await;
            if let Err(e2) = r {
                log::error!("error page failed: {e2}");
            }
        } else if code > 0 && session.response_written().is_none() {
            let _ = session.respond_error(code).await;
        }
        FailToProxy { error_code: code, can_reuse_downstream: false }
    }

    async fn logging(&self, session: &mut Session, _e: Option<&Error>, st: &mut State) {
        if std::mem::take(&mut st.counted) {
            crate::metrics::ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(p) = st.peer.take() {
            p.release();
            if let (None, Some(s)) = (_e, st.upstream_start) {
                p.observe_last_byte(s.elapsed());
            }
        }
        if let Some(ctx) = st.ctx.as_mut() {
            if let Some(r) = session.response_written() {
                ctx.resp.status = r.status.as_u16();
            }
            ctx.resp.body_bytes_sent = ctx.resp.body_bytes_sent.max(session.body_bytes_sent() as u64);
            if let (Some(s), true) = (st.upstream_start, ctx.resp.upstream_response_time.is_none()) {
                ctx.resp.upstream_response_time = Some(format!("{:.3}", s.elapsed().as_secs_f64()));
            }
            {
                use std::sync::atomic::Ordering::Relaxed;
                crate::metrics::observe(ctx.resp.status, ctx.req.started.elapsed().as_millis() as u64);
                crate::metrics::BYTES_SENT.fetch_add(session.body_bytes_sent() as u64, Relaxed);
                if let Some(t) = ctx.req.tls.as_ref() {
                    crate::metrics::observe_tls(&t.protocol, t.group.as_deref());
                }
                if _e.is_some() {
                    crate::metrics::UPSTREAM_ERRORS.fetch_add(1, Relaxed);
                }
                if let Some(c) = st.grpc.as_ref() {
                    crate::metrics::grpc_request(c.status);
                }
            }
            if let Some(w) = ctx.waf.take() {
                w.lock().unwrap().set_status(ctx.resp.status);
            }
            crate::otel::finish(ctx);
            crate::log::write(ctx, &st.scope);
        }
    }
}

pub fn keepalive_timeout(rt: &Runtime) -> Option<u64> {
    rt.http.directives.iter().find(|d| d.name == "keepalive_timeout").and_then(|d| d.arg(0)).and_then(parse_time).map(|d| d.as_secs())
}

/// `keepalive_requests` of the http level (None = no limit).
pub fn keepalive_requests(rt: &Runtime) -> Option<u32> {
    rt.http.directives.iter().rev().find(|d| d.name == "keepalive_requests").and_then(|d| d.arg(0)).and_then(|v| v.parse().ok()).filter(|n| *n > 0)
}

/// HTTP/2 receive windows for request bodies (http level):
/// `http2_initial_window_size` (default 1m), `http2_connection_window_size` (default 4m),
/// `http2_adaptive_window on|off` (default on) and `http2_max_window_size` (default 16m): with the
/// adaptive window the stream window doubles while an upload is window-bound, up to the maximum
/// (the connection window up to 4x the maximum).
pub fn h2_windows(directives: &[crate::conf::parse::Directive]) -> Result<pingora::apps::H2WindowOptions, String> {
    const MAX: u64 = (1 << 31) - 1; // RFC 9113 §6.9.1
    let size = |name: &str, def: u64| -> Result<u32, String> {
        match directives.iter().rev().find(|d| d.name == name) {
            None => Ok(def as u32),
            Some(d) => {
                let v = d.arg(0).and_then(crate::content::parse_size).ok_or_else(|| format!("invalid {name} in {}", d.at()))?;
                if !(65_535..=MAX).contains(&v) {
                    return Err(format!("{name} must be between 64k and 2047m in {}", d.at()));
                }
                Ok(v as u32)
            }
        }
    };
    let stream = size("http2_initial_window_size", 1 << 20)?;
    let connection = size("http2_connection_window_size", 4 << 20)?.max(stream);
    let max = size("http2_max_window_size", 16 << 20)?.max(stream);
    let adaptive = match directives.iter().rev().find(|d| d.name == "http2_adaptive_window") {
        None => true,
        Some(d) => match d.arg(0) {
            Some("on") => true,
            Some("off") => false,
            _ => return Err(format!("invalid value in \"http2_adaptive_window\" in {}", d.at())),
        },
    };
    Ok(pingora::apps::H2WindowOptions { stream, connection, adaptive_max: adaptive.then_some(max) })
}

/// Decision for a response produced by a module hook.
fn hook_response(ctx: &mut Ctx, r: edge_api::Response) -> Decision {
    ctx.extra_headers.extend(r.headers);
    let body = (!r.body.is_empty()).then(|| String::from_utf8_lossy(&r.body).into_owned());
    Decision::Respond { status: r.status, body, location: None }
}

/// Hash key and sticky route of the request for the peer selection.
fn pick_attrs(ctx: &mut Ctx, u: &Upstream) -> (Option<String>, Option<String>) {
    use crate::engine::vars::Template;
    let key = u.hash_key.as_ref().map(|t| t.eval(ctx));
    let first = |ctx: &mut Ctx, templates: &[String]| templates.iter().map(|t| Template::new(t).eval(ctx)).find(|v| !v.is_empty());
    let route = if let Some(s) = &u.sticky {
        Some(Template::new(&format!("$cookie_{}", s.cookie)).eval(ctx)).filter(|r| !r.is_empty())
    } else if !u.sticky_route.is_empty() {
        first(ctx, &u.sticky_route)
    } else if let Some(l) = &u.learn {
        first(ctx, &l.lookup).and_then(|session| l.route(&session))
    } else {
        None
    };
    (key, route)
}

/// `sticky learn`: remembers the sessions the peer's response creates.
fn sticky_learn(u: &Upstream, p: &Peer, resp: &ResponseHeader) {
    if let Some(l) = &u.learn {
        l.learn(resp.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()), &p.route);
    }
}

/// `sticky cookie`: a Set-Cookie for the chosen peer when the request did not already name it.
fn sticky_cookie(ctx: &mut Ctx, u: &Upstream, p: &Peer, route: Option<&str>) {
    match &u.sticky {
        Some(s) if route != Some(p.route.as_str()) => {
            ctx.vars.insert(pass::STICKY_VAR.into(), s.set_cookie(&p.route));
        }
        _ => {
            ctx.vars.remove(pass::STICKY_VAR);
        }
    }
}

/// keepalive_requests / keepalive_time of the upstream group for the connection in `digest`.
fn last_use(u: &Upstream, digest: Option<&pingora::protocols::Digest>) -> bool {
    let Some(d) = digest else { return false };
    let local = d.socket_digest.as_ref().and_then(|s| s.local_addr()).and_then(|a| a.as_inet()).copied();
    let established = d.timing_digest.first().and_then(|t| t.as_ref()).map(|t| t.established_ts);
    match (local, established) {
        (Some(l), Some(e)) => u.connection_use(l, e),
        _ => false,
    }
}

/// Last request on this upstream connection (not for upgrades: the connection then belongs to the tunnel).
fn close_upstream(req: &mut RequestHeader) {
    if req.headers.get("upgrade").is_none() {
        let _ = req.insert_header("Connection", "close");
    }
}

/// Whether another attempt may start (`proxy_next_upstream_tries` / `_timeout` / peers left); counts the retry
/// by `reason`, or the limit that stopped it.
fn next_attempt(
    t: &crate::proxy::pass::Target,
    tried: usize,
    since: Instant,
    reason: RetryReason,
    slot: &mut Option<crate::proxy::outlier::RetrySlot>,
) -> bool {
    match t.next.allow(tried, t.upstream.peers().len(), since) {
        Ok(()) if !crate::proxy::outlier::RetrySlot::take(&t.upstream, slot) => {
            t.upstream.retries.limited(crate::proxy::pass::Limit::CircuitBreaker);
            false
        }
        Ok(()) => {
            t.upstream.retries.retried(reason);
            true
        }
        Err(l) => {
            t.upstream.retries.limited(l);
            false
        }
    }
}

/// proxy_next_upstream class of an upstream error.
fn fail_kind(e: &Error) -> Fail {
    match e.etype() {
        ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => Fail::Timeout,
        ErrorType::InvalidHTTPHeader => Fail::InvalidHeader,
        _ => Fail::Error,
    }
}
