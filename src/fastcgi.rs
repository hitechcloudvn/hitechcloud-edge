//! FastCGI responder client (php-fpm): fastcgi_pass (unix:/path or host:port), fastcgi_param (if_not_empty),
//! fastcgi_split_path_info, fastcgi_index, fastcgi_hide_header, fastcgi_read/send/connect_timeout.
//! Request body is streamed to STDIN; STDOUT is parsed as CGI headers then streamed to the client.

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::proxy::Session;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::cache::{Entry, Policy};
use crate::conf::pattern::Pattern;
use crate::content::{apply_expires, map_path, Outcome};
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;
use crate::proxy::pass::finish_headers;
use crate::proxy::upstream::parse_time;

const BEGIN_REQUEST: u8 = 1;
const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;

fn ioerr(what: &'static str, e: std::io::Error) -> Box<Error> {
    let mut e = Error::because(ErrorType::ReadError, what, e);
    e.esource = ErrorSource::Upstream;
    e
}

fn record(kind: u8, content: &[u8], out: &mut Vec<u8>) {
    let pad = (8 - content.len() % 8) % 8;
    out.extend_from_slice(&[1, kind, 0, 1]);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.push(pad as u8);
    out.push(0);
    out.extend_from_slice(content);
    out.extend(std::iter::repeat_n(0, pad));
}

fn nv_len(n: usize, out: &mut Vec<u8>) {
    if n < 128 {
        out.push(n as u8);
    } else {
        out.extend_from_slice(&((n as u32) | 0x8000_0000).to_be_bytes());
    }
}

pub fn encode_params(params: &[(String, String)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in params {
        nv_len(k.len(), &mut body);
        nv_len(v.len(), &mut body);
        body.extend_from_slice(k.as_bytes());
        body.extend_from_slice(v.as_bytes());
    }
    let mut out = Vec::new();
    for chunk in body.chunks(65528) {
        record(PARAMS, chunk, &mut out);
    }
    record(PARAMS, &[], &mut out);
    out
}

/// Builds the FastCGI params of the request.
pub fn params(ctx: &mut Ctx, scope: &Scope) -> Vec<(String, String)> {
    // $fastcgi_script_name / $fastcgi_path_info
    let uri = ctx.uri.clone();
    let split = scope.first(ctx, "fastcgi_split_path_info").and_then(|d| d.arg(0)).map(str::to_string);
    let (mut script, info) = match split.and_then(|re| Pattern::new(&re, false).ok()).and_then(|p| p.captures(&uri)) {
        Some(c) => (c.groups.get(1).cloned().flatten().unwrap_or_default(), c.groups.get(2).cloned().flatten().unwrap_or_default()),
        None => (uri.clone(), String::new()),
    };
    if script.ends_with('/') {
        if let Some(i) = scope.first(ctx, "fastcgi_index").and_then(|d| d.arg(0)) {
            script.push_str(i);
        }
    }
    ctx.fastcgi_script_name = script;
    ctx.fastcgi_path_info = info;
    let u = ctx.uri.clone();
    map_path(ctx, scope, &u);
    let ds: Vec<_> = scope.get(ctx, "fastcgi_param").into_iter().cloned().collect();
    let mut out: Vec<(String, String)> = Vec::new();
    for d in ds {
        let (Some(k), Some(v)) = (d.arg(0), d.arg(1)) else { continue };
        let val = Template::new(v).eval(ctx);
        if d.arg(2) == Some("if_not_empty") && val.is_empty() {
            continue;
        }
        out.retain(|(x, _)| x != k);
        out.push((k.to_string(), val));
    }
    // Request headers as HTTP_* (classic fastcgi_pass_request_headers on), unless set explicitly.
    for (n, v) in &ctx.req.headers {
        let k = format!("HTTP_{}", n.to_ascii_uppercase().replace('-', "_"));
        if k == "HTTP_PROXY" || out.iter().any(|(x, _)| *x == k) {
            continue;
        }
        match out.iter_mut().find(|(x, _)| *x == k) {
            Some((_, old)) => {
                old.push_str(", ");
                old.push_str(v);
            }
            None => out.push((k, v.clone())),
        }
    }
    out
}

async fn read_record<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 8];
    r.read_exact(&mut h).await?;
    let len = u16::from_be_bytes([h[4], h[5]]) as usize;
    let pad = h[6] as usize;
    let mut c = vec![0u8; len + pad];
    r.read_exact(&mut c).await?;
    c.truncate(len);
    Ok((h[1], c))
}

/// Opens the fastcgi_pass socket.
async fn connect(addr: &str, timeout: Duration) -> std::io::Result<Box<dyn Stream>> {
    let fut = async {
        if let Some(p) = addr.strip_prefix("unix:") {
            Ok(Box::new(tokio::net::UnixStream::connect(p).await?) as Box<dyn Stream>)
        } else {
            Ok(Box::new(tokio::net::TcpStream::connect(addr).await?) as Box<dyn Stream>)
        }
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"))?
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

const HIDDEN: &[&str] = &["status", "x-accel-redirect", "x-accel-expires", "x-accel-limit-rate", "x-accel-buffering", "x-accel-charset"];

async fn serve_stream(ctx: &mut Ctx, scope: &Scope, session: &mut Session) -> Result<Outcome> {
    let pass = scope
        .if_block
        .as_ref()
        .and_then(|i| i.children().iter().find(|d| d.name == "fastcgi_pass").cloned())
        .or_else(|| scope.chain.last().and_then(|l| l.directives.iter().find(|d| d.name == "fastcgi_pass").cloned()))
        .and_then(|d| d.arg(0).map(str::to_string))
        .unwrap_or_default();
    let addr = Template::new(&pass).eval(ctx);
    let t = |n: &str| scope.first(ctx, n).and_then(|d| d.arg(0)).and_then(parse_time).unwrap_or(Duration::from_secs(60));
    let (ct, rt, st) = (t("fastcgi_connect_timeout"), t("fastcgi_read_timeout"), t("fastcgi_send_timeout"));
    let params = params(ctx, scope);
    let started = std::time::Instant::now();
    let mut s = match connect(&addr, ct).await {
        Ok(s) => s,
        Err(e) => {
            log::error!("fastcgi connect {addr}: {e}");
            ctx.resp.upstream_status = Some("502".into());
            return Ok(Outcome::Status(if e.kind() == std::io::ErrorKind::TimedOut { 504 } else { 502 }));
        }
    };
    ctx.resp.upstream_addr = Some(addr.clone());
    let mut head = Vec::new();
    record(BEGIN_REQUEST, &[0, 1, 0, 0, 0, 0, 0, 0], &mut head);
    head.extend(encode_params(&params));
    let w = async {
        s.write_all(&head).await?;
        Ok::<(), std::io::Error>(())
    };
    tokio::time::timeout(st, w).await.map_err(|_| ioerr("fastcgi send", std::io::ErrorKind::TimedOut.into()))?.map_err(|e| ioerr("fastcgi send", e))?;
    // STDIN: stream the request body.
    let mut sent_body = 0u64;
    while let Some(chunk) = crate::content::next_body_chunk(ctx, session).await? {
        sent_body += chunk.len() as u64;
        let mut out = Vec::with_capacity(chunk.len() + 16);
        for c in chunk.chunks(65528) {
            record(STDIN, c, &mut out);
        }
        tokio::time::timeout(st, s.write_all(&out))
            .await
            .map_err(|_| ioerr("fastcgi send", std::io::ErrorKind::TimedOut.into()))?
            .map_err(|e| ioerr("fastcgi send", e))?;
    }
    ctx.resp.bytes_received = ctx.resp.bytes_received.max(sent_body);
    let mut end = Vec::new();
    record(STDIN, &[], &mut end);
    s.write_all(&end).await.map_err(|e| ioerr("fastcgi send", e))?;

    // STDOUT: headers then body.
    let mut buf = BytesMut::new();
    let mut header_done = false;
    let is_head = ctx.method == "HEAD";
    loop {
        let (kind, content) = match tokio::time::timeout(rt, read_record(&mut s)).await {
            Err(_) => {
                if !header_done {
                    ctx.resp.upstream_status = Some("504".into());
                    return Ok(Outcome::Status(504));
                }
                return Err(ioerr("fastcgi read", std::io::ErrorKind::TimedOut.into()));
            }
            Ok(Err(e)) => {
                if !header_done {
                    log::error!("fastcgi read {addr}: {e}");
                    ctx.resp.upstream_status = Some("502".into());
                    return Ok(Outcome::Status(502));
                }
                return Err(ioerr("fastcgi read", e));
            }
            Ok(Ok(r)) => r,
        };
        match kind {
            STDOUT if !content.is_empty() => {
                if header_done {
                    ctx.resp.body_bytes_sent += content.len() as u64;
                    if !is_head {
                        crate::limit::pace(ctx, scope, content.len(), false).await;
                        session.write_response_body(Some(Bytes::from(content)), false).await?;
                    }
                    continue;
                }
                buf.extend_from_slice(&content);
                let Some((hlen, blen)) = find_header_end(&buf) else {
                    if buf.len() > 64 * 1024 {
                        return Ok(Outcome::Status(502));
                    }
                    continue;
                };
                let headers = String::from_utf8_lossy(&buf[..hlen]).into_owned();
                let rest = buf.split_off(hlen + blen).freeze();
                let mut status = 200u16;
                let mut hs: Vec<(String, String)> = Vec::new();
                for line in headers.lines() {
                    let Some((n, v)) = line.split_once(':') else { continue };
                    let (n, v) = (n.trim(), v.trim());
                    if n.eq_ignore_ascii_case("status") {
                        status = v.split_whitespace().next().and_then(|c| c.parse().ok()).unwrap_or(200);
                    } else {
                        hs.push((n.to_string(), v.to_string()));
                    }
                }
                if status == 200 && hs.iter().any(|(n, _)| n.eq_ignore_ascii_case("location")) && !headers.to_ascii_lowercase().contains("status:") {
                    status = 302;
                }
                ctx.resp.upstream_status = Some(status.to_string());
                ctx.resp.upstream_header_time = Some(format!("{:.3}", started.elapsed().as_secs_f64()));
                ctx.resp.upstream_headers = hs.clone();
                let mut resp = ResponseHeader::build(status, None)?;
                let mut hide: Vec<String> = HIDDEN.iter().map(|s| s.to_string()).collect();
                for d in scope.get(ctx, "fastcgi_hide_header") {
                    if let Some(h) = d.arg(0) {
                        hide.push(h.to_ascii_lowercase());
                    }
                }
                for (n, v) in hs {
                    if hide.contains(&n.to_ascii_lowercase()) {
                        continue;
                    }
                    let _ = resp.append_header(n, v);
                }
                apply_expires(ctx, scope, &mut resp);
                finish_headers(ctx, scope, &mut resp);
                header_done = true;
                session.write_response_header(Box::new(resp), false).await?;
                if !rest.is_empty() {
                    ctx.resp.body_bytes_sent += rest.len() as u64;
                    if !is_head {
                        crate::limit::pace(ctx, scope, rest.len(), false).await;
                        session.write_response_body(Some(rest), false).await?;
                    }
                }
            }
            STDERR => log::warn!("FastCGI sent in stderr: \"{}\"", String::from_utf8_lossy(&content).trim_end()),
            END_REQUEST => break,
            _ => {}
        }
    }
    if !header_done {
        return Ok(Outcome::Status(502));
    }
    ctx.resp.upstream_response_time = Some(format!("{:.3}", started.elapsed().as_secs_f64()));
    session.write_response_body(None, true).await?;
    Ok(Outcome::Done)
}

/// A complete FastCGI response (for caching / background updates).
#[derive(Debug, Clone)]
pub struct Buffered {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub addr: String,
    pub connect: Duration,
    pub read: Duration,
    pub send: Duration,
    pub hide: Vec<String>,
}

fn target_of(ctx: &mut Ctx, scope: &Scope) -> Target {
    let pass = scope
        .if_block
        .as_ref()
        .and_then(|i| i.children().iter().find(|d| d.name == "fastcgi_pass").cloned())
        .or_else(|| scope.chain.last().and_then(|l| l.directives.iter().find(|d| d.name == "fastcgi_pass").cloned()))
        .and_then(|d| d.arg(0).map(str::to_string))
        .unwrap_or_default();
    let addr = Template::new(&pass).eval(ctx);
    let t = |n: &str| scope.first(ctx, n).and_then(|d| d.arg(0)).and_then(parse_time).unwrap_or(Duration::from_secs(60));
    let mut hide: Vec<String> = HIDDEN.iter().map(|s| s.to_string()).collect();
    for d in scope.get(ctx, "fastcgi_hide_header") {
        if let Some(h) = d.arg(0) {
            hide.push(h.to_ascii_lowercase());
        }
    }
    Target { addr, connect: t("fastcgi_connect_timeout"), read: t("fastcgi_read_timeout"), send: t("fastcgi_send_timeout"), hide }
}

/// Runs one FastCGI request to completion. Err(status) = 502/504 (connect/read failure or invalid header).
pub async fn fetch_buffered(t: &Target, params: &[(String, String)], body: Bytes) -> std::result::Result<Buffered, u16> {
    let mut s = connect(&t.addr, t.connect).await.map_err(|e| if e.kind() == std::io::ErrorKind::TimedOut { 504u16 } else { 502 })?;
    let mut out = Vec::new();
    record(BEGIN_REQUEST, &[0, 1, 0, 0, 0, 0, 0, 0], &mut out);
    out.extend(encode_params(params));
    for c in body.chunks(65528) {
        record(STDIN, c, &mut out);
    }
    record(STDIN, &[], &mut out);
    tokio::time::timeout(t.send, s.write_all(&out)).await.map_err(|_| 504u16)?.map_err(|_| 502u16)?;
    let mut stdout = Vec::new();
    loop {
        let (kind, content) = tokio::time::timeout(t.read, read_record(&mut s)).await.map_err(|_| 504u16)?.map_err(|_| 502u16)?;
        match kind {
            STDOUT => stdout.extend_from_slice(&content),
            STDERR => log::warn!("FastCGI sent in stderr: \"{}\"", String::from_utf8_lossy(&content).trim_end()),
            END_REQUEST => break,
            _ => {}
        }
    }
    let (hlen, blen) = find_header_end(&stdout).ok_or(502u16)?;
    let head = String::from_utf8_lossy(&stdout[..hlen]).into_owned();
    let mut status = 200u16;
    let mut has_status = false;
    let mut headers = Vec::new();
    for line in head.lines() {
        let Some((n, v)) = line.split_once(':') else { continue };
        let (n, v) = (n.trim(), v.trim());
        if n.eq_ignore_ascii_case("status") {
            has_status = true;
            status = v.split_whitespace().next().and_then(|c| c.parse().ok()).unwrap_or(200);
        } else if !t.hide.contains(&n.to_ascii_lowercase()) {
            headers.push((n.to_string(), v.to_string()));
        }
    }
    if !has_status && headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("location")) {
        status = 302;
    }
    let body = Bytes::from(stdout).slice(hlen + blen..);
    Ok(Buffered { status, headers, body })
}

/// Sends a buffered/cached response (conditional 304 for cached validators).
async fn send(ctx: &mut Ctx, scope: &Scope, session: &mut Session, status: u16, headers: &[(String, String)], body: Bytes, cached: bool) -> Result<Outcome> {
    let h = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone());
    let not_modified = cached
        && status == 200
        && match (ctx.req.header("if-none-match"), ctx.req.header("if-modified-since")) {
            (Some(inm), _) => h("etag").is_some_and(|e| inm.split(',').any(|t| t.trim() == e || t.trim() == "*")),
            (None, Some(ims)) => h("last-modified").is_some_and(|lm| lm == ims),
            _ => false,
        };
    let mut resp = ResponseHeader::build(if not_modified { 304 } else { status }, None)?;
    for (n, v) in headers {
        if n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        let _ = resp.append_header(n.clone(), v.clone());
    }
    let head = ctx.method == "HEAD" || not_modified || status == 204 || status == 304;
    if !not_modified {
        resp.insert_header("Content-Length", body.len().to_string())?;
    }
    apply_expires(ctx, scope, &mut resp);
    finish_headers(ctx, scope, &mut resp);
    ctx.resp.body_bytes_sent = if head { 0 } else { body.len() as u64 };
    session.write_response_header(Box::new(resp), head || body.is_empty()).await?;
    if !head && !body.is_empty() {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(Outcome::Done)
}

async fn send_entry(ctx: &mut Ctx, scope: &Scope, session: &mut Session, pol: &Policy, e: &Entry, label: &str) -> Result<Option<Outcome>> {
    let Ok(body) = pol.zone.read_body(e).await else {
        pol.zone.remove(&e.hash);
        return Ok(None);
    };
    pol.zone.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ctx.resp.upstream_cache_status = Some(label.into());
    ctx.resp.upstream_status = None;
    ctx.resp.upstream_addr = None;
    Ok(Some(send(ctx, scope, session, e.status, &e.headers, body, true).await?))
}

/// `fastcgi_cache_revalidate`: the params of a conditional request for the expired entry `e` (its validators replace
/// the client's own conditional headers); None when it is off or the entry has no validator.
fn conditional(pol: &Policy, e: &Entry, params: &[(String, String)]) -> Option<Vec<(String, String)>> {
    let (etag, lm) = e.validators();
    if !pol.revalidate || (etag.is_none() && lm.is_none()) {
        return None;
    }
    let mut p: Vec<(String, String)> = params.iter().filter(|(n, _)| !n.starts_with("HTTP_IF_")).cloned().collect();
    if let Some(v) = etag {
        p.push(("HTTP_IF_NONE_MATCH".into(), v.into()));
    }
    if let Some(v) = lm {
        p.push(("HTTP_IF_MODIFIED_SINCE".into(), v.into()));
    }
    Some(p)
}

/// A 304 answer to a revalidation: the entry is stored again with the merged fields and a new lifetime.
async fn refresh(pol: &Policy, e: &Entry, r: &Buffered) -> Option<std::sync::Arc<Entry>> {
    let merged = crate::cache::merge_304(&e.headers, &r.headers, &["status", "set-cookie", "transfer-encoding", "content-length"]);
    let valid = pol.validity(e.status, &merged)?;
    pol.zone.revalidated.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    pol.zone.refresh(e, merged, valid).await.map_err(|x| log::error!("cache {} refresh failed: {x}", pol.zone.name)).ok()
}

fn store(pol: &Policy, r: &Buffered) {
    if let Some(valid) = pol.validity(r.status, &r.headers) {
        if let Err(e) = pol.zone.store(&pol.key, r.status, r.headers.clone(), &r.body, valid) {
            log::error!("cache {} store failed: {e}", pol.zone.name);
        }
    }
}

fn stale_for(pol: &Policy, err: u16) -> bool {
    match err {
        504 => pol.stale_ok("timeout"),
        502 => pol.stale_ok("error") || pol.stale_ok("invalid_header"),
        s => pol.stale_ok(&format!("http_{s}")),
    }
}

/// FastCGI content handler with fastcgi_cache.
pub async fn serve(ctx: &mut Ctx, scope: &Scope, session: &mut Session) -> Result<Outcome> {
    let Some(pol) = Policy::of(ctx, scope, "fastcgi") else {
        return serve_stream(ctx, scope, session).await;
    };
    if pol.bypass && pol.no_cache {
        ctx.resp.upstream_cache_status = Some("BYPASS".into());
        return serve_stream(ctx, scope, session).await;
    }
    let t = target_of(ctx, scope);
    let params = params(ctx, scope);
    let mut body = Vec::new();
    while let Some(c) = crate::content::next_body_chunk(ctx, session).await? {
        body.extend_from_slice(&c);
    }
    let body = Bytes::from(body);
    let entry = if pol.bypass { None } else { pol.zone.lookup_accepting(&pol.hash, ctx.req.header("accept-encoding")) };
    if let Some(e) = &entry {
        if e.fresh() {
            if let Some(o) = send_entry(ctx, scope, session, &pol, e, "HIT").await? {
                return Ok(o);
            }
        } else if pol.stale_ok("updating") && (pol.zone.is_updating(&pol.hash) || pol.background_update) {
            if pol.background_update && pol.zone.begin_update(&pol.hash) {
                let cond = conditional(&pol, e, &params);
                let (pol2, t2, params2, body2, e2) = (pol.clone(), t.clone(), cond.clone().unwrap_or_else(|| params.clone()), body.clone(), e.clone());
                tokio::spawn(async move {
                    match fetch_buffered(&t2, &params2, body2).await {
                        Ok(r) if r.status == 304 && cond.is_some() => {
                            refresh(&pol2, &e2, &r).await;
                        }
                        Ok(r) => store(&pol2, &r),
                        Err(_) => {}
                    }
                    pol2.zone.end_update(&pol2.hash);
                });
            }
            let label = if pol.background_update { "STALE" } else { "UPDATING" };
            if let Some(o) = send_entry(ctx, scope, session, &pol, e, label).await? {
                return Ok(o);
            }
        }
    }
    // Miss / expired: cache lock so only one request fills the entry.
    let mut owner = false;
    if pol.lock && !pol.bypass {
        match pol.zone.lock(&pol.hash) {
            None => owner = true,
            Some(n) => {
                let _ = tokio::time::timeout(pol.lock_timeout, n.notified()).await;
                if let Some(e) = pol.zone.lookup_accepting(&pol.hash, ctx.req.header("accept-encoding")).filter(|e| e.fresh()) {
                    if let Some(o) = send_entry(ctx, scope, session, &pol, &e, "HIT").await? {
                        return Ok(o);
                    }
                }
            }
        }
    }
    pol.zone.misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let started = std::time::Instant::now();
    ctx.resp.upstream_addr = Some(t.addr.clone());
    let cond = entry.as_ref().filter(|_| !pol.bypass).and_then(|e| conditional(&pol, e, &params));
    let res = fetch_buffered(&t, cond.as_deref().unwrap_or(&params), body).await;
    if let (Ok(r), Some(e)) = (&res, entry.as_ref().filter(|_| cond.is_some())) {
        if r.status == 304 {
            ctx.resp.upstream_response_time = Some(format!("{:.3}", started.elapsed().as_secs_f64()));
            let fresh = refresh(&pol, e, r).await;
            if owner {
                pol.zone.unlock(&pol.hash);
            }
            let e = fresh.unwrap_or_else(|| e.clone());
            if let Some(o) = send_entry(ctx, scope, session, &pol, &e, "REVALIDATED").await? {
                ctx.resp.upstream_status = Some("304".into());
                return Ok(o);
            }
        }
    }
    ctx.resp.upstream_response_time = Some(format!("{:.3}", started.elapsed().as_secs_f64()));
    let label = if pol.bypass {
        "BYPASS"
    } else if entry.is_some() {
        "EXPIRED"
    } else {
        "MISS"
    };
    let out = match res {
        Ok(r) => {
            ctx.resp.upstream_status = Some(r.status.to_string());
            ctx.resp.upstream_headers = r.headers.clone();
            if r.status >= 500 && entry.as_ref().is_some_and(|_| stale_for(&pol, r.status)) {
                let e = entry.clone().expect("checked");
                if owner {
                    pol.zone.unlock(&pol.hash);
                }
                if let Some(o) = send_entry(ctx, scope, session, &pol, &e, "STALE").await? {
                    return Ok(o);
                }
                return send(ctx, scope, session, r.status, &r.headers, r.body, false).await;
            }
            if !pol.no_cache && (owner || !pol.lock || pol.bypass) {
                store(&pol, &r);
            }
            ctx.resp.upstream_cache_status = Some(label.into());
            if owner {
                pol.zone.unlock(&pol.hash);
            }
            send(ctx, scope, session, r.status, &r.headers, r.body, false).await
        }
        Err(code) => {
            if owner {
                pol.zone.unlock(&pol.hash);
            }
            ctx.resp.upstream_status = Some(code.to_string());
            if let Some(e) = entry.filter(|_| stale_for(&pol, code)) {
                if let Some(o) = send_entry(ctx, scope, session, &pol, &e, "STALE").await? {
                    return Ok(o);
                }
            }
            Ok(Outcome::Status(code))
        }
    };
    out
}

/// Header block end: ("\r\n\r\n" | "\n\n") → (header length, separator length).
fn find_header_end(b: &[u8]) -> Option<(usize, usize)> {
    if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
        let j = b.windows(2).position(|w| w == b"\n\n");
        if j.is_none_or(|j| j > i) {
            return Some((i, 4));
        }
    }
    b.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_encoding() {
        let p = encode_params(&[("A".into(), "b".into()), ("K".into(), "x".repeat(200))]);
        assert_eq!(&p[..2], &[1, PARAMS]);
        // "A"/"b": 1-byte lengths; 200 → 4-byte length.
        assert_eq!(&p[8..12], &[1, 1, b'A', b'b']);
        assert_eq!(&p[12..18], &[1, 0x80, 0, 0, 200, b'K']);
        assert_eq!(find_header_end(b"Status: 200\r\nX: y\r\n\r\nbody"), Some((17, 4)));
        assert_eq!(find_header_end(b"X: y\n\nbody"), Some((4, 2)));
    }
}
