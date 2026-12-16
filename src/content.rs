//! Access phase (allow/deny, limit_except), real_ip, try_files (precontent) and the static file handler
//! (root/alias, index, directory redirect, types/default_type, expires, Last-Modified/ETag, 304, single Range).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::proxy::Session;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::conf::model::LocKind;
use crate::conf::parse::Directive;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::{Cidr, Template};
use crate::proxy::pass::finish_headers;
use crate::proxy::upstream::parse_time;

pub enum Outcome {
    /// Response written.
    Done,
    /// Send this status (through error_page).
    Status(u16),
    Redirect(u16, String),
    /// Internal redirect to a URI or @named location.
    Internal(String),
}

/// File extension → MIME type from `types {}` blocks.
#[derive(Debug, Default)]
pub struct Types(pub HashMap<String, String>);

impl Types {
    pub fn from_block(ds: &[Directive]) -> Types {
        let mut m = HashMap::new();
        for d in ds {
            for ext in &d.args {
                m.insert(ext.to_ascii_lowercase(), d.name.clone());
            }
        }
        Types(m)
    }

    pub fn build(http: &[Directive]) -> Types {
        let mut t = Types::default();
        for d in http.iter().filter(|d| d.name == "types") {
            t.0.extend(Types::from_block(d.children()).0);
        }
        t
    }
}

/// realip module: client address from real_ip_header when the peer is in set_real_ip_from or a CDN list.
/// The CIDR lists are compiled once per configuration level (not per request).
pub fn real_ip(ctx: &mut Ctx) {
    struct RealIp {
        trusted: Vec<Cidr>,
        header: String,
        recursive: bool,
    }
    fn compiled(ctx: &Ctx) -> Arc<RealIp> {
        static CACHE: std::sync::OnceLock<std::sync::RwLock<std::collections::HashMap<usize, Arc<RealIp>>>> = std::sync::OnceLock::new();
        let key = Arc::as_ptr(&ctx.server) as usize;
        let cache = CACHE.get_or_init(Default::default);
        if let Some(r) = cache.read().unwrap().get(&key) {
            return r.clone();
        }
        let pick = |name: &str| -> Vec<Directive> {
            let s: Vec<Directive> = ctx.server.directives.iter().filter(|d| d.name == name).cloned().collect();
            if s.is_empty() {
                ctx.rt.http.directives.iter().filter(|d| d.name == name).cloned().collect()
            } else {
                s
            }
        };
        let r = Arc::new(RealIp {
            trusted: pick("set_real_ip_from").iter().filter_map(|d| d.arg(0).and_then(Cidr::parse)).collect(),
            header: pick("real_ip_header").first().and_then(|d| d.arg(0).map(str::to_ascii_lowercase)).unwrap_or_else(|| "x-real-ip".into()),
            recursive: pick("real_ip_recursive").first().and_then(|d| d.arg(0).map(|s| s == "on")).unwrap_or(false),
        });
        cache.write().unwrap().insert(key, r.clone());
        r
    }
    let r = compiled(ctx);
    let peer = ctx.req.peer.ip();
    let cdn = crate::cdn::lookup(peer);
    if let Some(n) = &cdn {
        ctx.vars.insert("\0edge_cdn".into(), n.to_string());
    }
    let is_trusted = |ip: std::net::IpAddr| r.trusted.iter().any(|c| c.contains(ip)) || crate::cdn::lookup(ip).is_some();
    if cdn.is_none() && !r.trusted.iter().any(|c| c.contains(peer)) {
        return;
    }
    // `real_ip_header proxy_protocol`: the address of the PROXY protocol header (listen ... proxy_protocol).
    if r.header == "proxy_protocol" {
        if let Some(p) = ctx.req.proxy_protocol {
            ctx.remote = p.src;
        }
        return;
    }
    let Some(v) = ctx.req.header(&r.header).map(str::to_string) else { return };
    let addrs: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    // From the right: skip trusted addresses when recursive, else take the last one.
    let mut chosen = None;
    for a in addrs.iter().rev() {
        let Ok(ip) = a.parse::<std::net::IpAddr>() else { break };
        chosen = Some(ip);
        if !(r.recursive && is_trusted(ip)) {
            break;
        }
    }
    if let Some(ip) = chosen {
        ctx.remote = SocketAddr::new(ip, ctx.req.peer.port());
    }
}

pub fn parse_size(s: &str) -> Option<u64> {
    let (n, mul) = match s.chars().last()? {
        'k' | 'K' => (&s[..s.len() - 1], 1024),
        'm' | 'M' => (&s[..s.len() - 1], 1024 * 1024),
        'g' | 'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    n.parse::<u64>().ok().map(|v| v * mul)
}

/// client_max_body_size of the scope (0 = unlimited), default 1m.
pub fn body_limit(ctx: &Ctx, scope: &Scope) -> u64 {
    scope.first(ctx, "client_max_body_size").and_then(|d| d.arg(0)).and_then(parse_size).unwrap_or(1024 * 1024)
}

/// Access phase. Some(status) = deny.
pub fn access(ctx: &mut Ctx, scope: &Scope) -> Option<u16> {
    // limit_except METHODS { allow/deny … } — applies when the method is not listed (GET implies HEAD).
    if let Some(le) = scope.chain.iter().rev().find_map(|l| l.directives.iter().find(|d| d.name == "limit_except")) {
        let m = ctx.method.as_str();
        let listed = le.args.iter().any(|a| a == m || (a == "GET" && m == "HEAD"));
        if !listed && check_rules(le.children(), ctx) == Some(false) {
            return Some(403);
        }
    }
    // auth_basic (checked after allow/deny below; classic `satisfy all`).
    let denied = access_rules(ctx, scope);
    if denied.is_some() {
        return denied;
    }
    let realm = scope.first(ctx, "auth_basic").and_then(|d| d.arg(0)).map(str::to_string);
    if let Some(realm) = realm.map(|r| Template::new(&r).eval(ctx)).filter(|r| r != "off") {
        let file = scope.first(ctx, "auth_basic_user_file").and_then(|d| d.arg(0)).map(str::to_string).unwrap_or_default();
        let file = Template::new(&file).eval(ctx);
        let file = crate::util::conf_path(&file);
        match crate::auth::check(ctx.req.header("authorization"), &file) {
            Ok(u) => ctx.remote_user = u,
            Err(()) => {
                ctx.extra_headers.push(("WWW-Authenticate".into(), format!("Basic realm=\"{realm}\"")));
                return Some(401);
            }
        }
    }
    None
}

fn access_rules(ctx: &mut Ctx, scope: &Scope) -> Option<u16> {
    // allow/deny: innermost level that has any of them.
    let levels: Vec<&[Directive]> = scope
        .if_block
        .iter()
        .map(|d| d.children())
        .chain(scope.chain.iter().rev().map(|l| l.directives.as_slice()))
        .chain(std::iter::once(ctx.server.directives.as_slice()))
        .chain(std::iter::once(ctx.rt.http.directives.as_slice()))
        .collect();
    for ds in levels {
        if ds.iter().any(|d| d.name == "allow" || d.name == "deny") {
            if check_rules(ds, ctx) == Some(false) {
                return Some(403);
            }
            break;
        }
    }
    None
}

/// First matching allow/deny: Some(true)=allow, Some(false)=deny, None=no rule matched.
fn check_rules(ds: &[Directive], ctx: &Ctx) -> Option<bool> {
    let ip = ctx.remote.ip();
    for d in ds.iter().filter(|d| d.name == "allow" || d.name == "deny") {
        let a = d.arg(0).unwrap_or("");
        let hit = a == "all" || Cidr::parse(a).is_some_and(|c| c.contains(ip)) || (a == "unix:" && false);
        if hit {
            return Some(d.name == "allow");
        }
    }
    None
}

fn file_kind(p: &str) -> Option<bool> {
    std::fs::metadata(p).ok().map(|m| m.is_dir())
}

/// Filesystem path of `uri` per root/alias of the scope (also sets $document_root / $request_filename).
pub fn map_path(ctx: &mut Ctx, scope: &Scope, uri: &str) -> String {
    let alias = scope.chain.last().and_then(|l| l.directives.iter().find(|d| d.name == "alias").map(|d| (l.clone(), d.clone())));
    let path = if let Some((loc, d)) = alias {
        let a = Template::new(d.arg(0).unwrap_or("")).eval(ctx);
        ctx.document_root = a.clone();
        match loc.kind {
            LocKind::Regex | LocKind::RegexCaseless => a,
            _ => format!("{a}{}", uri.strip_prefix(loc.pattern.as_str()).unwrap_or(uri)),
        }
    } else {
        let root = scope.first(ctx, "root").and_then(|d| d.arg(0)).map(str::to_string).unwrap_or_else(|| "/usr/share/hitechcloud-edge/html".into());
        let r = Template::new(&root).eval(ctx);
        let r = crate::util::conf_path(&r);
        ctx.document_root = r.clone();
        format!("{r}{uri}")
    };
    ctx.request_filename = path.clone();
    path
}

/// try_files (precontent). None = continue with the content handler (ctx.uri possibly changed).
pub fn try_files(ctx: &mut Ctx, scope: &Scope) -> Option<Outcome> {
    let d = scope.chain.last().and_then(|l| l.directives.iter().find(|d| d.name == "try_files")).cloned()?;
    let n = d.args.len();
    for a in &d.args[..n - 1] {
        let v = Template::new(a).eval(ctx);
        let want_dir = v.ends_with('/');
        let p = map_path(ctx, scope, &v);
        match file_kind(&p) {
            Some(is_dir) if is_dir == want_dir || (want_dir && is_dir) => {
                if !want_dir {
                    ctx.uri = v;
                }
                return None;
            }
            _ => {}
        }
    }
    let last = d.args[n - 1].clone();
    if let Some(code) = last.strip_prefix('=') {
        return Some(Outcome::Status(code.parse().unwrap_or(404)));
    }
    Some(Outcome::Internal(Template::new(&last).eval(ctx)))
}

pub fn mime(ctx: &Ctx, scope: &Scope, path: &str) -> String {
    let ext = Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if let Some(t) = scope.chain.iter().rev().find_map(|l| l.directives.iter().find(|d| d.name == "types")) {
        return Types::from_block(t.children()).0.get(&ext).cloned().unwrap_or_else(|| default_type(ctx, scope));
    }
    ctx.rt.types.0.get(&ext).cloned().unwrap_or_else(|| default_type(ctx, scope))
}

fn default_type(ctx: &Ctx, scope: &Scope) -> String {
    scope.first(ctx, "default_type").and_then(|d| d.arg(0)).unwrap_or("text/plain").to_string()
}

/// `expires` → Expires + Cache-Control (only 200/201/204/206/301/302/303/304/307/308).
pub fn apply_expires(ctx: &mut Ctx, scope: &Scope, resp: &mut ResponseHeader) {
    let Some(d) = scope.first(ctx, "expires").cloned() else { return };
    if !matches!(resp.status.as_u16(), 200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308) {
        return;
    }
    let v = Template::new(d.arg(0).unwrap_or("off")).eval(ctx);
    let now = SystemTime::now();
    match v.as_str() {
        "off" | "" => {}
        "epoch" => {
            let _ = resp.insert_header("Expires", "Thu, 01 Jan 1970 00:00:01 GMT");
            let _ = resp.insert_header("Cache-Control", "no-cache");
        }
        "max" => {
            let _ = resp.insert_header("Expires", "Thu, 31 Dec 2037 23:55:55 GMT");
            let _ = resp.insert_header("Cache-Control", "max-age=315360000");
        }
        s => {
            let (neg, s) = s.strip_prefix('-').map(|x| (true, x)).unwrap_or((false, s));
            let Some(dur) = s.strip_prefix("modified ").map(str::trim).unwrap_or(s).split_whitespace().map(parse_time).sum::<Option<Duration>>() else {
                return;
            };
            if neg {
                let _ = resp.insert_header("Expires", httpdate::fmt_http_date(now - dur));
                let _ = resp.insert_header("Cache-Control", "no-cache");
            } else {
                let _ = resp.insert_header("Expires", httpdate::fmt_http_date(now + dur));
                let _ = resp.insert_header("Cache-Control", format!("max-age={}", dur.as_secs()));
            }
        }
    }
}

/// Static file handler.
pub async fn serve_static(ctx: &mut Ctx, scope: &Scope, session: &mut Session) -> Result<Outcome> {
    if !matches!(ctx.method.as_str(), "GET" | "HEAD" | "POST") {
        return Ok(Outcome::Status(405));
    }
    let uri = ctx.uri.clone();
    let path = map_path(ctx, scope, &uri);
    if uri.ends_with('/') {
        let idx = scope.first(ctx, "index").map(|d| d.args.clone()).unwrap_or_else(|| vec!["index.html".into()]);
        for i in idx {
            let i = Template::new(&i).eval(ctx);
            if i.starts_with('/') {
                return Ok(Outcome::Internal(i));
            }
            if file_kind(&format!("{path}{i}")) == Some(false) {
                return Ok(Outcome::Internal(format!("{uri}{i}")));
            }
        }
        let is_dir = file_kind(&path) == Some(true);
        if is_dir && scope.first(ctx, "autoindex").and_then(|d| d.arg(0)) == Some("on") {
            if ctx.method == "POST" {
                return Ok(Outcome::Status(405));
            }
            return crate::autoindex::serve(ctx, scope, session, &path).await;
        }
        return Ok(Outcome::Status(if is_dir { 403 } else { 404 }));
    }
    let meta = match tokio::fs::metadata(&path).await {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(Outcome::Status(403)),
        Err(_) => return Ok(Outcome::Status(404)),
    };
    if meta.is_dir() {
        let q = if ctx.args.is_empty() { String::new() } else { format!("?{}", ctx.args) };
        return Ok(Outcome::Redirect(301, format!("{uri}/{q}")));
    }
    if ctx.method == "POST" {
        return Ok(Outcome::Status(405));
    }
    // precompressed variants (`precompressed`, `gzip_static`, `brotli_static`, `zstd_static`): a sibling file
    // `<file>.br` / `.zst` / `.gz` is sent instead when the client accepts its coding (not for range requests).
    let pre = precompressed_codings(ctx, scope);
    let (path, meta, encoding) = match pick_precompressed(ctx, &pre, &path).await {
        Some((p, m, c)) => (p, m, Some(c)),
        None => (path, meta, None),
    };
    let type_path = encoding.map(|_| ctx.request_filename.clone()).unwrap_or_else(|| path.clone());
    let len = meta.len();
    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let secs = mtime.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let etag = format!("\"{secs:x}-{len:x}\"");
    let lm = httpdate::fmt_http_date(mtime);
    let whole_secs = |t: SystemTime| t - Duration::from_nanos(t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.subsec_nanos() as u64).unwrap_or(0));
    // RFC 9110 §13.2.2: If-Match, then If-Unmodified-Since (when no If-Match) → 412
    let failed = match (ctx.req.header("if-match"), ctx.req.header("if-unmodified-since")) {
        (Some(im), _) => !im.split(',').any(|t| t.trim() == "*" || t.trim() == etag),
        (None, Some(ius)) => httpdate::parse_http_date(ius).is_ok_and(|t| whole_secs(mtime) > t),
        _ => false,
    };
    if failed {
        return Ok(Outcome::Status(412));
    }
    let not_modified = match (ctx.req.header("if-none-match"), ctx.req.header("if-modified-since")) {
        (Some(inm), _) => inm.split(',').any(|t| {
            let t = t.trim();
            t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag
        }),
        (None, Some(ims)) => httpdate::parse_http_date(ims).map(|t| t >= whole_secs(mtime)).unwrap_or(false),
        _ => false,
    };
    // If-Range: the range applies only while the representation is unchanged (strong ETag or exact date).
    let if_range_ok = match ctx.req.header("if-range").map(str::trim) {
        None => true,
        Some(v) if v.starts_with('"') => v == etag,
        Some(v) if v.starts_with("W/") => false,
        Some(v) => httpdate::parse_http_date(v).is_ok_and(|t| t == whole_secs(mtime)),
    };
    let range_header = ctx.req.header("range").filter(|_| if_range_ok && encoding.is_none());
    let range = range_header.and_then(|r| r.strip_prefix("bytes=")).filter(|r| !r.contains(',')).and_then(|r| {
        let (a, b) = r.split_once('-')?;
        if a.is_empty() {
            let n: u64 = b.parse().ok()?;
            Some((len.saturating_sub(n), len.checked_sub(1)?))
        } else {
            let a: u64 = a.parse().ok()?;
            let b: u64 = if b.is_empty() { len.checked_sub(1)? } else { b.parse::<u64>().ok()?.min(len.checked_sub(1)?) };
            (a <= b).then_some((a, b))
        }
    });
    if range_header.is_some() && range.is_none() && len > 0 && range_header.is_some_and(|r| r.starts_with("bytes=") && !r.contains(',')) {
        let mut resp = ResponseHeader::build(416, None)?;
        resp.insert_header("Content-Range", format!("bytes */{len}"))?;
        resp.insert_header("Content-Length", "0")?;
        finish_headers(ctx, scope, &mut resp);
        session.write_response_header(Box::new(resp), true).await?;
        return Ok(Outcome::Done);
    }
    let status = if not_modified {
        304
    } else if range.is_some() {
        206
    } else {
        200
    };
    let mut resp = ResponseHeader::build(status, None)?;
    resp.insert_header("Content-Type", mime(ctx, scope, &type_path))?;
    resp.insert_header("Last-Modified", lm)?;
    resp.insert_header("ETag", etag)?;
    if let Some(c) = encoding {
        resp.insert_header("Content-Encoding", c.token())?;
    }
    if !pre.is_empty() {
        resp.append_header("Vary", "Accept-Encoding")?;
    }
    if status != 304 && encoding.is_none() {
        resp.insert_header("Accept-Ranges", "bytes")?;
    }
    let (start, count) = match range {
        Some((a, b)) if status == 206 => {
            resp.insert_header("Content-Range", format!("bytes {a}-{b}/{len}"))?;
            (a, b - a + 1)
        }
        _ => (0, len),
    };
    if status != 304 {
        resp.insert_header("Content-Length", count.to_string())?;
    }
    apply_expires(ctx, scope, &mut resp);
    ctx.static_key = (status == 200 && encoding.is_none()).then(|| format!("{}|{secs}|{len}", path));
    finish_headers(ctx, scope, &mut resp);
    let head = ctx.method == "HEAD" || status == 304;
    session.write_response_header(Box::new(resp), head || count == 0).await?;
    if head || count == 0 {
        return Ok(Outcome::Done);
    }
    let mut f = tokio::fs::File::open(&path).await.map_err(|e| Error::because(ErrorType::InternalError, "open", e))?;
    if start > 0 {
        f.seek(std::io::SeekFrom::Start(start)).await.map_err(|e| Error::because(ErrorType::InternalError, "seek", e))?;
    }
    let mut left = count;
    let mut buf = vec![0u8; 64 * 1024];
    while left > 0 {
        let want = (left as usize).min(buf.len());
        let n = f.read(&mut buf[..want]).await.map_err(|e| Error::because(ErrorType::InternalError, "read", e))?;
        if n == 0 {
            break;
        }
        left -= n as u64;
        ctx.resp.body_bytes_sent += n as u64;
        crate::limit::pace(ctx, scope, n, false).await;
        session.write_response_body(Some(Bytes::copy_from_slice(&buf[..n])), left == 0).await?;
    }
    Ok(Outcome::Done)
}

/// Codings whose precompressed files may be served here, in preference order, and whether the client's
/// Accept-Encoding is ignored (`*_static always`).
fn precompressed_codings(ctx: &mut Ctx, scope: &Scope) -> Vec<(crate::compress::Coding, bool)> {
    use crate::compress::Coding;
    let mut v: Vec<(Coding, bool)> = Vec::new();
    if let Some(d) = scope.first(ctx, "precompressed") {
        for a in &d.args {
            if let Some(c) = Coding::ALL.into_iter().find(|c| c.token() == a.as_str() || (a == "zst" && *c == Coding::Zstd)) {
                v.push((c, false));
            }
        }
    }
    for (name, c) in [("brotli_static", Coding::Br), ("zstd_static", Coding::Zstd), ("gzip_static", Coding::Gzip)] {
        match scope.first(ctx, name).and_then(|d| d.arg(0)) {
            Some("on") if !v.iter().any(|(x, _)| *x == c) => v.push((c, false)),
            Some("always") => {
                v.retain(|(x, _)| *x != c);
                v.push((c, true));
            }
            _ => {}
        }
    }
    v
}

/// The precompressed sibling to send: the existing file of the coding with the highest q-value (ties: list order).
async fn pick_precompressed(
    ctx: &Ctx,
    codings: &[(crate::compress::Coding, bool)],
    path: &str,
) -> Option<(String, std::fs::Metadata, crate::compress::Coding)> {
    if codings.is_empty() || ctx.req.header("range").is_some() {
        return None;
    }
    let list = crate::compress::parse_accept_encoding(ctx.req.header("accept-encoding").unwrap_or(""));
    let mut best: Option<(f32, String, std::fs::Metadata, crate::compress::Coding)> = None;
    for (c, always) in codings {
        let q = if *always { 1.0 } else { crate::compress::quality(&list, c.token()) };
        if q <= 0.0 || best.as_ref().is_some_and(|(bq, ..)| q <= *bq) {
            continue;
        }
        let ext = match c {
            crate::compress::Coding::Br => "br",
            crate::compress::Coding::Zstd => "zst",
            crate::compress::Coding::Gzip => "gz",
        };
        let p = format!("{path}.{ext}");
        match tokio::fs::metadata(&p).await {
            Ok(m) if m.is_file() => best = Some((q, p, m, *c)),
            _ => {}
        }
    }
    best.map(|(_, p, m, c)| (p, m, c))
}

pub async fn serve(ctx: &mut Ctx, scope: &Scope, session: &mut Session) -> Result<Outcome> {
    if scope.chain.last().is_some_and(|l| l.directives.iter().any(|d| d.name == "fastcgi_pass"))
        || scope.if_block.as_ref().is_some_and(|i| i.children().iter().any(|d| d.name == "fastcgi_pass"))
    {
        return crate::fastcgi::serve(ctx, scope, session).await;
    }
    if scope.chain.last().is_some_and(|l| l.directives.iter().any(|d| d.name == "stub_status")) {
        return crate::metrics::stub_status(ctx, scope, session).await;
    }
    serve_static(ctx, scope, session).await
}

/// Next request body chunk: the pre-read body (WAF) first, then the session.
pub async fn next_body_chunk(ctx: &mut Ctx, session: &mut pingora::proxy::Session) -> pingora::Result<Option<bytes::Bytes>> {
    if let Some(b) = ctx.prebody.take() {
        if !b.is_empty() {
            return Ok(Some(b));
        }
    }
    session.read_request_body().await
}
