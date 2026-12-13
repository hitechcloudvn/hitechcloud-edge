//! classic `gzip` semantics on top of Pingora's compression engine (Cloudflare's ResponseCompressionCtx).
//!
//! `finish_headers` decides eligibility per classic rules (gzip on, status 200/403/404, text/html or gzip_types,
//! Content-Length >= gzip_min_length, no Content-Encoding, HTTP/1.1+, client accepts gzip) and leaves an
//! internal marker header with the level. This downstream module removes the marker and, only then, runs a
//! gzip-only compression ctx — no brotli/zstd substitution and no decompression of upstream bodies.

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::{HttpModule, HttpModuleBuilder, Module};
use pingora::protocols::http::compression::{Algorithm, ResponseCompressionCtx};
use pingora::Result;

use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;

pub const MARKER: &str = "x-hitechcloud-edge-gzip";

pub struct EdgeGzip {
    accepts_gzip: bool,
    ctx: Option<ResponseCompressionCtx>,
    /// compressed-variant cache key (static files) and the hit / accumulated output.
    key: Option<u64>,
    hit: Option<Bytes>,
    acc: Option<Vec<u8>>,
}

/// Compressed static variants (TinyUFO, Cloudflare): every file is gzipped once per (path, mtime, size, level)
/// instead of on every request. Weight in KiB, 64 MiB total; variants above 2 MiB are not kept.
fn variants() -> &'static tinyufo::TinyUfo<u64, Bytes> {
    static V: std::sync::OnceLock<tinyufo::TinyUfo<u64, Bytes>> = std::sync::OnceLock::new();
    V.get_or_init(|| tinyufo::TinyUfo::new(64 * 1024, 8192))
}
const MAX_VARIANT: usize = 2 * 1024 * 1024;
pub static VARIANT_HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static VARIANT_MISSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[async_trait]
impl HttpModule for EdgeGzip {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    async fn request_header_filter(&mut self, req: &mut RequestHeader) -> Result<()> {
        self.accepts_gzip = req.version != http::Version::HTTP_10
            && req
                .headers
                .get_all("accept-encoding")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .any(|t| {
                    let mut p = t.split(';');
                    let name = p.next().unwrap_or("").trim();
                    let q0 = p.any(|x| matches!(x.trim(), "q=0" | "q=0.0" | "q=0.00" | "q=0.000"));
                    (name.eq_ignore_ascii_case("gzip") || name == "*") && !q0
                });
        Ok(())
    }

    async fn response_header_filter(&mut self, resp: &mut ResponseHeader, end: bool) -> Result<()> {
        // marker: "<level>[v][|<variant key hex>]" (v = gzip_vary on)
        let raw = resp.headers.get(MARKER).and_then(|v| v.to_str().ok()).map(str::to_string);
        let (marker, key) = match raw.as_deref().map(|m| m.split_once('|')) {
            Some(Some((m, k))) => (Some(m.to_string()), u64::from_str_radix(k, 16).ok()),
            _ => (raw.clone(), None),
        };
        let vary = marker.as_deref().is_some_and(|m| m.ends_with('v'));
        let level = marker.as_deref().and_then(|m| m.trim_end_matches('v').parse::<u32>().ok());
        resp.remove_header(MARKER);
        if resp.status.is_informational() {
            return Ok(());
        }
        let Some(level) = level.filter(|_| self.accepts_gzip && !end) else { return Ok(()) };
        if let Some(k) = key {
            let k = k ^ level as u64;
            self.key = Some(k);
            if let Some(b) = variants().get(&k) {
                VARIANT_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // same header changes as the compressor: CE gzip, no range support, weak ETag, Vary.
                resp.remove_header("content-length");
                resp.remove_header("accept-ranges");
                resp.insert_header("Content-Encoding", "gzip")?;
                resp.insert_header("Content-Length", b.len().to_string())?;
                if let Some(e) = resp.headers.get("etag").and_then(|v| v.to_str().ok()).map(str::to_string) {
                    if !e.starts_with("W/") {
                        resp.insert_header("ETag", format!("W/{e}"))?;
                    }
                }
                if vary && !resp.headers.get_all("vary").iter().any(|v| v.to_str().is_ok_and(|s| s.to_ascii_lowercase().contains("accept-encoding"))) {
                    resp.append_header("Vary", "Accept-Encoding")?;
                }
                self.hit = Some(b);
                return Ok(());
            }
            VARIANT_MISSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.acc = Some(Vec::new());
        }
        let mut c = ResponseCompressionCtx::new(0, false, false);
        c.adjust_algorithm_level(Algorithm::Gzip, level);
        let mut req = RequestHeader::build("GET", b"/", None)?;
        req.insert_header("Accept-Encoding", "gzip")?;
        c.request_filter(&req);
        let had_vary: Vec<http::HeaderValue> = resp.headers.get_all("vary").iter().cloned().collect();
        c.response_header_filter(resp, end);
        // classic: "Vary: Accept-Encoding" (capitalised) and only with gzip_vary on.
        resp.remove_header("vary");
        for v in had_vary {
            let _ = resp.append_header("Vary", v);
        }
        if vary && resp.headers.get("content-encoding").is_some() {
            let has = resp.headers.get_all("vary").iter().any(|v| v.to_str().is_ok_and(|s| s.to_ascii_lowercase().contains("accept-encoding")));
            if !has {
                let _ = resp.append_header("Vary", "Accept-Encoding");
            }
        }
        self.ctx = Some(c);
        Ok(())
    }

    fn response_body_filter(&mut self, body: &mut Option<Bytes>, end: bool) -> Result<()> {
        if let Some(h) = self.hit.as_ref() {
            *body = if end { Some(h.clone()) } else { None };
            return Ok(());
        }
        if let Some(c) = self.ctx.as_mut() {
            if let Some(out) = c.response_body_filter(body.as_ref(), end) {
                if let Some(acc) = self.acc.as_mut() {
                    if acc.len() + out.len() <= MAX_VARIANT {
                        acc.extend_from_slice(&out);
                    } else {
                        self.acc = None;
                    }
                }
                *body = Some(out);
            }
            if end {
                if let (Some(k), Some(acc)) = (self.key, self.acc.take()) {
                    let w = (acc.len() / 1024 + 1).min(u16::MAX as usize) as u16;
                    variants().put(k, Bytes::from(acc), w);
                }
            }
        }
        Ok(())
    }
}

pub struct EdgeGzipBuilder;

impl HttpModuleBuilder for EdgeGzipBuilder {
    fn init(&self) -> Module {
        Box::new(EdgeGzip { accepts_gzip: false, ctx: None, key: None, hit: None, acc: None })
    }
}

/// Marks the response for gzip when classic would compress it.
pub fn mark(ctx: &mut Ctx, scope: &Scope, resp: &mut ResponseHeader) {
    if scope.first(ctx, "gzip").and_then(|d| d.arg(0)) != Some("on") {
        return;
    }
    if !matches!(resp.status.as_u16(), 200 | 403 | 404) || resp.headers.get("content-encoding").is_some() || ctx.method == "HEAD" {
        return;
    }
    let ct = resp.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let types: Vec<String> = scope.first(ctx, "gzip_types").map(|d| d.args.clone()).unwrap_or_default();
    if !(ct == "text/html" || types.iter().any(|t| t == "*" || t.eq_ignore_ascii_case(&ct))) {
        return;
    }
    let min: u64 = scope.first(ctx, "gzip_min_length").and_then(|d| d.arg(0)).and_then(|v| v.parse().ok()).unwrap_or(20);
    if let Some(cl) = resp.headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()) {
        if cl < min {
            return;
        }
    }
    // gzip_proxied: default off → proxied requests (with Via) are not compressed unless "any".
    if ctx.req.header("via").is_some() {
        let proxied: Vec<String> = scope.first(ctx, "gzip_proxied").map(|d| d.args.clone()).unwrap_or_else(|| vec!["off".into()]);
        if !proxied.iter().any(|p| p == "any") {
            return;
        }
    }
    let raw = scope.first(ctx, "gzip_comp_level").and_then(|d| d.arg(0)).map(str::to_string);
    let level = raw.map(|v| Template::new(&v).eval(ctx)).and_then(|v| v.parse::<u32>().ok()).unwrap_or(1);
    let vary = scope.first(ctx, "gzip_vary").and_then(|d| d.arg(0)) == Some("on");
    let key = ctx.static_key.as_ref().map(|k| {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        k.hash(&mut h);
        format!("|{:x}", h.finish())
    });
    let _ = resp.insert_header(MARKER, format!("{level}{}{}", if vary { "v" } else { "" }, key.unwrap_or_default()));
}
