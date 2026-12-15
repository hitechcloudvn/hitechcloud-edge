//! Dynamic response compression: gzip, brotli and zstd.
//!
//! [`mark`] runs with the final response header (`finish_headers`) and decides, per response, whether and how to
//! compress it:
//! - an algorithm is a candidate when it is enabled in the scope (`gzip on`, `brotli on`, `zstd on`), the status is
//!   200/403/404, the type is text/html or listed in its `*_types` (`*` = any type that is not already compressed),
//!   the Content-Length is at least its `*_min_length`, the response has no Content-Encoding, no
//!   `Cache-Control: no-transform` and the request is HTTP/1.1 or later (and not proxied, unless `gzip_proxied any`);
//! - among the candidates, the client's `Accept-Encoding` decides: highest q-value wins (`*` stands for codings the
//!   client does not list, `q=0` refuses); ties prefer br, then zstd, then gzip.
//!
//! `Vary: Accept-Encoding` is added to every response that could have been compressed (also when this client gets
//! the identity representation, so shared caches keep the variants apart) when `gzip_vary on`, or always when
//! brotli or zstd is enabled.
//!
//! The decision travels to [`EdgeCompress`] (a Pingora downstream module, after the WAF and sub_filter modules) in an
//! internal header that the module removes. Compressed static files are kept per (path, mtime, size, algorithm,
//! level) in a small TinyUFO cache so a file is compressed once, not on every request.

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::{HttpModule, HttpModuleBuilder, Module};
use pingora::protocols::http::compression::{Algorithm, Encode};
use pingora::Result;

use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;

pub const MARKER: &str = "x-hitechcloud-edge-compress";

/// Content codings the edge produces, in server preference order for equal q-values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    Br,
    Zstd,
    Gzip,
}

impl Coding {
    pub const ALL: [Coding; 3] = [Coding::Br, Coding::Zstd, Coding::Gzip];

    pub fn token(self) -> &'static str {
        match self {
            Coding::Br => "br",
            Coding::Zstd => "zstd",
            Coding::Gzip => "gzip",
        }
    }

    fn of(token: &str) -> Option<Coding> {
        Coding::ALL.into_iter().find(|c| c.token() == token)
    }

    /// Directive prefix (`gzip`, `brotli`, `zstd`).
    fn directive(self) -> &'static str {
        match self {
            Coding::Br => "brotli",
            Coding::Zstd => "zstd",
            Coding::Gzip => "gzip",
        }
    }

    /// Default `*_comp_level`.
    fn default_level(self) -> u32 {
        match self {
            Coding::Br => 6,
            Coding::Zstd => 3,
            Coding::Gzip => 1,
        }
    }

    fn max_level(self) -> u32 {
        match self {
            Coding::Br => 11,
            Coding::Zstd => 19,
            Coding::Gzip => 9,
        }
    }

    fn algorithm(self) -> Algorithm {
        match self {
            Coding::Br => Algorithm::Brotli,
            Coding::Zstd => Algorithm::Zstd,
            Coding::Gzip => Algorithm::Gzip,
        }
    }
}

/// `Accept-Encoding` as (lowercase coding, q-value) pairs. A missing or empty header lists nothing.
pub fn parse_accept_encoding(v: &str) -> Vec<(String, f32)> {
    v.split(',')
        .filter_map(|item| {
            let mut parts = item.split(';');
            let name = parts.next()?.trim().to_ascii_lowercase();
            if name.is_empty() {
                return None;
            }
            let mut q = 1.0f32;
            for p in parts {
                if let Some(v) = p.trim().strip_prefix("q=").or_else(|| p.trim().strip_prefix("Q=")) {
                    q = v.trim().parse::<f32>().ok().filter(|q| (0.0..=1.0).contains(q)).unwrap_or(0.0);
                }
            }
            Some((name, q))
        })
        .collect()
}

/// q-value the client gives `coding` (exact entry, else `*`, else 0).
pub fn quality(list: &[(String, f32)], coding: &str) -> f32 {
    let alias = if coding == "gzip" { Some("x-gzip") } else { None };
    list.iter().find(|(n, _)| n == coding || Some(n.as_str()) == alias).or_else(|| list.iter().find(|(n, _)| n == "*")).map(|(_, q)| *q).unwrap_or(0.0)
}

/// Best coding among `allowed` for this Accept-Encoding (None = identity).
pub fn negotiate(accept: &str, allowed: &[Coding]) -> Option<Coding> {
    let list = parse_accept_encoding(accept);
    let mut best: Option<(Coding, f32)> = None;
    for c in Coding::ALL.into_iter().filter(|c| allowed.contains(c)) {
        let q = quality(&list, c.token());
        if q > 0.0 && best.is_none_or(|(_, bq)| q > bq) {
            best = Some((c, q));
        }
    }
    best.map(|(c, _)| c)
}

/// Whether a client may receive a representation with this Content-Encoding (`identity` / none: always,
/// unless the client refuses it explicitly).
pub fn accepts(accept: Option<&str>, content_encoding: &str) -> bool {
    let ce = content_encoding.trim().to_ascii_lowercase();
    let Some(a) = accept else { return ce.is_empty() || ce == "identity" };
    let list = parse_accept_encoding(a);
    if ce.is_empty() || ce == "identity" {
        return list.iter().find(|(n, _)| n == "identity").is_none_or(|(_, q)| *q > 0.0);
    }
    quality(&list, &ce) > 0.0
}

/// `$edge_accept_encoding`: the best coding the client accepts among br, zstd and gzip, whatever the
/// configuration — a compact cache-key component instead of the raw `$http_accept_encoding`.
pub fn best_accepted(accept: Option<&str>) -> &'static str {
    accept.and_then(|a| negotiate(a, &Coding::ALL)).map(Coding::token).unwrap_or("")
}

/// Streaming encoder for responses that must not be held back (`proxy_buffering off`, `X-Accel-Buffering: no`,
/// `text/event-stream`): every chunk is compressed and flushed (deflate sync flush, brotli / zstd block flush), so the
/// client gets each piece as soon as the upstream sends it.
enum Flushing {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Br(Box<brotli::CompressorWriter<Vec<u8>>>),
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
    Done,
}

impl Flushing {
    fn new(coding: Coding, level: u32) -> Option<Flushing> {
        Some(match coding {
            Coding::Gzip => Flushing::Gzip(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(level))),
            Coding::Br => Flushing::Br(Box::new(brotli::CompressorWriter::new(Vec::new(), 4096, level, 22))),
            Coding::Zstd => Flushing::Zstd(zstd::stream::write::Encoder::new(Vec::new(), level as i32).ok()?),
        })
    }

    fn encode(&mut self, input: &[u8], end: bool) -> std::io::Result<Bytes> {
        use std::io::Write;
        let out = match self {
            Flushing::Gzip(w) => {
                w.write_all(input)?;
                w.flush()?;
                std::mem::take(w.get_mut())
            }
            Flushing::Br(w) => {
                w.write_all(input)?;
                w.flush()?;
                std::mem::take(w.get_mut())
            }
            Flushing::Zstd(w) => {
                w.write_all(input)?;
                w.flush()?;
                std::mem::take(w.get_mut())
            }
            Flushing::Done => Vec::new(),
        };
        if !end {
            return Ok(Bytes::from(out));
        }
        let mut out = out;
        match std::mem::replace(self, Flushing::Done) {
            Flushing::Gzip(w) => out.extend_from_slice(&w.finish()?),
            Flushing::Br(w) => out.extend_from_slice(&w.into_inner()),
            Flushing::Zstd(w) => out.extend_from_slice(&w.finish()?),
            Flushing::Done => {}
        }
        Ok(Bytes::from(out))
    }
}

pub struct EdgeCompress {
    /// flushing encoder of an unbuffered response (instead of `encoder`).
    flushing: Option<Flushing>,
    encoder: Option<Box<dyn Encode + Send + Sync>>,
    /// compressed-variant cache key (static files) and the hit / accumulated output.
    key: Option<u64>,
    hit: Option<Bytes>,
    acc: Option<Vec<u8>>,
}

/// Compressed static variants (TinyUFO, Cloudflare): every file is compressed once per (path, mtime, size, coding,
/// level) instead of on every request. Weight in KiB, 64 MiB total; variants above 2 MiB are not kept.
fn variants() -> &'static tinyufo::TinyUfo<u64, Bytes> {
    static V: std::sync::OnceLock<tinyufo::TinyUfo<u64, Bytes>> = std::sync::OnceLock::new();
    V.get_or_init(|| tinyufo::TinyUfo::new(64 * 1024, 8192))
}
const MAX_VARIANT: usize = 2 * 1024 * 1024;
pub static VARIANT_HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static VARIANT_MISSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Responses compressed, per coding (br, zstd, gzip).
pub static COMPRESSED: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// Header changes of a re-encoded body: Content-Encoding, no length (streamed), no ranges, weak ETag.
fn encoded_headers(resp: &mut ResponseHeader, coding: Coding, length: Option<usize>) -> Result<()> {
    resp.remove_header("content-length");
    resp.remove_header("accept-ranges");
    resp.insert_header("Content-Encoding", coding.token())?;
    match length {
        Some(n) => {
            resp.remove_header("transfer-encoding");
            resp.insert_header("Content-Length", n.to_string())?;
        }
        None => {
            resp.insert_header("Transfer-Encoding", "chunked")?;
        }
    }
    if let Some(e) = resp.headers.get("etag").and_then(|v| v.to_str().ok()).map(str::to_string) {
        if e.starts_with('"') {
            resp.insert_header("ETag", format!("W/{e}"))?;
        } else if !e.starts_with("W/") {
            resp.remove_header("etag");
        }
    }
    Ok(())
}

#[async_trait]
impl HttpModule for EdgeCompress {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    async fn request_header_filter(&mut self, _req: &mut RequestHeader) -> Result<()> {
        Ok(())
    }

    async fn response_header_filter(&mut self, resp: &mut ResponseHeader, end: bool) -> Result<()> {
        // marker: "<coding>:<level>[|<variant key hex>]"
        let raw = resp.headers.get(MARKER).and_then(|v| v.to_str().ok()).map(str::to_string);
        resp.remove_header(MARKER);
        if resp.status.is_informational() || end {
            return Ok(());
        }
        let Some(raw) = raw else { return Ok(()) };
        let (m, key) = match raw.split_once('|') {
            Some((m, k)) => (m, u64::from_str_radix(k, 16).ok()),
            None => (raw.as_str(), None),
        };
        let (m, flush) = match m.strip_suffix('!') {
            Some(m) => (m, true),
            None => (m, false),
        };
        let Some((coding, level)) = m.split_once(':').and_then(|(c, l)| Some((Coding::of(c)?, l.parse::<u32>().ok()?))) else { return Ok(()) };
        if flush {
            let Some(enc) = Flushing::new(coding, level) else { return Ok(()) };
            encoded_headers(resp, coding, None)?;
            COMPRESSED[coding as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.flushing = Some(enc);
            return Ok(());
        }
        if let Some(k) = key {
            let k = k ^ ((coding as u64) << 56) ^ level as u64;
            self.key = Some(k);
            if let Some(b) = variants().get(&k) {
                VARIANT_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                encoded_headers(resp, coding, Some(b.len()))?;
                self.hit = Some(b);
                return Ok(());
            }
            VARIANT_MISSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.acc = Some(Vec::new());
        }
        let Some(enc) = coding.algorithm().compressor(level) else { return Ok(()) };
        encoded_headers(resp, coding, None)?;
        COMPRESSED[coding as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.encoder = Some(enc);
        Ok(())
    }

    fn response_body_filter(&mut self, body: &mut Option<Bytes>, end: bool) -> Result<()> {
        if let Some(h) = self.hit.as_ref() {
            *body = if end { Some(h.clone()) } else { None };
            return Ok(());
        }
        if let Some(f) = self.flushing.as_mut() {
            let input = body.as_deref().unwrap_or(&[]);
            let out = f.encode(input, end).map_err(|e| {
                log::error!("compression failed: {e}");
                pingora::Error::because(pingora::ErrorType::InternalError, "compression failed", e)
            })?;
            *body = if out.is_empty() && !end { None } else { Some(out) };
            return Ok(());
        }
        let Some(enc) = self.encoder.as_mut() else { return Ok(()) };
        let input = body.as_deref().unwrap_or(&[]);
        let out = match enc.encode(input, end) {
            Ok(o) => o,
            Err(e) => {
                // the header already announced the coding: the response cannot be completed correctly
                log::error!("compression failed: {e}");
                return Err(e);
            }
        };
        if let Some(acc) = self.acc.as_mut() {
            if acc.len() + out.len() <= MAX_VARIANT {
                acc.extend_from_slice(&out);
            } else {
                self.acc = None;
            }
        }
        *body = if out.is_empty() && !end { None } else { Some(out) };
        if end {
            if let (Some(k), Some(acc)) = (self.key, self.acc.take()) {
                let w = (acc.len() / 1024 + 1).min(u16::MAX as usize) as u16;
                variants().put(k, Bytes::from(acc), w);
            }
        }
        Ok(())
    }
}

pub struct EdgeCompressBuilder;

impl HttpModuleBuilder for EdgeCompressBuilder {
    fn init(&self) -> Module {
        Box::new(EdgeCompress { flushing: None, encoder: None, key: None, hit: None, acc: None })
    }
}

/// Types never compressed by a `*` type list (already compressed formats).
fn precompressed_type(ct: &str) -> bool {
    ct.starts_with("image/") && ct != "image/svg+xml" && ct != "image/x-icon" && ct != "image/bmp"
        || ct.starts_with("video/")
        || ct.starts_with("audio/")
        || ct.contains("zip")
        || matches!(ct, "font/woff" | "font/woff2" | "application/x-7z-compressed" | "application/x-rar-compressed" | "application/zstd" | "application/x-xz")
}

fn on(ctx: &mut Ctx, scope: &Scope, name: &str) -> bool {
    scope.first(ctx, name).and_then(|d| d.arg(0)) == Some("on")
}

/// Marks the response for compression when an enabled coding applies to it (see the module documentation).
pub fn mark(ctx: &mut Ctx, scope: &Scope, resp: &mut ResponseHeader) {
    let enabled: Vec<Coding> = Coding::ALL.into_iter().filter(|c| on(ctx, scope, c.directive())).collect();
    if enabled.is_empty() {
        return;
    }
    if !matches!(resp.status.as_u16(), 200 | 403 | 404) || resp.headers.get("content-encoding").is_some() || ctx.method == "HEAD" {
        return;
    }
    if resp.headers.get_all("cache-control").iter().any(|v| v.to_str().is_ok_and(|s| s.to_ascii_lowercase().contains("no-transform"))) {
        return;
    }
    let ct = resp.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let cl = resp.headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    let mut candidates = Vec::new();
    for c in enabled {
        let types: Vec<String> = scope.first(ctx, &format!("{}_types", c.directive())).map(|d| d.args.clone()).unwrap_or_default();
        let typed = ct == "text/html" || types.iter().any(|t| (t == "*" && !precompressed_type(&ct)) || t.eq_ignore_ascii_case(&ct));
        let min: u64 = scope.first(ctx, &format!("{}_min_length", c.directive())).and_then(|d| d.arg(0)).and_then(|v| v.parse().ok()).unwrap_or(20);
        if typed && cl.is_none_or(|n| n >= min) {
            candidates.push(c);
        }
    }
    if candidates.is_empty() {
        return;
    }
    // gzip_proxied: default off → proxied requests (with Via) are not compressed unless "any".
    if ctx.req.header("via").is_some() {
        let proxied: Vec<String> = scope.first(ctx, "gzip_proxied").map(|d| d.args.clone()).unwrap_or_else(|| vec!["off".into()]);
        if !proxied.iter().any(|p| p == "any") {
            return;
        }
    }
    let vary = on(ctx, scope, "gzip_vary") || candidates.iter().any(|c| *c != Coding::Gzip);
    if vary && !resp.headers.get_all("vary").iter().any(|v| v.to_str().is_ok_and(|s| s.to_ascii_lowercase().contains("accept-encoding") || s.trim() == "*")) {
        let _ = resp.append_header("Vary", "Accept-Encoding");
    }
    if ctx.req.protocol == "HTTP/1.0" {
        return;
    }
    let Some(coding) = ctx.req.header("accept-encoding").and_then(|a| negotiate(a, &candidates)) else { return };
    let raw = scope.first(ctx, &format!("{}_comp_level", coding.directive())).and_then(|d| d.arg(0)).map(str::to_string);
    let level = raw.map(|v| Template::new(&v).eval(ctx)).and_then(|v| v.parse::<u32>().ok()).unwrap_or(coding.default_level()).clamp(1, coding.max_level());
    // unbuffered responses: compressed chunk by chunk with a flush after each (marker "!"), never a stored variant
    let flush = ctx.vars.contains_key(crate::proxy::pass::UNBUFFERED_VAR) || ct == "text/event-stream";
    if flush {
        let _ = resp.insert_header(MARKER, format!("{}:{level}!", coding.token()));
        return;
    }
    let key = ctx.static_key.as_ref().map(|k| {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        k.hash(&mut h);
        format!("|{:x}", h.finish())
    });
    let _ = resp.insert_header(MARKER, format!("{}:{level}{}", coding.token(), key.unwrap_or_default()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flushing_encoders_emit_every_chunk() {
        use std::io::Read;
        for coding in Coding::ALL {
            let mut f = Flushing::new(coding, coding.default_level()).unwrap();
            let mut out = Vec::new();
            let first = f.encode(b"data: one\n\n", false).unwrap();
            assert!(!first.is_empty(), "{coding:?}: the first chunk is not held back");
            out.extend_from_slice(&first);
            // what was sent so far already decodes to the first chunk
            let partial = match coding {
                Coding::Gzip => {
                    let mut v = Vec::new();
                    let _ = flate2::read::GzDecoder::new(&out[..]).read_to_end(&mut v);
                    v
                }
                Coding::Br => {
                    let mut v = Vec::new();
                    let _ = brotli::Decompressor::new(&out[..], 4096).read_to_end(&mut v);
                    v
                }
                Coding::Zstd => {
                    let mut v = Vec::new();
                    let _ = zstd::stream::read::Decoder::new(&out[..]).unwrap().read_to_end(&mut v);
                    v
                }
            };
            assert_eq!(partial, b"data: one\n\n", "{coding:?}");
            out.extend_from_slice(&f.encode(b"data: two\n\n", false).unwrap());
            out.extend_from_slice(&f.encode(b"", true).unwrap());
            let mut all = Vec::new();
            match coding {
                Coding::Gzip => flate2::read::GzDecoder::new(&out[..]).read_to_end(&mut all).map(|_| ()).unwrap(),
                Coding::Br => brotli::Decompressor::new(&out[..], 4096).read_to_end(&mut all).map(|_| ()).unwrap(),
                Coding::Zstd => all = zstd::decode_all(&out[..]).unwrap(),
            }
            assert_eq!(all, b"data: one\n\ndata: two\n\n", "{coding:?}");
        }
    }

    #[test]
    fn accept_encoding_negotiation() {
        let all = Coding::ALL;
        assert_eq!(negotiate("gzip, deflate, br, zstd", &all), Some(Coding::Br), "ties prefer br");
        assert_eq!(negotiate("gzip;q=1.0, br;q=0.5", &all), Some(Coding::Gzip), "highest q wins");
        assert_eq!(negotiate("br;q=0, gzip", &all), Some(Coding::Gzip), "q=0 refuses");
        assert_eq!(negotiate("*", &[Coding::Gzip]), Some(Coding::Gzip));
        assert_eq!(negotiate("*;q=0.5, zstd;q=0.8", &all), Some(Coding::Zstd));
        assert_eq!(negotiate("identity", &all), None);
        assert_eq!(negotiate("x-gzip", &all), Some(Coding::Gzip));
        assert_eq!(negotiate("br", &[Coding::Gzip]), None, "only the enabled codings");
        assert_eq!(negotiate("gzip;q=0.000", &all), None);
        assert_eq!(negotiate("gzip;q=bogus", &all), None, "an invalid q is 0");
        assert_eq!(negotiate("ZSTD, GZIP;Q=0.1", &all), Some(Coding::Zstd));
    }

    #[test]
    fn acceptable_representations() {
        assert!(accepts(Some("gzip, br"), "br") && !accepts(Some("gzip"), "br") && !accepts(None, "gzip"));
        assert!(accepts(None, "") && accepts(Some("gzip"), "identity") && !accepts(Some("identity;q=0"), ""));
        assert_eq!(best_accepted(Some("gzip, zstd")), "zstd");
        assert_eq!(best_accepted(Some("deflate")), "");
        assert_eq!(best_accepted(None), "");
    }

    #[test]
    fn never_recompress_types() {
        assert!(precompressed_type("image/png") && precompressed_type("application/zip") && precompressed_type("font/woff2"));
        assert!(!precompressed_type("image/svg+xml") && !precompressed_type("application/json") && !precompressed_type("text/css"));
    }

    #[test]
    fn encoders_round_trip() {
        let input = "hello hello hello hello hello hello hello hello ".repeat(50);
        for c in Coding::ALL {
            let mut e = c.algorithm().compressor(c.default_level()).unwrap();
            let mut out = e.encode(&input.as_bytes()[..100], false).unwrap().to_vec();
            out.extend_from_slice(&e.encode(&input.as_bytes()[100..], true).unwrap());
            assert!(out.len() < input.len() / 4, "{c:?} compressed {} bytes", out.len());
            let mut back = Vec::new();
            use std::io::Read;
            match c {
                Coding::Br => brotli::Decompressor::new(&out[..], 4096).read_to_end(&mut back).map(|_| ()).unwrap(),
                Coding::Zstd => back = zstd::decode_all(&out[..]).unwrap(),
                Coding::Gzip => flate2::read::GzDecoder::new(&out[..]).read_to_end(&mut back).map(|_| ()).unwrap(),
            }
            assert_eq!(back, input.as_bytes(), "{c:?}");
        }
    }
}
