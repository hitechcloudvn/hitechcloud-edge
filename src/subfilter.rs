//! classic `sub_filter`: streaming, ASCII case-insensitive literal replacement in response bodies.
//!
//! Applies when the Content-Type is in `sub_filter_types` (default text/html) and the body is not encoded.
//! `sub_filter_once on` (default) replaces each pattern once. Content-Length is dropped; Last-Modified is
//! removed and ETag made weak unless `sub_filter_last_modified on`. Runs before the gzip module.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use pingora::http::ResponseHeader;
use pingora::modules::http::{HttpModule, HttpModuleBuilder, Module};
use pingora::Result;

use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;

pub const MARKER: &str = "x-hitechcloud-edge-subfilter";

struct Rules {
    pats: Vec<(Vec<u8>, Vec<u8>)>,
    once: bool,
}

fn registry() -> &'static Mutex<HashMap<u64, Rules>> {
    static R: OnceLock<Mutex<HashMap<u64, Rules>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

static SEQ: AtomicU64 = AtomicU64::new(1);

pub struct Replacer {
    pats: Vec<(Vec<u8>, Vec<u8>)>,
    done: Vec<bool>,
    once: bool,
    carry: Vec<u8>,
    max: usize,
}

impl Replacer {
    fn new(pats: Vec<(Vec<u8>, Vec<u8>)>, once: bool) -> Self {
        let max = pats.iter().map(|p| p.0.len()).max().unwrap_or(1);
        let done = vec![false; pats.len()];
        Replacer { pats, done, once, carry: Vec::new(), max }
    }

    fn find(&self, hay: &[u8], from: usize) -> Option<(usize, usize)> {
        // earliest position; first listed pattern wins at the same position.
        let mut best: Option<(usize, usize)> = None;
        for (i, (p, _)) in self.pats.iter().enumerate() {
            if self.done[i] || p.is_empty() {
                continue;
            }
            if let Some(pos) = hay[from..].windows(p.len()).position(|w| w.eq_ignore_ascii_case(p)) {
                let pos = pos + from;
                if best.is_none_or(|(b, _)| pos < b) {
                    best = Some((pos, i));
                }
            }
        }
        best
    }

    pub fn feed(&mut self, data: &[u8], end: bool) -> Bytes {
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(data);
        let mut out = BytesMut::with_capacity(buf.len());
        let mut pos = 0;
        while let Some((at, i)) = self.find(&buf, pos) {
            out.extend_from_slice(&buf[pos..at]);
            out.extend_from_slice(&self.pats[i].1);
            pos = at + self.pats[i].0.len();
            if self.once {
                self.done[i] = true;
            }
        }
        // keep a tail that could be the start of a match split across chunks.
        let keep = if end || self.done.iter().all(|d| *d) { 0 } else { (self.max - 1).min(buf.len() - pos) };
        let cut = buf.len() - keep;
        out.extend_from_slice(&buf[pos..cut]);
        self.carry = buf[cut..].to_vec();
        out.freeze()
    }
}

pub struct SubFilter(Option<Replacer>);

#[async_trait]
impl HttpModule for SubFilter {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    async fn response_header_filter(&mut self, resp: &mut ResponseHeader, end: bool) -> Result<()> {
        let id = resp.headers.get(MARKER).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
        resp.remove_header(MARKER);
        let Some(rules) = id.and_then(|id| registry().lock().unwrap().remove(&id)) else { return Ok(()) };
        if end || resp.status.is_informational() {
            return Ok(());
        }
        self.0 = Some(Replacer::new(rules.pats, rules.once));
        Ok(())
    }

    fn response_body_filter(&mut self, body: &mut Option<Bytes>, end: bool) -> Result<()> {
        if let Some(r) = self.0.as_mut() {
            let data = body.take().unwrap_or_default();
            let out = r.feed(&data, end);
            *body = (!out.is_empty() || end).then_some(out);
        }
        Ok(())
    }
}

pub struct SubFilterBuilder;

impl HttpModuleBuilder for SubFilterBuilder {
    /// Runs before gzip (higher order runs earlier).
    fn order(&self) -> i16 {
        10
    }
    fn init(&self) -> Module {
        Box::new(SubFilter(None))
    }
}

pub fn mark(ctx: &mut Ctx, scope: &Scope, resp: &mut ResponseHeader) {
    let raw: Vec<(String, String)> = scope.get(ctx, "sub_filter").iter().filter_map(|d| Some((d.arg(0)?.to_string(), d.arg(1)?.to_string()))).collect();
    if raw.is_empty() || ctx.method == "HEAD" || resp.headers.get("content-encoding").is_some_and(|v| !v.is_empty()) {
        return;
    }
    if matches!(resp.status.as_u16(), 204 | 304) {
        return;
    }
    let ct = resp.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let types: Vec<String> = scope.first(ctx, "sub_filter_types").map(|d| d.args.clone()).unwrap_or_default();
    if !(ct == "text/html" || types.iter().any(|t| t == "*" || t.eq_ignore_ascii_case(&ct))) {
        return;
    }
    let once = scope.first(ctx, "sub_filter_once").and_then(|d| d.arg(0)) != Some("off");
    let keep_lm = scope.first(ctx, "sub_filter_last_modified").and_then(|d| d.arg(0)) == Some("on");
    let pats = raw.into_iter().map(|(p, r)| (Template::new(&p).eval(ctx).into_bytes(), Template::new(&r).eval(ctx).into_bytes())).collect();
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    {
        let mut reg = registry().lock().unwrap();
        if reg.len() > 65_536 {
            // responses aborted before their header filter ran never claim their rules.
            reg.clear();
        }
        reg.insert(id, Rules { pats, once });
    }
    resp.remove_header("content-length");
    if !keep_lm {
        resp.remove_header("last-modified");
        if let Some(e) = resp.headers.get("etag").and_then(|v| v.to_str().ok()).map(str::to_string) {
            if !e.starts_with("W/") {
                let _ = resp.insert_header("ETag", format!("W/{e}"));
            }
        }
    }
    let _ = resp.insert_header(MARKER, id.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_case() {
        let mut r = Replacer::new(vec![(b"<SCRIPT src=x>".to_vec(), b"[lazy]".to_vec())], true);
        let mut out = Vec::new();
        for chunk in [&b"aa<scr"[..], b"ipt SRC=x>bb<script src=x>cc"] {
            out.extend_from_slice(&r.feed(chunk, false));
        }
        out.extend_from_slice(&r.feed(b"", true));
        assert_eq!(String::from_utf8(out).unwrap(), "aa[lazy]bb<script src=x>cc");
    }

    #[test]
    fn many() {
        let mut r = Replacer::new(vec![(b"a".to_vec(), b"b".to_vec())], false);
        assert_eq!(&r.feed(b"aXa", true)[..], b"bXb");
    }
}
