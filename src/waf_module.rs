//! Response side of ModSecurity as a downstream module, so it covers every content path (proxy, FastCGI,
//! static, cache hits). Phase 3 (headers) may replace the response with the error page; phase 4 (body)
//! inspects up to SecResponseBodyLimit and only logs (the header is already on the wire).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::ResponseHeader;
use pingora::modules::http::{HttpModule, HttpModuleBuilder, Module};
use pingora::Result;

use crate::engine::request::Ctx;
use crate::waf::{registry, Intervention, Tx};

pub const MARKER: &str = "x-hitechcloud-edge-waf";
static SEQ: AtomicU64 = AtomicU64::new(1);

/// Runs response-header phase with the final headers; leaves the transaction for the body phase.
pub fn mark(ctx: &mut Ctx, resp: &mut ResponseHeader) {
    let Some(tx) = ctx.waf.clone() else { return };
    let headers: Vec<(String, String)> =
        resp.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let it = tx.lock().unwrap().response_headers(resp.status.as_u16(), &headers, &format!("HTTP/{}", ctx.req.protocol.trim_start_matches("HTTP/")));
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    {
        let mut reg = registry().lock().unwrap();
        if reg.len() > 65_536 {
            reg.clear();
        }
        reg.insert(id, tx);
    }
    let block = match it {
        Some(Intervention::Status(s)) => format!("{s}"),
        Some(Intervention::Redirect(s, u)) => {
            let _ = resp.insert_header("Location", u);
            format!("{s}")
        }
        None => String::new(),
    };
    let _ = resp.insert_header(MARKER, format!("{id};{block}"));
}

pub struct WafResponse {
    tx: Option<Arc<Mutex<Tx>>>,
    replace: Option<Bytes>,
}

#[async_trait]
impl HttpModule for WafResponse {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    async fn response_header_filter(&mut self, resp: &mut ResponseHeader, _end: bool) -> Result<()> {
        let Some(m) = resp.headers.get(MARKER).and_then(|v| v.to_str().ok()).map(str::to_string) else { return Ok(()) };
        resp.remove_header(MARKER);
        let (id, block) = m.split_once(';').unwrap_or((&m, ""));
        self.tx = id.parse::<u64>().ok().and_then(|id| registry().lock().unwrap().remove(&id));
        if let Ok(code) = block.parse::<u16>() {
            let body = crate::server::error_body(code).unwrap_or_default();
            let keep_loc = resp.headers.get("location").cloned();
            let mut fresh = ResponseHeader::build(code, None)?;
            fresh.insert_header("Server", "hitechcloud-edge")?;
            fresh.insert_header("Date", httpdate::fmt_http_date(std::time::SystemTime::now()))?;
            fresh.insert_header("Content-Type", "text/html")?;
            fresh.insert_header("Content-Length", body.len().to_string())?;
            if let Some(l) = keep_loc {
                fresh.insert_header("Location", l)?;
            }
            *resp = fresh;
            if let Some(t) = &self.tx {
                t.lock().unwrap().set_status(code);
            }
            self.replace = Some(Bytes::from(body));
        }
        Ok(())
    }

    fn response_body_filter(&mut self, body: &mut Option<Bytes>, end: bool) -> Result<()> {
        if let Some(r) = self.replace.as_ref() {
            *body = if r.is_empty() { None } else { Some(r.clone()) };
            self.replace = Some(Bytes::new());
            return Ok(());
        }
        if let Some(t) = &self.tx {
            t.lock().unwrap().response_body(body.as_deref().unwrap_or(&[]), end);
            if end {
                self.tx = None;
            }
        }
        Ok(())
    }
}

pub struct WafBuilder;

impl HttpModuleBuilder for WafBuilder {
    /// Sees the body before sub_filter/gzip (like ModSecurity-the classic server's position in the filter chain).
    fn order(&self) -> i16 {
        20
    }
    fn init(&self) -> Module {
        Box::new(WafResponse { tx: None, replace: None })
    }
}
