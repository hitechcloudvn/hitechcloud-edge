//! gRPC support of `grpc_pass`: the gRPC-Web bridge (`grpc_web on`, binary and base64 text), gRPC status
//! answers for upstream failures and the status of a finished call (metrics).
//!
//! gRPC-Web (github.com/grpc/grpc PROTOCOL-WEB): the client sends `application/grpc-web[+proto]` or
//! `application/grpc-web-text[+proto]` (base64) over HTTP/1.1 or HTTP/2; the upstream gets
//! `application/grpc[+proto]` over HTTP/2. The upstream trailers become a body frame flagged 0x80 at the end of
//! the response. In text mode, every chunk is encoded on its own (padded base64), so streamed messages are not
//! held back; a decoder of the client concatenates padded quanta.

use base64::Engine;
use bytes::{BufMut, Bytes, BytesMut};
use http::HeaderMap;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// gRPC status codes used by the edge.
pub const UNAVAILABLE: u8 = 14;
pub const DEADLINE_EXCEEDED: u8 = 4;

/// gRPC-Web mode of a request.
#[derive(Debug, Default)]
pub struct Web {
    /// `application/grpc-web-text`: base64 bodies.
    pub text: bool,
    /// request body: base64 characters not yet decoded (less than one quantum).
    carry: Vec<u8>,
    /// the content type sent to the client (`application/grpc-web…` with the upstream's suffix).
    pub client_type: String,
}

/// gRPC state of a `grpc_pass` request.
#[derive(Debug, Default)]
pub struct Call {
    pub web: Option<Web>,
    /// `grpc-status` of the call (headers of a Trailers-Only response, trailers, or an edge answer).
    pub status: Option<u8>,
}

impl Call {
    /// Upstream response header of the call: the status of a Trailers-Only response, and the gRPC-Web content type
    /// (a response that is not gRPC is passed on as it is).
    pub fn response_header(&mut self, resp: &mut pingora::http::ResponseHeader) {
        if let Some(s) = status_of(&resp.headers) {
            self.status = Some(s);
        }
        let ct = resp.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        if let Some(w) = self.web.as_mut() {
            if ct.starts_with("application/grpc") {
                w.client_type = to_web_type(&ct, w.text);
                let _ = resp.insert_header("Content-Type", w.client_type.clone());
                resp.remove_header("content-length");
            } else {
                self.web = None;
            }
        }
    }
}

/// `Content-Type` of a gRPC-Web request: Some(text mode), None = not gRPC-Web.
pub fn web_kind(content_type: &str) -> Option<bool> {
    let ct = content_type.trim().to_ascii_lowercase();
    if ct.starts_with("application/grpc-web-text") {
        Some(true)
    } else if ct.starts_with("application/grpc-web") {
        Some(false)
    } else {
        None
    }
}

/// `application/grpc-web[-text][+fmt][;params]` → `application/grpc[+fmt][;params]`.
pub fn to_grpc_type(content_type: &str) -> String {
    let ct = content_type.trim();
    let lower = ct.to_ascii_lowercase();
    let rest = if lower.starts_with("application/grpc-web-text") {
        &ct["application/grpc-web-text".len()..]
    } else if lower.starts_with("application/grpc-web") {
        &ct["application/grpc-web".len()..]
    } else {
        return ct.to_string();
    };
    format!("application/grpc{rest}")
}

/// `application/grpc[+fmt]` of the upstream → the gRPC-Web type for the client.
pub fn to_web_type(content_type: &str, text: bool) -> String {
    let rest = content_type.strip_prefix("application/grpc").unwrap_or("");
    format!("application/grpc-web{}{rest}", if text { "-text" } else { "" })
}

impl Web {
    pub fn new(text: bool) -> Self {
        Web { text, carry: Vec::new(), client_type: if text { "application/grpc-web-text+proto".into() } else { "application/grpc-web+proto".into() } }
    }

    /// Request body chunk of the client → bytes for the upstream (text mode: base64-decoded by whole
    /// quanta; padded quanta may appear in the middle). Err = invalid base64.
    pub fn request_chunk(&mut self, data: &[u8], end: bool) -> Result<Bytes, String> {
        if !self.text {
            return Ok(Bytes::copy_from_slice(data));
        }
        self.carry.extend(data.iter().copied().filter(|b| !b.is_ascii_whitespace()));
        let whole = if end { self.carry.len() } else { self.carry.len() / 4 * 4 };
        if end && whole % 4 != 0 {
            return Err("truncated base64 request body".into());
        }
        let mut out = BytesMut::with_capacity(whole / 4 * 3);
        for q in self.carry[..whole].chunks(4) {
            let mut buf = [0u8; 3];
            let n = B64.decode_slice(q, &mut buf).map_err(|e| format!("invalid base64 request body: {e}"))?;
            out.put_slice(&buf[..n]);
        }
        self.carry.drain(..whole);
        Ok(out.freeze())
    }

    /// Response body chunk of the upstream → bytes for the client.
    pub fn response_chunk(&self, data: &[u8]) -> Bytes {
        if self.text && !data.is_empty() {
            Bytes::from(B64.encode(data))
        } else {
            Bytes::copy_from_slice(data)
        }
    }

    /// Upstream trailers → the gRPC-Web trailer frame (0x80, 4-byte length, `name:value\r\n` lines).
    pub fn trailer_frame(&self, trailers: &HeaderMap) -> Bytes {
        let mut lines = Vec::new();
        for (k, v) in trailers.iter() {
            lines.extend_from_slice(k.as_str().as_bytes());
            lines.extend_from_slice(b":");
            lines.extend_from_slice(v.as_bytes());
            lines.extend_from_slice(b"\r\n");
        }
        let mut f = BytesMut::with_capacity(5 + lines.len());
        f.put_u8(0x80);
        f.put_u32(lines.len() as u32);
        f.put_slice(&lines);
        self.response_chunk(&f)
    }
}

/// `grpc-status` value of a header map.
pub fn status_of(h: &HeaderMap) -> Option<u8> {
    h.get("grpc-status").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u8>().ok())
}

/// gRPC status for a failed upstream (HTTP status the edge would have answered with).
pub fn status_for(http: u16) -> (u8, &'static str) {
    match http {
        504 => (DEADLINE_EXCEEDED, "upstream timed out"),
        _ => (UNAVAILABLE, "upstream unavailable"),
    }
}

/// Trailers of a gRPC error answer.
pub fn error_trailers(code: u8, message: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("grpc-status", http::HeaderValue::from(code as u16));
    if let Ok(v) = http::HeaderValue::from_str(message) {
        h.insert("grpc-message", v);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_types() {
        assert_eq!(web_kind("application/grpc-web+proto"), Some(false));
        assert_eq!(web_kind("application/grpc-web"), Some(false));
        assert_eq!(web_kind("Application/gRPC-Web-Text+proto"), Some(true));
        assert_eq!(web_kind("application/grpc"), None);
        assert_eq!(web_kind("text/html"), None);
        assert_eq!(to_grpc_type("application/grpc-web+proto"), "application/grpc+proto");
        assert_eq!(to_grpc_type("application/grpc-web-text"), "application/grpc");
        assert_eq!(to_grpc_type("application/grpc-web-text+json; charset=utf-8"), "application/grpc+json; charset=utf-8");
        assert_eq!(to_web_type("application/grpc+proto", false), "application/grpc-web+proto");
        assert_eq!(to_web_type("application/grpc", true), "application/grpc-web-text");
    }

    #[test]
    fn text_request_decoding_across_chunks_and_padding() {
        let mut w = Web::new(true);
        let a = B64.encode(b"\x00\x00\x00\x00\x02hi");
        let b = B64.encode(b"xyz!");
        // split in the middle of quanta; a padded quantum in the middle of the stream
        let all = format!("{a}{b}");
        let mut out = Vec::new();
        for part in [&all[..3], &all[3..9], &all[9..]] {
            out.extend_from_slice(&w.request_chunk(part.as_bytes(), false).unwrap());
        }
        out.extend_from_slice(&w.request_chunk(b"", true).unwrap());
        assert_eq!(out, b"\x00\x00\x00\x00\x02hixyz!");
        let mut w = Web::new(true);
        assert!(w.request_chunk(b"abc", true).is_err());
        let mut w = Web::new(true);
        assert!(w.request_chunk(b"a*c=", false).is_err());
        let mut w = Web::new(false);
        assert_eq!(&w.request_chunk(b"raw", false).unwrap()[..], b"raw");
    }

    #[test]
    fn trailer_frame_binary_and_text() {
        let mut t = HeaderMap::new();
        t.insert("grpc-status", "0".parse().unwrap());
        t.insert("grpc-message", "ok".parse().unwrap());
        let f = Web::new(false).trailer_frame(&t);
        let body = b"grpc-status:0\r\ngrpc-message:ok\r\n";
        assert_eq!(f[0], 0x80);
        assert_eq!(u32::from_be_bytes([f[1], f[2], f[3], f[4]]) as usize, body.len());
        assert_eq!(&f[5..], body);
        let txt = Web::new(true).trailer_frame(&t);
        assert_eq!(B64.decode(&txt[..]).unwrap(), f.to_vec());
        assert_eq!(status_of(&t), Some(0));
    }

    #[test]
    fn error_statuses() {
        assert_eq!(status_for(502).0, UNAVAILABLE);
        assert_eq!(status_for(504).0, DEADLINE_EXCEEDED);
        let t = error_trailers(14, "upstream unavailable");
        assert_eq!(status_of(&t), Some(14));
        assert_eq!(t.get("grpc-message").unwrap(), "upstream unavailable");
    }
}
