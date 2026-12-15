//! One HTTP/3 request stream presented to Pingora as a downstream session (`Session::Custom`), so that the
//! request runs through exactly the same `ProxyHttp` engine as HTTP/1.1 and HTTP/2 (phases, rewrite, WAF,
//! firewall, proxy, FastCGI, static files, logging).

use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http::{header, HeaderMap, HeaderName, HeaderValue};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::http::body_buffer::FixedBuffer;
use pingora::protocols::http::custom::server::Session as CustomSession;
use pingora::protocols::http::custom::CustomMessageWrite;
use pingora::protocols::http::HttpTask;
use pingora::protocols::l4::socket::SocketAddr;
use pingora::protocols::Digest;
use pingora::{Error, ErrorType, OrErr, Result};

pub type Stream = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Same limit as Pingora's H1/H2 retry buffer.
const RETRY_BUFFER: usize = 64 * 1024;

/// Stream errors: H3_INTERNAL_ERROR (abandoned response), H3_REQUEST_CANCELLED (shutdown).
const H3_INTERNAL_ERROR: h3::error::Code = h3::error::Code::H3_INTERNAL_ERROR;
/// How long [`H3Session::settle`] waits for the end of a request that normally has no body.
const SETTLE: Duration = Duration::from_millis(200);

/// h3's stream types are only touched through `&mut self`; this wrapper supplies the `Sync` bound Pingora's
/// session trait asks for without requiring it from the QUIC stream internals.
struct SyncStream(Stream);
// SAFETY: every access to the inner stream goes through `&mut SyncStream` (no `&self` method reads it), so
// sharing `&SyncStream` between threads cannot race.
unsafe impl Sync for SyncStream {}

pub struct H3Session {
    req: RequestHeader,
    stream: SyncStream,
    digest: Digest,
    client: SocketAddr,
    local: SocketAddr,
    /// A body chunk read ahead while probing for the end of the request (see [`H3Session::new`]).
    pending: Option<Bytes>,
    recv_done: bool,
    response: Option<ResponseHeader>,
    ended: bool,
    body_read: usize,
    body_sent: usize,
    retry: Option<FixedBuffer>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    drain_timeout: Option<Duration>,
}

/// Request header from the h3 request: version HTTP/3, `Host` from `:authority` when the client sent none
/// (H1 upstreams and the engine's `$host` need it; HTTP/3 clients normally send only `:authority`).
///
/// Ambiguous authorities are rejected (RFC 9114 §4.3.1, same rules as the HTTP/1.1 and HTTP/2
/// listeners; upstream advisory GHSA-mgg9-6xw2-jfgp): `Host` and `:authority` that differ (the virtual
/// host is chosen by `Host` while ModSecurity and the upstream would see `:authority`), several `Host`
/// fields, userinfo, or no authority at all.
pub fn request_header(req: http::Request<()>) -> Result<RequestHeader> {
    let (mut parts, _) = req.into_parts();
    parts.version = http::Version::HTTP_3;
    let mut hosts = parts.headers.get_all(header::HOST).iter();
    let (host, duplicate) = (hosts.next().cloned(), hosts.next().is_some());
    if duplicate {
        return Error::e_explain(ErrorType::InvalidHTTPHeader, "multiple Host header fields");
    }
    let authority = parts.uri.authority().map(|a| a.as_str().to_string());
    if host.as_ref().is_some_and(|h| h.as_bytes().contains(&b'@')) || authority.as_ref().is_some_and(|a| a.contains('@')) {
        return Error::e_explain(ErrorType::InvalidHTTPHeader, "userinfo in authority");
    }
    match (host, authority) {
        (Some(h), Some(a)) if h.as_bytes() != a.as_bytes() => {
            return Error::e_explain(ErrorType::InvalidHTTPHeader, "Host header differs from :authority");
        }
        (Some(_), _) => {}
        (None, Some(a)) => {
            let v = HeaderValue::from_str(&a).or_err(ErrorType::InvalidHTTPHeader, "invalid :authority")?;
            parts.headers.insert(header::HOST, v);
        }
        (None, None) => return Error::e_explain(ErrorType::InvalidHTTPHeader, "missing :authority and Host"),
    }
    Ok(RequestHeader::from(parts))
}

/// Connection-specific fields are not allowed in HTTP/3 (RFC 9114 §4.2).
pub fn strip_hop_headers(h: &mut ResponseHeader) {
    h.remove_header(&header::TRANSFER_ENCODING);
    h.remove_header(&header::CONNECTION);
    h.remove_header(&header::UPGRADE);
    h.remove_header(&HeaderName::from_static("keep-alive"));
    h.remove_header(&HeaderName::from_static("proxy-connection"));
}

impl H3Session {
    pub fn new(req: RequestHeader, stream: Stream, digest: Digest, client: std::net::SocketAddr, local: std::net::SocketAddr) -> H3Session {
        let mut s = H3Session {
            req,
            stream: SyncStream(stream),
            digest,
            client: SocketAddr::Inet(client),
            local: SocketAddr::Inet(local),
            pending: None,
            recv_done: false,
            response: None,
            ended: false,
            body_read: 0,
            body_sent: 0,
            retry: None,
            read_timeout: None,
            write_timeout: None,
            drain_timeout: None,
        };
        s.probe_end();
        s
    }

    /// A GET normally arrives as HEADERS + FIN in one packet. Look (without waiting) whether the request
    /// stream already ended, so `is_body_empty()` is exact and no `Transfer-Encoding: chunked` is invented
    /// for an upstream request that has no body.
    fn probe_end(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        match self.stream.0.poll_recv_data(&mut cx) {
            Poll::Ready(Ok(None)) => self.recv_done = true,
            Poll::Ready(Ok(Some(mut b))) => self.pending = Some(b.copy_to_bytes(b.remaining())),
            // errors surface again on the first real read
            Poll::Ready(Err(_)) | Poll::Pending => {}
        }
    }

    /// A request of a method that normally has no body (GET, HEAD, OPTIONS, DELETE, TRACE), without
    /// `Content-Length`, whose stream had not ended when the HEADERS frame was read: clients may send the FIN in
    /// a later packet (or a later STREAM frame). Wait for it a moment — bounded by [`SETTLE`] — so the upstream
    /// request is sent without an invented empty chunked body. Data or a late FIN is kept for the real reads.
    pub async fn settle(&mut self) {
        use http::Method;
        if self.recv_done || self.pending.is_some() || self.req.headers.contains_key(header::CONTENT_LENGTH) {
            return;
        }
        if !matches!(self.req.method, Method::GET | Method::HEAD | Method::OPTIONS | Method::DELETE | Method::TRACE) {
            return;
        }
        let stream = &mut self.stream.0;
        let r = tokio::time::timeout(SETTLE, std::future::poll_fn(|cx| stream.poll_recv_data(cx))).await;
        match r {
            Ok(Ok(None)) => self.recv_done = true,
            Ok(Ok(Some(mut b))) => self.pending = Some(b.copy_to_bytes(b.remaining())),
            // a timeout leaves the body to the normal reads; errors surface again on the first real read
            Ok(Err(_)) | Err(_) => {}
        }
    }

    fn content_length_zero(&self) -> bool {
        self.req.headers.get(header::CONTENT_LENGTH).is_some_and(|v| v.as_bytes() == b"0")
    }

    async fn recv(&mut self) -> Result<Option<Bytes>> {
        if let Some(b) = self.pending.take() {
            return Ok(Some(b));
        }
        if self.recv_done {
            return Ok(None);
        }
        let fut = self.stream.0.recv_data();
        let r = match self.read_timeout {
            Some(t) => match tokio::time::timeout(t, fut).await {
                Ok(r) => r,
                Err(_) => return Error::e_explain(ErrorType::ReadTimedout, format!("reading h3 request body, timeout {t:?}")),
            },
            None => fut.await,
        };
        match r {
            Ok(Some(mut b)) => Ok(Some(b.copy_to_bytes(b.remaining()))),
            Ok(None) => {
                self.recv_done = true;
                Ok(None)
            }
            Err(e) => Error::e_explain(ErrorType::ReadError, format!("reading h3 request body: {e}")),
        }
    }

    async fn timed<T>(t: Option<Duration>, what: &str, fut: impl std::future::Future<Output = std::result::Result<T, h3::error::StreamError>>) -> Result<T> {
        let r = match t {
            Some(t) => match tokio::time::timeout(t, fut).await {
                Ok(r) => r,
                Err(_) => return Error::e_explain(ErrorType::WriteTimedout, format!("{what}, timeout {t:?}")),
            },
            None => fut.await,
        };
        r.or_err(ErrorType::WriteError, "while writing h3 response to downstream").map_err(|mut e| {
            e.context = Some(what.to_string().into());
            e
        })
    }

    async fn send_header(&mut self, mut header: Box<ResponseHeader>, end: bool) -> Result<()> {
        if self.ended || self.response.is_some() {
            return Ok(());
        }
        // 1xx: Pingora's H2 session drops them too (only the final response is sent).
        if header.status.is_informational() {
            return Ok(());
        }
        header.insert_header(header::DATE, pingora::protocols::http::date::get_cached_date())?;
        strip_hop_headers(&mut header);
        let resp = http::Response::from_parts(header.as_owned_parts(), ());
        Self::timed(self.write_timeout, "writing h3 response header", self.stream.0.send_response(resp)).await?;
        self.response = Some(*header);
        if end {
            self.end_stream().await?;
        }
        Ok(())
    }

    async fn end_stream(&mut self) -> Result<()> {
        if self.ended {
            return Ok(());
        }
        self.ended = true;
        Self::timed(self.write_timeout, "finishing h3 response", self.stream.0.finish()).await
    }

    async fn send_body(&mut self, data: Bytes, end: bool) -> Result<()> {
        if self.ended {
            return Ok(());
        }
        if !data.is_empty() {
            let n = data.len();
            Self::timed(self.write_timeout, "writing h3 response body", self.stream.0.send_data(data)).await?;
            self.body_sent += n;
        }
        if end {
            self.end_stream().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl CustomSession for H3Session {
    fn req_header(&self) -> &RequestHeader {
        &self.req
    }

    fn req_header_mut(&mut self) -> &mut RequestHeader {
        &mut self.req
    }

    async fn read_body_bytes(&mut self) -> Result<Option<Bytes>> {
        let b = self.recv().await?;
        if let Some(b) = b.as_ref() {
            self.body_read += b.len();
            if let Some(r) = self.retry.as_mut() {
                r.write_to_buffer(b);
            }
        }
        Ok(b)
    }

    async fn drain_request_body(&mut self) -> Result<()> {
        let timeout = self.drain_timeout;
        let drain = async {
            while self.read_body_bytes().await?.is_some() {}
            Ok(())
        };
        match timeout {
            Some(t) => tokio::time::timeout(t, drain).await.unwrap_or_else(|_| Error::e_explain(ErrorType::ReadTimedout, "draining h3 request body")),
            None => drain.await,
        }
    }

    async fn write_response_header(&mut self, resp: Box<ResponseHeader>, end: bool) -> Result<()> {
        self.send_header(resp, end).await
    }

    async fn write_response_header_ref(&mut self, resp: &ResponseHeader, end: bool) -> Result<()> {
        self.send_header(Box::new(resp.clone()), end).await
    }

    async fn write_body(&mut self, data: Bytes, end: bool) -> Result<()> {
        self.send_body(data, end).await
    }

    async fn write_trailers(&mut self, trailers: HeaderMap) -> Result<()> {
        if self.ended {
            return Ok(());
        }
        Self::timed(self.write_timeout, "writing h3 trailers", self.stream.0.send_trailers(trailers)).await?;
        self.end_stream().await
    }

    async fn response_duplex_vec(&mut self, tasks: Vec<HttpTask>) -> Result<bool> {
        let mut end_stream = false;
        for task in tasks {
            end_stream = match task {
                HttpTask::Header(h, end) => {
                    self.send_header(h, end).await.map_err(|e| e.into_down())?;
                    end
                }
                HttpTask::Body(data, end) => {
                    if let Some(d) = data {
                        self.send_body(d, false).await.map_err(|e| e.into_down())?;
                    }
                    end
                }
                HttpTask::UpgradedBody(..) => return Error::e_explain(ErrorType::InternalError, "upgraded body on h3 server session"),
                HttpTask::Trailer(Some(t)) => {
                    if !self.ended {
                        Self::timed(self.write_timeout, "writing h3 trailers", self.stream.0.send_trailers(*t)).await.map_err(|e| e.into_down())?;
                    }
                    true
                }
                HttpTask::Trailer(None) | HttpTask::Done => true,
                HttpTask::Failed(e) => return Err(e),
            } || end_stream;
        }
        if end_stream {
            self.end_stream().await.map_err(|e| e.into_down())?;
        }
        Ok(end_stream)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    fn get_read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
    }

    fn get_write_timeout(&self) -> Option<Duration> {
        self.write_timeout
    }

    fn set_total_drain_timeout(&mut self, timeout: Option<Duration>) {
        self.drain_timeout = timeout;
    }

    fn get_total_drain_timeout(&self) -> Option<Duration> {
        self.drain_timeout
    }

    fn request_summary(&self) -> String {
        format!(
            "{} {}, Host: {}",
            self.req.method,
            self.req.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"),
            self.req.headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default()
        )
    }

    fn response_written(&self) -> Option<&ResponseHeader> {
        self.response.as_ref()
    }

    async fn shutdown(&mut self, _code: u32, _ctx: &str) {
        if !self.ended {
            self.ended = true;
            self.stream.0.stop_stream(H3_INTERNAL_ERROR);
        }
    }

    /// Reset the stream so the client cannot take a truncated response for a complete one.
    async fn abandon(&mut self, _ctx: &str) {
        if !self.ended {
            self.ended = true;
            self.stream.0.stop_stream(H3_INTERNAL_ERROR);
        }
    }

    fn is_body_done(&mut self) -> bool {
        (self.recv_done && self.pending.is_none()) || self.is_body_empty()
    }

    async fn finish(&mut self) -> Result<()> {
        self.end_stream().await
    }

    fn is_body_empty(&mut self) -> bool {
        self.body_read == 0 && self.pending.is_none() && (self.recv_done || self.content_length_zero())
    }

    /// Body, or — once it is complete — wait; Pingora races this against the upstream to notice a client
    /// that went away. h3 does not surface a peer reset of the response side here, so an idle request stream
    /// just waits (the write to the client fails instead).
    async fn read_body_or_idle(&mut self, no_body_expected: bool) -> Result<Option<Bytes>> {
        if no_body_expected || self.is_body_done() {
            return std::future::pending().await;
        }
        self.read_body_bytes().await
    }

    fn body_bytes_sent(&self) -> usize {
        self.body_sent
    }

    fn body_bytes_read(&self) -> usize {
        self.body_read
    }

    fn digest(&self) -> Option<&Digest> {
        Some(&self.digest)
    }

    fn digest_mut(&mut self) -> Option<&mut Digest> {
        Some(&mut self.digest)
    }

    fn client_addr(&self) -> Option<&SocketAddr> {
        Some(&self.client)
    }

    fn server_addr(&self) -> Option<&SocketAddr> {
        Some(&self.local)
    }

    fn pseudo_raw_h1_request_header(&self) -> Bytes {
        let mut s = format!("{} {} HTTP/1.1\r\n", self.req.method, self.req.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"));
        for (n, v) in &self.req.headers {
            s.push_str(n.as_str());
            s.push_str(": ");
            s.push_str(&String::from_utf8_lossy(v.as_bytes()));
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        Bytes::from(s)
    }

    fn enable_retry_buffering(&mut self) {
        if self.retry.is_none() {
            self.retry = Some(FixedBuffer::new(RETRY_BUFFER));
        }
    }

    fn retry_buffer_truncated(&self) -> bool {
        self.retry.as_ref().is_some_and(|r| r.is_truncated())
    }

    fn get_retry_buffer(&self) -> Option<Bytes> {
        self.retry.as_ref().and_then(|b| if b.is_truncated() { None } else { b.get_buffer() })
    }

    async fn finish_custom(&mut self) -> Result<()> {
        Ok(())
    }

    fn take_custom_message_reader(&mut self) -> Option<Box<dyn futures_util::Stream<Item = Result<Bytes>> + Unpin + Send + Sync + 'static>> {
        None
    }

    fn restore_custom_message_reader(&mut self, _reader: Box<dyn futures_util::Stream<Item = Result<Bytes>> + Unpin + Send + Sync + 'static>) -> Result<()> {
        Ok(())
    }

    fn take_custom_message_writer(&mut self) -> Option<Box<dyn CustomMessageWrite>> {
        None
    }

    fn restore_custom_message_writer(&mut self, _writer: Box<dyn CustomMessageWrite>) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_from_authority() {
        let req = http::Request::builder().method("GET").uri("https://Example.com:8443/a?b=1").body(()).unwrap();
        let h = request_header(req).unwrap();
        assert_eq!(h.version, http::Version::HTTP_3);
        assert_eq!(h.headers.get("host").unwrap(), "Example.com:8443");
        assert_eq!(h.uri.path_and_query().unwrap().as_str(), "/a?b=1");
    }

    #[test]
    fn matching_host_kept() {
        let req = http::Request::builder().method("GET").uri("https://a.example/").header("host", "a.example").body(()).unwrap();
        assert_eq!(request_header(req).unwrap().headers.get("host").unwrap(), "a.example");
    }

    #[test]
    fn ambiguous_authority_rejected() {
        // Host differs from :authority (vhost by Host, WAF / upstream by :authority).
        let req = http::Request::builder().method("GET").uri("https://a.example/").header("host", "b.example").body(()).unwrap();
        assert!(request_header(req).is_err());
        // Two Host fields.
        let req = http::Request::builder().method("GET").uri("/").header("host", "a.example").header("host", "b.example").body(()).unwrap();
        assert!(request_header(req).is_err());
        // Userinfo.
        let req = http::Request::builder().method("GET").uri("/").header("host", "u@a.example").body(()).unwrap();
        assert!(request_header(req).is_err());
        // Neither :authority nor Host.
        let req = http::Request::builder().method("GET").uri("/").body(()).unwrap();
        assert!(request_header(req).is_err());
        // Host alone (no :authority) is accepted.
        let req = http::Request::builder().method("GET").uri("/").header("host", "a.example").body(()).unwrap();
        assert_eq!(request_header(req).unwrap().headers.get("host").unwrap(), "a.example");
    }

    #[test]
    fn hop_headers_removed() {
        let mut h = ResponseHeader::build(200, None).unwrap();
        for n in ["Transfer-Encoding", "Connection", "Keep-Alive", "Upgrade", "Proxy-Connection"] {
            h.insert_header(n, "x").unwrap();
        }
        h.insert_header("Content-Type", "text/plain").unwrap();
        strip_hop_headers(&mut h);
        assert_eq!(h.headers.len(), 1);
        assert!(h.headers.contains_key("content-type"));
    }
}
