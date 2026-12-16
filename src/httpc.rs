//! Small HTTP client for the edge's own outgoing requests (forward_auth, JWKS, OTLP export, ext_authz, ext_proc): HTTP/1.1 and HTTP/2
//! (ALPN over TLS, prior knowledge for `h2c`), TLS verified against the system trust store, bounded response
//! bodies, a deadline per request.

use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};

type Connector = hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;
pub type Client = hyper_util::client::legacy::Client<Connector, Full<Bytes>>;

/// A response: status, headers, body.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Bytes,
    /// Trailer fields (gRPC status).
    pub trailers: Option<http::HeaderMap>,
}

fn connector(h2_only: bool) -> Result<Connector, String> {
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(Duration::from_secs(10)));
    let b = hyper_rustls::HttpsConnectorBuilder::new().with_native_roots().map_err(|e| format!("system trust store: {e}"))?.https_or_http();
    Ok(if h2_only { b.enable_http2().wrap_connector(http) } else { b.enable_http1().enable_http2().wrap_connector(http) })
}

/// Shared client: HTTP/1.1, or HTTP/2 when the TLS server selects it.
pub fn client() -> Result<&'static Client, String> {
    static C: OnceLock<Result<Client, String>> = OnceLock::new();
    C.get_or_init(|| {
        let c = connector(false)?;
        Ok(hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).pool_idle_timeout(Duration::from_secs(60)).build(c))
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// Shared HTTP/2-only client (gRPC: prior knowledge over plain TCP, ALPN h2 over TLS).
pub fn h2_client() -> Result<&'static Client, String> {
    static C: OnceLock<Result<Client, String>> = OnceLock::new();
    C.get_or_init(|| {
        let c = connector(true)?;
        Ok(hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .http2_only(true)
            .pool_idle_timeout(Duration::from_secs(60))
            .build(c))
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// Body of a streamed request (gRPC bidirectional streams of `ext_proc`).
pub type StreamBody = http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;
pub type StreamClient = hyper_util::client::legacy::Client<Connector, StreamBody>;

/// Shared HTTP/2-only client with streamed request bodies (prior knowledge over plain TCP, ALPN h2 over TLS).
pub fn h2_stream_client() -> Result<&'static StreamClient, String> {
    static C: OnceLock<Result<StreamClient, String>> = OnceLock::new();
    C.get_or_init(|| {
        let c = connector(true)?;
        Ok(hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .http2_only(true)
            .pool_idle_timeout(Duration::from_secs(60))
            .build(c))
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// One request; the response body is read up to `max_body` bytes (larger = error).
pub async fn send(client: &Client, req: http::Request<Full<Bytes>>, timeout: Duration, max_body: usize) -> Result<Response, String> {
    let what = format!("{} {}", req.method(), redact(&req.uri().to_string()));
    let run = async {
        let resp = client.request(req).await.map_err(|e| format!("{what}: {}", error_chain(&e)))?;
        let (parts, body) = resp.into_parts();
        let collected = Limited::new(body, max_body).collect().await.map_err(|e| format!("{what}: response body: {e}"))?;
        let trailers = collected.trailers().cloned();
        Ok(Response { status: parts.status.as_u16(), headers: parts.headers, body: collected.to_bytes(), trailers })
    };
    tokio::time::timeout(timeout, run).await.map_err(|_| format!("{what}: timed out after {}s", timeout.as_secs_f32()))?
}

/// `scheme://host/path` of a URL for messages (no query string, no user info).
pub fn redact(url: &str) -> String {
    let no_query = url.split(['?', '#']).next().unwrap_or(url);
    match no_query.split_once("://") {
        Some((s, rest)) => {
            let rest = rest.split_once('@').filter(|(u, _)| !u.contains('/')).map(|(_, r)| r).unwrap_or(rest);
            format!("{s}://{rest}")
        }
        None => no_query.to_string(),
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn redaction() {
        assert_eq!(super::redact("https://user:pw@auth.example.com/v?token=x"), "https://auth.example.com/v");
        assert_eq!(super::redact("http://a/b#f"), "http://a/b");
    }
}
