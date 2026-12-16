// Copyright 2026 HiTechCloud
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! hitechcloud-edge: HTTP/1.1 `Upgrade: h2c` (RFC 7540 §3.2) on cleartext listeners.
//!
//! The first request of a connection that asks for `h2c` (with `Connection: Upgrade, HTTP2-Settings` and one
//! `HTTP2-Settings` field) and has no body is answered `101 Switching Protocols`; the connection then speaks HTTP/2
//! and the request becomes stream 1. The HTTP/2 server sees the client preface, the client's first SETTINGS frame
//! and then a HEADERS frame for stream 1 built from the HTTP/1.1 request (HPACK literals without indexing, so the
//! header tables of both sides stay as they are) with END_STREAM: the request is served like any other HTTP/2
//! request. Requests with a body, later requests of the connection and malformed upgrades stay HTTP/1.1 (the
//! upgrade is optional for the server).

use crate::protocols::http::v1::server::HttpSession;
use crate::protocols::raw_connect::ProxyDigest;
use crate::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl, Stream,
    TimingDigest, UniqueID, UniqueIDType,
};
use async_trait::async_trait;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Largest header block sent as one HEADERS frame (the initial SETTINGS_MAX_FRAME_SIZE).
const MAX_FRAME: usize = 16_384;
const SWITCHING: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

/// Fields of the HTTP/1.1 request that are not passed to HTTP/2 (connection-specific, RFC 9113 §8.2.2).
const HOP: &[&str] = &[
    "connection",
    "upgrade",
    "http2-settings",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "host",
];

fn has_token(s: &HttpSession, name: &str, token: &str) -> bool {
    s.req_header()
        .headers
        .get_all(name)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .any(|t| t.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

/// The HPACK header block of stream 1 for an upgrade request, or None when this request is not upgraded.
pub(crate) fn upgrade_block(s: &mut HttpSession) -> Option<Vec<u8>> {
    let req = s.req_header();
    if req.version != http::Version::HTTP_11 || req.method == http::Method::CONNECT {
        return None;
    }
    if !has_token(s, "upgrade", "h2c")
        || !has_token(s, "connection", "upgrade")
        || !has_token(s, "connection", "http2-settings")
        || s.req_header().headers.get_all("http2-settings").iter().count() != 1
    {
        return None;
    }
    if !s.is_body_empty() || s.preread_len() > 0 {
        return None;
    }
    let req = s.req_header();
    let authority = req
        .headers
        .get(http::header::HOST)
        .map(|v| v.as_bytes().to_vec())
        .or_else(|| req.uri.authority().map(|a| a.as_str().as_bytes().to_vec()))?;
    // origin-form: the raw target as sent (bytes the URI type would escape stay as they are)
    let path = if req.uri.scheme().is_some() || req.raw_path().is_empty() {
        req.uri.path_and_query().map(|p| p.as_str().as_bytes().to_vec()).unwrap_or_else(|| b"/".to_vec())
    } else {
        req.raw_path().to_vec()
    };
    let mut block = Vec::with_capacity(256);
    literal(&mut block, b":method", req.method.as_str().as_bytes());
    literal(&mut block, b":scheme", b"http");
    literal(&mut block, b":authority", &authority);
    literal(&mut block, b":path", &path);
    for (name, value) in req.headers.iter() {
        let n = name.as_str();
        if HOP.contains(&n) {
            continue;
        }
        literal(&mut block, n.as_bytes(), value.as_bytes());
    }
    (block.len() <= MAX_FRAME).then_some(block)
}

/// HPACK literal header field without indexing, new name (RFC 7541 §6.2.2), no Huffman coding.
fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.push(0x00);
    integer(out, 0x00, 7, name.len());
    out.extend_from_slice(name);
    integer(out, 0x00, 7, value.len());
    out.extend_from_slice(value);
}

/// HPACK integer with an `n`-bit prefix (RFC 7541 §5.1).
fn integer(out: &mut Vec<u8>, flags: u8, n: u8, mut v: usize) {
    let max = (1usize << n) - 1;
    if v < max {
        out.push(flags | v as u8);
        return;
    }
    out.push(flags | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v % 128 + 128) as u8);
        v /= 128;
    }
    out.push(v as u8);
}

/// HEADERS frame of stream 1 with END_STREAM | END_HEADERS.
fn headers_frame(block: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + block.len());
    let len = block.len() as u32;
    f.extend_from_slice(&len.to_be_bytes()[1..]);
    f.push(0x1);
    f.push(0x1 | 0x4);
    f.extend_from_slice(&1u32.to_be_bytes());
    f.extend_from_slice(block);
    f
}

/// Answers 101 on `stream`, reads the client preface and its first SETTINGS frame, and returns the stream with
/// these bytes and the HEADERS frame of stream 1 to be read first. None = the client did not follow up with HTTP/2
/// (the connection is dropped).
pub(crate) async fn switch(mut stream: Stream, block: Vec<u8>, wait: Duration) -> Option<Stream> {
    stream.write_all(SWITCHING).await.ok()?;
    stream.flush().await.ok()?;
    let mut head = vec![0u8; PREFACE.len() + 9];
    let read = async {
        stream.read_exact(&mut head).await?;
        let len = u32::from_be_bytes([0, head[PREFACE.len()], head[PREFACE.len() + 1], head[PREFACE.len() + 2]]) as usize;
        let mut payload = vec![0u8; len.min(MAX_FRAME)];
        if len <= MAX_FRAME {
            stream.read_exact(&mut payload).await?;
        }
        Ok::<_, std::io::Error>((len, payload))
    };
    let (len, payload) = tokio::time::timeout(wait, read).await.ok()?.ok()?;
    let frame = &head[PREFACE.len()..];
    // the first frame after the preface must be a SETTINGS frame of stream 0 (RFC 9113 §3.4)
    if &head[..PREFACE.len()] != PREFACE || frame[3] != 0x4 || frame[4] & 0x1 != 0 || frame[5..9] != [0, 0, 0, 0] || len > MAX_FRAME {
        return None;
    }
    let mut prefix = head;
    prefix.extend_from_slice(&payload);
    prefix.extend_from_slice(&headers_frame(&block));
    Some(Box::new(Prefixed { inner: stream, prefix, pos: 0 }))
}

/// A stream whose first reads return `prefix`.
#[derive(Debug)]
struct Prefixed {
    inner: Stream,
    prefix: Vec<u8>,
    pos: usize,
}

impl AsyncRead for Prefixed {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[async_trait]
impl Shutdown for Prefixed {
    async fn shutdown(&mut self) {
        <dyn crate::protocols::IO as Shutdown>::shutdown(self.inner.as_mut()).await
    }
}

impl UniqueID for Prefixed {
    fn id(&self) -> UniqueIDType {
        self.inner.id()
    }
}

impl Ssl for Prefixed {}

impl GetTimingDigest for Prefixed {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        self.inner.get_timing_digest()
    }
    fn get_read_pending_time(&self) -> Duration {
        self.inner.get_read_pending_time()
    }
    fn get_write_pending_time(&self) -> Duration {
        self.inner.get_write_pending_time()
    }
}

impl GetProxyDigest for Prefixed {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        self.inner.get_proxy_digest()
    }
}

impl GetSocketDigest for Prefixed {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.inner.get_socket_digest()
    }
}

impl Peek for Prefixed {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpack_integers() {
        let mut v = Vec::new();
        integer(&mut v, 0, 7, 10);
        assert_eq!(v, [10]);
        let mut v = Vec::new();
        integer(&mut v, 0, 5, 1337);
        assert_eq!(v, [31, 154, 10]);
        let mut v = Vec::new();
        integer(&mut v, 0, 7, 127);
        assert_eq!(v, [127, 0]);
    }

    #[test]
    fn frame_layout() {
        let f = headers_frame(&[1, 2, 3]);
        assert_eq!(f, [0, 0, 3, 1, 5, 0, 0, 0, 1, 1, 2, 3]);
    }
}
