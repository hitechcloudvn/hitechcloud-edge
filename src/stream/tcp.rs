//! TCP sessions of a stream server: access rules, connection limits, `ssl_preread`, peer selection with
//! `proxy_next_upstream`, PROXY protocol to the upstream, then a byte pump with the `proxy_timeout` idle limit.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::preread::{self, Preread};
use super::{render, var, Server, Session, Stream};
use crate::proxy::upstream::{Pick, RetryReason};

/// An upstream connection (TCP or unix socket).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Connection ids of stream sessions ($connection).
pub static SEQ: AtomicU64 = AtomicU64::new(1);

/// The application of one stream TCP listening socket.
pub struct App {
    pub stream: Arc<Stream>,
    pub server: Arc<Server>,
}

/// Decrements the active-session gauge when the session ends (even on a panic).
struct Active<'a>(&'a AtomicU64);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl pingora::apps::ServerApp for App {
    async fn process_new(self: &Arc<Self>, mut io: pingora::protocols::Stream, _shutdown: &ShutdownWatch) -> Option<pingora::protocols::Stream> {
        let srv = &self.server;
        let digest = io.get_socket_digest();
        let inet = |a: Option<&pingora::protocols::l4::socket::SocketAddr>| a.and_then(|a| a.as_inet().copied());
        let peer = digest.as_ref().and_then(|d| inet(d.peer_addr())).unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let local = digest.as_ref().and_then(|d| inet(d.local_addr())).unwrap_or_else(|| srv.listens[0].addr);
        let mut s = Session::new(SEQ.fetch_add(1, Ordering::Relaxed), false, peer, local);
        if let Some(pp) = digest.as_ref().and_then(|d| d.extensions.get::<crate::proxyproto::ProxyAddr>().map(|p| *p)) {
            // the address announced by the load balancer in front is the client
            s.proxy_protocol = Some(pp);
            s.client = pp.src;
        }
        if let Some(t) = io.get_ssl_digest() {
            s.ssl_server_name = t.sni.clone().unwrap_or_default();
            s.ssl_protocol = t.version.to_string();
            s.ssl_cipher = t.cipher.to_string();
        }
        srv.stats.connections.fetch_add(1, Ordering::Relaxed);
        srv.stats.active.fetch_add(1, Ordering::Relaxed);
        let _active = Active(&srv.stats.active);
        s.status = self.session(&mut io, &mut s).await;
        srv.stats.finish(s.status, s.received, s.sent);
        srv.log(&self.stream, &s);
        let _ = AsyncWriteExt::shutdown(&mut io).await;
        None
    }
}

impl App {
    /// Runs one session; returns its status (200 ok, 400 bad preread, 403 denied, 500 internal, 502 no upstream,
    /// 503 limited).
    async fn session(&self, io: &mut pingora::protocols::Stream, s: &mut Session) -> u16 {
        let (st, srv) = (&*self.stream, &*self.server);
        if !srv.allowed(s.client.ip()) {
            return 403;
        }
        let Some(_guard) = srv.acquire(st, s) else { return 503 };
        if let Some(text) = &srv.ret {
            let text = render(text, &mut |n| var(st, s, n, 0));
            return match io.write_all(text.as_bytes()).await {
                Ok(()) => {
                    let _ = io.flush().await;
                    s.sent = text.len() as u64;
                    200
                }
                Err(_) => 500,
            };
        }
        // ClientHello bytes read for ssl_preread are forwarded to the upstream first.
        let mut first = Vec::new();
        if srv.preread {
            match tokio::time::timeout(srv.preread_timeout, read_hello(io, &mut first)).await {
                Ok(Ok(h)) => s.hello = h,
                Ok(Err(_)) => return 400,
                // classic: a preread timeout ends the session
                Err(_) => return 400,
            }
            s.received = first.len() as u64;
        }
        let Some(pass) = &srv.pass else { return 500 };
        let target = if pass.contains('$') { render(pass, &mut |n| var(st, s, n, 0)) } else { pass.clone() };
        if target.is_empty() {
            return 502;
        }
        let up = match st.upstreams.get(&target) {
            Ok(u) => u,
            Err(e) => {
                log::error!("stream {}: proxy_pass \"{target}\": {e}", srv.name);
                return 502;
            }
        };
        let key = up.hash_key_src.as_deref().map(|k| render(k, &mut |n| var(st, s, n, 0)));
        let peers = up.peers().len().max(1);
        let tries = if !srv.next_upstream {
            1
        } else if srv.tries == 0 {
            peers
        } else {
            srv.tries
        };
        let deadline = (!srv.next_timeout.is_zero()).then(|| Instant::now() + srv.next_timeout);
        let mut tried: Vec<SocketAddr> = Vec::new();
        let mut conn: Option<(Box<dyn Io>, Arc<crate::proxy::upstream::Peer>)> = None;
        for attempt in 0..tries {
            if attempt > 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            let pick = Pick { client: s.client.ip(), key: key.as_deref(), route: None };
            let Some(peer) = up.select(&pick, &tried) else { break };
            tried.push(peer.addr);
            peer.requests.fetch_add(1, Ordering::Relaxed);
            let t0 = Instant::now();
            s.upstream_addr.push(peer.label());
            match tokio::time::timeout(srv.connect_timeout, connect(peer.addr)).await {
                Ok(Ok(c)) => {
                    s.upstream_connect_ms.push(t0.elapsed().as_millis());
                    peer.report_success();
                    conn = Some((c, peer));
                    break;
                }
                Ok(Err(e)) => {
                    log::error!("stream {}: connect() to {} failed: {e}", srv.name, peer.label());
                    peer.report_failure();
                    if attempt + 1 < tries {
                        up.retries.retried(RetryReason::Error);
                    }
                }
                Err(_) => {
                    log::error!("stream {}: upstream {} timed out while connecting", srv.name, peer.label());
                    peer.report_failure();
                    if attempt + 1 < tries {
                        up.retries.retried(RetryReason::Timeout);
                    }
                }
            }
        }
        let Some((mut upc, peer)) = conn else { return 502 };
        peer.active.fetch_add(1, Ordering::Relaxed);
        let _peer_active = Active(&peer.active);
        if let Some(v) = srv.send_proxy_protocol {
            let h = crate::proxyproto::header(v, s.client, s.proxy_protocol.map(|p| p.dst).unwrap_or(s.local), false);
            if upc.write_all(&h).await.is_err() {
                return 502;
            }
            s.upstream_sent += h.len() as u64;
        }
        if !first.is_empty() {
            if upc.write_all(&first).await.is_err() {
                return 502;
            }
            s.upstream_sent += first.len() as u64;
        }
        let _ = upc.flush().await;
        let (up_bytes, down_bytes) = pump(io, &mut upc, srv.timeout).await;
        s.received += up_bytes;
        s.upstream_sent += up_bytes;
        s.sent += down_bytes;
        s.upstream_received += down_bytes;
        200
    }
}

/// Reads until the ClientHello is complete (or the stream is not TLS). Bytes read are left in `buf`.
async fn read_hello(io: &mut pingora::protocols::Stream, buf: &mut Vec<u8>) -> std::io::Result<Option<preread::Hello>> {
    let mut chunk = [0u8; 4096];
    loop {
        match preread::parse(buf) {
            Preread::Hello(h) => return Ok(Some(h)),
            Preread::NotTls => return Ok(None),
            Preread::Incomplete if buf.len() >= preread::MAX_HELLO => return Ok(None),
            Preread::Incomplete => {}
        }
        let n = io.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn connect(addr: SocketAddr) -> std::io::Result<Box<dyn Io>> {
    if let Some(path) = crate::proxy::upstream::unix_path(&addr) {
        return Ok(Box::new(tokio::net::UnixStream::connect(path).await?));
    }
    let c = tokio::net::TcpStream::connect(addr).await?;
    let _ = c.set_nodelay(true);
    Ok(Box::new(c))
}

/// Copies both ways until both sides are closed or nothing moves for `idle`. Returns (client→upstream,
/// upstream→client) byte counts. A side that closes its write half gets the other side's write half closed
/// (half-close is passed on).
pub async fn pump<A, B>(a: &mut A, b: &mut B, idle: Duration) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut ba = vec![0u8; 16 * 1024];
    let mut bb = vec![0u8; 16 * 1024];
    let (mut a_done, mut b_done) = (false, false);
    let (mut ab, mut ba_n) = (0u64, 0u64);
    while !(a_done && b_done) {
        tokio::select! {
            r = a.read(&mut ba), if !a_done => match r {
                Ok(0) | Err(_) => {
                    a_done = true;
                    let _ = b.shutdown().await;
                }
                Ok(n) => {
                    if b.write_all(&ba[..n]).await.is_err() || b.flush().await.is_err() {
                        break;
                    }
                    ab += n as u64;
                }
            },
            r = b.read(&mut bb), if !b_done => match r {
                Ok(0) | Err(_) => {
                    b_done = true;
                    let _ = a.shutdown().await;
                }
                Ok(n) => {
                    if a.write_all(&bb[..n]).await.is_err() || a.flush().await.is_err() {
                        break;
                    }
                    ba_n += n as u64;
                }
            },
            _ = tokio::time::sleep(idle) => break,
        }
    }
    (ab, ba_n)
}
