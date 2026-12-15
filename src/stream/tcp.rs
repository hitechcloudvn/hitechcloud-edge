//! TCP sessions of a stream server: access rules, connection limits, module hooks, `ssl_preread`, peer selection
//! with `proxy_next_upstream`, PROXY protocol and TLS (`proxy_ssl`) to the upstream, then a byte pump with the
//! `proxy_timeout` idle limit and the `proxy_upload_rate` / `proxy_download_rate` bandwidth limits.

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

/// Releases the peer (active-session count) when the session ends.
struct Release<'a>(&'a crate::proxy::upstream::Peer);

impl Drop for Release<'_> {
    fn drop(&mut self) {
        self.0.release();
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
        if let Some(h) = &srv.hooks {
            let (status, received, sent) = (s.status, s.received, s.sent);
            h.close(&mut super::Hooked { st: &self.stream, s: &mut s }, status, received, sent);
        }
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
        if let Some(h) = &srv.hooks {
            if !h.connect(&mut super::Hooked { st, s }).await {
                return 403;
            }
        }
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
        // circuit_breaker max_retries: a session holds one retry slot of the group from its first retry on
        let mut retry_slot = None;
        for attempt in 0..tries {
            if attempt > 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            if attempt > 0 && !crate::proxy::outlier::RetrySlot::take(&up, &mut retry_slot) {
                up.retries.limited(crate::proxy::pass::Limit::CircuitBreaker);
                break;
            }
            let pick = Pick { client: s.client.ip(), key: key.as_deref(), route: None };
            // the slot is taken here (atomically) and released on a failed attempt or at the session end
            let Ok(peer) = up.reserve(&pick, &tried).await else { break };
            tried.push(peer.addr);
            peer.requests.fetch_add(1, Ordering::Relaxed);
            let t0 = Instant::now();
            s.upstream_addr.push(peer.label());
            let bind = srv.bind.as_ref().and_then(|b| {
                let v = if b.addr.contains('$') { render(&b.addr, &mut |n| var(st, s, n, 0)) } else { b.addr.clone() };
                let a = crate::proxy::bind::address(&v);
                if a.is_none() && !v.is_empty() {
                    log::warn!("stream {}: proxy_bind \"{v}\" is not an address; connecting without bind", srv.name);
                }
                a.map(|a| (a, b.transparent))
            });
            let setup = async {
                let mut c = connect(peer.addr, bind).await?;
                // the PROXY protocol header goes first, in clear, before a TLS handshake
                let mut sent = 0;
                if let Some(v) = srv.send_proxy_protocol {
                    let h = crate::proxyproto::header(v, s.client, s.proxy_protocol.map(|p| p.dst).unwrap_or(s.local), false);
                    c.write_all(&h).await?;
                    sent = h.len() as u64;
                }
                if let Some(tls) = &srv.upstream_tls {
                    let name = match &tls.name {
                        Some(t) => render(t, &mut |n| var(st, s, n, 0)),
                        None => default_tls_name(&target),
                    };
                    c = Box::new(crate::tlsclient::connect(tls.config.clone(), &name, c).await?);
                }
                Ok::<_, std::io::Error>((c, sent))
            };
            match tokio::time::timeout(srv.connect_timeout, setup).await {
                Ok(Ok((c, sent))) => {
                    s.upstream_sent += sent;
                    s.upstream_connect_ms.push(t0.elapsed().as_millis());
                    peer.report_success();
                    peer.outcome(crate::proxy::outlier::Outcome::Status(200));
                    conn = Some((c, peer));
                    break;
                }
                Ok(Err(e)) => {
                    log::error!("stream {}: connect() to {} failed: {e}", srv.name, peer.label());
                    peer.release();
                    peer.report_failure();
                    peer.outcome(crate::proxy::outlier::Outcome::Failure);
                    if attempt + 1 < tries {
                        up.retries.retried(RetryReason::Error);
                    }
                }
                Err(_) => {
                    log::error!("stream {}: upstream {} timed out while connecting", srv.name, peer.label());
                    peer.release();
                    peer.report_failure();
                    peer.outcome(crate::proxy::outlier::Outcome::Failure);
                    if attempt + 1 < tries {
                        up.retries.retried(RetryReason::Timeout);
                    }
                }
            }
        }
        let Some((mut upc, peer)) = conn else { return 502 };
        let _peer_active = Release(&peer);
        if !first.is_empty() {
            if upc.write_all(&first).await.is_err() {
                return 502;
            }
            s.upstream_sent += first.len() as u64;
        }
        let _ = upc.flush().await;
        let rate = |t: &Option<String>| t.as_ref().map(|t| render(t, &mut |n| var(st, s, n, 0))).and_then(|v| crate::content::parse_size(&v)).unwrap_or(0);
        let rates = Rates { up: rate(&srv.upload_rate), down: rate(&srv.download_rate) };
        let (up_bytes, down_bytes) = pump(io, &mut upc, srv.timeout, rates).await;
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

/// Server name of `proxy_ssl` without `proxy_ssl_name`: the host of `proxy_pass` (a group name, a host name or an
/// address).
fn default_tls_name(target: &str) -> String {
    if let Ok(a) = target.parse::<SocketAddr>() {
        return a.ip().to_string();
    }
    match target.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => h.to_string(),
        _ => target.to_string(),
    }
}

async fn connect(addr: SocketAddr, bind: Option<(SocketAddr, bool)>) -> std::io::Result<Box<dyn Io>> {
    if let Some(path) = crate::proxy::upstream::unix_path(&addr) {
        return Ok(Box::new(tokio::net::UnixStream::connect(path).await?));
    }
    let c = match bind {
        None => tokio::net::TcpStream::connect(addr).await?,
        Some((local, transparent)) => {
            let sock = if addr.is_ipv6() { tokio::net::TcpSocket::new_v6()? } else { tokio::net::TcpSocket::new_v4()? };
            crate::proxy::bind::bind_socket(&sock, local, transparent)?;
            sock.connect(addr).await?
        }
    };
    let _ = c.set_nodelay(true);
    Ok(Box::new(c))
}

/// Bandwidth limits of a session in bytes per second (0 = none): client → upstream, upstream → client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rates {
    pub up: u64,
    pub down: u64,
}

/// Token bucket of one direction: `rate` bytes per second, bursts up to one second's worth.
#[derive(Debug)]
pub struct Pace {
    rate: u64,
    tokens: f64,
    last: Instant,
}

impl Pace {
    pub fn new(rate: u64) -> Pace {
        Pace { rate, tokens: rate as f64, last: Instant::now() }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        self.tokens = (self.tokens + self.rate as f64 * now.duration_since(self.last).as_secs_f64()).min(self.rate as f64);
        self.last = now;
    }

    /// Takes `n` bytes; returns how long to wait before the next transfer (zero without a limit).
    pub fn take(&mut self, n: usize) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        self.refill();
        self.tokens -= n as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate as f64)
        }
    }

    /// Takes `n` bytes only if they fit now (datagrams over the limit are dropped).
    pub fn admit(&mut self, n: usize) -> bool {
        if self.rate == 0 {
            return true;
        }
        self.refill();
        if self.tokens >= n as f64 {
            self.tokens -= n as f64;
            true
        } else {
            false
        }
    }

    /// Read size that keeps one transfer within a second's worth of the rate.
    fn chunk(&self, max: usize) -> usize {
        if self.rate == 0 {
            max
        } else {
            (self.rate as usize).clamp(1, max)
        }
    }
}

/// Sleeps until `t`, or forever without one.
async fn resume(t: Option<tokio::time::Instant>) {
    match t {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// Copies both ways until both sides are closed or nothing moves for `idle`. Returns (client→upstream,
/// upstream→client) byte counts. A side that closes its write half gets the other side's write half closed
/// (half-close is passed on). `rates` paces each direction.
pub async fn pump<A, B>(a: &mut A, b: &mut B, idle: Duration, rates: Rates) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    const BUF: usize = 16 * 1024;
    let mut ba = vec![0u8; BUF];
    let mut bb = vec![0u8; BUF];
    let (mut a_done, mut b_done) = (false, false);
    let (mut ab, mut ba_n) = (0u64, 0u64);
    let (mut pace_up, mut pace_down) = (Pace::new(rates.up), Pace::new(rates.down));
    // a direction over its rate is not read until then
    let (mut a_wait, mut b_wait): (Option<tokio::time::Instant>, Option<tokio::time::Instant>) = (None, None);
    while !(a_done && b_done) {
        let (ca, cb) = (pace_up.chunk(BUF), pace_down.chunk(BUF));
        tokio::select! {
            r = a.read(&mut ba[..ca]), if !a_done && a_wait.is_none() => match r {
                Ok(0) | Err(_) => {
                    a_done = true;
                    let _ = b.shutdown().await;
                }
                Ok(n) => {
                    if b.write_all(&ba[..n]).await.is_err() || b.flush().await.is_err() {
                        break;
                    }
                    ab += n as u64;
                    let d = pace_up.take(n);
                    a_wait = (!d.is_zero()).then(|| tokio::time::Instant::now() + d);
                }
            },
            r = b.read(&mut bb[..cb]), if !b_done && b_wait.is_none() => match r {
                Ok(0) | Err(_) => {
                    b_done = true;
                    let _ = a.shutdown().await;
                }
                Ok(n) => {
                    if a.write_all(&bb[..n]).await.is_err() || a.flush().await.is_err() {
                        break;
                    }
                    ba_n += n as u64;
                    let d = pace_down.take(n);
                    b_wait = (!d.is_zero()).then(|| tokio::time::Instant::now() + d);
                }
            },
            _ = resume(a_wait), if a_wait.is_some() => a_wait = None,
            _ = resume(b_wait), if b_wait.is_some() => b_wait = None,
            _ = tokio::time::sleep(idle) => break,
        }
    }
    (ab, ba_n)
}
