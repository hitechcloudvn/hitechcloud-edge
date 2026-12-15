//! UDP sessions of a stream server: datagrams from one client address form a session bound to one upstream peer
//! (selected like TCP: hash / least_conn / … / health). Replies go back from the listening socket. A session ends
//! after `proxy_responses` replies (when set) or `proxy_timeout` without traffic.
//!
//! Bandwidth limits: `proxy_download_rate` paces the replies of a session; client datagrams above
//! `proxy_upload_rate` are dropped (UDP gives no back pressure to wait on).
//!
//! UDP sockets are always opened with SO_REUSEPORT: during a reload the new process binds next to the old one,
//! which keeps answering its open sessions until it exits.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use tokio::net::UdpSocket;

use super::{render, var, ConnGuard, Listen, Server, Session, Stream};
use crate::proxy::upstream::{Peer, Pick};

/// Largest datagram relayed.
const MAX_DATAGRAM: usize = 65_535;
/// Sessions per listening socket (new clients are dropped above it).
const MAX_SESSIONS: usize = 65_536;

/// Background service of one UDP `listen`.
pub struct Service {
    pub stream: Arc<Stream>,
    pub server: Arc<Server>,
    pub listen: Listen,
    /// Actual address (port offset applied).
    pub addr: SocketAddr,
}

struct Sess {
    upstream: Arc<UdpSocket>,
    info: Mutex<Session>,
    last: AtomicU64,
    _guard: ConnGuard,
    peer: Arc<Peer>,
    /// `proxy_upload_rate` / `proxy_download_rate` of the session.
    up: Mutex<super::tcp::Pace>,
    down: Mutex<super::tcp::Pace>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// UDP socket bound with SO_REUSEPORT (and IPV6_V6ONLY for IPv6 addresses).
pub fn bind(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_reuse_address(true)?;
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    UdpSocket::from_std(s.into())
}

#[async_trait]
impl pingora::services::background::BackgroundService for Service {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let sock = match bind(self.addr) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                log::error!("stream: cannot listen on {} udp: {e}", self.addr);
                return;
            }
        };
        let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<Sess>>>> = Arc::default();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let (n, client) = tokio::select! {
                r = sock.recv_from(&mut buf) => match r {
                    Ok(x) => x,
                    Err(e) => {
                        log::warn!("stream: recvfrom on {} udp: {e}", self.addr);
                        continue;
                    }
                },
                _ = shutdown.changed() => return,
            };
            let existing = sessions.lock().unwrap_or_else(|e| e.into_inner()).get(&client).cloned();
            let sess = match existing {
                Some(s) => s,
                None => match self.open(client, &sock, &sessions).await {
                    Some(s) => s,
                    None => continue,
                },
            };
            sess.last.store(now_ms(), Ordering::Relaxed);
            if !sess.up.lock().unwrap_or_else(|e| e.into_inner()).admit(n) {
                continue;
            }
            {
                let mut i = sess.info.lock().unwrap_or_else(|e| e.into_inner());
                i.received += n as u64;
                i.upstream_sent += n as u64;
            }
            if let Err(e) = sess.upstream.send(&buf[..n]).await {
                log::warn!("stream {}: send to {} failed: {e}", self.server.name, sess.peer.label());
            }
        }
    }
}

impl Service {
    /// A new client: checks, peer selection, upstream socket and the reply task. None = dropped (logged).
    async fn open(&self, client: SocketAddr, sock: &Arc<UdpSocket>, sessions: &Arc<Mutex<HashMap<SocketAddr, Arc<Sess>>>>) -> Option<Arc<Sess>> {
        let (st, srv) = (&*self.stream, &*self.server);
        let mut s = Session::new(super::tcp::SEQ.fetch_add(1, Ordering::Relaxed), true, client, self.listen.addr);
        srv.stats.connections.fetch_add(1, Ordering::Relaxed);
        let finish = |s: &mut Session, status: u16| {
            s.status = status;
            if let Some(h) = &srv.hooks {
                let (received, sent) = (s.received, s.sent);
                h.close(&mut super::Hooked { st, s }, status, received, sent);
            }
            srv.stats.finish(status, s.received, s.sent);
            srv.log(st, s);
        };
        if sessions.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_SESSIONS {
            finish(&mut s, 503);
            return None;
        }
        if !srv.allowed(client.ip()) {
            finish(&mut s, 403);
            return None;
        }
        let Some(guard) = srv.acquire(st, &s) else {
            finish(&mut s, 503);
            return None;
        };
        if let Some(h) = &srv.hooks {
            if !h.connect(&mut super::Hooked { st, s: &mut s }).await {
                finish(&mut s, 403);
                return None;
            }
        }
        let Some(pass) = &srv.pass else {
            finish(&mut s, 500);
            return None;
        };
        let target = if pass.contains('$') { render(pass, &mut |n| var(st, &s, n, 0)) } else { pass.clone() };
        let Ok(up) = st.upstreams.get(&target) else {
            finish(&mut s, 502);
            return None;
        };
        let key = up.hash_key_src.as_deref().map(|k| render(k, &mut |n| var(st, &s, n, 0)));
        let Some(peer) = up.select(&Pick { client: client.ip(), key: key.as_deref(), route: None }, &[]) else {
            finish(&mut s, 502);
            return None;
        };
        let any: SocketAddr = if peer.addr.is_ipv6() { "[::]:0".parse().expect("addr") } else { "0.0.0.0:0".parse().expect("addr") };
        let bind = srv.bind.as_ref().and_then(|b| {
            let v = if b.addr.contains('$') { render(&b.addr, &mut |n| var(st, &s, n, 0)) } else { b.addr.clone() };
            crate::proxy::bind::address(&v).map(|a| (a, b.transparent))
        });
        let upstream = match upstream_socket(bind.map(|b| b.0).unwrap_or(any), bind.is_some_and(|b| b.1)).await {
            Ok(u) => u,
            Err(e) => {
                log::error!("stream {}: udp socket: {e}", srv.name);
                finish(&mut s, 500);
                return None;
            }
        };
        if let Err(e) = upstream.connect(peer.addr).await {
            log::error!("stream {}: connect() to {} failed: {e}", srv.name, peer.label());
            peer.report_failure();
            peer.outcome(crate::proxy::outlier::Outcome::Failure);
            finish(&mut s, 502);
            return None;
        }
        peer.requests.fetch_add(1, Ordering::Relaxed);
        peer.acquire();
        srv.stats.active.fetch_add(1, Ordering::Relaxed);
        s.upstream_addr.push(peer.label());
        s.upstream_connect_ms.push(0);
        let rate = |t: &Option<String>| t.as_ref().map(|t| render(t, &mut |n| var(st, &s, n, 0))).and_then(|v| crate::content::parse_size(&v)).unwrap_or(0);
        let (up, down) = (Mutex::new(super::tcp::Pace::new(rate(&srv.upload_rate))), Mutex::new(super::tcp::Pace::new(rate(&srv.download_rate))));
        let sess = Arc::new(Sess { upstream: Arc::new(upstream), info: Mutex::new(s), last: AtomicU64::new(now_ms()), _guard: guard, peer, up, down });
        sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(client, sess.clone());
        let (sess2, sock, sessions, stream, server) = (sess.clone(), sock.clone(), sessions.clone(), self.stream.clone(), self.server.clone());
        tokio::spawn(async move {
            replies(&sess2, &sock, client, &server).await;
            sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&client);
            sess2.peer.release();
            server.stats.active.fetch_sub(1, Ordering::Relaxed);
            let mut i = sess2.info.lock().unwrap_or_else(|e| e.into_inner()).clone();
            i.status = 200;
            if let Some(h) = &server.hooks {
                let (received, sent) = (i.received, i.sent);
                h.close(&mut super::Hooked { st: &stream, s: &mut i }, 200, received, sent);
            }
            server.stats.finish(200, i.received, i.sent);
            server.log(&stream, &i);
        });
        Some(sess)
    }
}

/// Relays replies until `proxy_responses` are reached or the session is idle for `proxy_timeout`.
async fn replies(sess: &Sess, sock: &UdpSocket, client: SocketAddr, srv: &Server) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut answers = 0u64;
    let idle = srv.timeout;
    loop {
        let since = now_ms().saturating_sub(sess.last.load(Ordering::Relaxed));
        let left = idle.saturating_sub(Duration::from_millis(since));
        if left.is_zero() {
            return;
        }
        match tokio::time::timeout(left, sess.upstream.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                sess.last.store(now_ms(), Ordering::Relaxed);
                let wait = sess.down.lock().unwrap_or_else(|e| e.into_inner()).take(n);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if sock.send_to(&buf[..n], client).await.is_ok() {
                    let mut i = sess.info.lock().unwrap_or_else(|e| e.into_inner());
                    i.sent += n as u64;
                    i.upstream_received += n as u64;
                }
                answers += 1;
                if srv.responses.is_some_and(|r| answers >= r) {
                    return;
                }
            }
            // ICMP port unreachable etc.
            Ok(Err(_)) => {
                sess.peer.report_failure();
                sess.peer.outcome(crate::proxy::outlier::Outcome::Failure);
                return;
            }
            // idle check again (a client datagram may have refreshed `last`)
            Err(_) => {}
        }
    }
}

/// UDP socket of a client session towards the upstream, bound to `local` (`proxy_bind`, port 0 = any).
async fn upstream_socket(local: SocketAddr, transparent: bool) -> std::io::Result<UdpSocket> {
    if !transparent {
        return UdpSocket::bind(local).await;
    }
    let s = socket2::Socket::new(socket2::Domain::for_address(local), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    if local.is_ipv6() {
        s.set_ip_transparent_v6(true)?;
    } else {
        s.set_ip_transparent_v4(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&local.into())?;
    UdpSocket::from_std(s.into())
}
