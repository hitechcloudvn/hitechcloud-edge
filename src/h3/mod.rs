//! HTTP/3 over QUIC (quinn + h3) for `listen … quic` sockets.
//!
//! - One Pingora service ("edge h3") runs every QUIC socket on its own runtime; each request stream becomes a
//!   Pingora downstream session ([`session::H3Session`]) handed to the same `HttpProxy<Edge>` application as
//!   TCP, so phases, rewrite, WAF, firewall rules, proxy/FastCGI/static content and the access log are shared.
//! - TLS: rustls with the edge's provider (X25519MLKEM768 first), TLS 1.3 only, ALPN `h3`, certificate per
//!   SNI ([`crate::tls::QuicTls`]); no 0-RTT.
//! - Graceful upgrade (`-u`): the UDP socket is handed to the new process through Pingora's fd transfer table
//!   (key `quic/<addr>`), exactly like the TCP listeners, so the port is never unbound. Right after the hand-over
//!   the old process stops reading the socket and closes its QUIC connections (both processes would otherwise
//!   read the same socket and steal each other's packets): QUIC connections that are open during a reload are
//!   closed and clients reconnect (browsers retry over a new QUIC connection or TCP). TCP is not affected.
//! - Alt-Svc is never added implicitly: advertising h3 stays under the control of `add_header Alt-Svc …`.

pub mod session;

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use pingora::apps::HttpServerApp;
use pingora::protocols::http::ServerSession;
use pingora::protocols::tls::digest::KxGroup;
use pingora::protocols::tls::SslDigest;
use pingora::protocols::Digest;
use pingora::proxy::HttpProxy;
use pingora::server::{ExecutionPhase, ListenFds, ShutdownWatch};
use pingora::services::Service;
use tokio::sync::{broadcast, watch};

use crate::server::Edge;
use crate::tls::QuicTls;

pub static CONNECTIONS: AtomicU64 = AtomicU64::new(0);
pub static CONNECTIONS_ACTIVE: AtomicU64 = AtomicU64::new(0);
pub static HANDSHAKE_FAILURES: AtomicU64 = AtomicU64::new(0);
pub static RETRIES: AtomicU64 = AtomicU64::new(0);
pub static REQUESTS: AtomicU64 = AtomicU64::new(0);
pub static STREAM_ERRORS: AtomicU64 = AtomicU64::new(0);
pub static LISTENERS: AtomicU64 = AtomicU64::new(0);
static HANDSHAKING: AtomicU64 = AtomicU64::new(0);

/// Above this many handshakes in progress, unvalidated client addresses get a Retry first (one more round
/// trip, but spoofed sources cannot make the server hold state or amplify).
const RETRY_ABOVE: u64 = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// h3 SETTINGS_MAX_FIELD_SECTION_SIZE (request header block).
const MAX_FIELD_SECTION: u64 = 64 * 1024;
const SOCKET_BUFFER: usize = 4 << 20;
const H3_NO_ERROR: u32 = 0x100;

/// Prometheus lines (hitechcloud_edge_http3_*).
pub fn prometheus(o: &mut String) {
    use std::fmt::Write;
    let l = |a: &AtomicU64| a.load(Relaxed);
    let _ = writeln!(o, "# HELP hitechcloud_edge_http3_listeners QUIC sockets being served.\n# TYPE hitechcloud_edge_http3_listeners gauge\nhitechcloud_edge_http3_listeners {}", l(&LISTENERS));
    let _ = writeln!(o, "# HELP hitechcloud_edge_http3_connections_total QUIC connections established.\n# TYPE hitechcloud_edge_http3_connections_total counter\nhitechcloud_edge_http3_connections_total {}", l(&CONNECTIONS));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_http3_connections_active gauge\nhitechcloud_edge_http3_connections_active {}", l(&CONNECTIONS_ACTIVE));
    let _ = writeln!(o, "# HELP hitechcloud_edge_http3_handshake_failures_total QUIC/TLS handshakes that failed or timed out.\n# TYPE hitechcloud_edge_http3_handshake_failures_total counter\nhitechcloud_edge_http3_handshake_failures_total {}", l(&HANDSHAKE_FAILURES));
    let _ = writeln!(o, "# HELP hitechcloud_edge_http3_retries_total Address validation Retry packets sent.\n# TYPE hitechcloud_edge_http3_retries_total counter\nhitechcloud_edge_http3_retries_total {}", l(&RETRIES));
    let _ = writeln!(o, "# HELP hitechcloud_edge_http3_requests_total HTTP/3 requests handed to the engine.\n# TYPE hitechcloud_edge_http3_requests_total counter\nhitechcloud_edge_http3_requests_total {}", l(&REQUESTS));
    let _ = writeln!(o, "# HELP hitechcloud_edge_http3_stream_errors_total Request streams that failed before a request header was read.\n# TYPE hitechcloud_edge_http3_stream_errors_total counter\nhitechcloud_edge_http3_stream_errors_total {}", l(&STREAM_ERRORS));
}

/// One `listen … quic` socket.
pub struct Listener {
    /// Address actually bound (port offset applied).
    pub addr: SocketAddr,
    pub app: Arc<HttpProxy<Edge>>,
    pub tls: Arc<QuicTls>,
}

pub struct H3Service {
    listeners: Vec<Arc<Listener>>,
    phase: Option<broadcast::Receiver<ExecutionPhase>>,
    transport: Arc<quinn::TransportConfig>,
    header_timeout: Duration,
}

impl H3Service {
    /// `idle` = QUIC idle timeout (keepalive_timeout), `header_timeout` = client_header_timeout.
    pub fn new(listeners: Vec<Listener>, phase: broadcast::Receiver<ExecutionPhase>, idle: Duration, header_timeout: Duration) -> H3Service {
        let mut t = quinn::TransportConfig::default();
        t.max_concurrent_bidi_streams(128u32.into());
        // control + QPACK encoder/decoder (+ a reserved/grease stream)
        t.max_concurrent_uni_streams(8u32.into());
        t.max_idle_timeout(quinn::IdleTimeout::try_from(idle.max(Duration::from_secs(5))).ok());
        H3Service { listeners: listeners.into_iter().map(Arc::new).collect(), phase: Some(phase), transport: Arc::new(t), header_timeout }
    }
}

fn fd_key(addr: &SocketAddr) -> String {
    format!("quic/{addr}")
}

/// SO_RCVBUF/SO_SNDBUF; on Linux the *FORCE variants (CAP_NET_ADMIN) go past net.core.[rw]mem_max.
fn grow_buffers(fd: i32) {
    let v: libc::c_int = SOCKET_BUFFER as libc::c_int;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let opts = [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)];
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let opts = [(libc::SO_RCVBUF, libc::SO_RCVBUF), (libc::SO_SNDBUF, libc::SO_SNDBUF)];
    for (force, plain) in opts {
        // SAFETY: valid fd and a c_int option value of the right size.
        unsafe {
            let p = &v as *const libc::c_int as *const libc::c_void;
            let n = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::setsockopt(fd, libc::SOL_SOCKET, force, p, n) != 0 {
                libc::setsockopt(fd, libc::SOL_SOCKET, plain, p, n);
            }
        }
    }
}

fn bind_udp(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    grow_buffers(s.as_raw_fd());
    s.bind(&addr.into())?;
    Ok(s.into())
}

/// The UDP socket for `addr`: inherited from the previous process (graceful upgrade) or freshly bound and
/// registered so that it is handed to the next one. Returns a duplicate; the table keeps the original fd.
fn claim_socket(fds: Option<&ListenFds>, addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let key = fd_key(&addr);
    let dup = |fd: i32| -> std::io::Result<std::net::UdpSocket> {
        // SAFETY: the fd stays open in the transfer table for the life of the process.
        let b = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
        let owned: OwnedFd = b.try_clone_to_owned()?;
        Ok(std::net::UdpSocket::from(owned))
    };
    if let Some(fds) = fds {
        let mut table = fds.lock();
        if let Some(fd) = table.get(&key).copied() {
            let s = dup(fd)?;
            if s.local_addr().ok() == Some(addr) {
                s.set_nonblocking(true)?;
                log::info!("http3: inherited UDP socket {addr}");
                return Ok(s);
            }
            log::warn!("http3: inherited fd for {key} is not bound to {addr}; binding a new socket");
        }
        let s = bind_udp(addr)?;
        let keep = s.try_clone()?;
        table.add(key, keep.into_raw_fd());
        return Ok(s);
    }
    bind_udp(addr)
}

#[async_trait]
impl Service for H3Service {
    async fn start_service(&mut self, fds: Option<ListenFds>, mut shutdown: ShutdownWatch, _listeners_per_fd: usize) {
        let mut phase = self.phase.take();
        let (drain_tx, drain_rx) = watch::channel(false);
        let mut endpoints = Vec::new();
        for l in &self.listeners {
            let sock = match claim_socket(fds.as_ref(), l.addr) {
                Ok(s) => s,
                Err(e) => {
                    log::error!("http3: cannot listen on udp {}: {e}", l.addr);
                    eprintln!("hitechcloud-edge: [emerg] bind() to udp {} failed ({e}); HTTP/3 disabled on it", l.addr);
                    continue;
                }
            };
            let (tls, _) = l.tls.for_connection();
            let default_cfg = match server_config(tls, &self.transport) {
                Ok(c) => c,
                Err(e) => {
                    log::error!("http3: {}: {e}", l.addr);
                    continue;
                }
            };
            let ep = match quinn::Endpoint::new(quinn::EndpointConfig::default(), Some((*default_cfg).clone()), sock, Arc::new(quinn::TokioRuntime)) {
                Ok(ep) => ep,
                Err(e) => {
                    log::error!("http3: endpoint {}: {e}", l.addr);
                    continue;
                }
            };
            LISTENERS.fetch_add(1, Relaxed);
            tokio::spawn(accept_loop(ep.clone(), l.clone(), self.transport.clone(), self.header_timeout, shutdown.clone(), drain_rx.clone()));
            endpoints.push(ep);
        }
        // Run until shutdown. After a graceful upgrade has handed the socket over, stop reading it at once.
        let mut immediate = false;
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                p = async {
                    match phase.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => match p {
                    Ok(ExecutionPhase::GracefulUpgradeCloseTimeout) => {
                        immediate = true;
                        break;
                    }
                    Ok(ExecutionPhase::GracefulTerminate) => {
                        // stop taking new connections, GOAWAY to the open ones, serve in-flight requests
                        for ep in &endpoints {
                            ep.set_server_config(None);
                        }
                        let _ = drain_tx.send(true);
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => phase = None,
                },
            }
        }
        let _ = drain_tx.send(true);
        for ep in &endpoints {
            ep.set_server_config(None);
            ep.close(quinn::VarInt::from_u32(H3_NO_ERROR), if immediate { b"reload" } else { b"shutdown" });
        }
        for ep in &endpoints {
            let _ = tokio::time::timeout(Duration::from_secs(2), ep.wait_idle()).await;
        }
        LISTENERS.store(0, Relaxed);
    }

    fn name(&self) -> &str {
        "edge h3"
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(self.listeners.iter().map(|l| fd_key(&l.addr)).collect())
    }
}

fn server_config(tls: Arc<rustls::ServerConfig>, transport: &Arc<quinn::TransportConfig>) -> Result<Arc<quinn::ServerConfig>, String> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut c = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    c.transport_config(transport.clone());
    Ok(Arc::new(c))
}

async fn accept_loop(
    ep: quinn::Endpoint,
    l: Arc<Listener>,
    transport: Arc<quinn::TransportConfig>,
    header_timeout: Duration,
    shutdown: ShutdownWatch,
    drain: watch::Receiver<bool>,
) {
    while let Some(incoming) = ep.accept().await {
        if !incoming.remote_address_validated() && HANDSHAKING.load(Relaxed) > RETRY_ABOVE && incoming.may_retry() {
            RETRIES.fetch_add(1, Relaxed);
            let _ = incoming.retry();
            continue;
        }
        let (tls, hello) = l.tls.for_connection();
        let cfg = match server_config(tls, &transport) {
            Ok(c) => c,
            Err(e) => {
                log::error!("http3: {}: {e}", l.addr);
                incoming.refuse();
                continue;
            }
        };
        let connecting = match incoming.accept_with(cfg) {
            Ok(c) => c,
            Err(e) => {
                HANDSHAKE_FAILURES.fetch_add(1, Relaxed);
                log::debug!("http3: accept: {e}");
                continue;
            }
        };
        tokio::spawn(connection(connecting, hello, l.clone(), header_timeout, shutdown.clone(), drain.clone()));
    }
}

struct Active;
impl Drop for Active {
    fn drop(&mut self) {
        CONNECTIONS_ACTIVE.fetch_sub(1, Relaxed);
    }
}

/// TLS facts for the engine ($ssl_protocol, $ssl_cipher, $ssl_server_name, $ssl_curve), same shape as the TCP
/// rustls digest.
fn tls_digest(conn: &quinn::Connection, hello: &crate::tls::QuicHello) -> Digest {
    let hd = conn.handshake_data().and_then(|h| h.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    let sni = hd.as_ref().and_then(|h| h.server_name.clone());
    let cipher = hello.cipher.get().cloned().unwrap_or_default();
    let mut d = SslDigest::new(cipher, "TLSv1_3".to_string(), None, None, Vec::new(), sni);
    if let Some(h) = hd {
        d.extension.set(Arc::new(KxGroup(format!("{:?}", h.negotiated_key_exchange_group))));
    }
    Digest { ssl_digest: Some(Arc::new(d)), ..Default::default() }
}

async fn connection(
    connecting: quinn::Connecting,
    hello: Arc<crate::tls::QuicHello>,
    l: Arc<Listener>,
    header_timeout: Duration,
    shutdown: ShutdownWatch,
    mut drain: watch::Receiver<bool>,
) {
    HANDSHAKING.fetch_add(1, Relaxed);
    let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await;
    HANDSHAKING.fetch_sub(1, Relaxed);
    let conn = match conn {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            HANDSHAKE_FAILURES.fetch_add(1, Relaxed);
            log::debug!("http3: handshake: {e}");
            return;
        }
        Err(_) => {
            HANDSHAKE_FAILURES.fetch_add(1, Relaxed);
            return;
        }
    };
    CONNECTIONS.fetch_add(1, Relaxed);
    CONNECTIONS_ACTIVE.fetch_add(1, Relaxed);
    let _active = Active;
    let digest = tls_digest(&conn, &hello);
    let remote = conn.remote_address();
    let local = SocketAddr::new(conn.local_ip().unwrap_or(l.addr.ip()), l.addr.port());
    let mut h3c = match h3::server::builder().max_field_section_size(MAX_FIELD_SECTION).build::<_, Bytes>(h3_quinn::Connection::new(conn)).await {
        Ok(c) => c,
        Err(e) => {
            log::debug!("http3: connection setup: {e}");
            return;
        }
    };
    let mut draining = *drain.borrow();
    if draining {
        let _ = h3c.shutdown(0).await;
    }
    loop {
        tokio::select! {
            r = h3c.accept() => match r {
                Ok(Some(resolver)) => {
                    let app = l.app.clone();
                    let digest = digest.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let (req, stream) = match tokio::time::timeout(header_timeout, resolver.resolve_request()).await {
                            Ok(Ok(x)) => x,
                            Ok(Err(e)) => {
                                STREAM_ERRORS.fetch_add(1, Relaxed);
                                log::debug!("http3: request header: {e}");
                                return;
                            }
                            Err(_) => {
                                STREAM_ERRORS.fetch_add(1, Relaxed);
                                return;
                            }
                        };
                        let header = match session::request_header(req) {
                            Ok(h) => h,
                            Err(e) => {
                                STREAM_ERRORS.fetch_add(1, Relaxed);
                                log::debug!("http3: {e}");
                                return;
                            }
                        };
                        REQUESTS.fetch_add(1, Relaxed);
                        let mut s = session::H3Session::new(header, stream, digest, remote, local);
                        s.settle().await;
                        app.process_new_http(ServerSession::new_custom(Box::new(s)), &shutdown).await;
                    });
                }
                // GOAWAY exchanged and every request finished, or the connection closed / timed out
                Ok(None) | Err(_) => break,
            },
            _ = drain.changed(), if !draining => {
                draining = true;
                let _ = h3c.shutdown(0).await;
            }
        }
    }
}
