//! Active health checks of upstream peers.
//!
//! Without a `health_check` directive every peer gets a TCP connect check every 5 s (2 failures → unhealthy,
//! 1 success → healthy again), as before. `health_check` in an `upstream` block tunes it:
//!
//! ```text
//! health_check [interval=5s] [timeout=2s] [fails=2] [passes=1] [uri=/healthz] [port=8081]
//!              [status=200-399] [host=app.example.com] [body=ok]
//!              [tls] [tls_verify=on|off] [tls_name=app.example.com] [tls_trusted_certificate=ca.pem];
//! ```
//!
//! With `uri=` the check is an HTTP/1.1 `GET` (plain HTTP, `Connection: close`): healthy when the status is in
//! `status=` (list or ranges, default 200-399) and, with `body=`, the body (first 64 KiB) contains that text.
//! `rise=` / `fall=` are accepted for `passes=` / `fails=`. A peer that becomes healthy again restarts its
//! `slow_start`.
//!
//! `tls` runs the check over TLS (HTTPS with `uri=`, else a TLS handshake): the certificate is verified against the
//! system trust store (or `tls_trusted_certificate=`) and `tls_name=` (default: `host=`, else the peer address),
//! unless `tls_verify=off`.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::upstream::{parse_time, Peer, Upstream, Upstreams};
use crate::conf::parse::Directive;

#[derive(Debug, Clone, PartialEq)]
pub struct HealthCheck {
    pub interval: Duration,
    pub timeout: Duration,
    pub fails: u32,
    pub passes: u32,
    /// HTTP check path (None = TCP connect).
    pub uri: Option<String>,
    pub port: Option<u16>,
    /// Accepted status ranges (inclusive).
    pub status: Vec<(u16, u16)>,
    pub host: Option<String>,
    pub body: Option<String>,
    /// Check over TLS.
    pub tls: bool,
    pub tls_verify: bool,
    pub tls_name: Option<String>,
    pub tls_trusted: Option<String>,
}

impl Default for HealthCheck {
    fn default() -> Self {
        HealthCheck {
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            fails: 2,
            passes: 1,
            uri: None,
            port: None,
            status: vec![(200, 399)],
            host: None,
            body: None,
            tls: false,
            tls_verify: true,
            tls_name: None,
            tls_trusted: None,
        }
    }
}

/// "200", "200-399", "200,204,301-302".
fn parse_status(v: &str) -> Option<Vec<(u16, u16)>> {
    v.split(',')
        .map(|r| {
            let (a, b) = r.split_once('-').unwrap_or((r, r));
            let (a, b): (u16, u16) = (a.parse().ok()?, b.parse().ok()?);
            (100..=599).contains(&a).then_some(())?;
            (a..=599).contains(&b).then_some((a, b))
        })
        .collect()
}

/// No control characters or spaces (the values go into the request line / Host header).
fn token(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic())
}

impl HealthCheck {
    pub fn parse(d: &Directive) -> Result<HealthCheck, String> {
        let mut h = HealthCheck::default();
        let bad = |what: &str| format!("invalid {what} in \"health_check\" in {}", d.at());
        for a in &d.args {
            if a == "tls" {
                h.tls = true;
                continue;
            }
            let (k, v) = a.split_once('=').ok_or_else(|| format!("invalid parameter \"{a}\" in {}", d.at()))?;
            match k {
                "interval" => h.interval = parse_time(v).filter(|t| !t.is_zero()).ok_or_else(|| bad("interval"))?,
                "timeout" => h.timeout = parse_time(v).filter(|t| !t.is_zero()).ok_or_else(|| bad("timeout"))?,
                "fails" | "fall" => h.fails = v.parse().ok().filter(|n| *n > 0).ok_or_else(|| bad(k))?,
                "passes" | "rise" => h.passes = v.parse().ok().filter(|n| *n > 0).ok_or_else(|| bad(k))?,
                "uri" => h.uri = Some(v.to_string()).filter(|u| u.starts_with('/') && token(u)).ok_or_else(|| bad("uri"))?.into(),
                "port" => h.port = Some(v.parse().ok().filter(|p| *p > 0).ok_or_else(|| bad("port"))?),
                "status" => h.status = parse_status(v).ok_or_else(|| bad("status"))?,
                "host" => h.host = Some(v.to_string()).filter(|v| token(v)).ok_or_else(|| bad("host"))?.into(),
                "body" => h.body = Some(v.to_string()).filter(|v| !v.is_empty()).ok_or_else(|| bad("body"))?.into(),
                "tls_verify" => {
                    h.tls_verify = match v {
                        "on" => true,
                        "off" => false,
                        _ => return Err(bad("tls_verify")),
                    }
                }
                "tls_name" => h.tls_name = Some(v.to_string()).filter(|v| token(v)).ok_or_else(|| bad("tls_name"))?.into(),
                "tls_trusted_certificate" => {
                    h.tls_trusted = Some(v.to_string()).filter(|v| !v.is_empty()).ok_or_else(|| bad("tls_trusted_certificate"))?.into()
                }
                _ => return Err(format!("invalid parameter \"{a}\" in {}", d.at())),
            }
        }
        if h.uri.is_none() && (h.host.is_some() || h.body.is_some()) {
            return Err(format!("\"host\" and \"body\" need \"uri\" in \"health_check\" in {}", d.at()));
        }
        if !h.tls && (h.tls_name.is_some() || h.tls_trusted.is_some() || !h.tls_verify) {
            return Err(format!("\"tls_*\" parameters need \"tls\" in \"health_check\" in {}", d.at()));
        }
        if h.tls {
            // the trust store is read now: a bad file is a configuration error, not a failing check
            h.client_tls().map_err(|e| format!("{e} in \"health_check\" in {}", d.at()))?;
        }
        Ok(h)
    }

    fn client_tls(&self) -> Result<Arc<rustls::ClientConfig>, String> {
        crate::tlsclient::config(&crate::tlsclient::Opts { verify: self.tls_verify, trusted: self.tls_trusted.clone(), sni: true, ..Default::default() })
    }

    /// One check of `addr`: TCP connect, or an HTTP GET with the expected status (and body text).
    pub async fn probe(&self, addr: SocketAddr) -> bool {
        #[cfg(unix)]
        if let Some(path) = super::upstream::unix_path(&addr) {
            let probe = async {
                let Ok(s) = tokio::net::UnixStream::connect(&path).await else { return false };
                if !self.tls {
                    return self.probe_inner(s, "localhost".into()).await;
                }
                let Ok(cfg) = self.client_tls() else { return false };
                let name = self.tls_name.clone().or_else(|| self.host.clone()).unwrap_or_else(|| "localhost".into());
                match crate::tlsclient::connect(cfg, &name, s).await {
                    Ok(t) => self.probe_inner(t, "localhost".into()).await,
                    Err(_) => false,
                }
            };
            return tokio::time::timeout(self.timeout, probe).await.unwrap_or(false);
        }
        let addr = SocketAddr::new(addr.ip(), self.port.unwrap_or(addr.port()));
        let probe = async {
            let Ok(s) = tokio::net::TcpStream::connect(addr).await else { return false };
            if !self.tls {
                return self.probe_inner(s, addr.to_string()).await;
            }
            let Ok(cfg) = self.client_tls() else { return false };
            let name = self.tls_name.clone().or_else(|| self.host.clone()).unwrap_or_else(|| addr.ip().to_string());
            match crate::tlsclient::connect(cfg, &name, s).await {
                Ok(t) => self.probe_inner(t, addr.to_string()).await,
                Err(e) => {
                    log::debug!("health check of {addr}: TLS: {e}");
                    false
                }
            }
        };
        tokio::time::timeout(self.timeout, probe).await.unwrap_or(false)
    }

    async fn probe_inner<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(&self, mut s: S, default_host: String) -> bool {
        let Some(uri) = &self.uri else { return true };
        let host = self.host.clone().unwrap_or(default_host);
        let req = format!("GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: hitechcloud-edge-health-check\r\nAccept: */*\r\nConnection: close\r\n\r\n");
        if s.write_all(req.as_bytes()).await.is_err() {
            return false;
        }
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        loop {
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() >= 64 << 10 {
                        break;
                    }
                    // status only: stop once the status line is in
                    if self.body.is_none() && buf.contains(&b'\n') {
                        break;
                    }
                }
            }
        }
        self.judge(&buf)
    }

    /// Checks a raw HTTP response: status in range, body text present.
    fn judge(&self, raw: &[u8]) -> bool {
        let text = String::from_utf8_lossy(raw);
        let Some(line) = text.lines().next() else { return false };
        let mut it = line.split(' ');
        let (Some(v), Some(code)) = (it.next(), it.next()) else { return false };
        let Ok(code) = code.parse::<u16>() else { return false };
        if !v.starts_with("HTTP/1.") || !self.status.iter().any(|(a, b)| (*a..=*b).contains(&code)) {
            return false;
        }
        match &self.body {
            None => true,
            Some(want) => text.split_once("\r\n\r\n").is_some_and(|(_, body)| body.contains(want.as_str())),
        }
    }
}

/// Applies one result with the rise / fall thresholds.
pub fn record(u: &Upstream, p: &Peer, ok: bool) {
    let h = &u.health;
    if ok {
        p.checks_ok.fetch_add(1, Ordering::Relaxed);
        p.check_fails.store(0, Ordering::Relaxed);
        let n = p.check_passes.fetch_add(1, Ordering::Relaxed) + 1;
        if !p.healthy.load(Ordering::Relaxed) && n >= h.passes {
            p.healthy.store(true, Ordering::Relaxed);
            p.mark_recovered();
            log::info!("upstream \"{}\": peer {} is healthy again", u.name, p.label());
            crate::events::emit(crate::events::Kind::PeerUp, serde_json::json!({"upstream": u.name, "peer": p.label(), "reason": "health_check"}));
        }
    } else {
        p.checks_failed.fetch_add(1, Ordering::Relaxed);
        p.check_passes.store(0, Ordering::Relaxed);
        let n = p.check_fails.fetch_add(1, Ordering::Relaxed) + 1;
        if p.healthy.load(Ordering::Relaxed) && n >= h.fails {
            p.healthy.store(false, Ordering::Relaxed);
            log::warn!("upstream \"{}\": peer {} failed {n} health checks: marked unhealthy", u.name, p.label());
            crate::events::emit(
                crate::events::Kind::PeerDown,
                serde_json::json!({"upstream": u.name, "peer": p.label(), "reason": "health_check", "fails": n}),
            );
        }
    }
}

/// Checks every peer of `u` concurrently.
pub async fn check_group(u: &Arc<Upstream>) {
    let mut set = tokio::task::JoinSet::new();
    for p in u.peers().iter().filter(|p| !p.is_down()) {
        let (u, p) = (u.clone(), p.clone());
        set.spawn(async move {
            let ok = u.health.probe(p.addr).await;
            record(&u, &p, ok);
        });
    }
    while set.join_next().await.is_some() {}
}

impl Upstreams {
    /// Active health checks of every group (named and implicit), each at its own interval.
    pub async fn health_loop(self: Arc<Self>) {
        let mut next: std::collections::HashMap<String, tokio::time::Instant> = Default::default();
        loop {
            let now = tokio::time::Instant::now();
            let mut due = Vec::new();
            for u in self.all() {
                let at = next.entry(u.name.clone()).or_insert(now);
                if *at <= now {
                    *at = now + u.health.interval;
                    due.push(u);
                }
            }
            let mut set = tokio::task::JoinSet::new();
            for u in due {
                set.spawn(async move { check_group(&u).await });
            }
            while set.join_next().await.is_some() {}
            let soonest = next.values().min().copied().unwrap_or(now + Duration::from_secs(5));
            // implicit groups appear while running: look again at least every second
            tokio::time::sleep_until(soonest.min(tokio::time::Instant::now() + Duration::from_secs(1))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    fn hc(src: &str) -> Result<HealthCheck, String> {
        HealthCheck::parse(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0])
    }

    #[test]
    fn parse_and_judge() {
        let h = hc("health_check interval=1s fails=3 rise=2 uri=/healthz status=200,204-205 body=ok;").unwrap();
        assert_eq!((h.interval, h.fails, h.passes), (Duration::from_secs(1), 3, 2));
        assert_eq!(h.status, vec![(200, 200), (204, 205)]);
        assert!(h.judge(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        assert!(!h.judge(b"HTTP/1.1 200 OK\r\n\r\nnope"));
        assert!(!h.judge(b"HTTP/1.1 503 Busy\r\n\r\nok"));
        assert!(!h.judge(b"garbage"));
        let d = HealthCheck::default();
        assert!(d.judge(b"HTTP/1.0 302 Found\r\n\r\n") && !d.judge(b"HTTP/1.1 500 x\r\n\r\n"));
        assert!(hc("health_check uri=bad;").is_err());
        assert!(hc("health_check status=99;").is_err());
        assert!(hc("health_check body=x;").is_err());
        assert!(hc("health_check interval=0s;").is_err());
        assert!(hc("health_check wat=1;").is_err());
    }

    #[test]
    fn rise_fall_and_http_probe() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            // origin: /healthz 200 "ok" while the flag is set, 503 otherwise
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let flag = up.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = l.accept().await else { return };
                    let ok = flag.load(Ordering::Relaxed);
                    tokio::spawn(async move {
                        let mut b = [0u8; 1024];
                        let n = s.read(&mut b).await.unwrap_or(0);
                        assert!(String::from_utf8_lossy(&b[..n]).starts_with("GET /healthz HTTP/1.1\r\nHost: app.example.com\r\n"));
                        let r: &[u8] = if ok { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" } else { b"HTTP/1.1 503 X\r\nContent-Length: 0\r\n\r\n" };
                        let _ = s.write_all(r).await;
                    });
                }
            });
            let src = format!(
                "upstream g {{ server 127.0.0.1:{port} slow_start=10s weight=10; health_check fails=2 passes=2 uri=/healthz host=app.example.com body=ok; }}"
            );
            let u = Arc::new(Upstream::build(&parse_text(&src, "t", std::path::Path::new("/tmp")).unwrap()[0]).unwrap());
            let p = u.peers()[0].clone();
            check_group(&u).await;
            assert!(p.healthy.load(Ordering::Relaxed) && p.checks_ok.load(Ordering::Relaxed) == 1);
            up.store(false, Ordering::Relaxed);
            check_group(&u).await;
            assert!(p.healthy.load(Ordering::Relaxed), "one failure < fails=2");
            check_group(&u).await;
            assert!(!p.healthy.load(Ordering::Relaxed));
            assert!(!p.usable());
            up.store(true, Ordering::Relaxed);
            check_group(&u).await;
            assert!(!p.healthy.load(Ordering::Relaxed), "one pass < passes=2");
            check_group(&u).await;
            assert!(p.healthy.load(Ordering::Relaxed));
            // back: slow_start restarts from weight 1
            assert!(p.effective_weight() < 10, "{}", p.effective_weight());
            // HTTPS: verified against a trusted certificate and name, or not verified at all
            let (pem, server_cfg) = crate::tlsclient::test_server(&[]);
            let tl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let taddr = tl.local_addr().unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
            tokio::spawn(async move {
                loop {
                    let Ok((s, _)) = tl.accept().await else { return };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut s) = acceptor.accept(s).await else { return };
                        let mut b = [0u8; 1024];
                        let _ = s.read(&mut b).await;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                        let _ = s.shutdown().await;
                    });
                }
            });
            let dir = std::env::temp_dir().join(format!("hc-health-tls-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let ca = dir.join("ca.pem");
            std::fs::write(&ca, pem).unwrap();
            let off = hc("health_check uri=/ tls tls_verify=off body=ok;").unwrap();
            assert!(off.probe(taddr).await, "unverified HTTPS check");
            let system = hc("health_check uri=/ tls;").unwrap();
            assert!(!system.probe(taddr).await, "self-signed certificate is not in the system trust store");
            let trusted = hc(&format!("health_check uri=/ tls tls_name=localhost tls_trusted_certificate={};", ca.display())).unwrap();
            assert!(trusted.probe(taddr).await, "trusted certificate and name");
            let wrong = hc(&format!("health_check uri=/ tls tls_name=other.test tls_trusted_certificate={};", ca.display())).unwrap();
            assert!(!wrong.probe(taddr).await, "name mismatch");
            let handshake = hc("health_check tls tls_verify=off;").unwrap();
            assert!(handshake.probe(taddr).await, "TLS handshake check");
            assert!(hc("health_check tls_verify=off;").is_err(), "tls_* without tls");
            assert!(hc("health_check tls tls_trusted_certificate=/nonexistent.pem;").is_err());
            let _ = std::fs::remove_dir_all(&dir);
            // TCP check of a closed port fails
            let closed = HealthCheck::default();
            let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
            assert!(!closed.probe(dead).await);
        });
    }
}
