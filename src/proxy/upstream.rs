//! `upstream` groups: peers, weights, backup/down, round-robin (smooth weighted) / least_conn / ip_hash, passive
//! health (max_fails within fail_timeout marks a peer down for fail_timeout) and active health checks (TCP connect
//! every few seconds; results shown on the dashboard and used for selection).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::conf::parse::Directive;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Method {
    RoundRobin,
    LeastConn,
    IpHash,
}

#[derive(Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    pub weight: i64,
    pub max_fails: u32,
    pub fail_timeout: Duration,
    pub backup: bool,
    pub down: bool,
    current_weight: AtomicI64,
    pub active: AtomicU64,
    fails: AtomicU32,
    fail_window_start: Mutex<Option<Instant>>,
    down_until: Mutex<Option<Instant>>,
    /// Active health check result (true until a check fails).
    pub healthy: AtomicBool,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
}

impl Peer {
    fn usable(&self) -> bool {
        if self.down || !self.healthy.load(Ordering::Relaxed) {
            return false;
        }
        match *self.down_until.lock().expect("lock") {
            Some(t) => Instant::now() >= t,
            None => true,
        }
    }

    /// Passive health: a failed attempt (connect error / timeout / 5xx per proxy_next_upstream).
    pub fn report_failure(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        if self.max_fails == 0 {
            return;
        }
        let now = Instant::now();
        let mut start = self.fail_window_start.lock().expect("lock");
        if start.is_none_or(|s| now.duration_since(s) > self.fail_timeout) {
            *start = Some(now);
            self.fails.store(0, Ordering::Relaxed);
        }
        if self.fails.fetch_add(1, Ordering::Relaxed) + 1 >= self.max_fails {
            *self.down_until.lock().expect("lock") = Some(now + self.fail_timeout);
            self.fails.store(0, Ordering::Relaxed);
        }
    }

    pub fn report_success(&self) {
        self.fails.store(0, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct Upstream {
    pub name: String,
    pub method: Method,
    pub peers: Vec<Arc<Peer>>,
    pub keepalive: usize,
    pub keepalive_timeout: Duration,
}

fn parse_duration(s: &str) -> Option<Duration> {
    let (num, unit) = s.find(|c: char| !c.is_ascii_digit()).map(|i| s.split_at(i)).unwrap_or((s, "s"));
    let n: u64 = num.parse().ok()?;
    Some(match unit {
        "ms" => Duration::from_millis(n),
        "s" | "" => Duration::from_secs(n),
        "m" => Duration::from_secs(n * 60),
        "h" => Duration::from_secs(n * 3600),
        "d" => Duration::from_secs(n * 86400),
        _ => return None,
    })
}

pub fn parse_time(s: &str) -> Option<Duration> {
    parse_duration(s)
}

/// "127.0.0.1:8081", "[::1]:3200", "localhost:80" (resolved once at load, like the classic server).
fn resolve(addr: &str) -> Result<Vec<SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    let with_port =
        if addr.starts_with('[') && !addr.contains("]:") || !addr.starts_with('[') && !addr.contains(':') { format!("{addr}:80") } else { addr.to_string() };
    with_port.to_socket_addrs().map(|i| i.collect()).map_err(|e| format!("host not found in upstream \"{addr}\": {e}"))
}

impl Upstream {
    pub fn build(d: &Directive) -> Result<Upstream, String> {
        let name = d.arg(0).ok_or_else(|| format!("upstream without name in {}", d.at()))?.to_string();
        let mut u = Upstream { name, method: Method::RoundRobin, peers: Vec::new(), keepalive: 0, keepalive_timeout: Duration::from_secs(60) };
        for c in d.children() {
            match c.name.as_str() {
                "server" => {
                    let a = c.arg(0).ok_or_else(|| format!("invalid server in {}", c.at()))?;
                    let (mut weight, mut max_fails, mut fail_timeout, mut backup, mut down) = (1, 1, Duration::from_secs(10), false, false);
                    for o in &c.args[1..] {
                        if let Some(v) = o.strip_prefix("weight=") {
                            weight = v.parse().map_err(|_| format!("invalid weight in {}", c.at()))?;
                        } else if let Some(v) = o.strip_prefix("max_fails=") {
                            max_fails = v.parse().map_err(|_| format!("invalid max_fails in {}", c.at()))?;
                        } else if let Some(v) = o.strip_prefix("fail_timeout=") {
                            fail_timeout = parse_duration(v).ok_or_else(|| format!("invalid fail_timeout in {}", c.at()))?;
                        } else if o == "backup" {
                            backup = true;
                        } else if o == "down" {
                            down = true;
                        } else {
                            return Err(format!("invalid parameter \"{o}\" in {}", c.at()));
                        }
                    }
                    for addr in resolve(a).map_err(|e| format!("{e} in {}", c.at()))? {
                        u.peers.push(Arc::new(Peer {
                            addr,
                            weight,
                            max_fails,
                            fail_timeout,
                            backup,
                            down,
                            current_weight: AtomicI64::new(0),
                            active: AtomicU64::new(0),
                            fails: AtomicU32::new(0),
                            fail_window_start: Mutex::new(None),
                            down_until: Mutex::new(None),
                            healthy: AtomicBool::new(true),
                            requests: AtomicU64::new(0),
                            errors: AtomicU64::new(0),
                        }));
                    }
                }
                "least_conn" => u.method = Method::LeastConn,
                "ip_hash" => u.method = Method::IpHash,
                "keepalive" => u.keepalive = c.arg(0).and_then(|v| v.parse().ok()).unwrap_or(0),
                "keepalive_timeout" => u.keepalive_timeout = c.arg(0).and_then(parse_duration).unwrap_or(Duration::from_secs(60)),
                "keepalive_requests" | "keepalive_time" | "zone" => {}
                other => return Err(format!("\"{other}\" is not supported in upstream in {}", c.at())),
            }
        }
        if u.peers.is_empty() {
            return Err(format!("no servers are inside upstream in {}", d.at()));
        }
        Ok(u)
    }

    /// A single-address pseudo upstream for `proxy_pass http://host:port` (classic creates an implicit upstream).
    pub fn implicit(name: &str, addrs: Vec<SocketAddr>) -> Upstream {
        Upstream {
            name: name.to_string(),
            method: Method::RoundRobin,
            peers: addrs
                .into_iter()
                .map(|addr| {
                    Arc::new(Peer {
                        addr,
                        weight: 1,
                        max_fails: 1,
                        fail_timeout: Duration::from_secs(10),
                        backup: false,
                        down: false,
                        current_weight: AtomicI64::new(0),
                        active: AtomicU64::new(0),
                        fails: AtomicU32::new(0),
                        fail_window_start: Mutex::new(None),
                        down_until: Mutex::new(None),
                        healthy: AtomicBool::new(true),
                        requests: AtomicU64::new(0),
                        errors: AtomicU64::new(0),
                    })
                })
                .collect(),
            keepalive: 32,
            keepalive_timeout: Duration::from_secs(60),
        }
    }

    /// Picks a peer for a request from `client`; `exclude` lists peers already tried (proxy_next_upstream).
    pub fn select(&self, client: IpAddr, exclude: &[SocketAddr]) -> Option<Arc<Peer>> {
        let pick = |backup: bool| -> Option<Arc<Peer>> {
            let cands: Vec<&Arc<Peer>> = self.peers.iter().filter(|p| p.backup == backup && p.usable() && !exclude.contains(&p.addr)).collect();
            if cands.is_empty() {
                return None;
            }
            match self.method {
                Method::IpHash if !backup => {
                    // classic ip_hash: first 3 octets of IPv4, whole IPv6 address; rehash on unusable peers.
                    let key: Vec<u8> = match client {
                        IpAddr::V4(v) => v.octets()[..3].to_vec(),
                        IpAddr::V6(v) => v.octets().to_vec(),
                    };
                    let mut h: u32 = 89;
                    for b in key {
                        h = h.wrapping_mul(113).wrapping_add(b as u32) % 6271;
                    }
                    let all: Vec<&Arc<Peer>> = self.peers.iter().filter(|p| !p.backup).collect();
                    for i in 0..20u32 {
                        let p = all[((h.wrapping_add(i * 113)) as usize) % all.len()];
                        if cands.iter().any(|c| Arc::ptr_eq(c, p)) {
                            return Some(p.clone());
                        }
                    }
                    Some(cands[0].clone())
                }
                Method::LeastConn => {
                    // Fewest active connections relative to weight; ties → smooth weighted round-robin among
                    // the tied peers (a plain minimum always returned the first peer when idle, so one peer
                    // took nearly all requests under light load).
                    let load = |p: &Arc<Peer>| (p.active.load(Ordering::Relaxed) as i128, p.weight.max(1) as i128);
                    let mut tied: Vec<&Arc<Peer>> = Vec::with_capacity(cands.len());
                    let mut best: Option<(i128, i128)> = None;
                    for p in &cands {
                        let (a, w) = load(p);
                        match best {
                            // a / w < ba / bw  ⇔  a * bw < ba * w
                            Some((ba, bw)) if a * bw > ba * w => {}
                            Some((ba, bw)) if a * bw == ba * w => tied.push(p),
                            _ => {
                                best = Some((a, w));
                                tied.clear();
                                tied.push(p);
                            }
                        }
                    }
                    Some(swrr(&tied))
                }
                _ => Some(swrr(&cands)),
            }
        };
        pick(false).or_else(|| pick(true)).or_else(|| {
            // Every peer is marked failed (health check or fail_timeout): try one anyway instead of an instant 502,
            // so a backend that just restarted is served again without waiting for the next check.
            self.peers.iter().filter(|p| !p.down && !exclude.contains(&p.addr)).min_by_key(|p| p.active.load(Ordering::Relaxed)).cloned()
        })
    }
}

/// Smooth weighted round-robin over `cands` (non-empty).
fn swrr(cands: &[&Arc<Peer>]) -> Arc<Peer> {
    let total: i64 = cands.iter().map(|p| p.weight).sum();
    let mut best: Option<&Arc<Peer>> = None;
    let mut best_w = i64::MIN;
    for p in cands {
        let w = p.current_weight.fetch_add(p.weight, Ordering::Relaxed) + p.weight;
        if w > best_w {
            best_w = w;
            best = Some(p);
        }
    }
    let b = best.expect("non-empty");
    b.current_weight.fetch_sub(total, Ordering::Relaxed);
    b.clone()
}

/// All upstreams: named groups + implicit ones created for `proxy_pass host:port`.
#[derive(Debug, Default)]
pub struct Upstreams {
    pub named: HashMap<String, Arc<Upstream>>,
    implicit: Mutex<HashMap<String, Arc<Upstream>>>,
}

impl Upstreams {
    pub fn build(http: &[Directive]) -> Result<Upstreams, String> {
        let mut u = Upstreams::default();
        for d in http.iter().filter(|d| d.name == "upstream") {
            let g = Upstream::build(d)?;
            u.named.insert(g.name.clone(), Arc::new(g));
        }
        Ok(u)
    }

    /// Upstream for a proxy_pass host part ("name" or "host:port").
    pub fn get(&self, host: &str) -> Result<Arc<Upstream>, String> {
        if let Some(u) = self.named.get(host) {
            return Ok(u.clone());
        }
        let mut m = self.implicit.lock().expect("lock");
        if let Some(u) = m.get(host) {
            return Ok(u.clone());
        }
        let u = Arc::new(Upstream::implicit(host, resolve(host)?));
        m.insert(host.to_string(), u.clone());
        Ok(u)
    }

    pub fn all(&self) -> Vec<Arc<Upstream>> {
        let mut v: Vec<Arc<Upstream>> = self.named.values().cloned().collect();
        v.extend(self.implicit.lock().expect("lock").values().cloned());
        v
    }

    /// Active health checks: TCP connect to every peer every `interval`; 2 failures → unhealthy, 1 success → healthy.
    pub async fn health_loop(self: Arc<Self>, interval: Duration) {
        let mut fails: HashMap<SocketAddr, u32> = HashMap::new();
        loop {
            for u in self.all() {
                for p in &u.peers {
                    let ok = matches!(tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(p.addr)).await, Ok(Ok(_)));
                    let f = fails.entry(p.addr).or_insert(0);
                    if ok {
                        *f = 0;
                        p.healthy.store(true, Ordering::Relaxed);
                    } else {
                        *f += 1;
                        if *f >= 2 {
                            p.healthy.store(false, Ordering::Relaxed);
                        }
                    }
                }
            }
            tokio::time::sleep(interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    fn up(src: &str) -> Upstream {
        Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]).unwrap()
    }

    #[test]
    fn weighted_rr_and_backup() {
        let u = up("upstream a { server 127.0.0.1:1 weight=2; server 127.0.0.1:2; server 127.0.0.1:3 backup; }");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let picks: Vec<u16> = (0..6).map(|_| u.select(ip, &[]).unwrap().addr.port()).collect();
        assert_eq!(picks.iter().filter(|p| **p == 1).count(), 4);
        assert_eq!(picks.iter().filter(|p| **p == 2).count(), 2);
        let ex: Vec<SocketAddr> = vec!["127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap()];
        assert_eq!(u.select(ip, &ex).unwrap().addr.port(), 3);
    }

    #[test]
    fn passive_failure_marks_down() {
        let u = up("upstream a { server 127.0.0.1:1 max_fails=2 fail_timeout=30s; server 127.0.0.1:2; }");
        let p1 = u.peers[0].clone();
        p1.report_failure();
        assert!(p1.usable());
        p1.report_failure();
        assert!(!p1.usable());
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(u.select(ip, &[]).unwrap().addr.port(), 2);
    }

    #[test]
    fn least_conn_ties_rotate() {
        // Idle peers (all tied): requests spread over every peer instead of always the first one.
        let u = up("upstream a { least_conn; server 127.0.0.1:1; server 127.0.0.1:2; server 127.0.0.1:3; server 127.0.0.1:4; }");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let mut seen = std::collections::HashMap::new();
        for _ in 0..8 {
            *seen.entry(u.select(ip, &[]).unwrap().addr.port()).or_insert(0) += 1;
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(seen.values().all(|n| *n == 2), "{seen:?}");
        // A busy peer is avoided; the remaining idle ones still rotate.
        u.peers[0].active.store(5, Ordering::Relaxed);
        let picks: Vec<u16> = (0..6).map(|_| u.select(ip, &[]).unwrap().addr.port()).collect();
        assert!(!picks.contains(&1), "{picks:?}");
        assert!([2, 3, 4].iter().all(|p| picks.contains(p)), "{picks:?}");
        // Weights: 1 active on weight 2 equals 0.5 per weight → the idle weight-1 peer wins.
        let w = up("upstream b { least_conn; server 127.0.0.1:1 weight=2; server 127.0.0.1:2; }");
        w.peers[0].active.store(1, Ordering::Relaxed);
        assert_eq!(w.select(ip, &[]).unwrap().addr.port(), 2);
    }

    #[test]
    fn ip_hash_stable() {
        let u = up("upstream a { ip_hash; server 127.0.0.1:1; server 127.0.0.1:2; }");
        let a = u.select("10.1.2.3".parse().unwrap(), &[]).unwrap().addr;
        let b = u.select("10.1.2.99".parse().unwrap(), &[]).unwrap().addr;
        assert_eq!(a, b);
    }
}
