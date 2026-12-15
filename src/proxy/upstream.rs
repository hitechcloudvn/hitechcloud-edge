//! `upstream` groups: peers, weights, backup/down, round-robin (smooth weighted) / least_conn / ip_hash, passive
//! health (max_fails within fail_timeout marks a peer down for fail_timeout) and active health checks (TCP connect
//! every few seconds; results exported as metrics and used for selection).
//!
//! `server name:port resolve` keeps the name and re-resolves it every `resolver_interval` (http or upstream level,
//! default 5s) through the system resolver — for Kubernetes headless Services (one address per ready pod) and other
//! DNS-based discovery. Peers whose address stays keep their counters and health; a failed lookup keeps the previous
//! addresses; a name that does not resolve at start gives an empty group (502 until it does).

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

/// Parameters of one `server` line (shared by every address it resolves to).
#[derive(Debug, Clone, PartialEq)]
struct PeerParams {
    weight: i64,
    max_fails: u32,
    fail_timeout: Duration,
    backup: bool,
    down: bool,
}

impl PeerParams {
    fn peer(&self, addr: SocketAddr) -> Arc<Peer> {
        Arc::new(Peer {
            addr,
            weight: self.weight,
            max_fails: self.max_fails,
            fail_timeout: self.fail_timeout,
            backup: self.backup,
            down: self.down,
            current_weight: AtomicI64::new(0),
            active: AtomicU64::new(0),
            fails: AtomicU32::new(0),
            fail_window_start: Mutex::new(None),
            down_until: Mutex::new(None),
            healthy: AtomicBool::new(true),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        })
    }
}

/// A `server ... resolve` line: the name and the addresses it currently has.
#[derive(Debug)]
struct Dynamic {
    name: String,
    params: PeerParams,
    current: Mutex<Vec<SocketAddr>>,
}

#[derive(Debug)]
pub struct Upstream {
    pub name: String,
    pub method: Method,
    peers: std::sync::RwLock<Arc<Vec<Arc<Peer>>>>,
    /// Peers of fixed addresses (resolved once at load).
    fixed: Vec<Arc<Peer>>,
    dynamic: Vec<Dynamic>,
    pub resolve_interval: Duration,
    /// `keepalive N` (the connection pool is global; kept for the configuration check and diagnostics).
    #[allow(dead_code)]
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

/// "host" → "host:80"; "[::1]" → "[::1]:80"; with a port unchanged.
fn with_port(addr: &str) -> String {
    if addr.starts_with('[') && !addr.contains("]:") || !addr.starts_with('[') && !addr.contains(':') {
        format!("{addr}:80")
    } else {
        addr.to_string()
    }
}

/// "127.0.0.1:8081", "[::1]:3200", "localhost:80" (resolved once at load, like the classic server).
fn resolve(addr: &str) -> Result<Vec<SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    with_port(addr).to_socket_addrs().map(|i| i.collect()).map_err(|e| format!("host not found in upstream \"{addr}\": {e}"))
}

/// Sorted, deduplicated addresses (stable comparison between lookups).
fn normalized(mut v: Vec<SocketAddr>) -> Vec<SocketAddr> {
    v.sort();
    v.dedup();
    v
}

impl Upstream {
    #[cfg(test)]
    pub fn build(d: &Directive) -> Result<Upstream, String> {
        Self::build_with(d, Duration::from_secs(5))
    }

    /// `default_interval`: `resolver_interval` of the http level (the upstream block may override it).
    pub fn build_with(d: &Directive, default_interval: Duration) -> Result<Upstream, String> {
        let name = d.arg(0).ok_or_else(|| format!("upstream without name in {}", d.at()))?.to_string();
        let mut method = Method::RoundRobin;
        let (mut keepalive, mut keepalive_timeout, mut resolve_interval) = (0, Duration::from_secs(60), default_interval);
        let mut fixed = Vec::new();
        let mut dynamic = Vec::new();
        for c in d.children() {
            match c.name.as_str() {
                "server" => {
                    let a = c.arg(0).ok_or_else(|| format!("invalid server in {}", c.at()))?;
                    let mut p = PeerParams { weight: 1, max_fails: 1, fail_timeout: Duration::from_secs(10), backup: false, down: false };
                    let mut dns = false;
                    for o in &c.args[1..] {
                        if let Some(v) = o.strip_prefix("weight=") {
                            p.weight = v.parse().ok().filter(|w: &i64| *w > 0).ok_or_else(|| format!("invalid weight in {}", c.at()))?;
                        } else if let Some(v) = o.strip_prefix("max_fails=") {
                            p.max_fails = v.parse().map_err(|_| format!("invalid max_fails in {}", c.at()))?;
                        } else if let Some(v) = o.strip_prefix("fail_timeout=") {
                            p.fail_timeout = parse_duration(v).ok_or_else(|| format!("invalid fail_timeout in {}", c.at()))?;
                        } else if o == "backup" {
                            p.backup = true;
                        } else if o == "down" {
                            p.down = true;
                        } else if o == "resolve" {
                            dns = true;
                        } else {
                            return Err(format!("invalid parameter \"{o}\" in {}", c.at()));
                        }
                    }
                    if dns {
                        if a.parse::<SocketAddr>().is_ok() || with_port(a).parse::<SocketAddr>().is_ok() {
                            return Err(format!("\"resolve\" needs a host name, not an address, in {}", c.at()));
                        }
                        // A name that does not resolve yet is not an error: the group fills once DNS answers.
                        let addrs = resolve(a).map(normalized).unwrap_or_else(|e| {
                            log::warn!("{e} in {} (retried every {}s)", c.at(), resolve_interval.as_secs());
                            Vec::new()
                        });
                        dynamic.push(Dynamic { name: with_port(a), params: p, current: Mutex::new(addrs) });
                    } else {
                        for addr in resolve(a).map_err(|e| format!("{e} in {}", c.at()))? {
                            fixed.push(p.peer(addr));
                        }
                    }
                }
                "least_conn" => method = Method::LeastConn,
                "ip_hash" => method = Method::IpHash,
                "keepalive" => keepalive = c.arg(0).and_then(|v| v.parse().ok()).unwrap_or(0),
                "keepalive_timeout" => keepalive_timeout = c.arg(0).and_then(parse_duration).unwrap_or(Duration::from_secs(60)),
                "resolver_interval" => {
                    resolve_interval =
                        c.arg(0).and_then(parse_duration).filter(|d| !d.is_zero()).ok_or_else(|| format!("invalid resolver_interval in {}", c.at()))?
                }
                "keepalive_requests" | "keepalive_time" | "zone" => {}
                other => return Err(format!("\"{other}\" is not supported in upstream in {}", c.at())),
            }
        }
        if fixed.is_empty() && dynamic.is_empty() {
            return Err(format!("no servers are inside upstream in {}", d.at()));
        }
        let u = Upstream { name, method, peers: Default::default(), fixed, dynamic, resolve_interval, keepalive, keepalive_timeout };
        u.rebuild(&[]);
        Ok(u)
    }

    /// Current peers (a snapshot: `resolve` lines may change the set later).
    pub fn peers(&self) -> Arc<Vec<Arc<Peer>>> {
        self.peers.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Whether some `server` lines are re-resolved.
    pub fn is_dynamic(&self) -> bool {
        !self.dynamic.is_empty()
    }

    /// Rebuilds the peer list from the fixed peers and the current addresses of the dynamic lines, reusing
    /// `previous` peers (same address and parameters) so counters, health and weights carry over.
    fn rebuild(&self, previous: &[Arc<Peer>]) {
        let mut v = self.fixed.clone();
        for d in &self.dynamic {
            for addr in d.current.lock().expect("lock").iter() {
                let same = |p: &&Arc<Peer>| {
                    p.addr == *addr
                        && p.weight == d.params.weight
                        && p.backup == d.params.backup
                        && p.down == d.params.down
                        && p.max_fails == d.params.max_fails
                };
                let reused = previous.iter().find(same).cloned();
                v.push(reused.unwrap_or_else(|| d.params.peer(*addr)));
            }
        }
        *self.peers.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(v);
    }

    /// Applies new lookup results (`results[i]` for the i-th dynamic line; None = lookup failed, keep the old
    /// addresses). Returns true when the peer set changed.
    fn apply(&self, results: Vec<Option<Vec<SocketAddr>>>) -> bool {
        let mut changed = false;
        for (d, r) in self.dynamic.iter().zip(results) {
            let Some(addrs) = r.map(normalized) else { continue };
            let mut cur = d.current.lock().expect("lock");
            if *cur != addrs {
                log::info!("upstream \"{}\": {} resolved to {:?} (was {:?})", self.name, d.name, addrs, *cur);
                *cur = addrs;
                changed = true;
            }
        }
        if changed {
            let previous = self.peers();
            self.rebuild(&previous);
        }
        changed
    }

    /// Re-resolves the `resolve` lines once.
    pub async fn refresh(&self) -> bool {
        let mut results = Vec::with_capacity(self.dynamic.len());
        for d in &self.dynamic {
            let r = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(d.name.clone())).await {
                Ok(Ok(it)) => Some(it.collect::<Vec<_>>()),
                Ok(Err(e)) => {
                    log::warn!("upstream \"{}\": cannot resolve {}: {e}", self.name, d.name);
                    None
                }
                Err(_) => {
                    log::warn!("upstream \"{}\": resolving {} timed out", self.name, d.name);
                    None
                }
            };
            results.push(r);
        }
        self.apply(results)
    }

    /// A single-address pseudo upstream for `proxy_pass http://host:port` (classic creates an implicit upstream).
    pub fn implicit(name: &str, addrs: Vec<SocketAddr>) -> Upstream {
        let p = PeerParams { weight: 1, max_fails: 1, fail_timeout: Duration::from_secs(10), backup: false, down: false };
        let u = Upstream {
            name: name.to_string(),
            method: Method::RoundRobin,
            peers: Default::default(),
            fixed: addrs.into_iter().map(|a| p.peer(a)).collect(),
            dynamic: Vec::new(),
            resolve_interval: Duration::from_secs(5),
            keepalive: 32,
            keepalive_timeout: Duration::from_secs(60),
        };
        u.rebuild(&[]);
        u
    }

    /// Picks a peer for a request from `client`; `exclude` lists peers already tried (proxy_next_upstream).
    pub fn select(&self, client: IpAddr, exclude: &[SocketAddr]) -> Option<Arc<Peer>> {
        let peers = self.peers();
        let pick = |backup: bool| -> Option<Arc<Peer>> {
            let cands: Vec<&Arc<Peer>> = peers.iter().filter(|p| p.backup == backup && p.usable() && !exclude.contains(&p.addr)).collect();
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
                    let all: Vec<&Arc<Peer>> = peers.iter().filter(|p| !p.backup).collect();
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
            peers.iter().filter(|p| !p.down && !exclude.contains(&p.addr)).min_by_key(|p| p.active.load(Ordering::Relaxed)).cloned()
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
        let interval = match http.iter().rev().find(|d| d.name == "resolver_interval") {
            Some(d) => d.arg(0).and_then(parse_duration).filter(|d| !d.is_zero()).ok_or_else(|| format!("invalid resolver_interval in {}", d.at()))?,
            None => Duration::from_secs(5),
        };
        for d in http.iter().filter(|d| d.name == "upstream") {
            let g = Upstream::build_with(d, interval)?;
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
                for p in u.peers().iter() {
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

impl Upstreams {
    /// Re-resolves the `resolve` lines of every group, each at its own interval.
    pub async fn resolve_loop(self: Arc<Self>) {
        let groups: Vec<Arc<Upstream>> = self.named.values().filter(|u| u.is_dynamic()).cloned().collect();
        if groups.is_empty() {
            return std::future::pending().await;
        }
        let mut next: Vec<tokio::time::Instant> = groups.iter().map(|u| tokio::time::Instant::now() + u.resolve_interval).collect();
        loop {
            let soonest = *next.iter().min().expect("non-empty");
            tokio::time::sleep_until(soonest).await;
            let now = tokio::time::Instant::now();
            for (u, at) in groups.iter().zip(next.iter_mut()) {
                if *at <= now {
                    u.refresh().await;
                    *at = tokio::time::Instant::now() + u.resolve_interval;
                }
            }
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
        let p1 = u.peers()[0].clone();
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
        u.peers()[0].active.store(5, Ordering::Relaxed);
        let picks: Vec<u16> = (0..6).map(|_| u.select(ip, &[]).unwrap().addr.port()).collect();
        assert!(!picks.contains(&1), "{picks:?}");
        assert!([2, 3, 4].iter().all(|p| picks.contains(p)), "{picks:?}");
        // Weights: 1 active on weight 2 equals 0.5 per weight → the idle weight-1 peer wins.
        let w = up("upstream b { least_conn; server 127.0.0.1:1 weight=2; server 127.0.0.1:2; }");
        w.peers()[0].active.store(1, Ordering::Relaxed);
        assert_eq!(w.select(ip, &[]).unwrap().addr.port(), 2);
    }

    #[test]
    fn resolve_lines_update_peers() {
        let src = "upstream a { least_conn; server 127.0.0.1:1; server localhost:8080 resolve weight=3; resolver_interval 2s; }";
        let u = Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]).unwrap();
        assert!(u.is_dynamic());
        assert_eq!(u.resolve_interval, Duration::from_secs(2));
        let fixed = u.peers()[0].clone();
        fixed.requests.store(7, Ordering::Relaxed);
        // New addresses (a headless Service scaled to two pods).
        let a: SocketAddr = "192.0.2.1:8080".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:8080".parse().unwrap();
        assert!(u.apply(vec![Some(vec![b, a, a])]));
        let peers = u.peers();
        assert_eq!(peers.iter().map(|p| p.addr).collect::<Vec<_>>(), vec!["127.0.0.1:1".parse().unwrap(), a, b]);
        assert!(peers[1].weight == 3 && Arc::ptr_eq(&peers[0], &fixed));
        let pa = peers[1].clone();
        // Same answer again: no change, same peer objects. Failed lookup: kept.
        assert!(!u.apply(vec![Some(vec![a, b])]));
        assert!(!u.apply(vec![None]));
        // One pod gone: the remaining peer keeps its state.
        assert!(u.apply(vec![Some(vec![a])]));
        assert!(Arc::ptr_eq(&u.peers()[1], &pa) && u.peers().len() == 2);
        // Scaled to zero: only the fixed peer is left.
        assert!(u.apply(vec![Some(vec![])]));
        assert_eq!(u.peers().len(), 1);
    }

    #[test]
    fn resolve_rules() {
        let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert!(parse("upstream a { server 127.0.0.1:80 resolve; }").unwrap_err().contains("host name"));
        // Unresolvable at start: an empty group, not an error.
        let u = parse("upstream a { server no-such-host.invalid:80 resolve; }").unwrap();
        assert!(u.peers().is_empty());
        assert!(u.select("192.0.2.9".parse().unwrap(), &[]).is_none());
        assert!(parse("upstream a { server 127.0.0.1:80; resolver_interval 0s; }").is_err());
    }

    #[test]
    fn ip_hash_stable() {
        let u = up("upstream a { ip_hash; server 127.0.0.1:1; server 127.0.0.1:2; }");
        let a = u.select("10.1.2.3".parse().unwrap(), &[]).unwrap().addr;
        let b = u.select("10.1.2.99".parse().unwrap(), &[]).unwrap().addr;
        assert_eq!(a, b);
    }
}
