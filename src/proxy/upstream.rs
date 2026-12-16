//! `upstream` groups: peers and their parameters, load-balancing methods, passive health, connection reuse
//! limits and DNS re-resolution. Active health checks live in [`super::health`].
//!
//! Methods (one per group):
//! - weighted round-robin (default): smooth weighted round-robin (an even interleaving by weight);
//! - `least_conn`: fewest active requests per weight, ties broken by smooth weighted round-robin;
//! - `ip_hash`: client network (first 3 IPv4 octets / whole IPv6 address);
//! - `hash <key> [consistent]`: any variable key; `consistent` = ketama ring (160 points per weight unit),
//!   so adding or removing a peer moves only about 1/n of the keys;
//! - `random [two [least_conn | least_time=header|last_byte]]`: weighted random, or the better of two random
//!   picks ("power of two choices");
//! - `least_time header|last_byte [inflight]`: lowest moving average of the response time (header or whole
//!   response) times active requests, per weight.
//!
//! Peer parameters: `weight`, `max_fails`/`fail_timeout` (passive health: `max_fails` failures within
//! `fail_timeout` take the peer out for `fail_timeout`), `max_conns` (active-request cap), `backup`, `down`,
//! `slow_start` (weight ramps up from 1 after a peer comes back), `resolve`.
//!
//! Session persistence (`sticky`), as long as the pinned peer is usable:
//! - `sticky cookie <name> [expires=] [domain=] [path=] [httponly] [secure] [samesite=]`: the edge sets a cookie
//!   naming the peer;
//! - `sticky route $var …`: the first non-empty variable names the peer;
//! - `sticky learn create=$upstream_cookie_<name> lookup=$cookie_<name> zone=<name>:<size> [timeout=1h]`: the edge
//!   learns the session ids the upstream creates (its `Set-Cookie`) and sends later requests carrying the id to the
//!   peer that created it.
//!
//! The route id of a peer is the `route=` parameter of its `server` line, else a hash of its address.
//!
//! `queue <n> [timeout=60s]`: when every usable peer is at `max_conns`, up to `n` requests wait for a free slot
//! (502 when the queue is full or the wait times out) instead of failing at once.
//!
//! `server name:port resolve` keeps the name and re-resolves it every `resolver_interval` (http or upstream level,
//! default 5s) through the system resolver — for Kubernetes headless Services (one address per ready pod) and other
//! DNS-based discovery. Peers whose address stays keep their counters and health; a failed lookup keeps the previous
//! addresses; a name that does not resolve at start gives an empty group (502 until it does).
//!
//! `server name service=http resolve` (or `service=_svc._proto`) looks up the DNS SRV records of `_http._tcp.name`
//! instead, at the same interval ([`super::srv`]): every target (resolved to its addresses) becomes a peer on the
//! record's port with the record's weight (1..=100); the lowest priority present is primary, higher ones are backups.

use std::cell::Cell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use super::health::HealthCheck;
use crate::conf::parse::Directive;
use crate::engine::vars::Template;

/// Second choice of `random two`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Two {
    LeastConn,
    LeastTime { last_byte: bool },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Method {
    RoundRobin,
    LeastConn,
    IpHash,
    Hash { consistent: bool },
    Random { two: Option<Two> },
    LeastTime { last_byte: bool },
}

impl Method {
    /// Name for diagnostics and metrics.
    pub fn name(&self) -> &'static str {
        match self {
            Method::RoundRobin => "round_robin",
            Method::LeastConn => "least_conn",
            Method::IpHash => "ip_hash",
            Method::Hash { consistent: false } => "hash",
            Method::Hash { consistent: true } => "hash_consistent",
            Method::Random { two: None } => "random",
            Method::Random { two: Some(_) } => "random_two",
            Method::LeastTime { .. } => "least_time",
        }
    }
}

#[derive(Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    /// Name of the upstream group (events).
    pub group: Arc<str>,
    pub weight: i64,
    pub max_fails: u32,
    pub fail_timeout: Duration,
    /// Active-request cap (0 = none).
    pub max_conns: u64,
    pub slow_start: Duration,
    pub backup: bool,
    pub down: bool,
    /// Run-time state set through the admin API (`PATCH /upstreams/{name}/peers`): one of the `ADMIN_*` values.
    /// Lost when the configuration is reloaded or the peer is re-resolved.
    pub admin_state: AtomicU8,
    /// Run-time weight set through the admin API (0 = the configured `weight`).
    pub weight_override: AtomicI64,
    /// Sticky route id (`route=` parameter, else a hash of the address; stable across reloads and processes).
    pub route: String,
    /// Woken when a request of this group releases its peer (`queue`).
    slot_free: Arc<tokio::sync::Notify>,
    current_weight: AtomicI64,
    pub active: AtomicU64,
    fails: AtomicU32,
    fail_window_start: Mutex<Option<Instant>>,
    down_until: Mutex<Option<Instant>>,
    /// When the peer last came back (end of a fail_timeout or a passed health check): slow_start origin.
    recovered: Mutex<Option<Instant>>,
    /// Active health check result (true until checks fail).
    pub healthy: AtomicBool,
    /// Consecutive check results (rise / fall).
    pub(super) check_passes: AtomicU32,
    pub(super) check_fails: AtomicU32,
    pub checks_ok: AtomicU64,
    pub checks_failed: AtomicU64,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    /// Response header time: total (µs) and count, plus moving averages (µs, 0 = no sample yet) of the header
    /// and the whole-response time for least_time.
    pub header_us_total: AtomicU64,
    pub header_count: AtomicU64,
    pub ewma_header_us: AtomicU64,
    pub ewma_last_us: AtomicU64,
    /// Outlier detection state, and the group's detector (set when the group has `outlier_detection`).
    pub outlier: super::outlier::PeerOutlier,
    outlier_group: std::sync::OnceLock<Arc<super::outlier::OutlierGroup>>,
}

/// [`Peer::admin_state`]: as configured.
pub const ADMIN_NONE: u8 = 0;
/// No new requests except the ones bound to the peer by a sticky route; in-flight requests finish.
pub const ADMIN_DRAIN: u8 = 1;
/// Out of service (like the `down` parameter).
pub const ADMIN_DOWN: u8 = 2;
/// In service even if the configuration says `down`.
pub const ADMIN_UP: u8 = 3;

impl Peer {
    /// Out of service: the `down` parameter, or the admin API state.
    pub fn is_down(&self) -> bool {
        match self.admin_state.load(Ordering::Relaxed) {
            ADMIN_DOWN => true,
            ADMIN_UP => false,
            _ => self.down,
        }
    }

    /// Draining through the admin API: only sticky requests are still sent to it.
    pub fn draining(&self) -> bool {
        self.admin_state.load(Ordering::Relaxed) == ADMIN_DRAIN
    }

    /// Configured weight, or the one set through the admin API.
    pub fn weight_now(&self) -> i64 {
        match self.weight_override.load(Ordering::Relaxed) {
            0 => self.weight,
            w => w,
        }
    }

    /// Name of the state for the admin API and the events (`up`, `down`, `drain`, `unhealthy`).
    pub fn state_name(&self) -> &'static str {
        if self.is_down() {
            "down"
        } else if self.draining() {
            "drain"
        } else if !self.available() {
            "unhealthy"
        } else {
            "up"
        }
    }

    /// `ip:port` or `unix:/path`.
    pub fn label(&self) -> String {
        label(&self.addr)
    }

    /// Selectable: not `down` or draining, passing health checks, not within a passive fail_timeout, below
    /// max_conns.
    pub fn usable(&self) -> bool {
        !self.draining() && self.available() && self.has_capacity()
    }

    /// Health state only (down / health checks / passive failures), without max_conns.
    pub fn available(&self) -> bool {
        if self.is_down() || !self.healthy.load(Ordering::Relaxed) {
            return false;
        }
        if let Some(g) = self.outlier_group.get() {
            match self.outlier.check_expired(g) {
                super::outlier::Ejection::Ejected => return false,
                super::outlier::Ejection::Ended => {
                    self.mark_recovered();
                    log::info!("upstream \"{}\": peer {} is back after an outlier ejection", self.group, self.label());
                    crate::events::emit(crate::events::Kind::PeerUp, serde_json::json!({"upstream": &*self.group, "peer": self.label(), "reason": "outlier"}));
                }
                super::outlier::Ejection::InService => {}
            }
        }
        let mut du = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = *du {
            if Instant::now() < t {
                return false;
            }
            *du = None;
            *self.recovered.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
            drop(du);
            crate::events::emit(crate::events::Kind::PeerUp, serde_json::json!({"upstream": &*self.group, "peer": self.label(), "reason": "fail_timeout"}));
        }
        true
    }

    pub fn has_capacity(&self) -> bool {
        self.max_conns == 0 || self.active.load(Ordering::Relaxed) < self.max_conns
    }

    /// Takes a request slot if the peer is below `max_conns`, atomically: concurrent requests cannot both take the
    /// last slot (paired with [`Peer::release`]).
    pub fn try_acquire(&self) -> bool {
        if self.max_conns == 0 {
            self.acquire();
            return true;
        }
        self.active.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < self.max_conns).then_some(n + 1)).is_ok()
    }

    /// One more active request on this peer, without a limit check (paired with [`Peer::release`]).
    pub fn acquire(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    /// The request ended: one active request less, and a waiting request of the group's `queue` may go.
    pub fn release(&self) {
        let _ = self.active.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_sub(1)));
        self.slot_free.notify_one();
    }

    /// Weight in effect: during `slow_start` after the peer came back it grows linearly from 1 to `weight`.
    pub fn effective_weight(&self) -> i64 {
        let weight = self.weight_now();
        if self.slow_start.is_zero() {
            return weight;
        }
        match *self.recovered.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(t) => {
                let e = t.elapsed();
                if e >= self.slow_start {
                    weight
                } else {
                    ((weight as u128 * e.as_millis() / self.slow_start.as_millis().max(1)) as i64).max(1)
                }
            }
            None => weight,
        }
    }

    pub(super) fn mark_recovered(&self) {
        *self.recovered.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    /// Passive health: a failed attempt (connect error / timeout / a status listed in proxy_next_upstream).
    pub fn report_failure(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        if self.max_fails == 0 {
            return;
        }
        let now = Instant::now();
        let mut start = self.fail_window_start.lock().unwrap_or_else(|e| e.into_inner());
        if start.is_none_or(|s| now.duration_since(s) > self.fail_timeout) {
            *start = Some(now);
            self.fails.store(0, Ordering::Relaxed);
        }
        if self.fails.fetch_add(1, Ordering::Relaxed) + 1 >= self.max_fails {
            *self.down_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(now + self.fail_timeout);
            self.fails.store(0, Ordering::Relaxed);
            log::warn!("upstream peer {} failed {} times: out for {:?}", self.addr, self.max_fails, self.fail_timeout);
            crate::events::emit(
                crate::events::Kind::PeerDown,
                serde_json::json!({"upstream": &*self.group, "peer": self.label(), "reason": "max_fails", "fail_timeout_s": self.fail_timeout.as_secs()}),
            );
        }
    }

    pub fn report_success(&self) {
        self.fails.store(0, Ordering::Relaxed);
    }

    /// Outcome of an attempt for outlier detection (no-op without `outlier_detection`).
    pub fn outcome(&self, o: super::outlier::Outcome) {
        let Some(g) = self.outlier_group.get() else { return };
        let ewma = Duration::from_micros(self.ewma_header_us.load(Ordering::Relaxed));
        if let Some(d) = self.outlier.record(g, o, ewma) {
            log::warn!("upstream \"{}\": peer {} ejected for {:?} (outlier detection)", self.group, self.label(), d);
            crate::events::emit(
                crate::events::Kind::PeerDown,
                serde_json::json!({"upstream": &*self.group, "peer": self.label(), "reason": "outlier", "ejection_s": d.as_secs()}),
            );
        }
    }

    /// Currently ejected by outlier detection.
    pub fn ejected(&self) -> bool {
        self.outlier.is_ejected()
    }

    /// Time to the response header (metrics + least_time header).
    pub fn observe_header(&self, d: Duration) {
        let us = d.as_micros().min(u64::MAX as u128) as u64;
        self.header_us_total.fetch_add(us, Ordering::Relaxed);
        self.header_count.fetch_add(1, Ordering::Relaxed);
        ewma(&self.ewma_header_us, us);
    }

    /// Time to the end of the response (least_time last_byte).
    pub fn observe_last_byte(&self, d: Duration) {
        ewma(&self.ewma_last_us, d.as_micros().min(u64::MAX as u128) as u64);
    }

    fn time_score(&self, last_byte: bool) -> u128 {
        let t = if last_byte { &self.ewma_last_us } else { &self.ewma_header_us };
        // (avg + 1) * (active + 1) / weight; never-measured peers (0) are tried first
        (t.load(Ordering::Relaxed) as u128 + 1) * (self.active.load(Ordering::Relaxed) as u128 + 1) * 1000 / self.effective_weight().max(1) as u128
    }
}

/// Moving average, weight 1/4 for the new sample (0 = none yet: the first sample is taken as is).
fn ewma(a: &AtomicU64, sample: u64) {
    let _ = a.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| Some(if old == 0 { sample.max(1) } else { (old * 3 + sample) / 4 }.max(1)));
}

/// Parameters of one `server` line (shared by every address it resolves to).
#[derive(Debug, Clone, PartialEq)]
struct PeerParams {
    weight: i64,
    max_fails: u32,
    fail_timeout: Duration,
    max_conns: u64,
    slow_start: Duration,
    backup: bool,
    down: bool,
    route: Option<String>,
}

impl Default for PeerParams {
    fn default() -> Self {
        PeerParams {
            weight: 1,
            max_fails: 1,
            fail_timeout: Duration::from_secs(10),
            max_conns: 0,
            slow_start: Duration::ZERO,
            backup: false,
            down: false,
            route: None,
        }
    }
}

impl PeerParams {
    fn peer(&self, addr: SocketAddr, group: &str, slot_free: &Arc<tokio::sync::Notify>) -> Arc<Peer> {
        Arc::new(Peer {
            addr,
            group: group.into(),
            weight: self.weight,
            max_fails: self.max_fails,
            fail_timeout: self.fail_timeout,
            max_conns: self.max_conns,
            slow_start: self.slow_start,
            backup: self.backup,
            down: self.down,
            admin_state: AtomicU8::new(ADMIN_NONE),
            weight_override: AtomicI64::new(0),
            route: self.route.clone().unwrap_or_else(|| format!("{:016x}", fnv64(addr.to_string().as_bytes()))),
            slot_free: slot_free.clone(),
            current_weight: AtomicI64::new(0),
            active: AtomicU64::new(0),
            fails: AtomicU32::new(0),
            fail_window_start: Mutex::new(None),
            down_until: Mutex::new(None),
            recovered: Mutex::new(None),
            healthy: AtomicBool::new(true),
            check_passes: AtomicU32::new(0),
            check_fails: AtomicU32::new(0),
            checks_ok: AtomicU64::new(0),
            checks_failed: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            header_us_total: AtomicU64::new(0),
            header_count: AtomicU64::new(0),
            ewma_header_us: AtomicU64::new(0),
            ewma_last_us: AtomicU64::new(0),
            outlier: Default::default(),
            outlier_group: Default::default(),
        })
    }

    fn same(&self, p: &Peer) -> bool {
        p.weight == self.weight
            && p.max_fails == self.max_fails
            && p.fail_timeout == self.fail_timeout
            && p.max_conns == self.max_conns
            && p.slow_start == self.slow_start
            && p.backup == self.backup
            && p.down == self.down
            && self.route.as_ref().is_none_or(|r| *r == p.route)
    }

    fn parse(&mut self, o: &str, at: &str) -> Result<bool, String> {
        if let Some(v) = o.strip_prefix("weight=") {
            self.weight = v.parse().ok().filter(|w: &i64| *w > 0 && *w <= 10_000).ok_or_else(|| format!("invalid weight in {at}"))?;
        } else if let Some(v) = o.strip_prefix("max_fails=") {
            self.max_fails = v.parse().map_err(|_| format!("invalid max_fails in {at}"))?;
        } else if let Some(v) = o.strip_prefix("fail_timeout=") {
            self.fail_timeout = parse_duration(v).ok_or_else(|| format!("invalid fail_timeout in {at}"))?;
        } else if let Some(v) = o.strip_prefix("max_conns=") {
            self.max_conns = v.parse().map_err(|_| format!("invalid max_conns in {at}"))?;
        } else if let Some(v) = o.strip_prefix("slow_start=") {
            self.slow_start = parse_duration(v).ok_or_else(|| format!("invalid slow_start in {at}"))?;
        } else if let Some(v) = o.strip_prefix("route=") {
            let ok = !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
            if !ok {
                return Err(format!("invalid route in {at}"));
            }
            self.route = Some(v.to_string());
        } else if o == "backup" {
            self.backup = true;
        } else if o == "down" {
            self.down = true;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

/// A `server ... resolve` line: the name and the addresses it currently has.
#[derive(Debug)]
struct Dynamic {
    /// `host:port` to resolve, or the SRV owner name (`_svc._proto.host`) with `srv`.
    name: String,
    srv: bool,
    params: PeerParams,
    current: Mutex<Vec<Found>>,
}

/// An address of a dynamic line; SRV answers also carry the record's weight and whether it is a backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Found {
    addr: SocketAddr,
    srv: Option<(i64, bool)>,
}

impl From<SocketAddr> for Found {
    fn from(addr: SocketAddr) -> Found {
        Found { addr, srv: None }
    }
}

impl Dynamic {
    /// Parameters of the peer for `f`: the line's, with the SRV weight / priority when there is one.
    fn params_for(&self, f: &Found) -> PeerParams {
        let mut p = self.params.clone();
        if let Some((w, backup)) = f.srv {
            p.weight = w;
            p.backup = p.backup || backup;
        }
        p
    }
}

/// SRV records → peers, targets resolved with the system resolver (blocking: configuration load only).
fn srv_found_blocking(records: &[super::srv::Srv]) -> Vec<Found> {
    use std::net::ToSocketAddrs;
    super::srv::peers(records, |t, port| (t, port).to_socket_addrs().map(|i| i.collect()).unwrap_or_default())
        .into_iter()
        .map(|(addr, w, b)| Found { addr, srv: Some((w, b)) })
        .collect()
}

/// `sticky cookie` settings.
#[derive(Debug, Clone, PartialEq)]
pub struct Sticky {
    pub cookie: String,
    pub expires: Option<Duration>,
    pub domain: Option<String>,
    pub path: String,
    pub httponly: bool,
    pub secure: bool,
    pub samesite: Option<String>,
}

impl Sticky {
    fn parse(d: &Directive) -> Result<Sticky, String> {
        if d.arg(0) != Some("cookie") {
            return Err(format!("only \"sticky cookie <name>\" is supported in {}", d.at()));
        }
        let name = d.arg(1).filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)));
        let name = name.ok_or_else(|| format!("invalid sticky cookie name in {}", d.at()))?;
        let mut s = Sticky { cookie: name.to_string(), expires: None, domain: None, path: "/".into(), httponly: false, secure: false, samesite: None };
        let safe = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic() && b != b';' && b != b',');
        for o in &d.args[2..] {
            if let Some(v) = o.strip_prefix("expires=") {
                s.expires = Some(if v == "max" {
                    Duration::from_secs(10 * 365 * 86400)
                } else {
                    parse_duration(v).ok_or_else(|| format!("invalid expires in {}", d.at()))?
                });
            } else if let Some(v) = o.strip_prefix("domain=").filter(|v| safe(v)) {
                s.domain = Some(v.to_string());
            } else if let Some(v) = o.strip_prefix("path=").filter(|v| safe(v)) {
                s.path = v.to_string();
            } else if let Some(v) = o.strip_prefix("samesite=") {
                let v = match v.to_ascii_lowercase().as_str() {
                    "strict" => "Strict",
                    "lax" => "Lax",
                    "none" => "None",
                    _ => return Err(format!("invalid samesite in {}", d.at())),
                };
                s.samesite = Some(v.into());
            } else if o == "httponly" {
                s.httponly = true;
            } else if o == "secure" {
                s.secure = true;
            } else {
                return Err(format!("invalid parameter \"{o}\" in {}", d.at()));
            }
        }
        Ok(s)
    }

    /// Set-Cookie value pinning the client to `route`.
    pub fn set_cookie(&self, route: &str) -> String {
        let mut c = format!("{}={route}; Path={}", self.cookie, self.path);
        if let Some(e) = self.expires {
            let at = SystemTime::now() + e;
            c.push_str(&format!("; Expires={}; Max-Age={}", httpdate::fmt_http_date(at), e.as_secs()));
        }
        if let Some(d) = &self.domain {
            c.push_str(&format!("; Domain={d}"));
        }
        if self.httponly {
            c.push_str("; HttpOnly");
        }
        if self.secure {
            c.push_str("; Secure");
        }
        if let Some(s) = &self.samesite {
            c.push_str(&format!("; SameSite={s}"));
        }
        c
    }
}

/// `sticky learn`: session ids created by the upstream (a cookie of its responses) → route id of the peer that
/// created them. Entries unused for `timeout` are forgotten; the table holds about `size / 128` entries.
#[derive(Debug)]
pub struct Learn {
    /// Cookies of the upstream responses that create a session (`create=$upstream_cookie_<name>`).
    pub create: Vec<String>,
    /// Templates of the request that carry the session id (`lookup=$cookie_<name>`); the first non-empty wins.
    pub lookup: Vec<String>,
    pub zone: String,
    pub timeout: Duration,
    max: usize,
    table: Mutex<HashMap<String, (String, Instant)>>,
}

impl Learn {
    fn parse(d: &Directive) -> Result<Learn, String> {
        let at = d.at();
        let mut l = Learn { create: Vec::new(), lookup: Vec::new(), zone: String::new(), timeout: Duration::from_secs(3600), max: 0, table: Mutex::default() };
        for o in &d.args[1..] {
            if let Some(v) = o.strip_prefix("create=") {
                let name = v.strip_prefix("$upstream_cookie_").filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)));
                l.create.push(name.ok_or_else(|| format!("\"create\" of \"sticky learn\" must be $upstream_cookie_<name> in {at}"))?.to_string());
            } else if let Some(v) = o.strip_prefix("lookup=").filter(|v| v.contains('$')) {
                l.lookup.push(v.to_string());
            } else if let Some(v) = o.strip_prefix("zone=") {
                let (name, size) = v.split_once(':').ok_or_else(|| format!("invalid zone in {at}"))?;
                let bytes = crate::content::parse_size(size).filter(|n| *n > 0).ok_or_else(|| format!("invalid zone size in {at}"))?;
                l.zone = name.to_string();
                l.max = (bytes as usize / 128).max(64);
            } else if let Some(v) = o.strip_prefix("timeout=") {
                l.timeout = parse_duration(v).filter(|t| !t.is_zero()).ok_or_else(|| format!("invalid timeout in {at}"))?;
            } else if o == "header" {
                // sessions are always learned from the response header
            } else if o == "sync" {
                log::warn!("\"sync\" of \"sticky learn\" has no effect (the session table is local to this process) in {at}");
            } else {
                return Err(format!("invalid parameter \"{o}\" in {at}"));
            }
        }
        if l.create.is_empty() || l.lookup.is_empty() || l.zone.is_empty() {
            return Err(format!("\"sticky learn\" needs create=, lookup= and zone= in {at}"));
        }
        Ok(l)
    }

    /// Route id learned for `session` (refreshes its timeout).
    pub fn route(&self, session: &str) -> Option<String> {
        let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        match t.get_mut(session) {
            Some((route, used)) if now.duration_since(*used) < self.timeout => {
                *used = now;
                Some(route.clone())
            }
            Some(_) => {
                t.remove(session);
                None
            }
            None => None,
        }
    }

    /// Learns the sessions created by a response of the peer `route` (its `Set-Cookie` values).
    pub fn learn<'a>(&self, set_cookies: impl Iterator<Item = &'a str>, route: &str) {
        for c in set_cookies {
            let Some((name, rest)) = c.split_once('=') else { continue };
            if !self.create.iter().any(|n| n == name.trim()) {
                continue;
            }
            let value = rest.split(';').next().unwrap_or("").trim().trim_matches('"');
            if value.is_empty() || value.len() > 512 {
                continue;
            }
            let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if t.len() >= self.max && !t.contains_key(value) {
                t.retain(|_, (_, used)| now.duration_since(*used) < self.timeout);
                if t.len() >= self.max {
                    // still full: forget the least recently used eighth
                    let mut ages: Vec<Instant> = t.values().map(|(_, u)| *u).collect();
                    ages.sort();
                    let cut = ages[ages.len() / 8];
                    t.retain(|_, (_, used)| *used > cut);
                }
            }
            t.insert(value.to_string(), (route.to_string(), now));
        }
    }

    /// Sessions known.
    pub fn sessions(&self) -> usize {
        self.table.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// `queue <n> [timeout=]` of a group, with its counters.
#[derive(Debug)]
pub struct Queue {
    pub max: u64,
    pub timeout: Duration,
    pub waiting: AtomicU64,
    pub overflows: AtomicU64,
    pub timeouts: AtomicU64,
}

impl Queue {
    fn parse(d: &Directive) -> Result<Queue, String> {
        let at = d.at();
        let max = d.arg(0).and_then(|v| v.parse::<u64>().ok()).filter(|n| *n > 0).ok_or_else(|| format!("invalid queue size in {at}"))?;
        let mut timeout = Duration::from_secs(60);
        for o in &d.args[1..] {
            match o.strip_prefix("timeout=") {
                Some(v) => timeout = parse_duration(v).filter(|t| !t.is_zero()).ok_or_else(|| format!("invalid queue timeout in {at}"))?,
                None => return Err(format!("invalid parameter \"{o}\" in {at}")),
            }
        }
        Ok(Queue { max, timeout, waiting: AtomicU64::new(0), overflows: AtomicU64::new(0), timeouts: AtomicU64::new(0) })
    }
}

/// Why no peer was given (`Upstream::select_wait`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPeer {
    /// No usable peer (and no queue to wait in).
    Unavailable,
    /// Every peer is at `max_conns` and the queue is full.
    QueueFull,
    /// Waited `queue … timeout=` in vain.
    QueueTimeout,
    /// `circuit_breaker max_requests` reached (503).
    CircuitOpen,
}

impl NoPeer {
    /// Status answered to the client.
    pub fn status(self) -> u16 {
        match self {
            NoPeer::CircuitOpen => 503,
            _ => 502,
        }
    }
}

impl std::fmt::Display for NoPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NoPeer::Unavailable => "no live upstreams",
            NoPeer::QueueFull => "upstream queue is full",
            NoPeer::QueueTimeout => "upstream queue timed out",
            NoPeer::CircuitOpen => "upstream circuit breaker is open",
        })
    }
}

/// Decrements a counter when dropped.
struct Waiting<'a>(&'a AtomicU64);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Request attributes the selection may use.
#[derive(Debug, Clone, Copy)]
pub struct Pick<'a> {
    pub client: IpAddr,
    /// Evaluated `hash` key.
    pub key: Option<&'a str>,
    /// Sticky cookie value of the request.
    pub route: Option<&'a str>,
}

#[cfg(test)]
impl Pick<'_> {
    pub fn ip(client: IpAddr) -> Pick<'static> {
        Pick { client, key: None, route: None }
    }
}

/// Ketama ring points (sorted).
type Ring = Vec<(u32, Arc<Peer>)>;

/// Uses of one pooled upstream connection (keepalive_requests / keepalive_time).
#[derive(Debug, Clone, Copy)]
struct ConnUse {
    count: u32,
    first: Instant,
    last: Instant,
}

#[derive(Debug)]
pub struct Upstream {
    pub name: String,
    pub method: Method,
    /// `hash` key (a template).
    pub hash_key: Option<Template>,
    /// `hash` key as written (the stream proxy evaluates it with its own variables).
    pub hash_key_src: Option<String>,
    pub sticky: Option<Sticky>,
    /// `sticky route $var …`: templates naming the route id (the first non-empty wins).
    pub sticky_route: Vec<String>,
    /// `sticky learn …`.
    pub learn: Option<Learn>,
    /// `queue`: requests wait for a peer below `max_conns`.
    pub queue: Option<Queue>,
    /// `outlier_detection`.
    pub outlier: Option<Arc<super::outlier::OutlierGroup>>,
    /// `circuit_breaker`.
    pub breaker: Option<super::outlier::Breaker>,
    slot_free: Arc<tokio::sync::Notify>,
    pub health: Arc<HealthCheck>,
    /// A `health_check` line is present (stream groups are only checked then).
    pub health_configured: bool,
    peers: RwLock<Arc<Vec<Arc<Peer>>>>,
    /// Ketama ring (`hash ... consistent`): sorted points.
    ring: RwLock<Arc<Ring>>,
    /// Peers of fixed addresses (resolved once at load).
    fixed: Vec<Arc<Peer>>,
    dynamic: Vec<Dynamic>,
    pub resolve_interval: Duration,
    pub keepalive_timeout: Duration,
    /// Requests per upstream connection (0 = unlimited) and its lifetime.
    pub keepalive_requests: u32,
    pub keepalive_time: Duration,
    conns: Mutex<HashMap<(SocketAddr, SystemTime), ConnUse>>,
    /// Retries of this group by reason, and retries the limits stopped (metrics).
    pub retries: RetryStats,
}

/// Why a request was passed to another attempt (`hitechcloud_edge_upstream_retries_total{reason}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryReason {
    Error,
    Timeout,
    InvalidHeader,
    /// a status listed in `proxy_next_upstream` (http_502 …)
    Status,
    /// a pooled keepalive connection the peer had already closed (same peer, new connection)
    StaleConnection,
}

impl RetryReason {
    pub const ALL: [RetryReason; 5] = [RetryReason::Error, RetryReason::Timeout, RetryReason::InvalidHeader, RetryReason::Status, RetryReason::StaleConnection];

    pub fn name(self) -> &'static str {
        match self {
            RetryReason::Error => "error",
            RetryReason::Timeout => "timeout",
            RetryReason::InvalidHeader => "invalid_header",
            RetryReason::Status => "status",
            RetryReason::StaleConnection => "stale_connection",
        }
    }

    pub fn of(f: super::pass::Fail) -> RetryReason {
        match f {
            super::pass::Fail::Error => RetryReason::Error,
            super::pass::Fail::Timeout => RetryReason::Timeout,
            super::pass::Fail::InvalidHeader => RetryReason::InvalidHeader,
        }
    }
}

/// Retry counters of one upstream group.
#[derive(Debug, Default)]
pub struct RetryStats {
    by_reason: [AtomicU64; 5],
    limited: [AtomicU64; 4],
}

impl RetryStats {
    pub fn retried(&self, r: RetryReason) {
        self.by_reason[r as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn limited(&self, l: super::pass::Limit) {
        self.limited[l as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn retries(&self, r: RetryReason) -> u64 {
        self.by_reason[r as usize].load(Ordering::Relaxed)
    }

    pub fn limited_count(&self, l: super::pass::Limit) -> u64 {
        self.limited[l as usize].load(Ordering::Relaxed)
    }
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

/// Unix-domain socket peers (`server unix:/path`, `proxy_pass http://unix:/path:`) keep a stand-in IP address so
/// the selection, retry and metrics code stays address based: an address of the discard-only prefix 100::/64
/// (RFC 6666) derived from the path. This table maps it back to the path.
fn unix_table() -> &'static std::sync::RwLock<HashMap<SocketAddr, String>> {
    static T: std::sync::OnceLock<std::sync::RwLock<HashMap<SocketAddr, String>>> = std::sync::OnceLock::new();
    T.get_or_init(Default::default)
}

/// Stand-in address of the unix socket `path`.
pub fn unix_addr(path: &str) -> SocketAddr {
    let h = fnv64(path.as_bytes());
    let ip = std::net::Ipv6Addr::new(0x100, 0, 0, 0, (h >> 48) as u16, (h >> 32) as u16, (h >> 16) as u16, h as u16);
    let a = SocketAddr::new(ip.into(), 0);
    unix_table().write().unwrap_or_else(|e| e.into_inner()).insert(a, path.to_string());
    a
}

/// Socket path of a stand-in address (None for network peers).
pub fn unix_path(a: &SocketAddr) -> Option<String> {
    if !matches!(a.ip(), std::net::IpAddr::V6(v) if v.segments()[..4] == [0x100, 0, 0, 0]) {
        return None;
    }
    unix_table().read().unwrap_or_else(|e| e.into_inner()).get(a).cloned()
}

/// `$upstream_addr` / logs / metrics form of a peer address: `unix:/path` or `ip:port`.
pub fn label(a: &SocketAddr) -> String {
    match unix_path(a) {
        Some(p) => format!("unix:{p}"),
        None => a.to_string(),
    }
}

/// "127.0.0.1:8081", "[::1]:3200", "localhost:80" (resolved once at load, like the classic server), "unix:/path".
fn resolve(addr: &str) -> Result<Vec<SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    if let Some(path) = addr.strip_prefix("unix:") {
        if !path.starts_with('/') && !path.starts_with('@') || path.len() > 107 {
            return Err(format!("invalid unix socket path \"{path}\""));
        }
        return Ok(vec![unix_addr(path)]);
    }
    with_port(addr).to_socket_addrs().map(|i| i.collect()).map_err(|e| format!("host not found in upstream \"{addr}\": {e}"))
}

/// SRV records → peers, targets resolved with the system resolver (resolve loop; a target that does not resolve
/// gives no peer this round).
async fn srv_found(records: &[super::srv::Srv]) -> Vec<Found> {
    let mut addrs: HashMap<(String, u16), Vec<SocketAddr>> = HashMap::new();
    for r in records.iter().filter(|r| !r.target.is_empty()) {
        let key = (r.target.clone(), r.port);
        if addrs.contains_key(&key) {
            continue;
        }
        let v = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((r.target.as_str(), r.port))).await {
            Ok(Ok(it)) => it.collect(),
            _ => {
                log::warn!("cannot resolve SRV target {}", r.target);
                Vec::new()
            }
        };
        addrs.insert(key, v);
    }
    super::srv::peers(records, |t, port| addrs.get(&(t.to_string(), port)).cloned().unwrap_or_default())
        .into_iter()
        .map(|(addr, w, b)| Found { addr, srv: Some((w, b)) })
        .collect()
}

/// Sorted, deduplicated addresses (stable comparison between lookups).
fn normalized<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort();
    v.dedup();
    v
}

/// FNV-1a, 64 bit (route ids, hash keys, ring points: stable across processes).
pub fn fnv64(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for x in b {
        h ^= *x as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // final avalanche (FNV alone clusters on short, similar keys)
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

thread_local! {
    static RNG: Cell<u64> = Cell::new({
        let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1);
        let id = std::thread::current().id();
        fnv64(format!("{t}{id:?}").as_bytes()) | 1
    });
}

/// xorshift64* (load balancing only, not for secrets).
fn random(n: u64) -> u64 {
    RNG.with(|r| {
        let mut x = r.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        r.set(x);
        x.wrapping_mul(0x2545_f491_4f6c_dd1d) % n.max(1)
    })
}

impl Upstream {
    #[cfg(test)]
    pub fn build(d: &Directive) -> Result<Upstream, String> {
        Self::build_with(d, Duration::from_secs(5))
    }

    /// `default_interval`: `resolver_interval` of the http level (the upstream block may override it).
    pub fn build_with(d: &Directive, default_interval: Duration) -> Result<Upstream, String> {
        let name = d.arg(0).ok_or_else(|| format!("upstream without name in {}", d.at()))?.to_string();
        let mut method: Option<Method> = None;
        let mut set_method = |m: Method, c: &Directive| {
            if method.is_some() {
                return Err(format!("load balancing method redefined in {}", c.at()));
            }
            method = Some(m);
            Ok(())
        };
        let mut hash_key = None;
        let mut hash_key_src = None;
        let mut sticky = None;
        let mut sticky_route = Vec::new();
        let mut learn = None;
        let mut sticky_lines = 0;
        let mut queue = None;
        let mut outlier = None;
        let mut breaker = None;
        let slot_free = Arc::new(tokio::sync::Notify::new());
        let mut health = None;
        let (mut keepalive_timeout, mut resolve_interval) = (Duration::from_secs(60), default_interval);
        let (mut keepalive_requests, mut keepalive_time) = (1000u32, Duration::from_secs(3600));
        let mut fixed = Vec::new();
        let mut dynamic = Vec::new();
        for c in d.children() {
            let at = c.at();
            match c.name.as_str() {
                "server" => {
                    let a = c.arg(0).ok_or_else(|| format!("invalid server in {at}"))?;
                    let mut p = PeerParams::default();
                    let mut dns = false;
                    let mut service = None;
                    for o in &c.args[1..] {
                        if o == "resolve" {
                            dns = true;
                        } else if let Some(s) = o.strip_prefix("service=") {
                            service = Some(s.to_string());
                        } else if !p.parse(o, &at)? {
                            return Err(format!("invalid parameter \"{o}\" in {at}"));
                        }
                    }
                    if dns && a.starts_with("unix:") {
                        return Err(format!("\"resolve\" cannot be used with a unix socket in {at}"));
                    }
                    if let Some(svc) = service {
                        if !dns {
                            return Err(format!("\"service\" requires \"resolve\" in {at}"));
                        }
                        let qname = super::srv::query_name(&svc, a).map_err(|e| format!("{e} in {at}"))?;
                        let found = super::srv::lookup_blocking(&qname, &super::srv::nameservers()).map(|r| srv_found_blocking(&r)).unwrap_or_else(|e| {
                            log::warn!("SRV lookup of {qname} failed: {e} in {at} (retried every {}s)", resolve_interval.as_secs());
                            Vec::new()
                        });
                        dynamic.push(Dynamic { name: qname, srv: true, params: p, current: Mutex::new(normalized(found)) });
                    } else if dns {
                        if a.parse::<SocketAddr>().is_ok() || with_port(a).parse::<SocketAddr>().is_ok() {
                            return Err(format!("\"resolve\" needs a host name, not an address, in {at}"));
                        }
                        // A name that does not resolve yet is not an error: the group fills once DNS answers.
                        let addrs = resolve(a).map(|v| normalized(v.into_iter().map(Found::from).collect())).unwrap_or_else(|e| {
                            log::warn!("{e} in {at} (retried every {}s)", resolve_interval.as_secs());
                            Vec::new()
                        });
                        dynamic.push(Dynamic { name: with_port(a), srv: false, params: p, current: Mutex::new(addrs) });
                    } else {
                        for addr in resolve(a).map_err(|e| format!("{e} in {at}"))? {
                            fixed.push(p.peer(addr, &name, &slot_free));
                        }
                    }
                }
                "least_conn" => set_method(Method::LeastConn, c)?,
                "ip_hash" => set_method(Method::IpHash, c)?,
                "hash" => {
                    let key = c.arg(0).ok_or_else(|| format!("hash without key in {at}"))?;
                    let consistent = match c.arg(1) {
                        None => false,
                        Some("consistent") if c.args.len() == 2 => true,
                        _ => return Err(format!("invalid parameter in \"hash\" in {at}")),
                    };
                    hash_key = Some(Template::new(key));
                    hash_key_src = Some(key.to_string());
                    set_method(Method::Hash { consistent }, c)?;
                }
                "random" => {
                    let two = match c.args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
                        [] => None,
                        ["two"] | ["two", "least_conn"] => Some(Two::LeastConn),
                        ["two", "least_time=header"] => Some(Two::LeastTime { last_byte: false }),
                        ["two", "least_time=last_byte"] => Some(Two::LeastTime { last_byte: true }),
                        _ => return Err(format!("invalid parameters in \"random\" in {at}")),
                    };
                    set_method(Method::Random { two }, c)?;
                }
                "least_time" => {
                    let last_byte = match c.arg(0) {
                        Some("header") => false,
                        Some("last_byte") => true,
                        _ => return Err(format!("least_time needs \"header\" or \"last_byte\" in {at}")),
                    };
                    if c.args.len() > 2 || c.args.len() == 2 && c.arg(1) != Some("inflight") {
                        return Err(format!("invalid parameter in \"least_time\" in {at}"));
                    }
                    set_method(Method::LeastTime { last_byte }, c)?;
                }
                "sticky" => {
                    sticky_lines += 1;
                    if sticky_lines > 1 {
                        return Err(format!("\"sticky\" directive is duplicate in {at}"));
                    }
                    match c.arg(0) {
                        Some("route") => {
                            sticky_route = c.args[1..].to_vec();
                            if sticky_route.is_empty() || sticky_route.iter().any(|v| !v.contains('$')) {
                                return Err(format!("\"sticky route\" needs one or more variables in {at}"));
                            }
                        }
                        Some("learn") => learn = Some(Learn::parse(c)?),
                        _ => sticky = Some(Sticky::parse(c)?),
                    }
                }
                "queue" => queue = Some(Queue::parse(c)?),
                "outlier_detection" => outlier = Some(Arc::new(super::outlier::OutlierGroup::new(super::outlier::OutlierConf::parse(c)?))),
                "circuit_breaker" => breaker = Some(super::outlier::Breaker::parse(c)?),
                "health_check" => health = Some(HealthCheck::parse(c)?),
                // `keepalive N` sizes the shared connection pool (Upstreams::pool_size)
                "keepalive" => {
                    c.arg(0).and_then(|v| v.parse::<usize>().ok()).ok_or_else(|| format!("invalid keepalive in {at}"))?;
                }
                "keepalive_timeout" => keepalive_timeout = c.arg(0).and_then(parse_duration).ok_or_else(|| format!("invalid keepalive_timeout in {at}"))?,
                "keepalive_requests" => {
                    keepalive_requests = c.arg(0).and_then(|v| v.parse().ok()).ok_or_else(|| format!("invalid keepalive_requests in {at}"))?
                }
                "keepalive_time" => keepalive_time = c.arg(0).and_then(parse_duration).ok_or_else(|| format!("invalid keepalive_time in {at}"))?,
                "resolver_interval" => {
                    resolve_interval = c.arg(0).and_then(parse_duration).filter(|d| !d.is_zero()).ok_or_else(|| format!("invalid resolver_interval in {at}"))?
                }
                "zone" => {}
                other => return Err(format!("\"{other}\" is not supported in upstream in {at}")),
            }
        }
        if fixed.is_empty() && dynamic.is_empty() {
            return Err(format!("no servers are inside upstream in {}", d.at()));
        }
        if breaker.as_ref().is_some_and(|b| b.max_pending > 0) && queue.is_none() {
            return Err(format!("\"circuit_breaker max_pending=\" needs a \"queue\" in upstream \"{name}\""));
        }
        let u = Upstream {
            name,
            method: method.unwrap_or(Method::RoundRobin),
            hash_key,
            hash_key_src,
            sticky,
            sticky_route,
            learn,
            queue,
            outlier,
            breaker,
            slot_free,
            health_configured: health.is_some(),
            health: Arc::new(health.unwrap_or_default()),
            peers: Default::default(),
            ring: Default::default(),
            fixed,
            dynamic,
            resolve_interval,
            keepalive_timeout,
            keepalive_requests,
            keepalive_time,
            conns: Default::default(),
            retries: Default::default(),
        };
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
            for f in d.current.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                let params = d.params_for(f);
                let reused = previous.iter().find(|p| p.addr == f.addr && params.same(p)).cloned();
                v.push(reused.unwrap_or_else(|| params.peer(f.addr, &self.name, &self.slot_free)));
            }
        }
        if matches!(self.method, Method::Hash { consistent: true }) {
            let mut ring = Vec::new();
            for p in v.iter().filter(|p| !p.backup) {
                for i in 0..(160 * p.weight) {
                    ring.push(((fnv64(format!("{}-{i}", p.addr).as_bytes()) >> 32) as u32, p.clone()));
                }
            }
            ring.sort_by_key(|(h, _)| *h);
            *self.ring.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(ring);
        }
        if let Some(g) = &self.outlier {
            for p in &v {
                let _ = p.outlier_group.set(g.clone());
            }
            g.peers.store(v.len(), Ordering::Relaxed);
            // peers that went away (re-resolved names) no longer hold an ejection slot
            g.ejected.store(v.iter().filter(|p| p.ejected()).count(), Ordering::Relaxed);
        }
        *self.peers.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(v);
    }

    /// Applies new lookup results (`results[i]` for the i-th dynamic line; None = lookup failed, keep the old
    /// addresses). Returns true when the peer set changed.
    fn apply<F: Into<Found>>(&self, results: Vec<Option<Vec<F>>>) -> bool {
        let mut changed = false;
        for (d, r) in self.dynamic.iter().zip(results) {
            let Some(addrs) = r.map(|v| normalized(v.into_iter().map(Into::into).collect::<Vec<Found>>())) else { continue };
            let mut cur = d.current.lock().unwrap_or_else(|e| e.into_inner());
            if *cur != addrs {
                let show = |v: &[Found]| v.iter().map(|f| f.addr.to_string()).collect::<Vec<_>>().join(", ");
                log::info!("upstream \"{}\": {} resolved to [{}] (was [{}])", self.name, d.name, show(&addrs), show(&cur));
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
            if d.srv {
                results.push(match super::srv::lookup(&d.name, &super::srv::nameservers()).await {
                    Ok(records) => Some(srv_found(&records).await),
                    Err(e) => {
                        log::warn!("upstream \"{}\": SRV lookup of {} failed: {e}", self.name, d.name);
                        None
                    }
                });
                continue;
            }
            let r = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(d.name.clone())).await {
                Ok(Ok(it)) => Some(it.map(Found::from).collect::<Vec<_>>()),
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
        let p = PeerParams::default();
        let slot_free = Arc::new(tokio::sync::Notify::new());
        let u = Upstream {
            name: name.to_string(),
            method: Method::RoundRobin,
            hash_key: None,
            hash_key_src: None,
            sticky: None,
            sticky_route: Vec::new(),
            learn: None,
            queue: None,
            outlier: None,
            breaker: None,
            health: Arc::new(HealthCheck::default()),
            health_configured: false,
            peers: Default::default(),
            ring: Default::default(),
            fixed: addrs.into_iter().map(|a| p.peer(a, name, &slot_free)).collect(),
            slot_free,
            dynamic: Vec::new(),
            resolve_interval: Duration::from_secs(5),
            keepalive_timeout: Duration::from_secs(60),
            keepalive_requests: 1000,
            keepalive_time: Duration::from_secs(3600),
            conns: Default::default(),
            retries: Default::default(),
        };
        u.rebuild(&[]);
        u
    }

    /// Picks a peer for a request; `exclude` lists peers already tried (proxy_next_upstream).
    pub fn select(&self, k: &Pick, exclude: &[SocketAddr]) -> Option<Arc<Peer>> {
        let peers = self.peers();
        let ok = |p: &Arc<Peer>| p.usable() && !exclude.contains(&p.addr);
        if let Some(route) = k.route.filter(|_| self.is_sticky()) {
            // a draining peer keeps its sticky sessions
            if let Some(p) = peers.iter().find(|p| p.route == route && p.available() && p.has_capacity() && !exclude.contains(&p.addr)) {
                return Some(p.clone());
            }
        }
        let pick = |backup: bool| -> Option<Arc<Peer>> {
            let cands: Vec<&Arc<Peer>> = peers.iter().filter(|p| p.backup == backup && ok(p)).collect();
            if cands.is_empty() {
                return None;
            }
            let primary: Vec<&Arc<Peer>> = peers.iter().filter(|p| !p.backup).collect();
            match self.method {
                Method::IpHash if !backup => {
                    // classic ip_hash: first 3 octets of IPv4, whole IPv6 address; rehash on unusable peers.
                    let key: Vec<u8> = match k.client {
                        IpAddr::V4(v) => v.octets()[..3].to_vec(),
                        IpAddr::V6(v) => v.octets().to_vec(),
                    };
                    let mut h: u32 = 89;
                    for b in key {
                        h = h.wrapping_mul(113).wrapping_add(b as u32) % 6271;
                    }
                    rehash(&primary, &cands, h as u64).or_else(|| Some(swrr(&cands)))
                }
                Method::Hash { consistent } if !backup => {
                    let h = fnv64(k.key.unwrap_or("").as_bytes());
                    if consistent {
                        let ring = self.ring.read().unwrap_or_else(|e| e.into_inner()).clone();
                        if ring.is_empty() {
                            return Some(swrr(&cands));
                        }
                        let point = (h >> 32) as u32;
                        let start = ring.partition_point(|(x, _)| *x < point);
                        (0..ring.len()).map(|i| &ring[(start + i) % ring.len()].1).find(|p| ok(p)).cloned().or_else(|| Some(swrr(&cands)))
                    } else {
                        // weight-expanded modulo; rehash on unusable peers like ip_hash
                        let expanded: Vec<&Arc<Peer>> = primary.iter().flat_map(|p| std::iter::repeat_n(*p, p.weight_now() as usize)).collect();
                        rehash(&expanded, &cands, h).or_else(|| Some(swrr(&cands)))
                    }
                }
                Method::LeastConn => Some(least_conn(&cands)),
                Method::LeastTime { last_byte } => {
                    let best = cands.iter().map(|p| p.time_score(last_byte)).min().expect("non-empty");
                    let tied: Vec<&Arc<Peer>> = cands.iter().copied().filter(|p| p.time_score(last_byte) == best).collect();
                    Some(swrr(&tied))
                }
                Method::Random { two } => {
                    let a = weighted_random(&cands);
                    let Some(two) = two.filter(|_| cands.len() > 1) else { return Some(a) };
                    // second pick among the others
                    let rest: Vec<&Arc<Peer>> = cands.iter().copied().filter(|p| !Arc::ptr_eq(p, &a)).collect();
                    let b = weighted_random(&rest);
                    let better_b = match two {
                        Two::LeastConn => {
                            let (aa, aw) = (a.active.load(Ordering::Relaxed) as u128, a.effective_weight().max(1) as u128);
                            let (ba, bw) = (b.active.load(Ordering::Relaxed) as u128, b.effective_weight().max(1) as u128);
                            ba * aw < aa * bw
                        }
                        Two::LeastTime { last_byte } => b.time_score(last_byte) < a.time_score(last_byte),
                    };
                    Some(if better_b { b } else { a })
                }
                _ => Some(swrr(&cands)),
            }
        };
        pick(false).or_else(|| pick(true)).or_else(|| {
            // Every peer is marked failed (health check or fail_timeout): try one anyway instead of an instant 502,
            // so a backend that just restarted is served again without waiting for the next check. Never above
            // max_conns.
            peers
                .iter()
                .filter(|p| !p.is_down() && !p.draining() && p.has_capacity() && !exclude.contains(&p.addr))
                .min_by_key(|p| p.active.load(Ordering::Relaxed))
                .cloned()
        })
    }

    /// Whether a `sticky` method is configured.
    pub fn is_sticky(&self) -> bool {
        self.sticky.is_some() || !self.sticky_route.is_empty() || self.learn.is_some()
    }

    /// Some peer could serve once it is below `max_conns` (a peer that is down, draining, failed, unhealthy or
    /// ejected is not worth waiting for: the request is answered at once instead of waiting out the queue).
    fn capacity_bound(&self, exclude: &[SocketAddr]) -> bool {
        self.peers().iter().any(|p| !p.draining() && !exclude.contains(&p.addr) && !p.has_capacity() && p.available())
    }

    /// `circuit_breaker`: the group already carries `max_requests` (counted as refused).
    pub fn circuit_open(&self) -> bool {
        let Some(b) = self.breaker.as_ref().filter(|b| b.max_requests > 0) else { return false };
        let active: u64 = self.peers().iter().map(|p| p.active.load(Ordering::Relaxed)).sum();
        if active < b.max_requests {
            return false;
        }
        b.rejected.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// [`Upstream::select_wait`] and take a request slot on the chosen peer (released with [`Peer::release`]). A
    /// request that loses the race for a peer's last `max_conns` slot chooses again (and waits in the `queue`).
    pub async fn reserve(&self, k: &Pick<'_>, exclude: &[SocketAddr]) -> Result<Arc<Peer>, NoPeer> {
        loop {
            let p = self.select_wait(k, exclude).await?;
            if p.try_acquire() {
                return Ok(p);
            }
            tokio::task::yield_now().await;
        }
    }

    /// [`Upstream::select`], waiting in the `queue` (if any) while every peer is at `max_conns`.
    pub async fn select_wait(&self, k: &Pick<'_>, exclude: &[SocketAddr]) -> Result<Arc<Peer>, NoPeer> {
        if self.circuit_open() {
            return Err(NoPeer::CircuitOpen);
        }
        if let Some(p) = self.select(k, exclude) {
            return Ok(p);
        }
        let Some(q) = self.queue.as_ref().filter(|_| self.capacity_bound(exclude)) else { return Err(NoPeer::Unavailable) };
        let waiting = q.waiting.fetch_add(1, Ordering::Relaxed);
        if let Some(b) = self.breaker.as_ref().filter(|b| b.max_pending > 0 && waiting >= b.max_pending && waiting < q.max) {
            q.waiting.fetch_sub(1, Ordering::Relaxed);
            b.pending_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(NoPeer::CircuitOpen);
        }
        if waiting >= q.max {
            q.waiting.fetch_sub(1, Ordering::Relaxed);
            q.overflows.fetch_add(1, Ordering::Relaxed);
            return Err(NoPeer::QueueFull);
        }
        let _w = Waiting(&q.waiting);
        let deadline = tokio::time::Instant::now() + q.timeout;
        loop {
            // registered before the check: a release between the check and the wait is not lost
            let freed = self.slot_free.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(p) = self.select(k, exclude) {
                return Ok(p);
            }
            if !self.capacity_bound(exclude) {
                return Err(NoPeer::Unavailable);
            }
            if tokio::time::timeout_at(deadline, freed).await.is_err() {
                q.timeouts.fetch_add(1, Ordering::Relaxed);
                return Err(NoPeer::QueueTimeout);
            }
        }
    }

    /// Registers one more request on a pooled connection (identified by its local address and start time).
    /// True = it must be the last one (`keepalive_requests` / `keepalive_time` reached): send `Connection: close`.
    pub fn connection_use(&self, local: SocketAddr, established: SystemTime) -> bool {
        let now = Instant::now();
        let mut m = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 4096 {
            let idle = self.keepalive_timeout + Duration::from_secs(5);
            m.retain(|_, u| now.duration_since(u.last) < idle);
        }
        let u = m.entry((local, established)).or_insert(ConnUse { count: 0, first: now, last: now });
        u.count += 1;
        u.last = now;
        let last = (self.keepalive_requests > 0 && u.count >= self.keepalive_requests) || now.duration_since(u.first) >= self.keepalive_time;
        if last {
            m.remove(&(local, established));
        }
        last
    }
}

/// Classic rehash: up to 20 probes from `h` over `all` for a peer that is in `cands`.
fn rehash(all: &[&Arc<Peer>], cands: &[&Arc<Peer>], h: u64) -> Option<Arc<Peer>> {
    if all.is_empty() {
        return None;
    }
    for i in 0..20u64 {
        let p = all[(h.wrapping_add(i.wrapping_mul(113)) % all.len() as u64) as usize];
        if cands.iter().any(|c| Arc::ptr_eq(c, p)) {
            return Some(p.clone());
        }
    }
    None
}

/// Fewest active requests per (effective) weight; ties → smooth weighted round-robin among the tied peers.
fn least_conn(cands: &[&Arc<Peer>]) -> Arc<Peer> {
    let mut tied: Vec<&Arc<Peer>> = Vec::with_capacity(cands.len());
    let mut best: Option<(u128, u128)> = None;
    for p in cands {
        let (a, w) = (p.active.load(Ordering::Relaxed) as u128, p.effective_weight().max(1) as u128);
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
    swrr(&tied)
}

fn weighted_random(cands: &[&Arc<Peer>]) -> Arc<Peer> {
    let total: i64 = cands.iter().map(|p| p.effective_weight()).sum();
    let mut r = random(total.max(1) as u64) as i64;
    for p in cands {
        r -= p.effective_weight();
        if r < 0 {
            return (*p).clone();
        }
    }
    cands[cands.len() - 1].clone()
}

/// Smooth weighted round-robin over `cands` (non-empty), with the effective (slow_start) weights.
fn swrr(cands: &[&Arc<Peer>]) -> Arc<Peer> {
    let weights: Vec<i64> = cands.iter().map(|p| p.effective_weight()).collect();
    let total: i64 = weights.iter().sum();
    let mut best: Option<&Arc<Peer>> = None;
    let mut best_w = i64::MIN;
    for (p, w) in cands.iter().zip(&weights) {
        let cw = p.current_weight.fetch_add(*w, Ordering::Relaxed) + w;
        if cw > best_w {
            best_w = cw;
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
        let mut m = self.implicit.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = m.get(host) {
            return Ok(u.clone());
        }
        let u = Arc::new(Upstream::implicit(host, resolve(host)?));
        m.insert(host.to_string(), u.clone());
        Ok(u)
    }

    pub fn all(&self) -> Vec<Arc<Upstream>> {
        let mut v: Vec<Arc<Upstream>> = self.named.values().cloned().collect();
        v.extend(self.implicit.lock().unwrap_or_else(|e| e.into_inner()).values().cloned());
        v
    }

    /// Idle connections the shared upstream pool should hold: the sum of `keepalive` (at least 1024).
    pub fn pool_size(http: &[Directive]) -> usize {
        let sum: usize = http
            .iter()
            .filter(|d| d.name == "upstream")
            .flat_map(|d| d.children().iter().filter(|c| c.name == "keepalive"))
            .filter_map(|c| c.arg(0).and_then(|v| v.parse::<usize>().ok()))
            .sum();
        sum.clamp(1024, 1 << 16)
    }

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
        let picks: Vec<u16> = (0..6).map(|_| u.select(&Pick::ip(ip), &[]).unwrap().addr.port()).collect();
        assert_eq!(picks.iter().filter(|p| **p == 1).count(), 4);
        assert_eq!(picks.iter().filter(|p| **p == 2).count(), 2);
        let ex: Vec<SocketAddr> = vec!["127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap()];
        assert_eq!(u.select(&Pick::ip(ip), &ex).unwrap().addr.port(), 3);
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
        assert_eq!(u.select(&Pick::ip(ip), &[]).unwrap().addr.port(), 2);
    }

    #[test]
    fn least_conn_ties_rotate() {
        // Idle peers (all tied): requests spread over every peer instead of always the first one.
        let u = up("upstream a { least_conn; server 127.0.0.1:1; server 127.0.0.1:2; server 127.0.0.1:3; server 127.0.0.1:4; }");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let mut seen = std::collections::HashMap::new();
        for _ in 0..8 {
            *seen.entry(u.select(&Pick::ip(ip), &[]).unwrap().addr.port()).or_insert(0) += 1;
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(seen.values().all(|n| *n == 2), "{seen:?}");
        // A busy peer is avoided; the remaining idle ones still rotate.
        u.peers()[0].active.store(5, Ordering::Relaxed);
        let picks: Vec<u16> = (0..6).map(|_| u.select(&Pick::ip(ip), &[]).unwrap().addr.port()).collect();
        assert!(!picks.contains(&1), "{picks:?}");
        assert!([2, 3, 4].iter().all(|p| picks.contains(p)), "{picks:?}");
        // Weights: 1 active on weight 2 equals 0.5 per weight → the idle weight-1 peer wins.
        let w = up("upstream b { least_conn; server 127.0.0.1:1 weight=2; server 127.0.0.1:2; }");
        w.peers()[0].active.store(1, Ordering::Relaxed);
        assert_eq!(w.select(&Pick::ip(ip), &[]).unwrap().addr.port(), 2);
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
        assert!(!u.apply::<SocketAddr>(vec![None]));
        // One pod gone: the remaining peer keeps its state.
        assert!(u.apply(vec![Some(vec![a])]));
        assert!(Arc::ptr_eq(&u.peers()[1], &pa) && u.peers().len() == 2);
        // Scaled to zero: only the fixed peer is left.
        assert!(u.apply::<SocketAddr>(vec![Some(vec![])]));
        assert_eq!(u.peers().len(), 1);
    }

    #[test]
    fn resolve_rules() {
        let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert!(parse("upstream a { server 127.0.0.1:80 resolve; }").unwrap_err().contains("host name"));
        // Unresolvable at start: an empty group, not an error.
        let u = parse("upstream a { server no-such-host.invalid:80 resolve; }").unwrap();
        assert!(u.peers().is_empty());
        assert!(u.select(&Pick::ip("192.0.2.9".parse().unwrap()), &[]).is_none());
        assert!(parse("upstream a { server 127.0.0.1:80; resolver_interval 0s; }").is_err());
    }

    #[test]
    fn ip_hash_stable() {
        let u = up("upstream a { ip_hash; server 127.0.0.1:1; server 127.0.0.1:2; }");
        let a = u.select(&Pick::ip("10.1.2.3".parse().unwrap()), &[]).unwrap().addr;
        let b = u.select(&Pick::ip("10.1.2.99".parse().unwrap()), &[]).unwrap().addr;
        assert_eq!(a, b);
    }

    fn count(u: &Upstream, k: impl Fn(usize) -> String, n: usize) -> HashMap<u16, usize> {
        let mut seen = HashMap::new();
        for i in 0..n {
            let key = k(i);
            let p = u.select(&Pick { client: "192.0.2.1".parse().unwrap(), key: Some(&key), route: None }, &[]).unwrap();
            *seen.entry(p.addr.port()).or_insert(0) += 1;
        }
        seen
    }

    #[test]
    fn hash_and_consistent_hash() {
        let srv = |n: u16| (1..=n).map(|i| format!("server 127.0.0.1:{i};")).collect::<String>();
        for consistent in ["", " consistent"] {
            let u = up(&format!("upstream a {{ hash $request_uri{consistent}; {} }}", srv(4)));
            // same key → same peer; keys spread over every peer
            let pick = |k: &str| u.select(&Pick { client: "192.0.2.1".parse().unwrap(), key: Some(k), route: None }, &[]).unwrap().addr;
            assert_eq!(pick("/a"), pick("/a"));
            let seen = count(&u, |i| format!("/k{i}"), 4000);
            assert_eq!(seen.len(), 4, "{seen:?}");
            assert!(seen.values().all(|n| *n > 600), "{consistent}: {seen:?}");
            // a failed peer: its keys move, the others stay
            let before: Vec<SocketAddr> = (0..200).map(|i| pick(&format!("/m{i}"))).collect();
            u.peers()[0].report_failure();
            let after: Vec<SocketAddr> = (0..200).map(|i| pick(&format!("/m{i}"))).collect();
            assert!(after.iter().all(|a| a.port() != 1));
            let moved = before.iter().zip(&after).filter(|(b, a)| b != a && b.port() != 1).count();
            assert_eq!(moved, 0, "{consistent}: only the failed peer's keys move");
        }
        // consistent: adding a peer moves about 1/5 of the keys (not most of them)
        let a = up(&format!("upstream a {{ hash $k consistent; {} }}", srv(4)));
        let b = up(&format!("upstream a {{ hash $k consistent; {} }}", srv(5)));
        let pk = |u: &Upstream, k: &str| u.select(&Pick { client: "192.0.2.1".parse().unwrap(), key: Some(k), route: None }, &[]).unwrap().addr;
        let moved = (0..2000).filter(|i| pk(&a, &format!("k{i}")) != pk(&b, &format!("k{i}"))).count();
        assert!(moved < 2000 * 3 / 10, "moved {moved}");
        // weights
        let w = up("upstream a { hash $k; server 127.0.0.1:1 weight=3; server 127.0.0.1:2; }");
        let seen = count(&w, |i| format!("w{i}"), 4000);
        assert!(seen[&1] > seen[&2] * 2, "{seen:?}");
        let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert!(parse("upstream a { hash; server 127.0.0.1:1; }").is_err());
        assert!(parse("upstream a { hash $k ketama; server 127.0.0.1:1; }").is_err());
        assert!(parse("upstream a { hash $k; least_conn; server 127.0.0.1:1; }").unwrap_err().contains("redefined"));
    }

    #[test]
    fn random_and_two_choices() {
        let u = up("upstream a { random; server 127.0.0.1:1 weight=3; server 127.0.0.1:2; }");
        let seen = count(&u, |_| String::new(), 4000);
        assert!(seen[&1] > 2500 && seen[&2] > 600, "{seen:?}");
        // two least_conn: a loaded peer is (almost) never chosen
        let t = up("upstream a { random two least_conn; server 127.0.0.1:1; server 127.0.0.1:2; server 127.0.0.1:3; }");
        t.peers()[0].active.store(100, Ordering::Relaxed);
        let seen = count(&t, |_| String::new(), 600);
        assert!(!seen.contains_key(&1), "{seen:?}");
        assert_eq!(seen.len(), 2);
        let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert!(parse("upstream a { random two least_time=header; server 127.0.0.1:1; }").is_ok());
        assert!(parse("upstream a { random three; server 127.0.0.1:1; }").is_err());
    }

    #[test]
    fn least_time_prefers_fast_peers() {
        let u = up("upstream a { least_time header; server 127.0.0.1:1; server 127.0.0.1:2; }");
        let p = u.peers();
        for _ in 0..5 {
            p[0].observe_header(Duration::from_millis(200));
            p[1].observe_header(Duration::from_millis(10));
        }
        let seen = count(&u, |_| String::new(), 50);
        assert_eq!(seen.get(&2), Some(&50), "{seen:?}");
        // the fast one gets busy: load counts too
        p[1].active.store(100, Ordering::Relaxed);
        assert_eq!(u.select(&Pick::ip("192.0.2.1".parse().unwrap()), &[]).unwrap().addr.port(), 1);
        assert!(p[0].header_count.load(Ordering::Relaxed) == 5 && p[0].header_us_total.load(Ordering::Relaxed) == 1_000_000);
    }

    #[test]
    fn max_conns_and_slow_start() {
        let u = up("upstream a { server 127.0.0.1:1 max_conns=2; server 127.0.0.1:2 max_conns=1; }");
        let ip = Pick::ip("192.0.2.1".parse().unwrap());
        let p = u.peers();
        p[0].active.store(2, Ordering::Relaxed);
        assert_eq!(u.select(&ip, &[]).unwrap().addr.port(), 2);
        p[1].active.store(1, Ordering::Relaxed);
        assert!(u.select(&ip, &[]).is_none(), "every peer at max_conns: 502, not over the cap");
        // slow_start: after a fail_timeout ends, the weight grows from 1
        let s = up("upstream a { server 127.0.0.1:1 weight=10 slow_start=30s max_fails=1 fail_timeout=0s; server 127.0.0.1:2 weight=10; }");
        let p = s.peers();
        assert_eq!(p[0].effective_weight(), 10, "no slow start at load");
        p[0].report_failure();
        assert!(p[0].usable());
        assert_eq!(p[0].effective_weight(), 1);
        let seen = count(&s, |_| String::new(), 110);
        assert!(seen[&1] < 15, "{seen:?}");
    }

    #[test]
    fn sticky_cookie() {
        let u = up("upstream a { sticky cookie srv expires=1h path=/ httponly secure samesite=lax; server 127.0.0.1:1; server 127.0.0.1:2; }");
        let st = u.sticky.clone().unwrap();
        let p2 = u.peers()[1].clone();
        let pick = |route: Option<&str>| u.select(&Pick { client: "192.0.2.1".parse().unwrap(), key: None, route }, &[]).unwrap().addr.port();
        assert!((0..10).all(|_| pick(Some(&p2.route)) == 2));
        // unknown route: normal balancing
        let seen: std::collections::HashSet<u16> = (0..4).map(|_| pick(Some("nope"))).collect();
        assert_eq!(seen.len(), 2);
        // the pinned peer fails: another one
        p2.report_failure();
        assert_eq!(pick(Some(&p2.route)), 1);
        let c = st.set_cookie(&p2.route);
        assert!(c.starts_with(&format!("srv={}; Path=/; Expires=", p2.route)) && c.contains("; Max-Age=3600; HttpOnly; Secure; SameSite=Lax"), "{c}");
        let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert!(parse("upstream a { sticky route x; server 127.0.0.1:1; }").is_err());
        assert!(parse("upstream a { sticky route $x; sticky cookie y; server 127.0.0.1:1; }").unwrap_err().contains("duplicate"));
        assert!(parse("upstream a { sticky cookie a;b; server 127.0.0.1:1; }").is_err());
        assert!(parse("upstream a { sticky cookie s samesite=wat; server 127.0.0.1:1; }").is_err());
    }

    #[test]
    fn sticky_route_and_learn() {
        let u = up("upstream a { sticky route $cookie_r $arg_r; server 127.0.0.1:1 route=a; server 127.0.0.1:2 route=b; }");
        assert_eq!(u.peers().iter().map(|p| p.route.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        let pick = |route: Option<&str>| u.select(&Pick { client: "192.0.2.1".parse().unwrap(), key: None, route }, &[]).unwrap().addr.port();
        assert!((0..6).all(|_| pick(Some("b")) == 2) && (0..6).all(|_| pick(Some("a")) == 1));
        let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert!(parse("upstream a { server 127.0.0.1:1 route=a;b; }").is_err());
        let l = up(
            "upstream a { sticky learn create=$upstream_cookie_sid lookup=$cookie_sid zone=s:1m timeout=1h header; server 127.0.0.1:1; server 127.0.0.1:2; }",
        );
        let learn = l.learn.as_ref().unwrap();
        assert_eq!((learn.create.as_slice(), learn.lookup.as_slice(), learn.zone.as_str()), (&["sid".to_string()][..], &["$cookie_sid".to_string()][..], "s"));
        let p2 = l.peers()[1].clone();
        learn.learn(["other=1; Path=/", "sid=\"abc\"; Path=/; HttpOnly"].into_iter(), &p2.route);
        assert_eq!(learn.route("abc").as_deref(), Some(p2.route.as_str()));
        assert_eq!(learn.route("nope"), None);
        assert_eq!(learn.sessions(), 1);
        // table bounded: old entries go
        let small = up("upstream a { sticky learn create=$upstream_cookie_s lookup=$cookie_s zone=z:1k; server 127.0.0.1:1; }");
        let sl = small.learn.as_ref().unwrap();
        for i in 0..1000 {
            let c = format!("s=v{i}");
            sl.learn(std::iter::once(c.as_str()), "r");
        }
        assert!(sl.sessions() <= 64, "{}", sl.sessions());
        assert!(sl.route("v999").is_some());
        assert!(parse("upstream a { sticky learn create=$cookie_x lookup=$cookie_x zone=z:1m; server 127.0.0.1:1; }").is_err());
        assert!(parse("upstream a { sticky learn create=$upstream_cookie_x zone=z:1m; server 127.0.0.1:1; }").is_err());
    }

    #[test]
    fn queue_waits_for_a_free_slot() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let u = Arc::new(up("upstream a { server 127.0.0.1:1 max_conns=1; queue 1 timeout=2s; }"));
            let q = u.queue.as_ref().unwrap();
            assert_eq!((q.max, q.timeout), (1, Duration::from_secs(2)));
            let ip = Pick::ip("192.0.2.1".parse().unwrap());
            let p = u.select_wait(&ip, &[]).await.unwrap();
            p.acquire();
            // the only slot is taken: the next request waits until it is released
            let u2 = u.clone();
            let waiter = tokio::spawn(async move { u2.select_wait(&Pick::ip("192.0.2.2".parse().unwrap()), &[]).await.map(|p| p.addr.port()) });
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(u.queue.as_ref().unwrap().waiting.load(Ordering::Relaxed), 1);
            // queue of 1 is full: refused at once
            assert_eq!(u.select_wait(&ip, &[]).await.unwrap_err(), NoPeer::QueueFull);
            p.release();
            assert_eq!(waiter.await.unwrap(), Ok(1));
            assert_eq!(u.queue.as_ref().unwrap().waiting.load(Ordering::Relaxed), 0);
            // a slot that is never freed: timeout
            let t = up("upstream a { server 127.0.0.1:1 max_conns=1; queue 5 timeout=100ms; }");
            t.peers()[0].acquire();
            let t0 = std::time::Instant::now();
            assert_eq!(t.select_wait(&ip, &[]).await.unwrap_err(), NoPeer::QueueTimeout);
            assert!(t0.elapsed() >= Duration::from_millis(90));
            assert_eq!(t.queue.as_ref().unwrap().timeouts.load(Ordering::Relaxed), 1);
            // no queue: immediate
            let n = up("upstream a { server 127.0.0.1:1 max_conns=1; }");
            n.peers()[0].acquire();
            assert_eq!(n.select_wait(&ip, &[]).await.unwrap_err(), NoPeer::Unavailable);
            let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
            assert!(parse("upstream a { server 127.0.0.1:1; queue 0; }").is_err());
            assert!(parse("upstream a { server 127.0.0.1:1; queue 3 wait=1s; }").is_err());
        });
    }

    #[test]
    fn keepalive_requests_and_time() {
        let u = up("upstream a { server 127.0.0.1:1; keepalive 8; keepalive_requests 3; keepalive_time 1h; }");
        let l: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let t = SystemTime::now();
        assert!(!u.connection_use(l, t));
        assert!(!u.connection_use(l, t));
        assert!(u.connection_use(l, t), "third request closes the connection");
        assert!(!u.connection_use(l, t), "a new connection on the same port starts over");
        assert!(!u.connection_use(l, t + Duration::from_secs(1)));
        let z = up("upstream a { server 127.0.0.1:1; keepalive_time 0s; }");
        assert!(z.connection_use(l, t));
        let parse = |src: &str| Upstream::build(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert!(parse("upstream a { server 127.0.0.1:1; keepalive_requests x; }").is_err());
        assert!(parse("upstream a { server 127.0.0.1:1 max_conns=x; }").is_err());
        assert!(parse("upstream a { server 127.0.0.1:1 slow_start=1q; }").is_err());
    }
}
