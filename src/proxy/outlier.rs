//! Outlier detection (passive ejection of misbehaving peers) and the group circuit breaker.
//!
//! ```text
//! upstream app {
//!     server 10.0.0.1:8080 slow_start=30s;
//!     server 10.0.0.2:8080 slow_start=30s;
//!     outlier_detection consecutive_errors=5 consecutive_gateway_errors=3 error_rate=50% min_requests=20 window=10s
//!                       latency=800ms base_ejection=30s max_ejection=300s max_ejected=50%;
//!     circuit_breaker max_requests=1000;
//! }
//! ```
//!
//! Every attempt on a peer is an outcome: a response (its status) or a local failure (connection error, timeout,
//! broken response). A peer is **ejected** — not selected, like a failed health check — when
//! - `consecutive_errors` outcomes in a row are failures or 5xx responses (default 5; `0` = off);
//! - `consecutive_gateway_errors` in a row are failures or 502/503/504 (off by default);
//! - within `window`, at least `min_requests` attempts were made and `error_rate` percent of them failed (off by
//!   default);
//! - with `latency=`, after at least `min_requests` attempts in the window, the moving average of its response
//!   header time is above that value (off by default).
//!
//! The n-th ejection of a peer lasts `base_ejection × n`, at most `max_ejection`; the count starts over once the
//! peer has stayed in service for `max_ejection`. At most `max_ejected` percent of the group (at least one peer) is
//! ejected at a time, and never every peer of the group. When an ejection ends the peer gets `slow_start` again.
//! Events `upstream.peer_down` / `upstream.peer_up` carry `reason: "outlier"`.
//!
//! `circuit_breaker max_requests=N`: when the group already has N requests (or stream sessions) in progress, new
//! ones are refused at once with 503 instead of adding load. `max_pending=N`: at most N requests wait in the group's
//! `queue` (more are refused with 503). `max_retries=N`: at most N requests of the group retry on another peer at
//! the same time (a request holds its retry slot until it ends); beyond that the failure is answered instead of
//! retried.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use super::upstream::parse_time;
use crate::conf::parse::Directive;

/// `outlier_detection` settings.
#[derive(Debug, Clone, PartialEq)]
pub struct OutlierConf {
    pub consecutive_errors: u32,
    pub consecutive_gateway_errors: u32,
    /// Percent (1–100); None = off.
    pub error_rate: Option<u32>,
    pub min_requests: u64,
    pub window: Duration,
    pub latency: Option<Duration>,
    pub base_ejection: Duration,
    pub max_ejection: Duration,
    /// Percent of the group that may be ejected at once.
    pub max_ejected: u32,
}

impl Default for OutlierConf {
    fn default() -> Self {
        OutlierConf {
            consecutive_errors: 5,
            consecutive_gateway_errors: 0,
            error_rate: None,
            min_requests: 20,
            window: Duration::from_secs(10),
            latency: None,
            base_ejection: Duration::from_secs(30),
            max_ejection: Duration::from_secs(300),
            max_ejected: 50,
        }
    }
}

fn percent(v: &str) -> Option<u32> {
    v.strip_suffix('%').unwrap_or(v).parse::<u32>().ok().filter(|p| (1..=100).contains(p))
}

impl OutlierConf {
    pub fn parse(d: &Directive) -> Result<OutlierConf, String> {
        let mut c = OutlierConf::default();
        let bad = |k: &str| format!("invalid {k} in \"outlier_detection\" in {}", d.at());
        let time = |v: &str, k: &str| parse_time(v).filter(|t| !t.is_zero()).ok_or_else(|| bad(k));
        for a in &d.args {
            let (k, v) = a.split_once('=').ok_or_else(|| format!("invalid parameter \"{a}\" in {}", d.at()))?;
            match k {
                "consecutive_errors" => c.consecutive_errors = v.parse().map_err(|_| bad(k))?,
                "consecutive_gateway_errors" => c.consecutive_gateway_errors = v.parse().map_err(|_| bad(k))?,
                "error_rate" => c.error_rate = Some(percent(v).ok_or_else(|| bad(k))?),
                "min_requests" => c.min_requests = v.parse().ok().filter(|n| *n > 0).ok_or_else(|| bad(k))?,
                "window" => c.window = time(v, k)?,
                "latency" => c.latency = Some(time(v, k)?),
                "base_ejection" => c.base_ejection = time(v, k)?,
                "max_ejection" => c.max_ejection = time(v, k)?,
                "max_ejected" => c.max_ejected = percent(v).ok_or_else(|| bad(k))?,
                _ => return Err(format!("invalid parameter \"{a}\" in {}", d.at())),
            }
        }
        if c.max_ejection < c.base_ejection {
            return Err(format!("\"max_ejection\" is shorter than \"base_ejection\" in {}", d.at()));
        }
        if c.consecutive_errors == 0 && c.consecutive_gateway_errors == 0 && c.error_rate.is_none() && c.latency.is_none() {
            return Err(format!("\"outlier_detection\" has no criterion enabled in {}", d.at()));
        }
        Ok(c)
    }
}

/// Outlier detection of one group: settings and how many of its peers are ejected now.
#[derive(Debug)]
pub struct OutlierGroup {
    pub conf: OutlierConf,
    pub ejected: AtomicUsize,
    /// Peers of the group (updated when the peer set changes).
    pub peers: AtomicUsize,
}

impl OutlierGroup {
    pub fn new(conf: OutlierConf) -> OutlierGroup {
        OutlierGroup { conf, ejected: AtomicUsize::new(0), peers: AtomicUsize::new(0) }
    }

    /// Takes one ejection slot if the `max_ejected` share (at least one peer, never all of them) allows it.
    fn take_slot(&self) -> bool {
        let total = self.peers.load(Ordering::Relaxed);
        let cap = (total * self.conf.max_ejected as usize / 100).max(1).min(total.saturating_sub(1));
        self.ejected.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < cap).then_some(n + 1)).is_ok()
    }

    pub fn release_slot(&self) {
        let _ = self.ejected.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_sub(1)));
    }
}

/// Result of one attempt on a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A response with this status (stream: 200 for a successful connection).
    Status(u16),
    /// Connection error, timeout or broken response.
    Failure,
}

/// Per-peer detector state.
#[derive(Debug)]
pub struct PeerOutlier {
    state: Mutex<State>,
    /// End of the current ejection (milliseconds on the process clock; 0 = in service).
    until_ms: AtomicU64,
    pub ejections: AtomicU64,
}

#[derive(Debug)]
struct State {
    consecutive: u32,
    consecutive_gateway: u32,
    window_start: Instant,
    requests: u64,
    errors: u64,
    /// Ejections in the current series and when the last one ended.
    series: u32,
    last_end: Option<Instant>,
}

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn now_ms() -> u64 {
    EPOCH.elapsed().as_millis() as u64 + 1
}

impl Default for PeerOutlier {
    fn default() -> Self {
        PeerOutlier {
            state: Mutex::new(State {
                consecutive: 0,
                consecutive_gateway: 0,
                window_start: Instant::now(),
                requests: 0,
                errors: 0,
                series: 0,
                last_end: None,
            }),
            until_ms: AtomicU64::new(0),
            ejections: AtomicU64::new(0),
        }
    }
}

/// What [`PeerOutlier::check_expired`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Ejection {
    InService,
    Ejected,
    /// The ejection just ended (the caller restarts slow_start and emits the event).
    Ended,
}

impl PeerOutlier {
    pub fn is_ejected(&self) -> bool {
        self.until_ms.load(Ordering::Relaxed) != 0
    }

    /// Whether the peer is ejected now; ends an expired ejection (exactly once).
    pub fn check_expired(&self, g: &OutlierGroup) -> Ejection {
        let until = self.until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return Ejection::InService;
        }
        if now_ms() < until {
            return Ejection::Ejected;
        }
        if self.until_ms.compare_exchange(until, 0, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            return Ejection::InService;
        }
        g.release_slot();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.last_end = Some(Instant::now());
        Ejection::Ended
    }

    /// Records an outcome; returns the ejection duration when the peer must be ejected now.
    pub fn record(&self, g: &OutlierGroup, o: Outcome, ewma_header: Duration) -> Option<Duration> {
        if self.is_ejected() {
            return None;
        }
        let c = &g.conf;
        let (failed, gateway) = match o {
            Outcome::Failure => (true, true),
            Outcome::Status(s) => (s >= 500, matches!(s, 502..=504)),
        };
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if now.duration_since(s.window_start) > c.window {
            s.window_start = now;
            s.requests = 0;
            s.errors = 0;
        }
        s.requests += 1;
        if failed {
            s.errors += 1;
            s.consecutive += 1;
        } else {
            s.consecutive = 0;
        }
        if gateway {
            s.consecutive_gateway += 1;
        } else {
            s.consecutive_gateway = 0;
        }
        let enough = s.requests >= c.min_requests;
        let eject = (c.consecutive_errors > 0 && s.consecutive >= c.consecutive_errors)
            || (c.consecutive_gateway_errors > 0 && s.consecutive_gateway >= c.consecutive_gateway_errors)
            || (enough && c.error_rate.is_some_and(|r| s.errors * 100 >= s.requests * r as u64))
            || (enough && !failed && c.latency.is_some_and(|l| ewma_header > l));
        if !eject || !g.take_slot() {
            return None;
        }
        // the multiplier starts over after a full max_ejection in service
        if s.last_end.is_some_and(|e| now.duration_since(e) > c.max_ejection) {
            s.series = 0;
        }
        s.series += 1;
        let d = (c.base_ejection * s.series).min(c.max_ejection);
        s.consecutive = 0;
        s.consecutive_gateway = 0;
        s.requests = 0;
        s.errors = 0;
        s.window_start = now;
        self.until_ms.store(now_ms() + d.as_millis() as u64, Ordering::Relaxed);
        self.ejections.fetch_add(1, Ordering::Relaxed);
        Some(d)
    }
}

/// `circuit_breaker [max_requests=N] [max_pending=N] [max_retries=N]` (at least one).
#[derive(Debug)]
pub struct Breaker {
    /// Requests (stream sessions) in progress in the group; 0 = no limit.
    pub max_requests: u64,
    /// Requests waiting in the group's `queue`; 0 = no limit (the `queue` size alone).
    pub max_pending: u64,
    /// Requests of the group retrying on another peer at the same time; 0 = no limit.
    pub max_retries: u64,
    /// Requests holding a retry slot now.
    pub retries_active: AtomicU64,
    /// Requests refused while `max_requests` was reached (metrics).
    pub rejected: AtomicU64,
    /// Requests refused because `max_pending` were already waiting.
    pub pending_rejected: AtomicU64,
    /// Retries not started because `max_retries` were in progress.
    pub retries_rejected: AtomicU64,
}

impl Breaker {
    pub fn parse(d: &Directive) -> Result<Breaker, String> {
        let (mut max_requests, mut max_pending, mut max_retries) = (0, 0, 0);
        for a in &d.args {
            let (k, v) = a.split_once('=').ok_or_else(|| format!("invalid parameter \"{a}\" in \"circuit_breaker\" in {}", d.at()))?;
            let n: u64 = v.parse().ok().filter(|n| *n > 0).ok_or_else(|| format!("invalid {k} in \"circuit_breaker\" in {}", d.at()))?;
            match k {
                "max_requests" => max_requests = n,
                "max_pending" => max_pending = n,
                "max_retries" => max_retries = n,
                _ => return Err(format!("invalid parameter \"{a}\" in \"circuit_breaker\" in {}", d.at())),
            }
        }
        if max_requests == 0 && max_pending == 0 && max_retries == 0 {
            return Err(format!("\"circuit_breaker\" needs max_requests=, max_pending= or max_retries= in {}", d.at()));
        }
        Ok(Breaker {
            max_requests,
            max_pending,
            max_retries,
            retries_active: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            pending_rejected: AtomicU64::new(0),
            retries_rejected: AtomicU64::new(0),
        })
    }

    /// Takes a retry slot (`max_retries`); false = the limit is reached (counted).
    pub fn try_retry(&self) -> bool {
        if self.max_retries == 0 {
            self.retries_active.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let ok = self.retries_active.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < self.max_retries).then_some(n + 1)).is_ok();
        if !ok {
            self.retries_rejected.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    pub fn end_retry(&self) {
        let _ = self.retries_active.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
    }
}

/// A retry slot of a group's `circuit_breaker`, held by a request from its first retry to its end.
#[derive(Debug)]
pub struct RetrySlot(std::sync::Arc<super::upstream::Upstream>);

impl RetrySlot {
    /// Takes a slot of `up` unless `held` already has one (a request holds at most one). False = `max_retries`
    /// reached: do not retry.
    pub fn take(up: &std::sync::Arc<super::upstream::Upstream>, held: &mut Option<RetrySlot>) -> bool {
        let Some(b) = &up.breaker else { return true };
        if held.as_ref().is_some_and(|h| std::sync::Arc::ptr_eq(&h.0, up)) {
            return true;
        }
        if !b.try_retry() {
            return false;
        }
        *held = Some(RetrySlot(up.clone()));
        true
    }
}

impl Drop for RetrySlot {
    fn drop(&mut self) {
        if let Some(b) = &self.0.breaker {
            b.end_retry();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    fn conf(src: &str) -> Result<OutlierConf, String> {
        OutlierConf::parse(&parse_text(src, "t", std::path::Path::new("/tmp")).unwrap()[0])
    }

    #[test]
    fn parse() {
        let c = conf(
            "outlier_detection consecutive_errors=3 error_rate=40% min_requests=5 window=2s latency=300ms base_ejection=1s max_ejection=4s max_ejected=30%;",
        )
        .unwrap();
        assert_eq!((c.consecutive_errors, c.error_rate, c.min_requests, c.max_ejected), (3, Some(40), 5, 30));
        assert_eq!((c.latency, c.base_ejection, c.max_ejection), (Some(Duration::from_millis(300)), Duration::from_secs(1), Duration::from_secs(4)));
        assert_eq!(conf("outlier_detection;").unwrap(), OutlierConf::default());
        assert!(conf("outlier_detection error_rate=0%;").is_err());
        assert!(conf("outlier_detection base_ejection=10s max_ejection=5s;").is_err());
        assert!(conf("outlier_detection consecutive_errors=0;").is_err());
        assert!(conf("outlier_detection wat=1;").is_err());
    }

    #[test]
    fn consecutive_rate_latency_and_cap() {
        let g = OutlierGroup::new(conf("outlier_detection consecutive_errors=3 base_ejection=1s max_ejection=3s;").unwrap());
        g.peers.store(2, Ordering::Relaxed);
        let p = PeerOutlier::default();
        let z = Duration::ZERO;
        assert_eq!(p.record(&g, Outcome::Failure, z), None);
        assert_eq!(p.record(&g, Outcome::Status(503), z), None);
        assert_eq!(p.record(&g, Outcome::Status(200), z), None, "a success resets the run");
        p.record(&g, Outcome::Status(500), z);
        p.record(&g, Outcome::Failure, z);
        assert_eq!(p.record(&g, Outcome::Status(500), z), Some(Duration::from_secs(1)));
        assert!(p.is_ejected() && p.check_expired(&g) == Ejection::Ejected);
        // the other peer cannot be ejected: never the last one in service
        let q = PeerOutlier::default();
        for _ in 0..5 {
            assert_eq!(q.record(&g, Outcome::Failure, z), None);
        }
        // ejection ends; the next one lasts twice as long
        p.until_ms.store(1, Ordering::Relaxed);
        assert_eq!(p.check_expired(&g), Ejection::Ended);
        assert_eq!(p.check_expired(&g), Ejection::InService);
        assert_eq!(g.ejected.load(Ordering::Relaxed), 0);
        for _ in 0..2 {
            p.record(&g, Outcome::Failure, z);
        }
        assert_eq!(p.record(&g, Outcome::Failure, z), Some(Duration::from_secs(2)));
        // error rate and latency need min_requests in the window
        let r = OutlierGroup::new(conf("outlier_detection consecutive_errors=0 error_rate=50% min_requests=4;").unwrap());
        r.peers.store(4, Ordering::Relaxed);
        let p = PeerOutlier::default();
        assert_eq!(p.record(&r, Outcome::Failure, z), None);
        assert_eq!(p.record(&r, Outcome::Status(200), z), None);
        assert_eq!(p.record(&r, Outcome::Failure, z), None);
        assert!(p.record(&r, Outcome::Status(200), z).is_some(), "2 of 4 failed");
        let l = OutlierGroup::new(conf("outlier_detection consecutive_errors=0 latency=100ms min_requests=2;").unwrap());
        l.peers.store(3, Ordering::Relaxed);
        let p = PeerOutlier::default();
        assert_eq!(p.record(&l, Outcome::Status(200), Duration::from_millis(500)), None);
        assert!(p.record(&l, Outcome::Status(200), Duration::from_millis(500)).is_some());
        // max_ejected=50% of 3 peers = 1 at a time
        let q = PeerOutlier::default();
        q.record(&l, Outcome::Status(200), Duration::from_millis(500));
        assert_eq!(q.record(&l, Outcome::Status(200), Duration::from_millis(500)), None);
    }

    #[test]
    fn breaker() {
        let b = |s: &str| Breaker::parse(&parse_text(s, "t", std::path::Path::new("/tmp")).unwrap()[0]);
        assert_eq!(b("circuit_breaker max_requests=10;").unwrap().max_requests, 10);
        assert!(b("circuit_breaker;").is_err());
        let x = b("circuit_breaker max_pending=3 max_retries=2;").unwrap();
        assert_eq!((x.max_requests, x.max_pending, x.max_retries), (0, 3, 2));
        assert!(b("circuit_breaker max_pending=0;").is_err());
        assert!(b("circuit_breaker max_conns=3;").is_err());
        assert!(b("circuit_breaker 3;").is_err());
        assert!(x.try_retry() && x.try_retry() && !x.try_retry());
        assert_eq!(x.retries_rejected.load(Ordering::Relaxed), 1);
        x.end_retry();
        assert!(x.try_retry());
    }
}
