//! `limit_req` / `limit_conn` with the classic server's algorithms.
//!
//! limit_req: leaky bucket per key in milli-requests (`excess = max(0, excess - rate*ms/1000 + 1000)`),
//! rejected when `excess > burst*1000`; with `nodelay` (or `delay=N` covering the excess) accepted requests pass
//! at once, otherwise they wait `excess/rate`. Several limits are all checked and only committed when every one
//! passes. An empty key is not limited (classic: trusted clients map to ""). Checked once per main request.
//!
//! limit_conn: concurrent requests per key, released when the request finishes (guard dropped).
//!
//! A limit_req zone with `backend=redis://…` keeps its state in Valkey/Redis instead ([`crate::limit_shared`]),
//! with this process's state as the fallback when the backend does not answer. limit_conn is always local.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::conf::parse::Directive;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;

const SHARDS: usize = 64;
/// classic keeps ~ 64 bytes of key + 64 bytes node per state; budget entries from the zone size the same way.
const BYTES_PER_ENTRY: u64 = 128;

#[derive(Clone, Copy)]
struct Bucket {
    excess: u64,
    last: u64,
}

pub struct ReqZone {
    pub name: String,
    key: Template,
    /// requests per 1000 seconds (classic "rate" in milli-requests per second).
    rate: u64,
    max_entries: usize,
    shards: Vec<Mutex<HashMap<String, Bucket>>>,
    pub passed: AtomicU64,
    pub rejected: AtomicU64,
    pub delayed: AtomicU64,
    /// State shared through Valkey/Redis (`backend=`); None = this process only.
    pub shared: Option<crate::limit_shared::Shared>,
}

pub struct ConnZone {
    pub name: String,
    key: Template,
    max_entries: usize,
    shards: Vec<Mutex<HashMap<String, u32>>>,
    pub rejected: AtomicU64,
}

#[derive(Default)]
pub struct Zones {
    pub req: HashMap<String, Arc<ReqZone>>,
    pub conn: HashMap<String, Arc<ConnZone>>,
}

fn size(s: &str) -> Result<u64, String> {
    let (n, mul) = match s.as_bytes().last() {
        Some(b'k' | b'K') => (&s[..s.len() - 1], 1024),
        Some(b'm' | b'M') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    n.parse::<u64>().map(|v| v * mul).map_err(|_| format!("invalid zone size \"{s}\""))
}

fn zone_arg(arg: &str) -> Result<(String, u64), String> {
    let z = arg.strip_prefix("zone=").ok_or_else(|| format!("invalid parameter \"{arg}\""))?;
    let (name, sz) = z.split_once(':').ok_or_else(|| format!("invalid zone size \"{z}\""))?;
    Ok((name.to_string(), size(sz)?))
}

fn shard_of(key: &str) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        h = (h ^ *b as u64).wrapping_mul(0x100000001b3);
    }
    (h as usize) % SHARDS
}

fn now_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

impl Zones {
    pub fn build(http: &[Directive]) -> Result<Zones, String> {
        let mut z = Zones::default();
        let mut backends = Vec::new();
        for d in http {
            match d.name.as_str() {
                "limit_req_zone" => {
                    let key = d.arg(0).ok_or("limit_req_zone needs a key")?;
                    let mut zone = None;
                    let mut rate = None;
                    let mut backend = crate::limit_shared::Params::default();
                    for a in &d.args[1..] {
                        if backend.take(a, &d.at())? {
                            continue;
                        }
                        if a.starts_with("zone=") {
                            zone = Some(zone_arg(a)?);
                        } else if let Some(r) = a.strip_prefix("rate=") {
                            let (n, per) = r
                                .strip_suffix("r/s")
                                .map(|n| (n, 1))
                                .or_else(|| r.strip_suffix("r/m").map(|n| (n, 60)))
                                .ok_or_else(|| format!("invalid rate \"{r}\""))?;
                            let n: u64 = n.parse().map_err(|_| format!("invalid rate \"{r}\""))?;
                            rate = Some(n * 1000 / per);
                        } else if a == "sync" {
                            log::warn!("\"sync\" of \"limit_req_zone\" has no effect (use backend=redis://… to share a zone) in {}", d.at());
                        } else {
                            return Err(format!("invalid parameter \"{a}\" in {}", d.at()));
                        }
                    }
                    let (name, bytes) = zone.ok_or("limit_req_zone needs zone=")?;
                    let shared = backend.build(&name, &d.at(), &mut backends)?;
                    let rate = rate.ok_or("limit_req_zone needs rate=")?.max(1);
                    let max_entries = (bytes / BYTES_PER_ENTRY).max(SHARDS as u64) as usize;
                    z.req.insert(
                        name.clone(),
                        Arc::new(ReqZone {
                            name,
                            key: Template::new(key),
                            rate,
                            max_entries,
                            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
                            passed: 0.into(),
                            rejected: 0.into(),
                            delayed: 0.into(),
                            shared,
                        }),
                    );
                }
                "limit_conn_zone" => {
                    let key = d.arg(0).ok_or("limit_conn_zone needs a key")?;
                    let (name, bytes) = zone_arg(d.arg(1).unwrap_or(""))?;
                    let max_entries = (bytes / BYTES_PER_ENTRY).max(SHARDS as u64) as usize;
                    z.conn.insert(
                        name.clone(),
                        Arc::new(ConnZone {
                            name,
                            key: Template::new(key),
                            max_entries,
                            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
                            rejected: 0.into(),
                        }),
                    );
                }
                _ => {}
            }
        }
        Ok(z)
    }
}

impl std::fmt::Debug for Zones {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Zones").field("req", &self.req.keys().collect::<Vec<_>>()).field("conn", &self.conn.keys().collect::<Vec<_>>()).finish()
    }
}

/// Releases the limit_conn slot when the request ends.
pub struct ConnGuard(Vec<(Arc<ConnZone>, String)>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        for (z, k) in self.0.drain(..) {
            let mut m = z.shards[shard_of(&k)].lock().unwrap();
            if let Some(c) = m.get_mut(&k) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    m.remove(&k);
                }
            }
        }
    }
}

pub enum Verdict {
    Pass { delay: Duration, guard: Option<ConnGuard> },
    Reject(u16),
}

struct ReqLimit {
    zone: Arc<ReqZone>,
    burst: u64,
    /// excess (milli) allowed without delay; u64::MAX = nodelay.
    nodelay_upto: u64,
}

fn status_of(ctx: &Ctx, scope: &Scope, name: &str) -> u16 {
    scope.first(ctx, name).and_then(|d| d.arg(0)).and_then(|v| v.parse().ok()).unwrap_or(503)
}

/// Preaccess phase (limit_conn first, then limit_req, like the classic server's module order). Local limit_req
/// zones are checked before shared ones; a request is committed to the local zones only when every limit passes.
pub async fn check(ctx: &mut Ctx, scope: &Scope) -> Verdict {
    let rt = ctx.rt.clone();
    let zones = &rt.limits;
    let dry_req = scope.first(ctx, "limit_req_dry_run").and_then(|d| d.arg(0)) == Some("on");
    let dry_conn = scope.first(ctx, "limit_conn_dry_run").and_then(|d| d.arg(0)) == Some("on");

    // ---- limit_conn ----
    let conns: Vec<(String, u32)> = scope.get(ctx, "limit_conn").iter().filter_map(|d| Some((d.arg(0)?.to_string(), d.arg(1)?.parse().ok()?))).collect();
    let mut guard = ConnGuard(Vec::new());
    for (zname, max) in conns {
        let Some(z) = zones.conn.get(&zname).cloned() else { continue };
        let key = z.key.eval(ctx);
        if key.is_empty() {
            continue;
        }
        let mut m = z.shards[shard_of(&key)].lock().unwrap();
        let cur = m.get(&key).copied().unwrap_or(0);
        if cur >= max || (cur == 0 && m.len() >= z.max_entries / SHARDS) {
            z.rejected.fetch_add(1, Ordering::Relaxed);
            log::warn!(
                "limiting connections{} by zone \"{}\", client: {}, server: {}, request: \"{} {}\"",
                if dry_conn { ", dry run," } else { "" },
                z.name,
                ctx.remote.ip(),
                ctx.server.primary_name,
                ctx.method,
                ctx.req.request_uri
            );
            if dry_conn {
                continue;
            }
            drop(m);
            return Verdict::Reject(status_of(ctx, scope, "limit_conn_status"));
        }
        *m.entry(key.clone()).or_insert(0) += 1;
        drop(m);
        guard.0.push((z, key));
    }

    // ---- limit_req ----
    let mut limits = Vec::new();
    for d in scope.get(ctx, "limit_req") {
        let mut zone = None;
        let mut burst = 0u64;
        let mut nodelay_upto = 0u64;
        for a in &d.args {
            if let Some(z) = a.strip_prefix("zone=") {
                zone = zones.req.get(z).cloned();
            } else if let Some(b) = a.strip_prefix("burst=") {
                burst = b.parse().unwrap_or(0);
            } else if a == "nodelay" {
                nodelay_upto = u64::MAX;
            } else if let Some(n) = a.strip_prefix("delay=") {
                nodelay_upto = n.parse::<u64>().unwrap_or(0) * 1000;
            }
        }
        if let Some(zone) = zone {
            limits.push(ReqLimit { zone, burst: burst * 1000, nodelay_upto });
        }
    }
    let mut keyed: Vec<(&ReqLimit, String)> = Vec::with_capacity(limits.len());
    for l in &limits {
        let key = l.zone.key.eval(ctx);
        if !key.is_empty() {
            keyed.push((l, key));
        }
    }
    let now = now_ms();
    let mut pending: Vec<(Arc<ReqZone>, String, Bucket)> = Vec::new();
    let mut delay_ms = 0u64;
    // zones of this process first: a local rejection spares the backend call
    for (l, key) in keyed.iter().filter(|(l, _)| l.zone.shared.is_none()) {
        match local_excess(l, key, now) {
            Ok(excess) => {
                delay_ms = delay_ms.max(delay_of(l, excess));
                pending.push((l.zone.clone(), key.clone(), Bucket { excess, last: now }));
            }
            Err(excess) => {
                if let Some(v) = reject(ctx, scope, &l.zone, excess, dry_req) {
                    return v;
                }
            }
        }
    }
    // shared zones: one call per backend
    let mut groups: Vec<Vec<&(&ReqLimit, String)>> = Vec::new();
    for k in keyed.iter().filter(|(l, _)| l.zone.shared.is_some()) {
        let b = |k: &(&ReqLimit, String)| k.0.zone.shared.as_ref().map(|s| Arc::as_ptr(&s.backend));
        match groups.iter_mut().find(|g| b(g[0]) == b(k)) {
            Some(g) => g.push(k),
            None => groups.push(vec![k]),
        }
    }
    for group in groups {
        let items: Vec<crate::limit_shared::Item> = group
            .iter()
            .filter_map(|(l, key)| {
                Some(crate::limit_shared::Item { shared: l.zone.shared.as_ref()?, zone: &l.zone.name, key, rate: l.zone.rate, burst: l.burst })
            })
            .collect();
        match crate::limit_shared::decide(&items, dry_req).await {
            Ok(outcomes) => {
                let mut rejected = None;
                for ((l, _), o) in group.iter().zip(outcomes) {
                    match o {
                        crate::limit_shared::Outcome::Pass(excess) => {
                            delay_ms = delay_ms.max(delay_of(l, excess));
                            l.zone.passed.fetch_add(1, Ordering::Relaxed);
                        }
                        crate::limit_shared::Outcome::Reject(excess) => {
                            rejected = rejected.or(reject(ctx, scope, &l.zone, excess, dry_req));
                        }
                    }
                }
                if let Some(v) = rejected {
                    return v;
                }
            }
            // fail to local: the backend did not answer
            Err(()) => {
                for (l, key) in group {
                    if let Some(s) = &l.zone.shared {
                        s.fallbacks.fetch_add(1, Ordering::Relaxed);
                    }
                    match local_excess(l, key, now) {
                        Ok(excess) => {
                            delay_ms = delay_ms.max(delay_of(l, excess));
                            pending.push((l.zone.clone(), key.clone(), Bucket { excess, last: now }));
                        }
                        Err(excess) => {
                            if let Some(v) = reject(ctx, scope, &l.zone, excess, dry_req) {
                                return v;
                            }
                        }
                    }
                }
            }
        }
    }
    for (z, key, b) in pending {
        let mut m = z.shards[shard_of(&key)].lock().unwrap();
        if m.len() >= z.max_entries / SHARDS && !m.contains_key(&key) {
            // classic frees the least recently used states when the zone is full; drop fully drained ones.
            let rate = z.rate;
            m.retain(|_, v| v.excess > rate * now.saturating_sub(v.last) / 1000);
        }
        m.insert(key, b);
        z.passed.fetch_add(1, Ordering::Relaxed);
    }
    let guard = (!guard.0.is_empty()).then_some(guard);
    if delay_ms > 0 && !dry_req {
        limits.iter().for_each(|l| {
            l.zone.delayed.fetch_add(1, Ordering::Relaxed);
        });
        return Verdict::Pass { delay: Duration::from_millis(delay_ms), guard };
    }
    Verdict::Pass { delay: Duration::ZERO, guard }
}

/// Excess of `key` in the local state of the zone if the request were accepted now: Ok (within the burst) or
/// Err (over it). Nothing is committed.
fn local_excess(l: &ReqLimit, key: &str, now: u64) -> Result<u64, u64> {
    let b = l.zone.shards[shard_of(key)].lock().unwrap().get(key).copied();
    let excess = match b {
        Some(b) => {
            let ms = now.saturating_sub(b.last);
            (b.excess as i128 - (l.zone.rate as i128 * ms as i128 / 1000) + 1000).max(0) as u64
        }
        None => 0,
    };
    if excess > l.burst {
        Err(excess)
    } else {
        Ok(excess)
    }
}

/// Delay (ms) of an accepted request with this excess.
fn delay_of(l: &ReqLimit, excess: u64) -> u64 {
    if excess > l.nodelay_upto {
        let over = excess - if l.nodelay_upto == u64::MAX { 0 } else { l.nodelay_upto };
        over * 1000 / l.zone.rate
    } else {
        0
    }
}

/// Counts and logs a rejection; the verdict unless this is a dry run.
fn reject(ctx: &Ctx, scope: &Scope, zone: &ReqZone, excess: u64, dry: bool) -> Option<Verdict> {
    zone.rejected.fetch_add(1, Ordering::Relaxed);
    log::warn!(
        "limiting requests{}, excess: {}.{:03} by zone \"{}\", client: {}, server: {}, request: \"{} {}\"",
        if dry { ", dry run" } else { "" },
        excess / 1000,
        excess % 1000,
        zone.name,
        ctx.remote.ip(),
        ctx.server.primary_name,
        ctx.method,
        ctx.req.request_uri
    );
    (!dry).then(|| Verdict::Reject(status_of(ctx, scope, "limit_req_status")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaky_bucket_burst_nodelay() {
        // rate 1r/s burst=2 nodelay: 3 immediate passes, 4th rejected.
        let zones = Zones::build(&[]).unwrap();
        assert!(zones.req.is_empty());
        let rate = 1000u64;
        let burst = 2000u64;
        let mut b: Option<Bucket> = None;
        let mut results = vec![];
        // all four requests arrive at the same instant: nothing leaks out of the bucket between them
        let elapsed_ms: i128 = 0;
        for _ in 0..4 {
            let excess = match b {
                Some(b) => (b.excess as i128 - (rate as i128 * elapsed_ms / 1000) + 1000).max(0) as u64,
                None => 0,
            };
            if excess > burst {
                results.push(false);
            } else {
                b = Some(Bucket { excess, last: 1 });
                results.push(true);
            }
        }
        assert_eq!(results, vec![true, true, true, false]);
    }

    #[test]
    fn sizes() {
        assert_eq!(size("20m").unwrap(), 20 * 1024 * 1024);
        assert_eq!(zone_arg("zone=A:10m").unwrap(), ("A".into(), 10 * 1024 * 1024));
    }
}

/// Response body pacing of one request: `limit_rate` (after `limit_rate_after` bytes) and, for proxied responses,
/// `proxy_limit_rate`. The rate of `limit_rate` comes, in this order, from `set $limit_rate …`, the upstream's
/// `X-Accel-Limit-Rate` (unless `proxy_ignore_headers X-Accel-Limit-Rate`) and the directive (variables allowed).
/// Sizes per second; `0` = no limit.
#[derive(Debug)]
pub struct Pacing {
    client: Option<Pace>,
    upstream: Option<Pace>,
}

#[derive(Debug)]
struct Pace {
    rate: u64,
    after: u64,
    sent: u64,
    start: Instant,
}

impl Pace {
    fn new(rate: u64, after: u64) -> Option<Pace> {
        (rate > 0).then(|| Pace { rate, after, sent: 0, start: Instant::now() })
    }

    /// Records `n` more bytes; how long to wait so the average since the start stays at `rate`.
    fn take(&mut self, n: usize) -> Duration {
        self.sent += n as u64;
        if self.sent <= self.after {
            self.start = Instant::now();
            return Duration::ZERO;
        }
        let due = Duration::from_secs_f64((self.sent - self.after) as f64 / self.rate as f64);
        due.saturating_sub(self.start.elapsed())
    }
}

impl Pacing {
    fn of(ctx: &mut Ctx, scope: &Scope, proxied: bool) -> Pacing {
        let size = |v: &str| crate::content::parse_size(v.trim());
        let rate = match ctx.vars.get("limit_rate").and_then(|v| size(v)) {
            Some(r) => r,
            None => match ctx.upstream_limit_rate {
                Some(r) => r,
                None => match scope.first(ctx, "limit_rate").and_then(|d| d.arg(0)).map(str::to_string) {
                    Some(t) => size(&Template::new(&t).eval(ctx)).unwrap_or(0),
                    None => 0,
                },
            },
        };
        let after = match scope.first(ctx, "limit_rate_after").and_then(|d| d.arg(0)).map(str::to_string) {
            Some(t) => size(&Template::new(&t).eval(ctx)).unwrap_or(0),
            None => 0,
        };
        let up = if proxied { scope.first(ctx, "proxy_limit_rate").and_then(|d| d.arg(0)).and_then(size).unwrap_or(0) } else { 0 };
        Pacing { client: Pace::new(rate, after), upstream: Pace::new(up, 0) }
    }
}

/// Delay before passing on a body chunk of `n` bytes (None = none). `proxied`: the body comes from an upstream.
pub fn body_delay(ctx: &mut Ctx, scope: &Scope, n: usize, proxied: bool) -> Option<Duration> {
    if ctx.pacing.is_none() {
        let p = Pacing::of(ctx, scope, proxied);
        ctx.pacing = Some(p);
    }
    let p = ctx.pacing.as_mut()?;
    let a = p.client.as_mut().map(|c| c.take(n)).unwrap_or_default();
    let b = p.upstream.as_mut().map(|c| c.take(n)).unwrap_or_default();
    Some(a.max(b)).filter(|d| !d.is_zero())
}

/// [`body_delay`] for handlers that write the body themselves: waits.
pub async fn pace(ctx: &mut Ctx, scope: &Scope, n: usize, proxied: bool) {
    if let Some(d) = body_delay(ctx, scope, n, proxied) {
        tokio::time::sleep(d).await;
    }
}

/// `limit_rate` / `limit_rate_after` / `proxy_limit_rate` values (`-t`).
pub fn validate_rate(d: &Directive) -> Result<(), String> {
    let v = d.arg(0).filter(|_| d.args.len() == 1).ok_or_else(|| format!("invalid number of arguments in \"{}\" in {}", d.name, d.at()))?;
    if (d.name == "proxy_limit_rate" || !v.contains('$')) && crate::content::parse_size(v).is_none() {
        return Err(format!("invalid value \"{v}\" in \"{}\" in {}", d.name, d.at()));
    }
    Ok(())
}

#[cfg(test)]
mod pace_tests {
    use super::Pace;
    use std::time::Duration;

    #[test]
    fn pace_after_and_rate() {
        assert!(Pace::new(0, 0).is_none());
        let mut p = Pace::new(1000, 500).unwrap();
        assert_eq!(p.take(500), Duration::ZERO);
        let d = p.take(1000);
        assert!(d > Duration::from_millis(900) && d <= Duration::from_millis(1000), "{d:?}");
    }
}
