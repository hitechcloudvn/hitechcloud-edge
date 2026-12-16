//! First-party module `http.security.crowdsec`: a CrowdSec bouncer (remediation component).
//!
//! - `crowdsec_lapi <url> api_key_file=<file> [interval=<time>] [timeout=<time>] [failure_mode=open|closed]
//!   [max_stale=<time>];` (http) — the CrowdSec Local API. A background task of the serving process polls its
//!   decisions stream: `GET <url>/v1/decisions/stream` with `startup=true` first (the full set), then
//!   `startup=false` every `interval` (default 10s; changes only), header `X-Api-Key`, each request bounded by
//!   `timeout` (default 5s) and a 64 MiB body.
//! - `crowdsec on | off;` (http, server, location; default off) — check the client address of every request.
//! - `crowdsec_status <code>;` (http, server, location; default 403) — the status sent to banned clients (bodiless:
//!   `error_page` applies).
//!
//! The address checked is the client address after the real IP rules (`$remote_addr`), not the peer address
//! (`$realip_remote_addr`). Decisions of scope `Ip` and `Range` (any case) are applied; other scopes are counted and
//! ignored. Type `captcha` sends the client to the bot challenge when `bot_challenge` is enabled in the scope
//! (see `challenge.rs`), otherwise it is treated as `ban`; every other type is `ban`. A decision ends at its
//! `duration` even if the deletion never arrives.
//!
//! When the LAPI cannot be reached or answers badly, the last decision set is kept and the request is retried at
//! the next interval; the first successful request after a failure is a full resync (`startup=true`). With
//! `failure_mode=open` (default) the bouncer goes on with that set however old it is. With `failure_mode=closed`,
//! once the last successful pull is older than `max_stale` (default three intervals, at least 30s) — or before the
//! first one — every checked request is answered 503 with `Retry-After`. At most [`MAX_DECISIONS`] decisions are
//! kept (a warning reports the excess).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use edge_api::{
    async_trait, Arity, ConfigDirective, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response,
    Scope,
};
use serde::Deserialize;

use super::ipset::{Net, NetMap};

pub fn module() -> Box<dyn Module> {
    Box::new(CrowdSec)
}

struct CrowdSec;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("crowdsec_lapi", Contexts::HTTP, Arity::Range(2, 6)),
    DirectiveSpec::new("crowdsec", Contexts::HTTP_SERVER_LOCATION, Arity::Exact(1)),
    DirectiveSpec::new("crowdsec_status", Contexts::HTTP_SERVER_LOCATION, Arity::Exact(1)),
];

/// Largest number of decisions kept.
pub const MAX_DECISIONS: usize = 1_000_000;
/// Largest decisions stream answer read.
const MAX_BODY: usize = 64 << 20;
/// Expired decisions whose deletion never arrived are dropped about this often.
const PURGE_EVERY: Duration = Duration::from_secs(300);

/// Requests answered with `crowdsec_status`.
pub static BLOCKED: AtomicU64 = AtomicU64::new(0);
/// Requests with a `captcha` decision handed to the bot challenge.
pub static CHALLENGED: AtomicU64 = AtomicU64::new(0);
/// Requests refused because the decision set is stale (`failure_mode=closed`).
pub static STALE_REFUSED: AtomicU64 = AtomicU64::new(0);
/// Decisions stream requests, and the failed ones.
pub static PULLS: AtomicU64 = AtomicU64::new(0);
pub static PULL_ERRORS: AtomicU64 = AtomicU64::new(0);
/// Unix time of the last successful pull (0 = never).
pub static LAST_SYNC: AtomicU64 = AtomicU64::new(0);
/// Decisions held, by type (ban, captcha).
pub static ACTIVE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// Decisions not applied: unsupported scope, invalid value, over [`MAX_DECISIONS`].
pub static IGNORED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Prometheus lines of the bouncer.
pub fn prometheus(o: &mut String) {
    use std::fmt::Write;
    let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let _ = writeln!(
        o,
        "# HELP hitechcloud_edge_crowdsec_decisions Decisions held by the CrowdSec bouncer.\n# TYPE hitechcloud_edge_crowdsec_decisions gauge\nhitechcloud_edge_crowdsec_decisions{{type=\"ban\"}} {}\nhitechcloud_edge_crowdsec_decisions{{type=\"captcha\"}} {}",
        l(&ACTIVE[0]),
        l(&ACTIVE[1])
    );
    let _ = writeln!(o, "# TYPE hitechcloud_edge_crowdsec_blocked_total counter\nhitechcloud_edge_crowdsec_blocked_total {}", l(&BLOCKED));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_crowdsec_challenged_total counter\nhitechcloud_edge_crowdsec_challenged_total {}", l(&CHALLENGED));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_crowdsec_stale_refused_total counter\nhitechcloud_edge_crowdsec_stale_refused_total {}", l(&STALE_REFUSED));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_crowdsec_pulls_total counter\nhitechcloud_edge_crowdsec_pulls_total {}", l(&PULLS));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_crowdsec_pull_errors_total counter\nhitechcloud_edge_crowdsec_pull_errors_total {}", l(&PULL_ERRORS));
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_crowdsec_last_sync_timestamp_seconds gauge\nhitechcloud_edge_crowdsec_last_sync_timestamp_seconds {}",
        l(&LAST_SYNC)
    );
    let _ = writeln!(o, "# TYPE hitechcloud_edge_crowdsec_ignored_decisions_total counter");
    for (i, r) in ["scope", "invalid", "limit"].iter().enumerate() {
        let _ = writeln!(o, "hitechcloud_edge_crowdsec_ignored_decisions_total{{reason=\"{r}\"}} {}", l(&IGNORED[i]));
    }
}

impl Module for CrowdSec {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new("http.security.crowdsec", env!("CARGO_PKG_VERSION"), "crowdsec: blocks clients banned by a CrowdSec Local API")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        let lapi = match cx.http.iter().rfind(|d| d.name == "crowdsec_lapi") {
            Some(d) => Some(parse_lapi(d, cx.conf_dir)?),
            None => None,
        };
        let bouncer = Arc::new(Bouncer { lapi, store: RwLock::new(Store::new(MAX_DECISIONS)), synced_at: AtomicU64::new(0) });
        if bouncer.lapi.is_some() && !cx.check_only {
            *pending().lock().unwrap_or_else(|e| e.into_inner()) = Some(bouncer.clone());
        }
        Ok(Box::new(CsInstance { bouncer }))
    }
}

/// Bouncer of the serving configuration, waiting for [`spawn`].
fn pending() -> &'static Mutex<Option<Arc<Bouncer>>> {
    static P: Mutex<Option<Arc<Bouncer>>> = Mutex::new(None);
    &P
}

/// Starts the polling task of the configured bouncer, if any (called once the server runs, from its background
/// service). The task ends when `shutdown` changes.
pub fn spawn(shutdown: tokio::sync::watch::Receiver<bool>) {
    if let Some(b) = pending().lock().unwrap_or_else(|e| e.into_inner()).take() {
        tokio::spawn(run(b, shutdown));
    }
}

#[derive(Debug, Clone)]
struct Lapi {
    /// Base URL without the trailing slash.
    url: String,
    key: String,
    interval: Duration,
    timeout: Duration,
    /// `failure_mode=closed`: refuse requests once the decisions are older than this.
    closed: Option<Duration>,
}

fn parse_lapi(d: &ConfigDirective, conf_dir: &str) -> Result<Lapi, ConfigError> {
    let url = d.arg(0).unwrap_or("").trim_end_matches('/').to_string();
    let uri: http::Uri = url.parse().map_err(|_| d.error(format!("invalid URL \"{url}\" in \"crowdsec_lapi\"")))?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none() || uri.query().is_some() {
        return Err(d.error(format!("invalid URL \"{url}\" in \"crowdsec_lapi\" (http:// or https:// with a host, no query)")));
    }
    let mut lapi = Lapi { url, key: String::new(), interval: Duration::from_secs(10), timeout: Duration::from_secs(5), closed: None };
    let mut closed = false;
    let mut max_stale = None;
    let time =
        |v: &str| crate::proxy::upstream::parse_time(v).filter(|t| !t.is_zero()).ok_or_else(|| d.error(format!("invalid time \"{v}\" in \"crowdsec_lapi\"")));
    for a in &d.args[1..] {
        if let Some(f) = a.strip_prefix("api_key_file=") {
            let path = if f.starts_with('/') { f.to_string() } else { format!("{conf_dir}/{f}") };
            let key = std::fs::read_to_string(&path).map_err(|e| d.error(format!("cannot read \"{path}\": {e}")))?;
            lapi.key = key.trim().to_string();
            if lapi.key.is_empty() || http::HeaderValue::from_str(&lapi.key).is_err() {
                return Err(d.error(format!("\"{path}\" does not hold a usable API key")));
            }
        } else if let Some(v) = a.strip_prefix("interval=") {
            lapi.interval = time(v)?;
        } else if let Some(v) = a.strip_prefix("timeout=") {
            lapi.timeout = time(v)?;
        } else if let Some(v) = a.strip_prefix("failure_mode=") {
            closed = match v {
                "open" => false,
                "closed" => true,
                _ => return Err(d.error(format!("invalid value \"{v}\" of \"failure_mode\" in \"crowdsec_lapi\" (open or closed)"))),
            };
        } else if let Some(v) = a.strip_prefix("max_stale=") {
            max_stale = Some(time(v)?);
        } else {
            return Err(d.error(format!("invalid parameter \"{a}\" in \"crowdsec_lapi\"")));
        }
    }
    if lapi.key.is_empty() {
        return Err(d.error("\"crowdsec_lapi\" needs \"api_key_file=\""));
    }
    if max_stale.is_some() && !closed {
        return Err(d.error("\"max_stale=\" of \"crowdsec_lapi\" needs \"failure_mode=closed\""));
    }
    if closed {
        lapi.closed = Some(max_stale.unwrap_or_else(|| (lapi.interval * 3).max(Duration::from_secs(30))));
    }
    Ok(lapi)
}

struct CsInstance {
    bouncer: Arc<Bouncer>,
}

impl Instance for CsInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let Some(d) = scope.get("crowdsec") else { return Ok(None) };
        match d.arg(0) {
            Some("off") => return Ok(None),
            Some("on") => {}
            _ => return Err(d.error("invalid value in \"crowdsec\" (on or off)")),
        }
        if self.bouncer.lapi.is_none() {
            return Err(d.error("\"crowdsec on\" needs \"crowdsec_lapi\" at the http level"));
        }
        let status = match scope.get("crowdsec_status") {
            None => 403,
            Some(s) => s
                .arg(0)
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|c| (400..=599).contains(c) && *c != 444)
                .ok_or_else(|| s.error("invalid status in \"crowdsec_status\" (400 to 599, not 444)"))?,
        };
        let challenge = scope.get("bot_challenge").and_then(|d| d.arg(0)).is_some_and(|m| m != "off");
        Ok(Some(Arc::new(CsHooks { bouncer: self.bouncer.clone(), status, challenge })))
    }
}

struct CsHooks {
    bouncer: Arc<Bouncer>,
    status: u16,
    /// `bot_challenge` is enabled in this scope: `captcha` decisions go to the challenge.
    challenge: bool,
}

#[async_trait]
impl Hooks for CsHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        if let Some(retry) = self.bouncer.stale() {
            STALE_REFUSED.fetch_add(1, Ordering::Relaxed);
            x.set_var("crowdsec_decision", "unavailable");
            return Flow::Respond(Response::status(503).header("Cache-Control", "no-store").header("Retry-After", retry.as_secs().max(1).to_string()));
        }
        let Some(kind) = self.bouncer.lookup(x.client_addr().ip()) else { return Flow::Continue };
        x.set_var("crowdsec_decision", kind.name());
        if kind == Kind::Captcha && self.challenge {
            CHALLENGED.fetch_add(1, Ordering::Relaxed);
            return Flow::Continue;
        }
        BLOCKED.fetch_add(1, Ordering::Relaxed);
        Flow::Respond(Response::status(self.status).header("Cache-Control", "no-store"))
    }
}

// --- decisions --------------------------------------------------------------------------------------------------

/// Remediation of a decision; the stronger one wins when several apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Captcha,
    Ban,
}

impl Kind {
    fn of(t: &str) -> Kind {
        if t.eq_ignore_ascii_case("captcha") {
            Kind::Captcha
        } else {
            Kind::Ban
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Ban => "ban",
            Kind::Captcha => "captcha",
        }
    }

    fn index(self) -> usize {
        match self {
            Kind::Ban => 0,
            Kind::Captcha => 1,
        }
    }
}

#[derive(Debug, Clone)]
struct Decision {
    id: Option<i64>,
    kind: Kind,
    expires: Option<Instant>,
}

/// Decisions by network.
#[derive(Debug)]
struct Store {
    nets: NetMap<Vec<Decision>>,
    /// Decisions held, by [`Kind::index`].
    counts: [usize; 2],
    cap: usize,
}

/// A decision of the stream as received.
#[derive(Debug, Default, Deserialize)]
struct RawDecision {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    value: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    duration: String,
}

#[derive(Debug, Default, Deserialize)]
struct StreamAnswer {
    #[serde(default)]
    new: Option<Vec<RawDecision>>,
    #[serde(default)]
    deleted: Option<Vec<RawDecision>>,
}

/// The network of a decision of scope `Ip` / `Range`; counts the decisions that are not applied.
fn decision_net(d: &RawDecision) -> Option<Net> {
    if !d.scope.eq_ignore_ascii_case("ip") && !d.scope.eq_ignore_ascii_case("range") {
        IGNORED[0].fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let net = Net::parse(&d.value);
    if net.is_none() {
        IGNORED[1].fetch_add(1, Ordering::Relaxed);
    }
    net
}

impl Store {
    fn new(cap: usize) -> Store {
        Store { nets: NetMap::default(), counts: [0; 2], cap }
    }

    fn len(&self) -> usize {
        self.counts[0] + self.counts[1]
    }

    /// The strongest decision in force for `ip`.
    fn lookup(&self, ip: IpAddr, now: Instant) -> Option<Kind> {
        self.nets.matches(ip).into_iter().flatten().filter(|d| d.expires.is_none_or(|e| e > now)).map(|d| d.kind).max()
    }

    /// Adds a decision (replacing one with the same id); false when the store is full.
    fn add(&mut self, net: Net, d: Decision) -> bool {
        let full = self.len() >= self.cap;
        let mut removed = None;
        let mut added = false;
        let list = self.nets.entry(net, Vec::new);
        if let Some(pos) = d.id.and_then(|id| list.iter().position(|x| x.id == Some(id))) {
            removed = Some(list[pos].kind);
            list[pos] = d.clone();
            added = true;
        } else if !full {
            list.push(d.clone());
            added = true;
        }
        if list.is_empty() {
            self.nets.remove(net);
        }
        if let Some(k) = removed {
            self.counts[k.index()] -= 1;
        }
        if added {
            self.counts[d.kind.index()] += 1;
        }
        added
    }

    /// Removes the decision with this id, or (without id) the decisions of this type on the network.
    fn delete(&mut self, net: Net, id: Option<i64>, kind: Kind) {
        let Some(list) = self.nets.get_mut(net) else { return };
        let mut gone = [0usize; 2];
        list.retain(|x| {
            let hit = match (id, x.id) {
                (Some(a), Some(b)) => a == b,
                _ => x.kind == kind,
            };
            if hit {
                gone[x.kind.index()] += 1;
            }
            !hit
        });
        let empty = list.is_empty();
        if empty {
            self.nets.remove(net);
        }
        self.counts[0] -= gone[0];
        self.counts[1] -= gone[1];
    }

    /// Drops the expired decisions.
    fn purge(&mut self, now: Instant) {
        let mut counts = [0usize; 2];
        self.nets.retain(|list| {
            list.retain(|d| d.expires.is_none_or(|e| e > now));
            for d in list.iter() {
                counts[d.kind.index()] += 1;
            }
            !list.is_empty()
        });
        self.counts = counts;
    }

    /// Applies one answer of the stream; returns the number of decisions that did not fit.
    fn apply(&mut self, a: StreamAnswer, now: Instant) -> usize {
        for d in a.deleted.unwrap_or_default() {
            if let Some(net) = decision_net(&d) {
                self.delete(net, d.id, Kind::of(&d.kind));
            }
        }
        let mut dropped = 0;
        for d in a.new.unwrap_or_default() {
            let Some(net) = decision_net(&d) else { continue };
            let expires = match go_duration(&d.duration) {
                Some(s) if s <= 0.0 => continue,
                Some(s) => Some(now + Duration::from_secs_f64(s.min(1e9))),
                None => None,
            };
            if !self.add(net, Decision { id: d.id, kind: Kind::of(&d.kind), expires }) {
                dropped += 1;
            }
        }
        dropped
    }
}

/// A Go duration (`3h59m58.5s`, `-1.5s`, `250ms`) in seconds; `None` when it cannot be read.
fn go_duration(s: &str) -> Option<f64> {
    let s = s.trim();
    let (neg, mut rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if rest == "0" {
        return Some(0.0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0.0;
    while !rest.is_empty() {
        let n = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        let value: f64 = rest[..n].parse().ok()?;
        rest = &rest[n..];
        let u = rest.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(rest.len());
        let unit = match &rest[..u] {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        rest = &rest[u..];
        total += value * unit;
    }
    Some(if neg { -total } else { total })
}

// --- polling ----------------------------------------------------------------------------------------------------

struct Bouncer {
    lapi: Option<Lapi>,
    store: RwLock<Store>,
    /// Milliseconds since [`epoch`] of the last successful pull (0 = none yet).
    synced_at: AtomicU64,
}

/// Reference instant of [`Bouncer::synced_at`].
fn epoch() -> Instant {
    static E: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *E.get_or_init(Instant::now)
}

impl Bouncer {
    /// With `failure_mode=closed`, whether the decisions are too old to be trusted: the `Retry-After` to send.
    fn stale(&self) -> Option<Duration> {
        let lapi = self.lapi.as_ref()?;
        let max = lapi.closed?;
        let at = self.synced_at.load(Ordering::Relaxed);
        let age = epoch().elapsed().saturating_sub(Duration::from_millis(at));
        (at == 0 || age > max).then_some(lapi.interval)
    }

    fn mark_synced(&self) {
        self.synced_at.store((epoch().elapsed().as_millis() as u64).max(1), Ordering::Relaxed);
    }

    fn lookup(&self, ip: IpAddr) -> Option<Kind> {
        self.store.read().unwrap_or_else(|e| e.into_inner()).lookup(ip, Instant::now())
    }

    /// Applies a pulled answer: a full set replaces the decisions, a delta changes them.
    fn update(&self, a: StreamAnswer, full: bool) {
        let now = Instant::now();
        let dropped = if full {
            let mut fresh = Store::new(MAX_DECISIONS);
            let dropped = fresh.apply(a, now);
            *self.store.write().unwrap_or_else(|e| e.into_inner()) = fresh;
            dropped
        } else {
            self.store.write().unwrap_or_else(|e| e.into_inner()).apply(a, now)
        };
        if dropped > 0 {
            IGNORED[2].fetch_add(dropped as u64, Ordering::Relaxed);
            log::warn!("crowdsec: more than {MAX_DECISIONS} decisions; {dropped} not applied");
        }
        self.publish();
    }

    fn purge(&self) {
        self.store.write().unwrap_or_else(|e| e.into_inner()).purge(Instant::now());
        self.publish();
    }

    fn publish(&self) {
        let counts = self.store.read().unwrap_or_else(|e| e.into_inner()).counts;
        ACTIVE[0].store(counts[0] as u64, Ordering::Relaxed);
        ACTIVE[1].store(counts[1] as u64, Ordering::Relaxed);
    }
}

async fn pull(lapi: &Lapi, startup: bool) -> Result<StreamAnswer, String> {
    let client = crate::httpc::client()?;
    let url = format!("{}/v1/decisions/stream?startup={startup}", lapi.url);
    let req = http::Request::get(&url)
        .header("x-api-key", &lapi.key)
        .header("user-agent", concat!("hitechcloud-edge/", env!("CARGO_PKG_VERSION")))
        .header("accept", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .map_err(|e| e.to_string())?;
    let r = crate::httpc::send(client, req, lapi.timeout, MAX_BODY).await?;
    if r.status != 200 {
        return Err(format!("{}: status {}", crate::httpc::redact(&url), r.status));
    }
    serde_json::from_slice(&r.body).map_err(|e| format!("{}: invalid answer: {e}", crate::httpc::redact(&url)))
}

/// Polling loop of the serving process.
async fn run(b: Arc<Bouncer>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let Some(lapi) = b.lapi.clone() else { return };
    let mut startup = true;
    let mut failing_since: Option<Instant> = None;
    let mut last_log: Option<Instant> = None;
    let mut last_purge = Instant::now();
    loop {
        PULLS.fetch_add(1, Ordering::Relaxed);
        match pull(&lapi, startup).await {
            Ok(a) => {
                b.update(a, startup);
                b.mark_synced();
                startup = false;
                LAST_SYNC.store(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0), Ordering::Relaxed);
                if let Some(t) = failing_since.take() {
                    log::warn!("crowdsec: decisions stream reachable again after {}s; full resync done", t.elapsed().as_secs());
                }
            }
            Err(e) => {
                PULL_ERRORS.fetch_add(1, Ordering::Relaxed);
                startup = true;
                failing_since.get_or_insert_with(Instant::now);
                if last_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    last_log = Some(Instant::now());
                    log::error!("crowdsec: {e} (keeping the last decisions; retrying every {}s)", lapi.interval.as_secs_f32());
                }
            }
        }
        if last_purge.elapsed() >= PURGE_EVERY {
            last_purge = Instant::now();
            b.purge();
        }
        tokio::select! {
            _ = tokio::time::sleep(lapi.interval) => {}
            _ = shutdown.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn answer(json: &str) -> StreamAnswer {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn durations() {
        assert_eq!(go_duration("3h59m58.5s"), Some(3.0 * 3600.0 + 59.0 * 60.0 + 58.5));
        assert_eq!(go_duration("-1.5s"), Some(-1.5));
        assert_eq!(go_duration("250ms"), Some(0.25));
        assert_eq!(go_duration("0"), Some(0.0));
        assert!(go_duration("").is_none() && go_duration("5d").is_none() && go_duration("h").is_none());
    }

    #[test]
    fn decisions_stream() {
        let now = Instant::now();
        let mut s = Store::new(10);
        let dropped = s.apply(
            answer(
                r#"{"new":[
                {"id":1,"scope":"Ip","value":"192.0.2.1","type":"ban","duration":"4h"},
                {"id":2,"scope":"range","value":"198.51.100.0/24","type":"captcha","duration":"1h"},
                {"id":3,"scope":"Range","value":"2001:db8::/32","type":"custom","duration":"1h"},
                {"id":4,"scope":"Country","value":"XX","type":"ban","duration":"1h"},
                {"id":5,"scope":"Ip","value":"not-an-ip","type":"ban","duration":"1h"},
                {"id":6,"scope":"Ip","value":"192.0.2.2","type":"ban","duration":"-2s"},
                {"id":7,"scope":"Ip","value":"198.51.100.7","type":"ban","duration":"10ms"}],"deleted":null}"#,
            ),
            now,
        );
        assert_eq!(dropped, 0);
        assert_eq!(s.lookup(ip("192.0.2.1"), now), Some(Kind::Ban));
        assert_eq!(s.lookup(ip("::ffff:192.0.2.1"), now), Some(Kind::Ban));
        assert_eq!(s.lookup(ip("198.51.100.9"), now), Some(Kind::Captcha));
        assert_eq!(s.lookup(ip("2001:db8:5::1"), now), Some(Kind::Ban), "other types are bans");
        assert_eq!(s.lookup(ip("192.0.2.2"), now), None, "already expired");
        assert_eq!(s.lookup(ip("198.51.100.7"), now), Some(Kind::Ban), "the stronger decision wins");
        assert_eq!(s.lookup(ip("198.51.100.7"), now + Duration::from_secs(1)), Some(Kind::Captcha), "the ban expired");
        assert_eq!(s.counts, [3, 1]);
        s.apply(answer(r#"{"new":null,"deleted":[{"id":1,"scope":"Ip","value":"192.0.2.1","type":"ban","duration":"0"}]}"#), now);
        assert_eq!(s.lookup(ip("192.0.2.1"), now), None);
        s.purge(now + Duration::from_secs(1));
        assert_eq!(s.counts, [1, 1]);
        // replacing an id does not grow the store; the cap is enforced
        let mut small = Store::new(2);
        let a = r#"{"new":[{"id":1,"scope":"Ip","value":"192.0.2.1","type":"ban","duration":"1h"},
                   {"id":1,"scope":"Ip","value":"192.0.2.1","type":"captcha","duration":"1h"},
                   {"id":2,"scope":"Ip","value":"192.0.2.2","type":"ban","duration":"1h"},
                   {"id":3,"scope":"Ip","value":"192.0.2.3","type":"ban","duration":"1h"}]}"#;
        assert_eq!(small.apply(answer(a), now), 1);
        assert_eq!((small.counts, small.lookup(ip("192.0.2.1"), now), small.lookup(ip("192.0.2.3"), now)), ([1, 1], Some(Kind::Captcha), None));
    }

    fn d(args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: "crowdsec_lapi".into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn lapi_parameters() {
        let dir = std::env::temp_dir().join(format!("edge-crowdsec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key"), "secret-key\n").unwrap();
        let conf = dir.to_str().unwrap();
        let l = parse_lapi(&d(&["http://127.0.0.1:8080/", "api_key_file=key", "interval=30s", "timeout=2s"]), conf).unwrap();
        assert_eq!(
            (l.url.as_str(), l.key.as_str(), l.interval, l.timeout),
            ("http://127.0.0.1:8080", "secret-key", Duration::from_secs(30), Duration::from_secs(2))
        );
        assert!(parse_lapi(&d(&["http://127.0.0.1:8080", "interval=5s"]), conf).is_err(), "key required");
        assert!(parse_lapi(&d(&["ftp://x", "api_key_file=key"]), conf).is_err());
        assert!(parse_lapi(&d(&["http://x", "api_key_file=missing"]), conf).is_err());
        assert!(parse_lapi(&d(&["http://x", "api_key_file=key", "interval=0"]), conf).is_err());
        assert!(parse_lapi(&d(&["http://x", "api_key_file=key", "bogus=1"]), conf).is_err());
        assert_eq!(l.closed, None, "fails open by default");
        let c = parse_lapi(&d(&["http://x", "api_key_file=key", "failure_mode=closed"]), conf).unwrap();
        assert_eq!(c.closed, Some(Duration::from_secs(30)), "three intervals, at least 30s");
        let c = parse_lapi(&d(&["http://x", "api_key_file=key", "interval=20s", "failure_mode=closed"]), conf).unwrap();
        assert_eq!(c.closed, Some(Duration::from_secs(60)));
        let c = parse_lapi(&d(&["http://x", "api_key_file=key", "failure_mode=closed", "max_stale=5m"]), conf).unwrap();
        assert_eq!(c.closed, Some(Duration::from_secs(300)));
        assert!(parse_lapi(&d(&["http://x", "api_key_file=key", "max_stale=5m"]), conf).is_err(), "max_stale needs closed");
        assert!(parse_lapi(&d(&["http://x", "api_key_file=key", "failure_mode=maybe"]), conf).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
