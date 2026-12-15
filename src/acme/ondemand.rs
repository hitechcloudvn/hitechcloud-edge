//! On-demand TLS: a certificate is ordered when a TLS client asks for a name that has none yet, for `server`
//! blocks with `acme_on_demand on;` (typically a catch-all or wildcard `server_name`).
//!
//! Every new name must pass, in this order:
//! 1. syntax (a DNS name, no wildcard) and the allow-list (`acme_on_demand_allow`), when there is one;
//! 2. the ask endpoint (`acme_on_demand_ask <url>`, answered with HTTP 200 = allowed), when there is one —
//!    at least one of the two is required;
//! 3. the rate limit of the process (`acme_on_demand_rate N/m burst=B max=TOTAL`: token bucket + a cap on the
//!    number of on-demand certificates).
//!
//! Concurrent handshakes for one name share one order (and processes sharing `acme_storage` share it through a
//! lock file per name); the handshake waits for it at most `acme_on_demand_timeout` (default 30 s), then gets the
//! placeholder certificate. Refused names are remembered for a minute, failed orders for five. Certificates are
//! stored like the others (`certificates/<name>/`) and renewed by the process that holds the storage lock.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rustls::sign::CertifiedKey;
use tokio::sync::watch;

use super::{err, first, valid_name, Acme, Challenge, Managed, Slot, SlotState};
use crate::conf::parse::Directive;

/// Remembered refusals (allow-list, ask endpoint, rate limit).
const DENY_TTL: Duration = Duration::from_secs(60);
/// Remembered failed orders.
const FAIL_TTL: Duration = Duration::from_secs(300);

/// One `acme_on_demand_allow` pattern.
#[derive(Debug)]
enum Pattern {
    Exact(String),
    /// `*.example.com`: any name below example.com; `.example.com`: example.com and below.
    Suffix(String, bool),
    Regex(regex::Regex),
}

impl Pattern {
    fn parse(p: &str) -> Result<Pattern, String> {
        if let Some(r) = p.strip_prefix('~') {
            let r = r.strip_prefix('*').unwrap_or(r);
            return regex::RegexBuilder::new(r).case_insensitive(true).build().map(Pattern::Regex).map_err(|e| format!("invalid regex \"{p}\": {e}"));
        }
        let p = p.to_ascii_lowercase();
        if let Some(s) = p.strip_prefix("*.") {
            return Ok(Pattern::Suffix(s.to_string(), false));
        }
        if let Some(s) = p.strip_prefix('.') {
            return Ok(Pattern::Suffix(s.to_string(), true));
        }
        Ok(Pattern::Exact(p))
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            Pattern::Exact(e) => e == name,
            Pattern::Suffix(s, apex) => (*apex && name == s) || name.strip_suffix(s.as_str()).is_some_and(|h| h.len() > 1 && h.ends_with('.')),
            Pattern::Regex(r) => r.is_match(name),
        }
    }
}

/// Token bucket (`acme_on_demand_rate`).
#[derive(Debug)]
struct Bucket {
    per_sec: f64,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}

impl Bucket {
    fn new(per_sec: f64, burst: u32) -> Bucket {
        Bucket { per_sec, burst: burst as f64, state: Mutex::new((burst as f64, Instant::now())) }
    }

    fn take(&self, now: Instant) -> bool {
        let mut s = self.state.lock().expect("bucket");
        let tokens = (s.0 + now.saturating_duration_since(s.1).as_secs_f64() * self.per_sec).min(self.burst);
        *s = (tokens, now);
        if s.0 >= 1.0 {
            s.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Why a name gets no certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deny {
    Invalid,
    NotAllowed,
    Ask(String),
    RateLimited,
    Cap,
    Failed(String),
}

impl Deny {
    /// The reason without details (for repeated log lines).
    fn kind(&self) -> &'static str {
        match self {
            Deny::Invalid => "not a valid name",
            Deny::NotAllowed => "not in acme_on_demand_allow",
            Deny::Ask(_) => "refused by acme_on_demand_ask",
            Deny::RateLimited => "rate limited (acme_on_demand_rate)",
            Deny::Cap => "too many on-demand certificates (acme_on_demand_rate max=)",
            Deny::Failed(_) => "order failed",
        }
    }
}

impl std::fmt::Display for Deny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Deny::Invalid => write!(f, "not a valid name"),
            Deny::NotAllowed => write!(f, "not in acme_on_demand_allow"),
            Deny::Ask(e) => write!(f, "refused by acme_on_demand_ask ({e})"),
            Deny::RateLimited => write!(f, "rate limited (acme_on_demand_rate)"),
            Deny::Cap => write!(f, "too many on-demand certificates (acme_on_demand_rate max=)"),
            Deny::Failed(e) => write!(f, "order failed: {e}"),
        }
    }
}

/// `acme_on_demand*` of one server.
#[derive(Debug)]
pub struct OnDemand {
    allow: Vec<Pattern>,
    ask: Option<String>,
    bucket: Bucket,
    max: usize,
    pub timeout: Duration,
    challenges: Vec<Challenge>,
    placeholder: Arc<CertifiedKey>,
    /// On-demand certificates by name (shared by every on-demand server of the configuration).
    certs: Arc<Certs>,
}

/// Result of a pending order, `None` until it ends.
type Outcome = watch::Receiver<Option<Result<(), Deny>>>;

/// Certificates obtained on demand + bookkeeping, shared by the on-demand servers of one configuration.
#[derive(Debug, Default)]
pub struct Certs {
    pub by_name: RwLock<HashMap<String, Arc<Managed>>>,
    pending: Mutex<HashMap<String, Outcome>>,
    refused: Mutex<HashMap<String, (Instant, Deny)>>,
    pub issued: AtomicU64,
    pub denied: AtomicU64,
    pub rate_limited: AtomicU64,
    pub failed: AtomicU64,
}

impl Certs {
    fn refused(&self, name: &str, now: Instant) -> Option<Deny> {
        let mut r = self.refused.lock().expect("refused");
        match r.get(name) {
            Some((until, d)) if *until > now => Some(d.clone()),
            Some(_) => {
                r.remove(name);
                None
            }
            None => None,
        }
    }

    fn refuse(&self, name: &str, d: &Deny) {
        let ttl = if matches!(d, Deny::Failed(_)) { FAIL_TTL } else { DENY_TTL };
        let mut r = self.refused.lock().expect("refused");
        if r.len() > 100_000 {
            let now = Instant::now();
            r.retain(|_, (u, _)| *u > now);
        }
        r.insert(name.to_string(), (Instant::now() + ttl, d.clone()));
        match d {
            Deny::RateLimited | Deny::Cap => &self.rate_limited,
            Deny::Failed(_) => &self.failed,
            _ => &self.denied,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

/// `N/s`, `N/m`, `N/h` → per second.
fn parse_rate(s: &str) -> Option<f64> {
    let (n, unit) = s.split_once('/')?;
    let n: f64 = n.parse().ok().filter(|n: &f64| *n > 0.0)?;
    let per = match unit {
        "s" => 1.0,
        "m" | "min" => 60.0,
        "h" => 3600.0,
        _ => return None,
    };
    Some(n / per)
}

impl OnDemand {
    /// `acme_on_demand on` in a server (Ok(None) without it).
    pub fn build(server: &[Directive], http: &[Directive], certs: &Arc<Certs>) -> Result<Option<OnDemand>, String> {
        let Some(d) = server.iter().find(|d| d.name == "acme_on_demand") else { return Ok(None) };
        match d.arg(0) {
            Some("on") => {}
            Some("off") => return Ok(None),
            _ => return Err(err(d, "invalid value in \"acme_on_demand\" (on or off)")),
        }
        if server.iter().any(|x| x.name == "ssl_certificate" || x.name == "acme") {
            return Err(err(d, "\"acme_on_demand\" cannot be combined with \"ssl_certificate\" or \"acme\" in the same server"));
        }
        let mut allow = Vec::new();
        let allows: Vec<&Directive> = {
            let s: Vec<&Directive> = server.iter().filter(|x| x.name == "acme_on_demand_allow").collect();
            if s.is_empty() {
                http.iter().filter(|x| x.name == "acme_on_demand_allow").collect()
            } else {
                s
            }
        };
        for a in allows {
            for p in &a.args {
                allow.push(Pattern::parse(p).map_err(|e| err(a, e))?);
            }
        }
        let ask = match first(server, http, "acme_on_demand_ask") {
            Some(a) => {
                let u = a.arg(0).unwrap_or("");
                if !(u.starts_with("http://") || u.starts_with("https://")) {
                    return Err(err(a, "\"acme_on_demand_ask\" needs an http:// or https:// URL"));
                }
                Some(u.to_string())
            }
            None => None,
        };
        if allow.is_empty() && ask.is_none() {
            return Err(err(d, "\"acme_on_demand on\" needs \"acme_on_demand_allow\" or \"acme_on_demand_ask\" (who may get a certificate)"));
        }
        let (mut per_sec, mut burst, mut max) = (10.0 / 60.0, 10u32, 1000usize);
        if let Some(r) = first(server, http, "acme_on_demand_rate") {
            per_sec = parse_rate(r.arg(0).unwrap_or("")).ok_or_else(|| err(r, "invalid rate in \"acme_on_demand_rate\" (N/s, N/m or N/h)"))?;
            burst = (per_sec * 60.0).ceil().max(1.0) as u32;
            for (k, v) in super::params(r, 1)? {
                match k.as_str() {
                    "burst" => burst = v.parse().ok().filter(|b| *b > 0).ok_or_else(|| err(r, "invalid burst in \"acme_on_demand_rate\""))?,
                    "max" => max = v.parse().ok().filter(|m| *m > 0).ok_or_else(|| err(r, "invalid max in \"acme_on_demand_rate\""))?,
                    _ => return Err(err(r, format!("unknown parameter \"{k}\" in \"acme_on_demand_rate\""))),
                }
            }
        }
        let timeout = match first(server, http, "acme_on_demand_timeout") {
            Some(t) => crate::proxy::upstream::parse_time(t.arg(0).unwrap_or("")).ok_or_else(|| err(t, "invalid time in \"acme_on_demand_timeout\""))?,
            None => Duration::from_secs(30),
        };
        let challenges = match first(server, http, "acme_challenge") {
            Some(c) => {
                let v = c
                    .args
                    .iter()
                    .map(|a| Challenge::parse(a).ok_or_else(|| err(c, format!("invalid challenge \"{a}\" in \"acme_challenge\""))))
                    .collect::<Result<Vec<_>, _>>()?;
                if v.contains(&Challenge::Dns01) {
                    return Err(err(c, "on-demand certificates use http-01 or tls-alpn-01"));
                }
                v
            }
            None => vec![Challenge::Http01, Challenge::TlsAlpn01],
        };
        Ok(Some(OnDemand {
            allow,
            ask,
            bucket: Bucket::new(per_sec, burst),
            max,
            timeout,
            challenges,
            placeholder: super::placeholder(&["on-demand.invalid".into()])?,
            certs: certs.clone(),
        }))
    }

    /// Certificate to serve for `name` now: the obtained one, else the placeholder.
    pub fn cert(&self, name: &str) -> Arc<CertifiedKey> {
        match self.certs.by_name.read().expect("on-demand").get(name) {
            Some(m) => m.slot.get(),
            None => self.placeholder.clone(),
        }
    }

    /// Has `name` a certificate already (in memory)?
    pub fn has(&self, name: &str) -> bool {
        self.certs.by_name.read().expect("on-demand").contains_key(name)
    }

    fn allowed(&self, name: &str) -> Result<(), Deny> {
        if name.starts_with("*.") || !valid_name(name) {
            return Err(Deny::Invalid);
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|p| p.matches(name)) {
            return Err(Deny::NotAllowed);
        }
        Ok(())
    }

    /// The ask endpoint: `<url><name>` when the URL ends with `=`, else `<url>?domain=<name>`.
    fn ask_url(&self, name: &str) -> Option<String> {
        let u = self.ask.as_ref()?;
        Some(if u.ends_with('=') {
            format!("{u}{name}")
        } else if u.contains('?') {
            format!("{u}&domain={name}")
        } else {
            format!("{u}?domain={name}")
        })
    }

    async fn ask(&self, name: &str) -> Result<(), Deny> {
        let Some(url) = self.ask_url(name) else { return Ok(()) };
        // the URL (which may carry a credential in its query) never goes into the reason, which is logged
        let client = crate::httpc::client().map_err(|_| Deny::Ask("no HTTP client".into()))?;
        let req = http::Request::get(&url).body(http_body_util::Full::new(bytes::Bytes::new())).map_err(|_| Deny::Ask("invalid request".into()))?;
        match crate::httpc::send(client, req, Duration::from_secs(5), 4096).await {
            Ok(r) if r.status == 200 => Ok(()),
            Ok(r) => Err(Deny::Ask(format!("HTTP {}", r.status))),
            Err(_) => Err(Deny::Ask("no answer".into())),
        }
    }

    /// Admission of a new name: allow-list, ask endpoint, rate limit and cap.
    pub async fn admit(&self, name: &str) -> Result<(), Deny> {
        self.allowed(name)?;
        self.ask(name).await?;
        if self.certs.by_name.read().expect("on-demand").len() >= self.max {
            return Err(Deny::Cap);
        }
        if !self.bucket.take(Instant::now()) {
            return Err(Deny::RateLimited);
        }
        Ok(())
    }
}

/// Runs `work` once per key while it is pending: concurrent callers wait for the same result (at most `wait`).
/// `None` when the wait timed out (the work goes on in the background).
pub async fn once<F>(certs: &Arc<Certs>, key: &str, wait: Duration, work: F) -> Option<Result<(), Deny>>
where
    F: std::future::Future<Output = Result<(), Deny>> + Send + 'static,
{
    let mut rx = {
        let mut p = certs.pending.lock().expect("pending");
        match p.get(key) {
            Some(rx) => rx.clone(),
            None => {
                let (tx, rx) = watch::channel(None);
                p.insert(key.to_string(), rx.clone());
                let certs = certs.clone();
                let key = key.to_string();
                tokio::spawn(async move {
                    let r = work.await;
                    let _ = tx.send(Some(r));
                    certs.pending.lock().expect("pending").remove(&key);
                });
                rx
            }
        }
    };
    let r = tokio::time::timeout(wait, rx.wait_for(|v| v.is_some())).await;
    match r {
        Ok(Ok(v)) => v.clone(),
        _ => None,
    }
}

/// Exclusive lock of one name across the processes sharing the storage (polled: never blocks a runtime thread).
async fn lock_name(acme: &Acme, name: &str, deadline: Instant) -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = acme.storage.join("on-demand");
    std::fs::create_dir_all(&dir).ok()?;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(dir.join(format!("{name}.lock"))).ok()?;
    loop {
        // SAFETY: flock on a descriptor owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Some(f);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// A managed entry for an on-demand name (stored certificate loaded when there is one).
fn managed(acme: &Acme, name: &str, challenges: &[Challenge]) -> Arc<Managed> {
    let dir = acme.storage.join("certificates").join(name);
    let key = super::placeholder(&[name.to_string()]).unwrap_or_else(|_| acme_placeholder_fallback());
    let slot = Arc::new(Slot { dir, state: RwLock::new(SlotState { key, mtime: None, info: None }) });
    let _ = slot.reload();
    Arc::new(Managed {
        id: name.to_string(),
        names: vec![name.to_string()],
        challenges: challenges.to_vec(),
        dns: None,
        slot,
        orders_ok: AtomicU64::new(0),
        orders_failed: AtomicU64::new(0),
    })
}

fn acme_placeholder_fallback() -> Arc<CertifiedKey> {
    super::placeholder(&["on-demand.invalid".into()]).expect("placeholder certificate")
}

/// Stored certificate for `name` that covers it (written by this or another process)?
fn stored(acme: &Acme, name: &str, od: &OnDemand) -> Option<Arc<Managed>> {
    let m = managed(acme, name, &od.challenges);
    m.slot.info().filter(|i| i.names.iter().any(|n| n == name)).map(|_| m)
}

/// Makes sure `name` has a certificate (ordering it when admitted). true when one is served now.
pub async fn obtain(acme: Arc<Acme>, od: Arc<OnDemand>, name: String) -> bool {
    if od.has(&name) {
        return true;
    }
    let now = Instant::now();
    if let Some(d) = od.certs.refused(&name, now) {
        log::debug!("acme on-demand: \"{name}\": {} (remembered)", d.kind());
        return false;
    }
    if let Err(d) = od.allowed(&name) {
        // syntax / allow-list: answered at once, no network
        if d != Deny::Invalid {
            od.certs.refuse(&name, &d);
        }
        log::info!("acme on-demand: \"{name}\": {d}");
        return false;
    }
    let certs = od.certs.clone();
    let wait = od.timeout;
    let work = {
        let (acme, od, name) = (acme.clone(), od.clone(), name.clone());
        async move { issue(&acme, &od, &name).await }
    };
    match once(&certs, &name, wait, work).await {
        Some(Ok(())) => true,
        Some(Err(_)) => false,
        None => {
            log::warn!("acme on-demand: \"{name}\": not ready after {}s, placeholder served", wait.as_secs());
            false
        }
    }
}

/// The order of one admitted name (runs to its end even when the handshake that asked gave up).
async fn issue(acme: &Acme, od: &OnDemand, name: &str) -> Result<(), Deny> {
    // another process may have stored it already
    if let Some(m) = stored(acme, name, od) {
        od.certs.by_name.write().expect("on-demand").insert(name.to_string(), m);
        return Ok(());
    }
    if let Err(d) = od.admit(name).await {
        log::warn!("acme on-demand: \"{name}\": {d}");
        od.certs.refuse(name, &d);
        return Err(d);
    }
    let deadline = Instant::now() + Duration::from_secs(300);
    let Some(_lock) = lock_name(acme, name, deadline).await else {
        let d = Deny::Failed("storage lock".into());
        od.certs.refuse(name, &d);
        return Err(d);
    };
    if let Some(m) = stored(acme, name, od) {
        od.certs.by_name.write().expect("on-demand").insert(name.to_string(), m);
        return Ok(());
    }
    let m = managed(acme, name, &od.challenges);
    log::warn!("acme on-demand: ordering certificate for \"{name}\"");
    match super::issue::order(acme, &m, None).await {
        Ok(ca) => {
            m.orders_ok.fetch_add(1, Ordering::Relaxed);
            let _ = m.slot.reload();
            if m.slot.info().is_none() {
                let d = Deny::Failed("issued certificate could not be loaded".into());
                od.certs.refuse(name, &d);
                return Err(d);
            }
            od.certs.issued.fetch_add(1, Ordering::Relaxed);
            od.certs.by_name.write().expect("on-demand").insert(name.to_string(), m.clone());
            let exp = m.slot.info().map(|i| i.not_after).unwrap_or(0);
            log::warn!("acme: certificate_obtained \"{name}\" on demand from {ca}");
            crate::events::emit(
                crate::events::Kind::CertIssued,
                serde_json::json!({"certificate": name, "names": [name], "ca": ca, "not_after": exp, "on_demand": true}),
            );
            super::issue::hook(acme, "certificate_obtained", &m, &ca, "").await;
            Ok(())
        }
        Err(e) => {
            log::error!("acme: certificate_failed \"{name}\" (on demand): {e}");
            crate::events::emit(crate::events::Kind::CertFailed, serde_json::json!({"certificate": name, "names": [name], "error": e, "on_demand": true}));
            super::issue::hook(acme, "certificate_failed", &m, "", &e).await;
            let d = Deny::Failed(e);
            od.certs.refuse(name, &d);
            Err(d)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    fn build(server: &str, http: &str) -> Result<Option<OnDemand>, String> {
        let s = parse_text(server, "t", std::path::Path::new("/")).unwrap();
        let h = parse_text(http, "t", std::path::Path::new("/")).unwrap();
        OnDemand::build(&s, &h, &Arc::default())
    }

    #[test]
    fn configuration() {
        assert!(build("", "").unwrap().is_none());
        assert!(build("acme_on_demand off;", "").unwrap().is_none());
        assert!(build("acme_on_demand on;", "").unwrap_err().contains("needs \"acme_on_demand_allow\" or \"acme_on_demand_ask\""));
        assert!(build("acme_on_demand on; ssl_certificate a.pem;", "acme_on_demand_allow *.example.com;").is_err());
        assert!(build("acme_on_demand on; acme_on_demand_ask ftp://x/;", "").is_err());
        assert!(build("acme_on_demand on; acme_on_demand_allow a.example.com; acme_on_demand_rate 5/x;", "").is_err());
        assert!(build("acme_on_demand on; acme_on_demand_allow a.example.com; acme_challenge dns-01;", "").is_err());
        let od = build("acme_on_demand on; acme_on_demand_rate 2/m burst=3 max=7; acme_on_demand_timeout 5s;", "acme_on_demand_allow *.example.com;")
            .unwrap()
            .unwrap();
        assert_eq!((od.bucket.burst, od.max, od.timeout), (3.0, 7, Duration::from_secs(5)));
        assert!((od.bucket.per_sec - 2.0 / 60.0).abs() < 1e-9);
    }

    #[test]
    fn allow_list() {
        let od = build("acme_on_demand on; acme_on_demand_allow a.example.com *.shop.example.net .example.org ~^[a-z]+\\.test$;", "").unwrap().unwrap();
        for ok in
            ["a.example.com", "x.shop.example.net", "a.b.shop.example.net", "example.org", "w.example.org", "abc.test", "ABC.test".to_lowercase().as_str()]
        {
            assert_eq!(od.allowed(ok), Ok(()), "{ok}");
        }
        for no in ["b.example.com", "shop.example.net", "xshop.example.net", "example.org.evil.com", "a1.test"] {
            assert_eq!(od.allowed(no), Err(Deny::NotAllowed), "{no}");
        }
        for bad in ["*.example.org", "localhost", "a..example.org", "-a.example.org", ""] {
            assert_eq!(od.allowed(bad), Err(Deny::Invalid), "{bad}");
        }
    }

    #[test]
    fn rate_limit_and_cap() {
        let b = Bucket::new(1.0, 2);
        let t0 = Instant::now();
        assert!(b.take(t0) && b.take(t0) && !b.take(t0), "burst of 2");
        assert!(b.take(t0 + Duration::from_millis(1100)), "one token per second");
        assert!(!b.take(t0 + Duration::from_millis(1200)));
        let od = build("acme_on_demand on; acme_on_demand_allow .example.com; acme_on_demand_rate 1/h burst=1 max=1;", "").unwrap().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            assert_eq!(od.admit("a.example.com").await, Ok(()));
            assert_eq!(od.admit("b.example.com").await, Err(Deny::RateLimited));
            assert_eq!(od.admit("evil.net").await, Err(Deny::NotAllowed));
            let acme_dir = std::env::temp_dir().join(format!("edge-od-cap-{}", std::process::id()));
            let fake = Arc::new(Managed {
                id: "a.example.com".into(),
                names: vec!["a.example.com".into()],
                challenges: vec![],
                dns: None,
                slot: Arc::new(Slot { dir: acme_dir, state: RwLock::new(SlotState { key: od.placeholder.clone(), mtime: None, info: None }) }),
                orders_ok: AtomicU64::new(0),
                orders_failed: AtomicU64::new(0),
            });
            od.certs.by_name.write().unwrap().insert("a.example.com".into(), fake);
            assert_eq!(od.admit("c.example.com").await, Err(Deny::Cap));
            assert!(od.has("a.example.com"));
        });
    }

    /// Minimal HTTP server: 200 for `?domain=ok.example.com`, 403 otherwise; counts requests.
    async fn ask_server() -> (String, Arc<AtomicU64>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicU64::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                h.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let status = if req.starts_with("GET /check?domain=ok.example.com ") { "200 OK" } else { "403 Forbidden" };
                    let _ = s.write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").as_bytes()).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}/check?domain="), hits)
    }

    #[test]
    fn ask_endpoint() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (url, hits) = ask_server().await;
            let od = build(&format!("acme_on_demand on; acme_on_demand_ask {url};"), "").unwrap().unwrap();
            assert_eq!(od.ask_url("x.example.com").unwrap(), format!("{url}x.example.com"));
            assert_eq!(od.admit("ok.example.com").await, Ok(()));
            assert!(matches!(od.admit("no.example.com").await, Err(Deny::Ask(e)) if e == "HTTP 403"));
            assert_eq!(hits.load(Ordering::Relaxed), 2);
            // allow-list first: names outside it never reach the ask endpoint
            let od = build(&format!("acme_on_demand on; acme_on_demand_ask {url}; acme_on_demand_allow ok.example.com;"), "").unwrap().unwrap();
            assert_eq!(od.admit("other.example.com").await, Err(Deny::NotAllowed));
            assert_eq!(hits.load(Ordering::Relaxed), 2);
            // unreachable ask endpoint: refused
            let od = build("acme_on_demand on; acme_on_demand_ask http://127.0.0.1:9/check;", "").unwrap().unwrap();
            assert_eq!(od.ask_url("a.b.c").unwrap(), "http://127.0.0.1:9/check?domain=a.b.c");
            assert!(matches!(od.admit("ok.example.com").await, Err(Deny::Ask(_))));
        });
    }

    #[test]
    fn concurrent_requests_share_one_order() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            let certs: Arc<Certs> = Arc::default();
            let runs = Arc::new(AtomicU64::new(0));
            let mut tasks = Vec::new();
            for _ in 0..20 {
                let (certs, runs) = (certs.clone(), runs.clone());
                tasks.push(tokio::spawn(async move {
                    let work = {
                        let runs = runs.clone();
                        async move {
                            runs.fetch_add(1, Ordering::Relaxed);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            Ok(())
                        }
                    };
                    once(&certs, "a.example.com", Duration::from_secs(5), work).await
                }));
            }
            for t in tasks {
                assert_eq!(t.await.unwrap(), Some(Ok(())));
            }
            assert_eq!(runs.load(Ordering::Relaxed), 1);
            // a waiter that gives up gets None; the work still finishes
            let slow = async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Err(Deny::Failed("x".into()))
            };
            assert_eq!(once(&certs, "b.example.com", Duration::from_millis(50), slow).await, None);
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert!(certs.pending.lock().unwrap().is_empty());
        });
    }
}
