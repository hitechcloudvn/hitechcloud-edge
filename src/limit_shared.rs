//! Distributed `limit_req` zones: `limit_req_zone … backend=redis://…` keeps the state of every key in
//! Valkey/Redis, so that all processes and machines using the same backend share one limit.
//!
//! The algorithm is the one of [`crate::limit`] (leaky bucket in milli-requests), run by a Lua script inside the
//! server with the server's clock (`TIME`), so edges with skewed clocks still agree. All the shared limits of one
//! request that use the same backend are decided by one script call: they are checked first and committed only
//! when every one passes (like the local limits), or — in dry-run mode — every limit that passes is committed.
//! Each key is a hash `{e: excess, l: last ms}` that expires once fully drained (`PEXPIRE`), so idle keys cost no
//! memory and a missing key means exactly what an empty local bucket means.
//!
//! When the backend cannot answer within `backend_timeout` (connect error, timeout, error reply), the limits of
//! that call are decided by the zone's local state instead (fail to local): the request is still limited, per
//! process. Errors, local decisions and the backend latency are counted per zone; a warning is logged at most
//! every [`WARN_EVERY`] per backend.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::resp::{Endpoint, Pool, Value};

/// Default `backend_timeout`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(50);
/// Default `backend_prefix`.
pub const DEFAULT_PREFIX: &str = "hitechcloud-edge:lr:";
/// Largest `backend_timeout`.
const MAX_TIMEOUT: Duration = Duration::from_secs(10);
/// Minimum interval between two warnings about one backend.
const WARN_EVERY: Duration = Duration::from_secs(10);

/// KEYS = bucket keys; ARGV = dry-run flag, then rate (milli-requests per second) and burst (milli-requests) of
/// each key. Returns per key the new excess (>= 0), or `-(excess + 1)` when the key is over its burst.
const SCRIPT: &str = r#"local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local dry = ARGV[1] == '1'
local res = {}
local rejected = false
for i, key in ipairs(KEYS) do
  local rate = tonumber(ARGV[2 * i])
  local burst = tonumber(ARGV[2 * i + 1])
  local s = redis.call('HMGET', key, 'e', 'l')
  local e = 0
  if s[1] and s[2] then
    local ms = now - tonumber(s[2])
    if ms < 0 then ms = 0 end
    e = tonumber(s[1]) - math.floor(rate * ms / 1000) + 1000
    if e < 0 then e = 0 end
  end
  if e > burst then
    res[i] = -e - 1
    rejected = true
  else
    res[i] = e
  end
end
if rejected and not dry then return res end
for i, key in ipairs(KEYS) do
  local e = res[i]
  if e >= 0 then
    redis.call('HSET', key, 'e', e, 'l', now)
    redis.call('PEXPIRE', key, math.floor((e + 1000) * 1000 / tonumber(ARGV[2 * i])) + 1)
  end
end
return res
"#;

fn script_sha() -> &'static str {
    static SHA: OnceLock<String> = OnceLock::new();
    SHA.get_or_init(|| {
        use sha1::{Digest, Sha1};
        Sha1::digest(SCRIPT.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
    })
}

/// One backend (shared by the zones that name the same endpoint, credentials and timeout).
#[derive(Debug)]
pub struct Backend {
    pool: Arc<Pool>,
    /// Milliseconds since [`epoch`] of the last warning (0 = none yet).
    last_warn: AtomicU64,
}

fn epoch() -> Instant {
    static E: OnceLock<Instant> = OnceLock::new();
    *E.get_or_init(Instant::now)
}

impl Backend {
    fn warn(&self, zone: &str, err: &str) {
        let now = epoch().elapsed().as_millis() as u64 + 1;
        let last = self.last_warn.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= WARN_EVERY.as_millis() as u64)
            && self.last_warn.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            log::warn!(
                "limit_req backend {}: {err}; zone \"{zone}\" is limited by this process only until it answers again (logged at most every {}s)",
                self.pool.endpoint(),
                WARN_EVERY.as_secs()
            );
        }
    }
}

/// The shared part of one zone.
#[derive(Debug)]
pub struct Shared {
    pub backend: Arc<Backend>,
    /// `backend_prefix` + zone name + `:`.
    prefix: String,
    pub errors: AtomicU64,
    pub fallbacks: AtomicU64,
    pub latency_us: AtomicU64,
    pub calls: AtomicU64,
}

/// `backend*` parameters of one `limit_req_zone`.
#[derive(Default)]
pub struct Params {
    url: Option<String>,
    password_file: Option<String>,
    timeout: Option<Duration>,
    prefix: Option<String>,
}

impl Params {
    /// Takes `a` when it is a `backend*` parameter (Ok(true)); validates its value.
    pub fn take(&mut self, a: &str, at: &str) -> Result<bool, String> {
        if let Some(v) = a.strip_prefix("backend=") {
            Endpoint::parse(v).map_err(|e| format!("{e} in {at}"))?;
            self.url = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("backend_password_file=") {
            if v.is_empty() {
                return Err(format!("empty \"backend_password_file\" in {at}"));
            }
            self.password_file = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("backend_timeout=") {
            let t = crate::proxy::upstream::parse_time(v)
                .filter(|t| !t.is_zero() && *t <= MAX_TIMEOUT)
                .ok_or_else(|| format!("invalid \"backend_timeout\" \"{v}\" (1ms … 10s) in {at}"))?;
            self.timeout = Some(t);
        } else if let Some(v) = a.strip_prefix("backend_prefix=") {
            if v.len() > 256 {
                return Err(format!("\"backend_prefix\" longer than 256 bytes in {at}"));
            }
            self.prefix = Some(v.to_string());
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// The shared state of zone `name` (None without `backend=`). `pools` dedups backends across zones.
    pub fn build(self, name: &str, at: &str, pools: &mut Vec<(String, Arc<Backend>)>) -> Result<Option<Shared>, String> {
        let Some(url) = self.url else {
            if self.password_file.is_some() || self.timeout.is_some() || self.prefix.is_some() {
                return Err(format!("\"backend_*\" parameters need \"backend=\" in {at}"));
            }
            return Ok(None);
        };
        let mut ep = Endpoint::parse(&url).map_err(|e| format!("{e} in {at}"))?;
        if let Some(f) = &self.password_file {
            let path = crate::util::conf_path(f);
            let pw = std::fs::read_to_string(&path).map_err(|e| format!("cannot read \"{path}\": {e} in {at}"))?;
            let pw = pw.trim_end_matches(['\r', '\n']);
            if pw.is_empty() || pw.contains(['\r', '\n']) {
                return Err(format!("\"{path}\" must contain the password on one line in {at}"));
            }
            ep.password = Some(pw.to_string());
        }
        let timeout = self.timeout.unwrap_or(DEFAULT_TIMEOUT);
        let id = format!("{url}\0{}\0{}", self.password_file.as_deref().unwrap_or(""), timeout.as_micros());
        let backend = match pools.iter().find(|(k, _)| *k == id) {
            Some((_, b)) => b.clone(),
            None => {
                let b = Arc::new(Backend { pool: Pool::new(ep, timeout), last_warn: AtomicU64::new(0) });
                pools.push((id, b.clone()));
                b
            }
        };
        let prefix = format!("{}{name}:", self.prefix.as_deref().unwrap_or(DEFAULT_PREFIX));
        Ok(Some(Shared { backend, prefix, errors: 0.into(), fallbacks: 0.into(), latency_us: 0.into(), calls: 0.into() }))
    }
}

/// One limit of a request handed to the backend.
pub struct Item<'a> {
    pub shared: &'a Shared,
    pub zone: &'a str,
    pub key: &'a str,
    /// milli-requests per second.
    pub rate: u64,
    /// milli-requests.
    pub burst: u64,
}

/// Decision of the backend for one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Accepted (and committed) with this excess.
    Pass(u64),
    /// Over the burst, with this excess.
    Reject(u64),
}

/// Decides `items` (all on the same backend) in one script call. Err(()) = the backend did not answer: the
/// caller decides them locally (the error is counted and logged here).
pub async fn decide(items: &[Item<'_>], dry_run: bool) -> Result<Vec<Outcome>, ()> {
    let Some(first) = items.first() else { return Ok(Vec::new()) };
    let backend = &first.shared.backend;
    let keys: Vec<Vec<u8>> = items.iter().map(|i| [i.shared.prefix.as_bytes(), i.key.as_bytes()].concat()).collect();
    let mut argv: Vec<String> = Vec::with_capacity(1 + 2 * items.len());
    argv.push(if dry_run { "1" } else { "0" }.into());
    for i in items {
        argv.push(i.rate.to_string());
        argv.push(i.burst.to_string());
    }
    let nkeys = items.len().to_string();
    let args = |cmd: &'static [u8], body: &'static [u8]| -> Vec<Vec<u8>> {
        let mut a: Vec<Vec<u8>> = vec![cmd.to_vec(), body.to_vec(), nkeys.as_bytes().to_vec()];
        a.extend(keys.iter().cloned());
        a.extend(argv.iter().map(|s| s.as_bytes().to_vec()));
        a
    };
    let call = |a: Vec<Vec<u8>>| {
        let pool = backend.pool.clone();
        async move {
            let refs: Vec<&[u8]> = a.iter().map(Vec::as_slice).collect();
            pool.call(&refs).await
        }
    };
    let t0 = Instant::now();
    let mut r = call(args(b"EVALSHA", script_sha().as_bytes())).await;
    if matches!(&r, Ok(Value::Error(e)) if e.starts_with("NOSCRIPT")) {
        r = call(args(b"EVAL", SCRIPT.as_bytes())).await;
    }
    let us = t0.elapsed().as_micros() as u64;
    for i in items {
        i.shared.latency_us.fetch_add(us, Ordering::Relaxed);
        i.shared.calls.fetch_add(1, Ordering::Relaxed);
    }
    let err = match r {
        Ok(v) => match outcomes(&v, items.len()) {
            Ok(o) => return Ok(o),
            Err(e) => e,
        },
        Err(e) => e.to_string(),
    };
    for i in items {
        i.shared.errors.fetch_add(1, Ordering::Relaxed);
    }
    backend.warn(first.zone, &err);
    Err(())
}

fn outcomes(v: &Value, n: usize) -> Result<Vec<Outcome>, String> {
    match v {
        Value::Array(a) if a.len() == n => a
            .iter()
            .map(|x| match x {
                Value::Int(e) if *e >= 0 => Ok(Outcome::Pass(*e as u64)),
                Value::Int(e) => Ok(Outcome::Reject(e.unsigned_abs() - 1)),
                _ => Err("unexpected script reply".to_string()),
            })
            .collect(),
        Value::Error(e) => Err(format!("error reply: {e}")),
        _ => Err("unexpected script reply".into()),
    }
}

/// Prometheus lines of the shared zones (none without `backend=`).
pub fn prometheus(o: &mut String, zones: &[&crate::limit::ReqZone]) {
    use std::fmt::Write;
    let shared: Vec<(&str, &Shared)> = zones.iter().filter_map(|z| Some((z.name.as_str(), z.shared.as_ref()?))).collect();
    if shared.is_empty() {
        return;
    }
    let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let _ =
        writeln!(o, "# HELP hitechcloud_edge_limit_req_backend_errors_total Calls to the limit_req backend that failed (timeout, connection, error reply).");
    let _ = writeln!(o, "# TYPE hitechcloud_edge_limit_req_backend_errors_total counter");
    for (n, s) in &shared {
        let _ = writeln!(o, "hitechcloud_edge_limit_req_backend_errors_total{{zone=\"{n}\"}} {}", l(&s.errors));
    }
    let _ = writeln!(
        o,
        "# HELP hitechcloud_edge_limit_req_backend_fallback_total Requests of a shared zone decided by the local state because the backend failed."
    );
    let _ = writeln!(o, "# TYPE hitechcloud_edge_limit_req_backend_fallback_total counter");
    for (n, s) in &shared {
        let _ = writeln!(o, "hitechcloud_edge_limit_req_backend_fallback_total{{zone=\"{n}\"}} {}", l(&s.fallbacks));
    }
    let _ = writeln!(o, "# HELP hitechcloud_edge_limit_req_backend_latency_seconds Time of the limit_req backend calls.");
    let _ = writeln!(o, "# TYPE hitechcloud_edge_limit_req_backend_latency_seconds summary");
    for (n, s) in &shared {
        let _ = writeln!(o, "hitechcloud_edge_limit_req_backend_latency_seconds_sum{{zone=\"{n}\"}} {:.6}", l(&s.latency_us) as f64 / 1e6);
        let _ = writeln!(o, "hitechcloud_edge_limit_req_backend_latency_seconds_count{{zone=\"{n}\"}} {}", l(&s.calls));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params() {
        let mut pools = Vec::new();
        let mut p = Params::default();
        assert!(!p.take("rate=1r/s", "t:1").unwrap());
        assert!(p.take("backend=redis://127.0.0.1:6379/1", "t:1").unwrap());
        assert!(p.take("backend_timeout=20ms", "t:1").unwrap());
        assert!(p.take("backend_prefix=edge:", "t:1").unwrap());
        let s = p.build("one", "t:1", &mut pools).unwrap().unwrap();
        assert_eq!(s.prefix, "edge:one:");
        let mut p = Params::default();
        p.take("backend=redis://127.0.0.1:6379/1", "t:2").unwrap();
        p.take("backend_timeout=20ms", "t:2").unwrap();
        let s2 = p.build("two", "t:2", &mut pools).unwrap().unwrap();
        assert!(Arc::ptr_eq(&s.backend, &s2.backend), "same backend shared");
        assert_eq!(s2.prefix, format!("{DEFAULT_PREFIX}two:"));
        assert!(Params::default().take("backend_timeout=0", "t:3").is_err());
        assert!(Params::default().take("backend_timeout=11s", "t:3").is_err());
        assert!(Params::default().take("backend=rediss://127.0.0.1", "t:3").unwrap_err().contains("t:3"));
        let mut p = Params::default();
        p.take("backend_timeout=1s", "t:4").unwrap();
        assert!(p.build("x", "t:4", &mut pools).unwrap_err().contains("backend="));
        let mut p = Params::default();
        p.take("backend=redis://127.0.0.1", "t:5").unwrap();
        p.take("backend_password_file=/nonexistent/edge-pw", "t:5").unwrap();
        assert!(p.build("x", "t:5", &mut pools).unwrap_err().contains("cannot read"));
    }

    #[test]
    fn script_replies() {
        let v = Value::Array(vec![Value::Int(0), Value::Int(-2001)]);
        assert_eq!(outcomes(&v, 2).unwrap(), vec![Outcome::Pass(0), Outcome::Reject(2000)]);
        assert!(outcomes(&v, 1).is_err());
        assert!(outcomes(&Value::Error("ERR x".into()), 1).is_err());
        assert!(outcomes(&Value::Array(vec![Value::Nil]), 1).is_err());
        assert_eq!(script_sha().len(), 40);
    }
}
