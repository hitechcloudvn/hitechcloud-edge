//! HTTP cache for fastcgi_cache / proxy_cache with classic semantics.
//!
//! - Zones come from `fastcgi_cache_path` / `proxy_cache_path` (keys_zone=NAME:size, levels, max_size, inactive).
//!   Files live under `/var/cache/hitechcloud-edge/<zone>` (never inside the classic server's own cache directories).
//! - The in-memory index and eviction use Cloudflare's TinyUFO (TinyLFU admission + S3-FIFO eviction), weighted
//!   by entry size in KiB; evicted entries have their file removed. The index is rebuilt from disk at start.
//! - Policy: *_cache_key, *_cache_valid, *_cache_bypass, *_no_cache, *_ignore_headers, *_cache_methods,
//!   *_cache_use_stale (updating/error/timeout/invalid_header/http_5xx), *_cache_background_update,
//!   *_cache_lock + *_cache_lock_timeout, *_cache_revalidate (conditional request with the entry's validators,
//!   304 = entry refreshed); upstream X-Accel-Expires / Cache-Control /
//!   Expires / Set-Cookie / Vary handling as classic.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use md5::{Digest, Md5};
use tinyufo::TinyUfo;

use crate::conf::parse::Directive;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;
use crate::proxy::upstream::parse_time;

pub const ROOT: &str = "/var/cache/hitechcloud-edge";

/// Cache root: `ROOT`, or `HITECHCLOUD_EDGE_CACHE_DIR` (unprivileged runs, tests).
fn root() -> PathBuf {
    std::env::var_os("HITECHCLOUD_EDGE_CACHE_DIR").map(PathBuf::from).unwrap_or_else(|| ROOT.into())
}
const MAGIC: &[u8] = b"HTCEDGE1\n";

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A cached response.
#[derive(Debug)]
pub struct Entry {
    /// Cache key text (kept in the index file and shown by Debug).
    #[allow(dead_code)]
    pub key: String,
    pub hash: [u8; 16],
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Fresh until (unix seconds).
    pub valid_until: u64,
    /// Time stored (unix seconds; index file).
    #[allow(dead_code)]
    pub stored: u64,
    pub size: u64,
    pub file: PathBuf,
    pub last_access: AtomicU64,
}

impl Entry {
    pub fn fresh(&self) -> bool {
        now_secs() < self.valid_until
    }

    /// Validators of the stored response: (`ETag`, `Last-Modified`).
    pub fn validators(&self) -> (Option<&str>, Option<&str>) {
        let h = |n: &str| self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty());
        (h("etag"), h("last-modified"))
    }
}

/// Header fields of a cached response updated by a `304 Not Modified` (RFC 9111 §4.3.4): fields present in the 304
/// replace the stored ones, except framing / per-response fields (`skip`) and `Content-*` fields.
pub fn merge_304(stored: &[(String, String)], not_modified: &[(String, String)], skip: &[&str]) -> Vec<(String, String)> {
    let keep = |n: &str| {
        let l = n.to_ascii_lowercase();
        !skip.contains(&l.as_str()) && !l.starts_with("content-")
    };
    let updated: Vec<&(String, String)> = not_modified.iter().filter(|(n, _)| keep(n)).collect();
    let mut out: Vec<(String, String)> = stored.iter().filter(|(n, _)| !updated.iter().any(|(u, _)| u.eq_ignore_ascii_case(n))).cloned().collect();
    out.extend(updated.into_iter().cloned());
    out
}

pub struct Zone {
    pub name: String,
    pub dir: PathBuf,
    levels: Vec<usize>,
    /// `max_size=` of the zone (parsed; eviction is by the TinyUFO index weight, not by disk usage yet).
    #[allow(dead_code)]
    pub max_size: u64,
    pub inactive: Duration,
    index: TinyUfo<[u8; 16], Arc<Entry>>,
    locks: Mutex<HashMap<[u8; 16], Arc<tokio::sync::Notify>>>,
    updating: Mutex<HashSet<[u8; 16]>>,
    /// Purges by key prefix (None = every key) with their time: entries stored up to that second are dropped when
    /// they are looked up (a background walk also deletes their files).
    purges: Mutex<Vec<(Option<String>, u64)>>,
    pub purged: AtomicU64,
    /// Expired entries revalidated by a 304 (`proxy_cache_revalidate`).
    pub revalidated: AtomicU64,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub stores: AtomicU64,
    pub bytes: AtomicU64,
}

impl std::fmt::Debug for Zone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Zone({} {})", self.name, self.dir.display())
    }
}

fn parse_size(s: &str) -> Option<u64> {
    let (n, m) = match s.chars().last()? {
        'k' | 'K' => (&s[..s.len() - 1], 1u64 << 10),
        'm' | 'M' => (&s[..s.len() - 1], 1 << 20),
        'g' | 'G' => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    n.parse::<u64>().ok().map(|v| v * m)
}

fn kib(n: u64) -> u16 {
    n.div_ceil(1024).clamp(1, u16::MAX as u64) as u16
}

impl Zone {
    pub fn build(d: &Directive) -> Result<Zone, String> {
        let mut name = None;
        let mut levels = vec![1, 2];
        let mut max_size = 1u64 << 30;
        let mut inactive = Duration::from_secs(600);
        for a in &d.args[1..] {
            if let Some(v) = a.strip_prefix("keys_zone=") {
                name = Some(v.split(':').next().unwrap_or(v).to_string());
            } else if let Some(v) = a.strip_prefix("levels=") {
                levels = v.split(':').filter_map(|x| x.parse().ok()).collect();
            } else if let Some(v) = a.strip_prefix("max_size=") {
                max_size = parse_size(v).ok_or_else(|| format!("invalid max_size in {}", d.at()))?;
            } else if let Some(v) = a.strip_prefix("inactive=") {
                inactive = parse_time(v).ok_or_else(|| format!("invalid inactive in {}", d.at()))?;
            }
        }
        let name = name.ok_or_else(|| format!("\"{}\" must have \"keys_zone\" parameter in {}", d.name, d.at()))?;
        let dir = root().join(&name);
        let est = (max_size / (64 * 1024)).clamp(1024, 1 << 20) as usize;
        Ok(Zone {
            name,
            dir,
            levels,
            max_size,
            inactive,
            index: TinyUfo::new((max_size / 1024).max(1) as usize, est),
            locks: Mutex::new(HashMap::new()),
            updating: Mutex::new(HashSet::new()),
            purges: Mutex::new(Vec::new()),
            purged: AtomicU64::new(0),
            revalidated: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stores: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        })
    }

    pub fn hash(key: &str) -> [u8; 16] {
        Md5::digest(key.as_bytes()).into()
    }

    /// classic layout: md5 hex, levels taken from the end (levels=1:2 → c/29/…c29b).
    fn path_for(&self, h: &[u8; 16]) -> PathBuf {
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        let mut p = self.dir.clone();
        let mut end = hex.len();
        for l in &self.levels {
            p.push(&hex[end - l..end]);
            end -= l;
        }
        p.push(&hex);
        p
    }

    pub fn lookup(&self, h: &[u8; 16]) -> Option<Arc<Entry>> {
        let e = self.index.get(h)?;
        if self.is_purged(&e.key, e.stored) {
            self.remove(h);
            return None;
        }
        let now = now_secs();
        if now.saturating_sub(e.last_access.load(Ordering::Relaxed)) > self.inactive.as_secs() {
            self.remove(h);
            return None;
        }
        e.last_access.store(now, Ordering::Relaxed);
        Some(e)
    }

    /// An entry this client can take: its stored Content-Encoding must be acceptable to the client (`accept` = its
    /// Accept-Encoding), whatever the cache key says — a key without the Accept-Encoding never serves a compressed
    /// body to a client that did not ask for it; the request goes to the backend and refreshes the entry instead.
    pub fn lookup_accepting(&self, h: &[u8; 16], accept: Option<&str>) -> Option<Arc<Entry>> {
        let e = self.lookup(h)?;
        let ce = e.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("content-encoding")).map(|(_, v)| v.as_str()).unwrap_or("");
        crate::compress::accepts(accept, ce).then_some(e)
    }

    pub fn remove(&self, h: &[u8; 16]) {
        if let Some(e) = self.index.remove(h) {
            self.bytes.fetch_sub(e.size.min(self.bytes.load(Ordering::Relaxed)), Ordering::Relaxed);
            let _ = std::fs::remove_file(&e.file);
        }
    }

    pub async fn read_body(&self, e: &Entry) -> std::io::Result<Bytes> {
        let raw = tokio::fs::read(&e.file).await?;
        let start = raw.iter().skip(MAGIC.len()).position(|b| *b == b'\n').map(|p| p + MAGIC.len() + 1).unwrap_or(raw.len());
        Ok(Bytes::from(raw).slice(start..))
    }

    /// Writes an entry (temp file + rename) and indexes it; evicted entries lose their files.
    pub fn store(&self, key: &str, status: u16, headers: Vec<(String, String)>, body: &[u8], valid: Duration) -> std::io::Result<()> {
        let h = Self::hash(key);
        let file = self.path_for(&h);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let now = now_secs();
        let meta = serde_json::json!({
            "key": key, "status": status, "headers": headers, "valid_until": now + valid.as_secs(), "stored": now,
        });
        let tmp = file.with_extension(format!("tmp{}", std::process::id()));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(MAGIC)?;
            f.write_all(meta.to_string().as_bytes())?;
            f.write_all(b"\n")?;
            f.write_all(body)?;
        }
        std::fs::rename(&tmp, &file)?;
        let e = Arc::new(Entry {
            key: key.to_string(),
            hash: h,
            status,
            headers,
            valid_until: now + valid.as_secs(),
            stored: now,
            size: body.len() as u64,
            file,
            last_access: AtomicU64::new(now),
        });
        self.bytes.fetch_add(e.size, Ordering::Relaxed);
        self.stores.fetch_add(1, Ordering::Relaxed);
        for ev in self.index.force_put(h, e.clone(), kib(e.size)) {
            if !Arc::ptr_eq(&ev.data, &e) {
                self.bytes.fetch_sub(ev.data.size.min(self.bytes.load(Ordering::Relaxed)), Ordering::Relaxed);
                let _ = std::fs::remove_file(&ev.data.file);
            }
        }
        Ok(())
    }

    /// Stores `e` again with new header fields and lifetime (same body): a revalidated entry.
    pub async fn refresh(&self, e: &Entry, headers: Vec<(String, String)>, valid: Duration) -> std::io::Result<Arc<Entry>> {
        let body = self.read_body(e).await?;
        self.store(&e.key, e.status, headers, &body, valid)?;
        self.index.get(&e.hash).ok_or_else(|| std::io::Error::other("entry evicted"))
    }

    fn is_purged(&self, key: &str, stored: u64) -> bool {
        let p = self.purges.lock().unwrap_or_else(|e| e.into_inner());
        p.iter().any(|(prefix, t)| stored <= *t && prefix.as_deref().is_none_or(|x| key.starts_with(x)))
    }

    /// Removes the entry of one cache key (admin API). True when it was cached.
    pub fn purge_key(&self, key: &str) -> bool {
        let h = Self::hash(key);
        let found = self.index.get(&h).is_some();
        self.remove(&h);
        if found {
            self.purged.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    /// Drops every entry whose key starts with `prefix` (None = all) stored until now: at once for lookups, and a
    /// background thread deletes the files (so a reload does not bring them back from disk).
    pub fn purge_prefix(self: &Arc<Self>, prefix: Option<String>) {
        let now = now_secs();
        {
            let mut p = self.purges.lock().unwrap_or_else(|e| e.into_inner());
            // a purge of everything makes older rules useless; keep the list short
            if prefix.is_none() {
                p.clear();
            }
            if p.len() >= 1024 {
                p.remove(0);
            }
            p.push((prefix.clone(), now));
        }
        let z = self.clone();
        std::thread::Builder::new()
            .name("hitechcloud-edge-cache-purge".into())
            .spawn(move || {
                fn walk(z: &Zone, p: &Path, prefix: Option<&str>, until: u64) {
                    let Ok(rd) = std::fs::read_dir(p) else { return };
                    for e in rd.flatten() {
                        let path = e.path();
                        if path.is_dir() {
                            walk(z, &path, prefix, until);
                            continue;
                        }
                        let Ok(raw) = std::fs::read(&path) else { continue };
                        let Some(rest) = raw.strip_prefix(MAGIC) else { continue };
                        let Some(nl) = rest.iter().position(|b| *b == b'\n') else { continue };
                        let Ok(m) = serde_json::from_slice::<serde_json::Value>(&rest[..nl]) else { continue };
                        let key = m["key"].as_str().unwrap_or("");
                        if m["stored"].as_u64().unwrap_or(0) <= until && prefix.is_none_or(|x| key.starts_with(x)) {
                            let h = Zone::hash(key);
                            if z.index.get(&h).is_some_and(|e| e.file == path) {
                                z.remove(&h);
                            } else {
                                let _ = std::fs::remove_file(&path);
                            }
                            z.purged.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                walk(&z, &z.dir, prefix.as_deref(), now);
            })
            .ok();
    }

    /// Rebuilds the index from disk (entries kept until `inactive` after their last store).
    pub fn load(&self) {
        fn walk(z: &Zone, p: &Path) {
            let Ok(rd) = std::fs::read_dir(p) else { return };
            for e in rd.flatten() {
                let path = e.path();
                if path.is_dir() {
                    walk(z, &path);
                    continue;
                }
                if path.extension().is_some_and(|x| x.to_string_lossy().starts_with("tmp")) {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                let Ok(raw) = std::fs::read(&path) else { continue };
                if !raw.starts_with(MAGIC) {
                    continue;
                }
                let rest = &raw[MAGIC.len()..];
                let Some(nl) = rest.iter().position(|b| *b == b'\n') else { continue };
                let Ok(m) = serde_json::from_slice::<serde_json::Value>(&rest[..nl]) else { continue };
                let stored = m["stored"].as_u64().unwrap_or(0);
                if now_secs().saturating_sub(stored) > z.inactive.as_secs() {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                let key = m["key"].as_str().unwrap_or("").to_string();
                let headers: Vec<(String, String)> = serde_json::from_value(m["headers"].clone()).unwrap_or_default();
                let size = (rest.len() - nl - 1) as u64;
                let e = Arc::new(Entry {
                    hash: Zone::hash(&key),
                    key,
                    status: m["status"].as_u64().unwrap_or(200) as u16,
                    headers,
                    valid_until: m["valid_until"].as_u64().unwrap_or(0),
                    stored,
                    size,
                    file: path,
                    last_access: AtomicU64::new(stored),
                });
                z.bytes.fetch_add(size, Ordering::Relaxed);
                for ev in z.index.force_put(e.hash, e.clone(), kib(size)) {
                    if !Arc::ptr_eq(&ev.data, &e) {
                        let _ = std::fs::remove_file(&ev.data.file);
                    }
                }
            }
        }
        walk(self, &self.dir);
    }

    /// cache_lock: Ok(None) = we own the lock (must call `unlock`); Ok(Some(n)) = someone else is filling.
    pub fn lock(&self, h: &[u8; 16]) -> Option<Arc<tokio::sync::Notify>> {
        let mut m = self.locks.lock().expect("lock");
        if let Some(n) = m.get(h) {
            return Some(n.clone());
        }
        m.insert(*h, Arc::new(tokio::sync::Notify::new()));
        None
    }

    /// The fill lock `n` of `h` is still held (not released nor replaced by a newer fill).
    pub fn locked(&self, h: &[u8; 16], n: &Arc<tokio::sync::Notify>) -> bool {
        self.locks.lock().expect("lock").get(h).is_some_and(|x| Arc::ptr_eq(x, n))
    }

    pub fn unlock(&self, h: &[u8; 16]) {
        if let Some(n) = self.locks.lock().expect("lock").remove(h) {
            n.notify_waiters();
        }
    }

    /// Marks a background update in progress; false if one already runs.
    pub fn begin_update(&self, h: &[u8; 16]) -> bool {
        self.updating.lock().expect("lock").insert(*h)
    }

    pub fn end_update(&self, h: &[u8; 16]) {
        self.updating.lock().expect("lock").remove(h);
    }

    pub fn is_updating(&self, h: &[u8; 16]) -> bool {
        self.updating.lock().expect("lock").contains(h)
    }
}

#[derive(Debug, Default)]
pub struct Zones(pub HashMap<String, Arc<Zone>>);

impl Zones {
    pub fn build(http: &[Directive]) -> Result<Zones, String> {
        let mut z = HashMap::new();
        for d in http.iter().filter(|d| d.name == "fastcgi_cache_path" || d.name == "proxy_cache_path") {
            let zone = Zone::build(d)?;
            z.insert(zone.name.clone(), Arc::new(zone));
        }
        Ok(Zones(z))
    }

    /// Loads every zone index from disk in a background thread.
    pub fn load_all(&self) {
        let zones: Vec<Arc<Zone>> = self.0.values().cloned().collect();
        std::thread::Builder::new()
            .name("hitechcloud-edge-cache-load".into())
            .spawn(move || {
                for z in zones {
                    let _ = std::fs::create_dir_all(&z.dir);
                    z.load();
                }
            })
            .ok();
    }
}

/// Effective cache policy of a request for `prefix` ("fastcgi" or "proxy").
#[derive(Debug, Clone)]
pub struct Policy {
    pub zone: Arc<Zone>,
    pub key: String,
    pub hash: [u8; 16],
    pub bypass: bool,
    pub no_cache: bool,
    valid: Vec<(Vec<u16>, bool, Duration)>,
    pub use_stale: HashSet<String>,
    pub background_update: bool,
    pub lock: bool,
    pub lock_timeout: Duration,
    /// `*_cache_revalidate`: expired entries with a validator are revalidated with a conditional request.
    pub revalidate: bool,
    ignore: HashSet<String>,
}

fn truthy(v: &str) -> bool {
    !v.is_empty() && v != "0"
}

/// Cache key of the request for `prefix` (`*_cache_key`, default `$scheme$proxy_host$request_uri`).
fn key_of(ctx: &mut Ctx, scope: &Scope, prefix: &str) -> String {
    let key_t =
        scope.first(ctx, &format!("{prefix}_cache_key")).and_then(|d| d.arg(0)).map(str::to_string).unwrap_or_else(|| "$scheme$proxy_host$request_uri".into());
    Template::new(&key_t).eval(ctx)
}

/// `proxy_cache_purge <condition>…` / `fastcgi_cache_purge`: when a condition is neither empty nor "0" the request
/// is a purge of its own cache key in the location's zone (a key ending with `*` purges every key with that
/// prefix). Some(204) = removed (always for a prefix: the files are deleted in the background), Some(404) = nothing
/// cached under that key (or no zone); None = not a purge request.
pub fn purge_request(ctx: &mut Ctx, scope: &Scope) -> Option<u16> {
    for prefix in ["proxy", "fastcgi"] {
        let ds: Vec<Directive> = scope.get(ctx, &format!("{prefix}_cache_purge")).into_iter().cloned().collect();
        if !ds.iter().flat_map(|d| d.args.clone()).any(|a| truthy(&Template::new(&a).eval(ctx))) {
            continue;
        }
        let zname = scope.first(ctx, &format!("{prefix}_cache")).and_then(|d| d.arg(0)).map(str::to_string).map(|z| Template::new(&z).eval(ctx));
        let Some(zone) = zname.and_then(|z| ctx.rt.cache_zones.0.get(&z).cloned()) else { return Some(404) };
        let key = key_of(ctx, scope, prefix);
        if let Some(p) = key.strip_suffix('*') {
            zone.purge_prefix(Some(p.to_string()));
            return Some(204);
        }
        return Some(if zone.purge_key(&key) { 204 } else { 404 });
    }
    None
}

impl Policy {
    pub fn of(ctx: &mut Ctx, scope: &Scope, prefix: &str) -> Option<Policy> {
        let zname = scope.first(ctx, &format!("{prefix}_cache")).and_then(|d| d.arg(0)).map(str::to_string)?;
        let zname = Template::new(&zname).eval(ctx);
        if zname == "off" {
            return None;
        }
        let zone = ctx.rt.cache_zones.0.get(&zname).cloned()?;
        let methods: Vec<String> =
            scope.first(ctx, &format!("{prefix}_cache_methods")).map(|d| d.args.clone()).unwrap_or_else(|| vec!["GET".into(), "HEAD".into()]);
        if !methods.iter().any(|m| m == &ctx.method || (m == "GET" && ctx.method == "HEAD")) {
            return None;
        }
        let key = key_of(ctx, scope, prefix);
        let eval_any = |ctx: &mut Ctx, name: &str| -> bool {
            let ds: Vec<Directive> = scope.get(ctx, name).into_iter().cloned().collect();
            ds.iter().flat_map(|d| d.args.clone()).any(|a| truthy(&Template::new(&a).eval(ctx)))
        };
        let bypass = eval_any(ctx, &format!("{prefix}_cache_bypass"));
        let no_cache = eval_any(ctx, &format!("{prefix}_no_cache"));
        let mut valid = Vec::new();
        for d in scope.get(ctx, &format!("{prefix}_cache_valid")) {
            let Some(t) = d.args.last().and_then(|a| parse_time(a)) else { continue };
            let codes = &d.args[..d.args.len() - 1];
            if codes.is_empty() {
                valid.push((vec![200, 301, 302], false, t));
            } else if codes.iter().any(|c| c == "any") {
                valid.push((vec![], true, t));
            } else {
                valid.push((codes.iter().filter_map(|c| c.parse().ok()).collect(), false, t));
            }
        }
        let list = |ctx: &Ctx, n: &str| -> HashSet<String> {
            scope.first(ctx, n).map(|d| d.args.iter().map(|a| a.to_ascii_lowercase()).collect()).unwrap_or_default()
        };
        let on = |ctx: &Ctx, n: &str| scope.first(ctx, n).and_then(|d| d.arg(0)) == Some("on");
        let mut use_stale = list(ctx, &format!("{prefix}_cache_use_stale"));
        use_stale.remove("off");
        Some(Policy {
            hash: Zone::hash(&key),
            zone,
            key,
            bypass,
            no_cache,
            valid,
            use_stale,
            background_update: on(ctx, &format!("{prefix}_cache_background_update")),
            lock: on(ctx, &format!("{prefix}_cache_lock")),
            lock_timeout: scope
                .first(ctx, &format!("{prefix}_cache_lock_timeout"))
                .and_then(|d| d.arg(0))
                .and_then(parse_time)
                .unwrap_or(Duration::from_secs(5)),
            revalidate: on(ctx, &format!("{prefix}_cache_revalidate")),
            ignore: list(ctx, &format!("{prefix}_ignore_headers")),
        })
    }

    pub fn stale_ok(&self, why: &str) -> bool {
        self.use_stale.contains(why)
    }

    /// How long a response may be cached (None = not cacheable).
    pub fn validity(&self, status: u16, headers: &[(String, String)]) -> Option<Duration> {
        if self.no_cache {
            return None;
        }
        let h = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str());
        let ig = |n: &str| self.ignore.contains(n);
        if !ig("x-accel-expires") {
            if let Some(v) = h("x-accel-expires") {
                let v = v.trim();
                if let Some(at) = v.strip_prefix('@') {
                    let at: u64 = at.parse().ok()?;
                    return at.checked_sub(now_secs()).filter(|s| *s > 0).map(Duration::from_secs);
                }
                let s: u64 = v.parse().ok()?;
                return (s > 0).then(|| Duration::from_secs(s));
            }
        }
        if !ig("set-cookie") && h("set-cookie").is_some() {
            return None;
        }
        if !ig("vary") && h("vary").is_some_and(|v| v.trim() == "*") {
            return None;
        }
        if !ig("cache-control") {
            if let Some(cc) = h("cache-control").map(str::to_ascii_lowercase) {
                if cc.contains("no-cache") || cc.contains("no-store") || cc.contains("private") {
                    return None;
                }
                for part in cc.split(',').map(str::trim) {
                    for p in ["s-maxage=", "max-age="] {
                        if let Some(v) = part.strip_prefix(p) {
                            let s: u64 = v.parse().ok()?;
                            return (s > 0).then(|| Duration::from_secs(s));
                        }
                    }
                }
            }
        }
        if !ig("expires") {
            if let Some(e) = h("expires").and_then(|v| httpdate::parse_http_date(v).ok()) {
                return e.duration_since(SystemTime::now()).ok().filter(|d| !d.is_zero());
            }
        }
        self.valid.iter().find(|(codes, any, _)| *any || codes.contains(&status)).map(|(_, _, t)| *t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    #[test]
    fn layout_and_store() {
        let d = &parse_text("fastcgi_cache_path /x levels=1:2 keys_zone=TESTZ:10m max_size=64m inactive=10m;", "t", Path::new("/tmp")).unwrap()[0];
        let mut z = Zone::build(d).unwrap();
        z.dir = std::env::temp_dir().join(format!("hitechcloud-edge-cache-test-{}", std::process::id()));
        let h = Zone::hash("httpGETa.vn/");
        let p = z.path_for(&h);
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert!(p.ends_with(format!("{}/{}/{}", &hex[31..], &hex[29..31], hex)));
        z.store("httpGETa.vn/", 200, vec![("Content-Type".into(), "text/html".into())], b"hello", Duration::from_secs(60)).unwrap();
        let e = z.lookup(&h).unwrap();
        assert!(e.fresh());
        let body = tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(z.read_body(&e)).unwrap();
        assert_eq!(&body[..], b"hello");
        let _ = std::fs::remove_dir_all(&z.dir);
    }

    #[test]
    fn revalidation_merge_and_refresh() {
        let h = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
        let stored = h(&[("Content-Type", "text/html"), ("ETag", "\"v1\""), ("X-Origin", "full"), ("Content-Encoding", "gzip")]);
        let not_modified = h(&[("ETag", "\"v1\""), ("X-Origin", "revalidated"), ("Content-Length", "0"), ("Content-Type", "text/plain"), ("Date", "x")]);
        let m = merge_304(&stored, &not_modified, &["content-length", "date", "set-cookie"]);
        let get = |n: &str| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str());
        assert_eq!(get("x-origin"), Some("revalidated"));
        assert_eq!(get("content-type"), Some("text/html"), "Content-* fields are the stored representation's");
        assert_eq!(get("content-encoding"), Some("gzip"));
        assert_eq!(get("date"), None);
        assert_eq!(m.iter().filter(|(k, _)| k.eq_ignore_ascii_case("etag")).count(), 1);

        let d = &parse_text("proxy_cache_path /x keys_zone=REVAL:1m;", "t", Path::new("/tmp")).unwrap()[0];
        let mut z = Zone::build(d).unwrap();
        z.dir = std::env::temp_dir().join(format!("hitechcloud-edge-cache-reval-{}", std::process::id()));
        z.store("k", 200, h(&[("ETag", "\"v1\""), ("Last-Modified", "Mon, 14 Dec 2026 10:00:00 GMT")]), b"body", Duration::ZERO).unwrap();
        let e = z.lookup(&Zone::hash("k")).unwrap();
        assert!(!e.fresh());
        assert_eq!(e.validators(), (Some("\"v1\""), Some("Mon, 14 Dec 2026 10:00:00 GMT")));
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let fresh = rt.block_on(z.refresh(&e, m, Duration::from_secs(60))).unwrap();
        assert!(fresh.fresh());
        assert_eq!(&rt.block_on(z.read_body(&fresh)).unwrap()[..], b"body");
        assert!(z.lookup(&Zone::hash("k")).unwrap().fresh());
        let _ = std::fs::remove_dir_all(&z.dir);
    }
}
