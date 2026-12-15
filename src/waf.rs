//! ModSecurity v3 (libmodsecurity) — same engine, rules (OWASP CRS + exclusions) and audit log as
//! ModSecurity-classic, driven from the edge:
//!
//! - `modsecurity on|off`, `modsecurity_rules_file`, `modsecurity_rules` with classic inheritance; a level that
//!   declares rules gets its own set = own rules merged with the parent's (as the reference implementation).
//! - request: connection → URI → headers → body (read completely before the upstream sees anything, like the
//!   classic connector) → intervention (deny/redirect) before content handling.
//! - response: headers (phase 3) can still block; body (phase 4) is inspected and logged, never blocks after
//!   the header was sent (the classic connector behaves the same).
//! - logging phase (audit log) when the request ends.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::conf::parse::Directive;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;

#[repr(C)]
struct MscIntervention {
    status: c_int,
    pause: c_int,
    url: *mut c_char,
    log: *mut c_char,
    disruptive: c_int,
}

#[allow(non_camel_case_types)]
type msc_ptr = *mut c_void;

/// libmodsecurity C API. Builds without the `modsecurity` feature (portable/static packages, non-Linux) get
/// stubs that are never reached: [`Rules::build`] rejects `modsecurity on` before any of them is called.
macro_rules! msc_api {
    ($(fn $name:ident($($a:ident: $t:ty),*) $(-> $r:ty)?;)*) => {
        #[cfg(feature = "modsecurity")]
        extern "C" {
            $(fn $name($($a: $t),*) $(-> $r)?;)*
        }
        $(
            #[cfg(not(feature = "modsecurity"))]
            #[allow(unused_variables)]
            unsafe fn $name($($a: $t),*) $(-> $r)? {
                unreachable!("built without ModSecurity")
            }
        )*
    };
}

msc_api! {
    fn msc_init() -> msc_ptr;
    fn msc_set_connector_info(ms: msc_ptr, info: *const c_char);
    fn msc_set_log_cb(ms: msc_ptr, cb: extern "C" fn(*mut c_void, *const c_void));
    fn msc_create_rules_set() -> msc_ptr;
    fn msc_rules_add_file(rules: msc_ptr, file: *const c_char, error: *mut *const c_char) -> c_int;
    fn msc_rules_add(rules: msc_ptr, plain: *const c_char, error: *mut *const c_char) -> c_int;
    fn msc_rules_merge(dst: msc_ptr, from: msc_ptr, error: *mut *const c_char) -> c_int;
    fn msc_rules_error_cleanup(error: *const c_char);
    fn msc_new_transaction(ms: msc_ptr, rules: msc_ptr, log_data: *mut c_void) -> msc_ptr;
    fn msc_process_connection(t: msc_ptr, client: *const c_char, cport: c_int, server: *const c_char, sport: c_int) -> c_int;
    fn msc_process_uri(t: msc_ptr, uri: *const c_char, method: *const c_char, version: *const c_char) -> c_int;
    fn msc_add_n_request_header(t: msc_ptr, k: *const u8, kl: usize, v: *const u8, vl: usize) -> c_int;
    fn msc_process_request_headers(t: msc_ptr) -> c_int;
    fn msc_append_request_body(t: msc_ptr, b: *const u8, n: usize) -> c_int;
    fn msc_process_request_body(t: msc_ptr) -> c_int;
    fn msc_add_n_response_header(t: msc_ptr, k: *const u8, kl: usize, v: *const u8, vl: usize) -> c_int;
    fn msc_process_response_headers(t: msc_ptr, code: c_int, protocol: *const c_char) -> c_int;
    fn msc_append_response_body(t: msc_ptr, b: *const u8, n: usize) -> c_int;
    fn msc_process_response_body(t: msc_ptr) -> c_int;
    fn msc_update_status_code(t: msc_ptr, status: c_int) -> c_int;
    fn msc_intervention(t: msc_ptr, it: *mut MscIntervention) -> c_int;
    fn msc_process_logging(t: msc_ptr) -> c_int;
    fn msc_transaction_cleanup(t: msc_ptr);
}

extern "C" {
    fn free(p: *mut c_void);
}

extern "C" fn log_cb(_data: *mut c_void, msg: *const c_void) {
    if msg.is_null() {
        return;
    }
    // same as the classic connector: rule messages go to the error log at warn.
    let m = unsafe { CStr::from_ptr(msg as *const c_char) }.to_string_lossy();
    log::warn!("{m}");
}

struct Engine(msc_ptr);
unsafe impl Send for Engine {}
unsafe impl Sync for Engine {}

/// A compiled rule set (read-only after build; libmodsecurity allows concurrent transactions on one set).
pub struct RuleSet(msc_ptr);
unsafe impl Send for RuleSet {}
unsafe impl Sync for RuleSet {}

impl std::fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RuleSet")
    }
}

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| unsafe {
        let ms = msc_init();
        let info = CString::new("hitechcloud-edge").unwrap();
        msc_set_connector_info(ms, info.as_ptr());
        msc_set_log_cb(ms, log_cb);
        Engine(ms)
    })
}

fn take_err(e: *const c_char) -> String {
    if e.is_null() {
        return "unknown error".into();
    }
    let s = unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned();
    unsafe { msc_rules_error_cleanup(e) };
    s
}

fn abs(p: &str) -> String {
    crate::util::conf_path(p)
}

/// Rule sets per configuration level, keyed by the address of the level's directive list.
#[derive(Default, Debug)]
pub struct Rules {
    sets: HashMap<usize, Arc<RuleSet>>,
}

pub static BLOCKED: AtomicU64 = AtomicU64::new(0);
pub static INSPECTED: AtomicU64 = AtomicU64::new(0);

fn level_key(ds: &[Directive]) -> usize {
    ds.as_ptr() as usize
}

fn own_rules(ds: &[Directive]) -> Result<Option<msc_ptr>, String> {
    let mut set: Option<msc_ptr> = None;
    for d in ds {
        let r = match d.name.as_str() {
            "modsecurity_rules_file" | "modsecurity_rules" => d,
            "modsecurity_rules_remote" => return Err(format!("modsecurity_rules_remote is not supported ({})", d.at())),
            _ => continue,
        };
        let s = *set.get_or_insert_with(|| unsafe { msc_create_rules_set() });
        let mut err: *const c_char = std::ptr::null();
        let rc = unsafe {
            if r.name == "modsecurity_rules_file" {
                let f = CString::new(abs(r.arg(0).unwrap_or(""))).map_err(|e| e.to_string())?;
                msc_rules_add_file(s, f.as_ptr(), &mut err)
            } else {
                let txt = CString::new(r.arg(0).unwrap_or("")).map_err(|e| e.to_string())?;
                msc_rules_add(s, txt.as_ptr(), &mut err)
            }
        };
        if rc < 0 {
            return Err(format!("{} in {}", take_err(err), r.at()));
        }
    }
    Ok(set)
}

impl Rules {
    /// Walks http → servers → locations (→ if blocks) and builds merged sets where rules are declared.
    pub fn build(http: &[Directive], servers: &[Arc<crate::conf::model::Server>]) -> Result<Rules, String> {
        let uses = |ds: &[Directive]| ds.iter().any(|d| d.name == "modsecurity" && d.arg(0) == Some("on"));
        let any_on = uses(http)
            || servers.iter().any(|s| {
                fn loc_on(l: &crate::conf::model::Location) -> bool {
                    l.directives.iter().any(|d| d.name == "modsecurity" && d.arg(0) == Some("on")) || l.children.iter().any(|c| loc_on(c))
                }
                uses(&s.directives) || s.locations.iter().any(|l| loc_on(l)) || s.named.values().any(|l| loc_on(l))
            });
        let mut r = Rules::default();
        if !any_on {
            return Ok(r);
        }
        if !cfg!(feature = "modsecurity") {
            return Err("\"modsecurity on\": this build of hitechcloud-edge has no ModSecurity support (cargo feature `modsecurity`)".into());
        }
        let _ = engine();
        let mut http_own = own_rules(http)?;
        // Parallel runs must not write into the classic server's audit log: HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG redirects it.
        if let Ok(path) = std::env::var("HITECHCLOUD_EDGE_MODSEC_AUDIT_LOG") {
            let set = *http_own.get_or_insert_with(|| unsafe { msc_create_rules_set() });
            let txt = CString::new(format!("SecAuditLog {path}")).map_err(|e| e.to_string())?;
            let mut err: *const c_char = std::ptr::null();
            if unsafe { msc_rules_add(set, txt.as_ptr(), &mut err) } < 0 {
                return Err(take_err(err));
            }
        }
        let http_set = http_own.map(|p| Arc::new(RuleSet(p)));
        if let Some(s) = &http_set {
            r.sets.insert(level_key(http), s.clone());
        }
        fn merged(own: msc_ptr, parent: &Option<Arc<RuleSet>>) -> Result<Arc<RuleSet>, String> {
            if let Some(p) = parent {
                let mut err: *const c_char = std::ptr::null();
                if unsafe { msc_rules_merge(own, p.0, &mut err) } < 0 {
                    return Err(take_err(err));
                }
            }
            Ok(Arc::new(RuleSet(own)))
        }
        fn walk(l: &crate::conf::model::Location, parent: &Option<Arc<RuleSet>>, r: &mut Rules) -> Result<(), String> {
            let mut cur = parent.clone();
            if let Some(own) = own_rules(&l.directives)? {
                let s = merged(own, parent)?;
                r.sets.insert(level_key(&l.directives), s.clone());
                cur = Some(s);
            }
            for d in &l.directives {
                if d.name == "if" {
                    if let Some(own) = own_rules(d.children())? {
                        r.sets.insert(level_key(d.children()), merged(own, &cur)?);
                    }
                }
            }
            for c in &l.children {
                walk(c, &cur, r)?;
            }
            Ok(())
        }
        for s in servers {
            let mut cur = http_set.clone();
            if let Some(own) = own_rules(&s.directives)? {
                let set = merged(own, &http_set)?;
                r.sets.insert(level_key(&s.directives), set.clone());
                cur = Some(set);
            }
            for l in s.locations.iter().chain(s.named.values()) {
                walk(l, &cur, &mut r)?;
            }
        }
        Ok(r)
    }

    /// Effective set for the request scope: innermost level that declared rules.
    fn for_scope(&self, ctx: &Ctx, scope: &Scope) -> Option<Arc<RuleSet>> {
        if let Some(i) = &scope.if_block {
            if let Some(s) = self.sets.get(&level_key(i.children())) {
                return Some(s.clone());
            }
        }
        for l in scope.chain.iter().rev() {
            if let Some(s) = self.sets.get(&level_key(&l.directives)) {
                return Some(s.clone());
            }
        }
        self.sets.get(&level_key(&ctx.server.directives)).or_else(|| self.sets.get(&level_key(&ctx.rt.http.directives))).cloned()
    }
}

/// One ModSecurity transaction (owned by the request; logging + cleanup on drop).
pub struct Tx {
    t: msc_ptr,
    pub status: u16,
    resp_done: bool,
    body_seen: usize,
}
unsafe impl Send for Tx {}
unsafe impl Sync for Tx {}

pub enum Intervention {
    Status(u16),
    Redirect(u16, String),
}

impl Tx {
    fn intervention(&self) -> Option<Intervention> {
        let mut it = MscIntervention { status: 200, pause: 0, url: std::ptr::null_mut(), log: std::ptr::null_mut(), disruptive: 0 };
        let r = unsafe { msc_intervention(self.t, &mut it) };
        let url = (!it.url.is_null()).then(|| unsafe { CStr::from_ptr(it.url) }.to_string_lossy().into_owned());
        if !it.log.is_null() {
            log::warn!("{}", unsafe { CStr::from_ptr(it.log) }.to_string_lossy());
        }
        unsafe {
            if !it.url.is_null() {
                free(it.url as *mut c_void);
            }
            if !it.log.is_null() {
                free(it.log as *mut c_void);
            }
        }
        if r == 0 {
            return None;
        }
        if let Some(u) = url {
            let code = if matches!(it.status, 301 | 302 | 303 | 307) { it.status as u16 } else { 302 };
            return Some(Intervention::Redirect(code, u));
        }
        if it.status != 200 {
            BLOCKED.fetch_add(1, Ordering::Relaxed);
            return Some(Intervention::Status(it.status as u16));
        }
        None
    }

    pub fn response_headers(&mut self, status: u16, headers: &[(String, String)], protocol: &str) -> Option<Intervention> {
        if self.resp_done {
            return None;
        }
        self.resp_done = true;
        self.status = status;
        for (k, v) in headers {
            unsafe { msc_add_n_response_header(self.t, k.as_ptr(), k.len(), v.as_ptr(), v.len()) };
        }
        let p = CString::new(protocol).unwrap_or_default();
        unsafe { msc_process_response_headers(self.t, status as c_int, p.as_ptr()) };
        self.intervention()
    }

    /// Response body (phase 4): inspected up to SecResponseBodyLimit inside libmodsecurity; logs only.
    pub fn response_body(&mut self, data: &[u8], end: bool) {
        if !data.is_empty() && self.body_seen < 16 * 1024 * 1024 {
            self.body_seen += data.len();
            unsafe { msc_append_response_body(self.t, data.as_ptr(), data.len()) };
        }
        if end {
            unsafe { msc_process_response_body(self.t) };
            let _ = self.intervention();
        }
    }

    pub fn set_status(&mut self, status: u16) {
        self.status = status;
        unsafe { msc_update_status_code(self.t, status as c_int) };
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        unsafe {
            msc_update_status_code(self.t, self.status as c_int);
            msc_process_logging(self.t);
            msc_transaction_cleanup(self.t);
        }
    }
}

pub fn enabled(ctx: &Ctx, scope: &Scope) -> bool {
    scope.first(ctx, "modsecurity").and_then(|d| d.arg(0)) == Some("on")
}

/// Starts the transaction and runs connection/URI/header phases. Body must be fed with [`request_body`].
pub fn begin(ctx: &Ctx, scope: &Scope, headers: &pingora::http::RequestHeader) -> Option<(Tx, Option<Intervention>)> {
    if !enabled(ctx, scope) {
        return None;
    }
    let rules = ctx.rt.waf.for_scope(ctx, scope)?;
    INSPECTED.fetch_add(1, Ordering::Relaxed);
    let t = unsafe { msc_new_transaction(engine().0, rules.0, std::ptr::null_mut()) };
    let tx = Tx { t, status: 200, resp_done: false, body_seen: 0 };
    let c = CString::new(ctx.remote.ip().to_string()).unwrap_or_default();
    let s = CString::new(ctx.req.local.ip().to_string()).unwrap_or_default();
    unsafe { msc_process_connection(t, c.as_ptr(), ctx.remote.port() as c_int, s.as_ptr(), ctx.req.local.port() as c_int) };
    if let Some(i) = tx.intervention() {
        return Some((tx, Some(i)));
    }
    let uri = CString::new(ctx.req.request_uri.as_bytes().iter().copied().filter(|b| *b != 0).collect::<Vec<u8>>()).unwrap_or_default();
    let method = CString::new(ctx.req.method.as_str()).unwrap_or_default();
    let ver = CString::new(ctx.req.protocol.trim_start_matches("HTTP/")).unwrap_or_default();
    unsafe { msc_process_uri(t, uri.as_ptr(), method.as_ptr(), ver.as_ptr()) };
    if let Some(i) = tx.intervention() {
        return Some((tx, Some(i)));
    }
    for (k, v) in headers.headers.iter() {
        let k = k.as_str();
        // h2 has no Host header: the classic connector exposes the authority as Host.
        unsafe { msc_add_n_request_header(t, k.as_ptr(), k.len(), v.as_bytes().as_ptr(), v.as_bytes().len()) };
    }
    if headers.headers.get("host").is_none() {
        let h = headers.uri.authority().map(|a| a.as_str().to_string()).unwrap_or_else(|| ctx.host.clone());
        unsafe { msc_add_n_request_header(t, b"Host".as_ptr(), 4, h.as_ptr(), h.len()) };
    }
    unsafe { msc_process_request_headers(t) };
    let i = tx.intervention();
    Some((tx, i))
}

pub fn request_body(tx: &mut Tx, body: &[u8]) -> Option<Intervention> {
    if !body.is_empty() {
        unsafe { msc_append_request_body(tx.t, body.as_ptr(), body.len()) };
    }
    unsafe { msc_process_request_body(tx.t) };
    tx.intervention()
}

/// Response hooks for paths that write directly to the client (static/FastCGI) go through the downstream
/// module; it reaches the transaction through this registry (id in an internal header).
pub fn registry() -> &'static Mutex<HashMap<u64, Arc<Mutex<Tx>>>> {
    static R: OnceLock<Mutex<HashMap<u64, Arc<Mutex<Tx>>>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}
