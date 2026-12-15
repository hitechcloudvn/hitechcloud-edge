//! Module `http.middleware.wasm`: proxy-wasm filters (ABI 0.2.1, the ABI of the Envoy / Istio / Kong ecosystem) on
//! wasmtime, compiled in with the `wasm` Cargo feature.
//!
//! ```text
//! http {
//!     wasm_plugin hdr /etc/hitechcloud-edge/wasm/add_header.wasm sha256=<hex> memory=32m timeout=5ms fuel=50000000
//!                 http_calls=auth.internal.example:8080;
//!     server {
//!         location /api/ {
//!             wasm_filter hdr config='{"header":"X-Env","value":"prod"}' fail=closed vars=host,remote_user body=both body_limit=1m;
//!             proxy_pass http://app;
//!         }
//!     }
//! }
//! ```
//!
//! Supported: request and response headers (`proxy_on_request_headers` / `proxy_on_response_headers`, header map
//! get/add/replace/remove/set pairs), buffered request and response bodies (`body=request|response|both`,
//! `proxy_on_request_body` / `proxy_on_response_body` once with the whole body, `proxy_get_buffer_bytes` /
//! `proxy_set_buffer_bytes`), `send_local_response` in the request phases, HTTP calls (`proxy_http_call` to the
//! authorities listed in `http_calls=` of the plugin, `proxy_on_http_call_response`; the request waits for them),
//! timers (`proxy_set_tick_period_milliseconds` → `proxy_on_tick`) and shared queues (`proxy_register_shared_queue`,
//! `proxy_resolve_shared_queue`, `proxy_enqueue_shared_queue`, `proxy_dequeue_shared_queue` →
//! `proxy_on_queue_ready`) on a root VM per filter, plugin and VM configuration, properties (`request.*`,
//! `source.*`, `destination.*`, `plugin_name`, `response.code`, `edge.<var>` for the variables listed in `vars=`),
//! logging, metrics (counter/gauge/histogram as gauges), process-wide shared data with CAS, the minimal WASI the
//! Rust/Go SDKs need (random, clock, stdout/stderr to the log). Not supported: gRPC calls, trailers, streaming
//! (per-chunk) bodies.
//!
//! Safety: the file must match its `sha256=` (required); every VM has a memory limit, a fuel budget and an epoch
//! deadline per callback; a trap discards the VM and applies the filter's `fail=` policy (`closed` = 500, `open` =
//! continue). No file system, network or environment access is offered to plugins.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use edge_api::*;
use wasmtime::{Caller, Engine, Instance as WInstance, InstancePre, Linker, Module as WModule, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

const ID: &str = "http.middleware.wasm";

pub fn module() -> Box<dyn Module> {
    Box::new(Wasm)
}

struct Wasm;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("wasm_plugin", Contexts::HTTP, Arity::AtLeast(3)),
    DirectiveSpec::new("wasm_filter", Contexts::HTTP_SERVER_LOCATION, Arity::AtLeast(1)),
];

impl Module for Wasm {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new(ID, env!("CARGO_PKG_VERSION"), "proxy-wasm filters (ABI 0.2.1: headers, bodies, HTTP calls, timers, queues) on wasmtime")
    }
    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }
    fn provision(&self, cx: &ProvisionCx) -> Result<Box<dyn edge_api::Instance>, ConfigError> {
        let mut plugins = HashMap::new();
        for d in cx.http.iter().filter(|d| d.name == "wasm_plugin") {
            let p = Plugin::load(d, cx.conf_dir)?;
            if plugins.insert(p.name.clone(), Arc::new(p)).is_some() {
                return Err(d.error("duplicate \"wasm_plugin\" name"));
            }
        }
        Ok(Box::new(Provisioned { plugins, check_only: cx.check_only, filters: Mutex::default() }))
    }
}

// ───────────────────────────── engine and limits ─────────────────────────────

/// One engine for the process: fuel metering and epoch interruption on; a thread advances the epoch every
/// millisecond (deadlines are in milliseconds).
static ENGINE: LazyLock<Result<Engine, String>> = LazyLock::new(|| {
    let mut c = wasmtime::Config::new();
    c.consume_fuel(true);
    c.epoch_interruption(true);
    let engine = Engine::new(&c).map_err(|e| e.to_string())?;
    let ticker = engine.clone();
    std::thread::Builder::new()
        .name("hitechcloud-edge-wasm-epoch".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_millis(1));
            ticker.increment_epoch();
        })
        .map_err(|e| e.to_string())?;
    Ok(engine)
});

fn engine() -> Result<&'static Engine, String> {
    ENGINE.as_ref().map_err(Clone::clone)
}

/// Calls of every plugin by callback, traps (metrics).
static CALLS: AtomicU64 = AtomicU64::new(0);
static TRAPS: AtomicU64 = AtomicU64::new(0);
static LOCAL_RESPONSES: AtomicU64 = AtomicU64::new(0);
static HTTP_CALLS: AtomicU64 = AtomicU64::new(0);
static HTTP_CALL_ERRORS: AtomicU64 = AtomicU64::new(0);
static BODY_OVERFLOWS: AtomicU64 = AtomicU64::new(0);

/// Metrics defined by plugins: (plugin, name) → value.
#[allow(clippy::type_complexity)]
static METRICS: LazyLock<Mutex<Vec<(String, String, u32, AtomicU64)>>> = LazyLock::new(Mutex::default);

/// Process-wide shared data: (plugin, key) → (value, cas).
#[allow(clippy::type_complexity)]
static SHARED: LazyLock<Mutex<HashMap<(String, String), (Vec<u8>, u32)>>> = LazyLock::new(Mutex::default);

/// `proxy_set_shared_data`: an existing key needs a matching non-zero `cas` (0 = unconditional); a new key is
/// created whatever the `cas` (as in the other proxy-wasm hosts). Every write moves the version.
fn shared_set(plugin: String, key: String, value: Vec<u8>, cas: u32) -> i32 {
    let key = (plugin, key);
    let mut m = SHARED.lock().unwrap_or_else(|e| e.into_inner());
    match m.get_mut(&key) {
        Some(e) => {
            if cas != 0 && cas != e.1 {
                return CAS_MISMATCH;
            }
            *e = (value, e.1.wrapping_add(1).max(1));
        }
        None => {
            if m.len() >= 100_000 {
                return BAD_ARGUMENT;
            }
            m.insert(key, (value, 1));
        }
    }
    OK
}

/// Prometheus lines of the wasm host.
pub fn metrics(o: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(o, "# TYPE hitechcloud_edge_wasm_calls_total counter\nhitechcloud_edge_wasm_calls_total {}", CALLS.load(Ordering::Relaxed));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_wasm_traps_total counter\nhitechcloud_edge_wasm_traps_total {}", TRAPS.load(Ordering::Relaxed));
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_wasm_local_responses_total counter\nhitechcloud_edge_wasm_local_responses_total {}",
        LOCAL_RESPONSES.load(Ordering::Relaxed)
    );
    let _ = writeln!(o, "# TYPE hitechcloud_edge_wasm_http_calls_total counter\nhitechcloud_edge_wasm_http_calls_total {}", HTTP_CALLS.load(Ordering::Relaxed));
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_wasm_http_call_errors_total counter\nhitechcloud_edge_wasm_http_call_errors_total {}",
        HTTP_CALL_ERRORS.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_wasm_body_overflows_total counter\nhitechcloud_edge_wasm_body_overflows_total {}",
        BODY_OVERFLOWS.load(Ordering::Relaxed)
    );
    let m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
    if !m.is_empty() {
        let _ = writeln!(o, "# TYPE hitechcloud_edge_wasm_metric gauge");
    }
    for (plugin, name, _, v) in m.iter() {
        let name: String = name.chars().map(|c| if c == '"' || c == '\\' || c == '\n' { '_' } else { c }).collect();
        let _ = writeln!(o, "hitechcloud_edge_wasm_metric{{plugin=\"{plugin}\",name=\"{name}\"}} {}", v.load(Ordering::Relaxed) as i64);
    }
}

// ───────────────────────────── configuration ─────────────────────────────

fn size(v: &str) -> Option<usize> {
    let (n, m) = match v.chars().last()? {
        'k' | 'K' => (&v[..v.len() - 1], 1usize << 10),
        'm' | 'M' => (&v[..v.len() - 1], 1 << 20),
        'g' | 'G' => (&v[..v.len() - 1], 1 << 30),
        _ => (v, 1),
    };
    n.parse::<usize>().ok()?.checked_mul(m)
}

fn millis(v: &str) -> Option<u64> {
    if let Some(n) = v.strip_suffix("ms") {
        return n.parse().ok();
    }
    if let Some(n) = v.strip_suffix('s') {
        return n.parse::<u64>().ok().map(|s| s * 1000);
    }
    v.parse().ok()
}

/// A configuration value: literal, or `file:/path` (read now).
fn value(v: &str, conf_dir: &str) -> Result<Vec<u8>, String> {
    match v.strip_prefix("file:") {
        Some(p) => {
            let p = if p.starts_with('/') { p.to_string() } else { format!("{conf_dir}/{p}") };
            std::fs::read(&p).map_err(|e| format!("cannot read \"{p}\": {e}"))
        }
        None => Ok(v.as_bytes().to_vec()),
    }
}

/// A `wasm_plugin`: the compiled module and its limits.
struct Plugin {
    name: String,
    pre: InstancePre<Host>,
    memory: usize,
    fuel: u64,
    timeout_ms: u64,
    vm_config: Vec<u8>,
    /// VMs kept idle per filter.
    max_idle: usize,
    /// Authorities (`host:port`) the plugin may call with `proxy_http_call` (empty = no calls).
    http_calls: Arc<Vec<String>>,
}

impl Plugin {
    fn load(d: &ConfigDirective, conf_dir: &str) -> Result<Plugin, ConfigError> {
        let name = d.args[0].clone();
        let path = &d.args[1];
        let path = if path.starts_with('/') { path.clone() } else { format!("{conf_dir}/{path}") };
        let (mut memory, mut fuel, mut timeout_ms, mut sha, mut vm_config, mut max_idle) = (64usize << 20, 100_000_000u64, 10u64, None, Vec::new(), 64usize);
        let mut http_calls = Vec::new();
        for a in &d.args[2..] {
            let (k, v) = a.split_once('=').ok_or_else(|| d.error(format!("invalid parameter \"{a}\"")))?;
            match k {
                "sha256" => sha = Some(v.to_ascii_lowercase()),
                "memory" => memory = size(v).filter(|m| *m >= 1 << 16).ok_or_else(|| d.error("invalid memory (at least 64k)"))?,
                "fuel" => fuel = v.parse().ok().filter(|f| *f > 0).ok_or_else(|| d.error("invalid fuel"))?,
                "timeout" => timeout_ms = millis(v).filter(|t| *t > 0 && *t <= 60_000).ok_or_else(|| d.error("invalid timeout (1ms-60s)"))?,
                "vm_config" => vm_config = value(v, conf_dir).map_err(|e| d.error(e))?,
                "instances" => max_idle = v.parse().ok().filter(|n| *n > 0 && *n <= 4096).ok_or_else(|| d.error("invalid instances"))?,
                "http_calls" => {
                    for h in v.split(',').filter(|h| !h.is_empty()) {
                        let ok = h.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0))
                            && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]_".contains(&b));
                        if !ok {
                            return Err(d.error(format!("invalid authority \"{h}\" in http_calls= (host:port)")));
                        }
                        http_calls.push(h.to_ascii_lowercase());
                    }
                }
                _ => return Err(d.error(format!("invalid parameter \"{a}\""))),
            }
        }
        let sha = sha.ok_or_else(|| d.error("\"wasm_plugin\" needs sha256=<hex digest of the file>"))?;
        let bytes = std::fs::read(&path).map_err(|e| d.error(format!("cannot read \"{path}\": {e}")))?;
        let digest: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if digest != sha {
            return Err(d.error(format!("sha256 of \"{path}\" is {digest}, the configuration pins {sha}")));
        }
        let engine = engine().map_err(|e| d.error(e))?;
        let module = WModule::new(engine, &bytes).map_err(|e| d.error(format!("\"{path}\": {e}")))?;
        let abi = module.exports().any(|e| e.name() == "proxy_abi_version_0_2_1" || e.name() == "proxy_abi_version_0_2_0");
        if !abi {
            return Err(d.error(format!("\"{path}\" is not a proxy-wasm 0.2.x module (no proxy_abi_version_0_2_1 export)")));
        }
        let mut linker: Linker<Host> = Linker::new(engine);
        host_functions(&mut linker).map_err(|e| d.error(e))?;
        linker.define_unknown_imports_as_traps(&module).map_err(|e| d.error(e))?;
        let pre = linker.instantiate_pre(&module).map_err(|e| d.error(e))?;
        Ok(Plugin { name, pre, memory, fuel, timeout_ms, vm_config, max_idle, http_calls: Arc::new(http_calls) })
    }
}

impl std::fmt::Debug for Plugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmPlugin").field("name", &self.name).field("memory", &self.memory).field("fuel", &self.fuel).finish_non_exhaustive()
    }
}

struct Provisioned {
    plugins: HashMap<String, Arc<Plugin>>,
    check_only: bool,
    /// Filters by `wasm_filter` line: a line inherited by many locations is one filter (one VM pool, one root VM).
    filters: Mutex<HashMap<String, Arc<Filter>>>,
}

/// Which bodies a filter receives.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Bodies {
    request: bool,
    response: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fail {
    Open,
    Closed,
}

impl edge_api::Instance for Provisioned {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let ds = scope.all("wasm_filter");
        if ds.is_empty() {
            return Ok(None);
        }
        let mut filters = Vec::new();
        for d in ds {
            let name = &d.args[0];
            if name == "off" && d.args.len() == 1 {
                return Ok(None);
            }
            let key = format!("{}:{}:{:?}", d.file, d.line, d.args);
            if let Some(f) = self.filters.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
                filters.push(f.clone());
                continue;
            }
            let plugin = self.plugins.get(name).ok_or_else(|| d.error(format!("unknown wasm plugin \"{name}\"")))?.clone();
            let (mut config, mut fail, mut vars, mut bodies, mut body_limit) = (Vec::new(), Fail::Closed, Vec::new(), Bodies::default(), 1usize << 20);
            for a in &d.args[1..] {
                let (k, v) = a.split_once('=').ok_or_else(|| d.error(format!("invalid parameter \"{a}\"")))?;
                match k {
                    "config" => config = value(v, &crate::util::conf_dir()).map_err(|e| d.error(e))?,
                    "fail" => {
                        fail = match v {
                            "open" => Fail::Open,
                            "closed" => Fail::Closed,
                            _ => return Err(d.error("fail= must be open or closed")),
                        }
                    }
                    "vars" => vars = v.split(',').filter(|x| !x.is_empty()).map(|x| x.trim_start_matches('$').to_string()).collect(),
                    "body" => {
                        bodies = match v {
                            "off" => Bodies::default(),
                            "request" => Bodies { request: true, response: false },
                            "response" => Bodies { request: false, response: true },
                            "both" => Bodies { request: true, response: true },
                            _ => return Err(d.error("body= must be off, request, response or both")),
                        }
                    }
                    "body_limit" => body_limit = size(v).filter(|n| *n > 0 && *n <= 64 << 20).ok_or_else(|| d.error("invalid body_limit (1 byte to 64m)"))?,
                    _ => return Err(d.error(format!("invalid parameter \"{a}\""))),
                }
            }
            let f = Arc::new(Filter { plugin, config, fail, vars, bodies, body_limit, idle: Mutex::new(Vec::new()) });
            if !self.check_only {
                // a root VM (timers, queues) and a request VM now: a plugin that refuses its configuration fails the
                // load, not the first request
                start_root(&f).map_err(|e| d.error(format!("wasm plugin \"{name}\": {e}")))?;
                let vm = f.new_vm(None).map_err(|e| d.error(format!("wasm plugin \"{name}\": {e}")))?;
                f.give_back(vm);
            }
            self.filters.lock().unwrap_or_else(|e| e.into_inner()).insert(key, f.clone());
            filters.push(f);
        }
        Ok(Some(Arc::new(Filters(filters))))
    }
}

/// One `wasm_filter` line: the plugin with this configuration and its idle VMs.
struct Filter {
    plugin: Arc<Plugin>,
    config: Vec<u8>,
    fail: Fail,
    vars: Vec<String>,
    bodies: Bodies,
    /// Largest body passed to the plugin (`body_limit=`).
    body_limit: usize,
    idle: Mutex<Vec<Vm>>,
}

/// The filters of one location, in order.
struct Filters(Vec<Arc<Filter>>);

// ───────────────────────────── host state ─────────────────────────────

#[derive(Default)]
struct Host {
    limits: StoreLimits,
    plugin: String,
    vm_config: Vec<u8>,
    plugin_config: Vec<u8>,
    /// Header maps of the current stream: request (0) and response (2).
    req: Vec<(String, String)>,
    resp: Vec<(String, String)>,
    /// Properties of the current stream (`request.path`, `edge.host`…).
    props: HashMap<String, Vec<u8>>,
    /// `edge.<var>` set by the plugin.
    set_vars: Vec<(String, String)>,
    local: Option<Response>,
    /// stdout/stderr of WASI, flushed line by line to the log.
    out: Vec<u8>,
    /// Bodies of the current stream (buffer types 0 and 1).
    req_body: Vec<u8>,
    resp_body: Vec<u8>,
    /// Response of the HTTP call being delivered (map types 6 and 7, buffer type 4).
    call_headers: Vec<(String, String)>,
    call_trailers: Vec<(String, String)>,
    call_body: Vec<u8>,
    /// HTTP calls dispatched and not started yet.
    calls: Vec<PendingCall>,
    next_token: u32,
    /// Authorities the plugin may call.
    http_calls: Arc<Vec<String>>,
    /// Context of the callback running now (the dispatching context of an HTTP call).
    cur_ctx: i32,
    /// `proxy_set_tick_period_milliseconds` (0 = no timer); honoured on the root VM.
    tick_ms: u32,
    /// Set on the root VM: where queue-ready notifications for the queues it registers go.
    root_tx: Option<Sender<RootMsg>>,
    /// The root VM registered a shared queue (its thread must keep running).
    owns_queue: bool,
}

impl Host {
    fn map(&mut self, t: i32) -> Option<&mut Vec<(String, String)>> {
        match t {
            0 => Some(&mut self.req),
            2 => Some(&mut self.resp),
            6 => Some(&mut self.call_headers),
            7 => Some(&mut self.call_trailers),
            _ => None,
        }
    }

    fn buffer(&mut self, t: i32) -> Option<&mut Vec<u8>> {
        match t {
            0 => Some(&mut self.req_body),
            1 => Some(&mut self.resp_body),
            4 => Some(&mut self.call_body),
            6 => Some(&mut self.vm_config),
            7 => Some(&mut self.plugin_config),
            _ => None,
        }
    }
}

/// An HTTP call dispatched by a plugin (`proxy_http_call`).
#[derive(Debug)]
struct PendingCall {
    token: u32,
    /// Context the response is delivered to.
    ctx: i32,
    authority: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timeout: Duration,
}

/// Message to the root VM of a filter.
#[derive(Debug, Clone, Copy)]
enum RootMsg {
    QueueReady(u32),
}

/// A shared queue (`proxy_register_shared_queue`): token = index + 1.
struct Queue {
    vm_id: String,
    name: String,
    items: VecDeque<Vec<u8>>,
    /// Root VM notified when an item arrives.
    owner: Option<Sender<RootMsg>>,
}

static QUEUES: LazyLock<Mutex<Vec<Queue>>> = LazyLock::new(Mutex::default);
const MAX_QUEUES: usize = 1024;
const MAX_QUEUE_ITEMS: usize = 10_000;
/// Minimum timer period.
const MIN_TICK_MS: u32 = 10;
/// HTTP calls one callback may dispatch, and rounds of calls (a response callback dispatching again) per phase.
const MAX_CALLS: usize = 16;
const MAX_CALL_ROUNDS: usize = 8;

// proxy-wasm status codes
const OK: i32 = 0;
const NOT_FOUND: i32 = 1;
const BAD_ARGUMENT: i32 = 2;
const INVALID_MEMORY: i32 = 6;
const EMPTY: i32 = 7;
const CAS_MISMATCH: i32 = 8;
const INTERNAL_FAILURE: i32 = 10;
const UNIMPLEMENTED: i32 = 12;

fn memory(c: &mut Caller<'_, Host>) -> Option<wasmtime::Memory> {
    c.get_export("memory").and_then(|e| e.into_memory())
}

fn read(c: &mut Caller<'_, Host>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    let mem = memory(c)?;
    let (p, l) = (usize::try_from(ptr).ok()?, usize::try_from(len).ok()?);
    mem.data(&*c).get(p..p.checked_add(l)?).map(<[u8]>::to_vec)
}

fn read_str(c: &mut Caller<'_, Host>, ptr: i32, len: i32) -> Option<String> {
    read(c, ptr, len).map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn write_u32(c: &mut Caller<'_, Host>, ptr: i32, v: u32) -> bool {
    let Some(mem) = memory(c) else { return false };
    usize::try_from(ptr).is_ok_and(|p| mem.write(&mut *c, p, &v.to_le_bytes()).is_ok())
}

fn write_bytes_at(c: &mut Caller<'_, Host>, ptr: i32, v: &[u8]) -> bool {
    let Some(mem) = memory(c) else { return false };
    usize::try_from(ptr).is_ok_and(|p| mem.write(&mut *c, p, v).is_ok())
}

/// Copies `data` into guest memory allocated by the plugin (`proxy_on_memory_allocate` or `malloc`) and stores the
/// pointer and size at `ret_ptr` / `ret_size`.
fn give(c: &mut Caller<'_, Host>, data: &[u8], ret_ptr: i32, ret_size: i32) -> wasmtime::Result<i32> {
    if data.is_empty() {
        return Ok(if write_u32(c, ret_ptr, 0) && write_u32(c, ret_size, 0) { OK } else { INVALID_MEMORY });
    }
    let alloc = c
        .get_export("proxy_on_memory_allocate")
        .or_else(|| c.get_export("malloc"))
        .and_then(|e| e.into_func())
        .ok_or_else(|| wasmtime::format_err!("the plugin exports no proxy_on_memory_allocate / malloc"))?;
    let alloc = alloc.typed::<i32, i32>(&*c)?;
    let len = i32::try_from(data.len()).map_err(|_| wasmtime::format_err!("value too large"))?;
    let p = alloc.call(&mut *c, len)?;
    if p == 0 || !write_bytes_at(c, p, data) {
        return Ok(INVALID_MEMORY);
    }
    Ok(if write_u32(c, ret_ptr, p as u32) && write_u32(c, ret_size, data.len() as u32) { OK } else { INVALID_MEMORY })
}

/// proxy-wasm header map serialization: count, (key len, value len)…, then key\0value\0….
fn serialize(pairs: &[(String, String)]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for (k, v) in pairs {
        o.extend_from_slice(&(k.len() as u32).to_le_bytes());
        o.extend_from_slice(&(v.len() as u32).to_le_bytes());
    }
    for (k, v) in pairs {
        o.extend_from_slice(k.as_bytes());
        o.push(0);
        o.extend_from_slice(v.as_bytes());
        o.push(0);
    }
    o
}

fn deserialize(b: &[u8]) -> Option<Vec<(String, String)>> {
    let u32_at = |i: usize| -> Option<usize> { Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize) };
    let n = u32_at(0)?;
    if n > 4096 {
        return None;
    }
    let mut sizes = Vec::with_capacity(n);
    for i in 0..n {
        sizes.push((u32_at(4 + i * 8)?, u32_at(8 + i * 8)?));
    }
    let mut p = 4 + n * 8;
    let mut out = Vec::with_capacity(n);
    for (kl, vl) in sizes {
        let k = b.get(p..p + kl)?;
        p += kl + 1;
        let v = b.get(p..p + vl)?;
        p += vl + 1;
        out.push((String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).into_owned()));
    }
    Some(out)
}

/// The proxy-wasm host functions (module `env`) and the minimal WASI.
fn host_functions(l: &mut Linker<Host>) -> Result<(), String> {
    let e = |r: wasmtime::Result<&mut Linker<Host>>| r.map(|_| ()).map_err(|e| e.to_string());
    e(l.func_wrap("env", "proxy_log", |mut c: Caller<'_, Host>, level: i32, ptr: i32, len: i32| -> i32 {
        let Some(msg) = read_str(&mut c, ptr, len) else { return INVALID_MEMORY };
        let plugin = c.data().plugin.clone();
        match level {
            0 | 1 => log::debug!(target: "wasm", "[{plugin}] {msg}"),
            2 => log::info!(target: "wasm", "[{plugin}] {msg}"),
            3 => log::warn!(target: "wasm", "[{plugin}] {msg}"),
            _ => log::error!(target: "wasm", "[{plugin}] {msg}"),
        }
        OK
    }))?;
    e(l.func_wrap("env", "proxy_get_log_level", |mut c: Caller<'_, Host>, ret: i32| -> i32 {
        // warn unless the daemon log is more verbose
        let level = match log::max_level() {
            log::LevelFilter::Trace => 0,
            log::LevelFilter::Debug => 1,
            log::LevelFilter::Info => 2,
            _ => 3,
        };
        if write_u32(&mut c, ret, level) {
            OK
        } else {
            INVALID_MEMORY
        }
    }))?;
    e(l.func_wrap("env", "proxy_get_current_time_nanoseconds", |mut c: Caller<'_, Host>, ret: i32| -> i32 {
        let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        if write_bytes_at(&mut c, ret, &ns.to_le_bytes()) {
            OK
        } else {
            INVALID_MEMORY
        }
    }))?;
    e(l.func_wrap("env", "proxy_set_tick_period_milliseconds", |mut c: Caller<'_, Host>, ms: i32| -> i32 {
        let ms = ms as u32;
        c.data_mut().tick_ms = if ms == 0 { 0 } else { ms.max(MIN_TICK_MS) };
        OK
    }))?;
    e(l.func_wrap("env", "proxy_set_effective_context", |_: Caller<'_, Host>, _ctx: i32| -> i32 { OK }))?;
    for name in ["proxy_done", "proxy_continue_request", "proxy_continue_response"] {
        e(l.func_wrap("env", name, |_: Caller<'_, Host>| -> i32 { OK }))?;
    }
    e(l.func_wrap("env", "proxy_continue_stream", |_: Caller<'_, Host>, _t: i32| -> i32 { OK }))?;
    e(l.func_wrap("env", "proxy_close_stream", |_: Caller<'_, Host>, _t: i32| -> i32 { OK }))?;
    e(l.func_wrap("env", "proxy_get_header_map_pairs", |mut c: Caller<'_, Host>, t: i32, rp: i32, rs: i32| -> wasmtime::Result<i32> {
        let Some(m) = c.data_mut().map(t) else { return Ok(BAD_ARGUMENT) };
        let data = serialize(m);
        give(&mut c, &data, rp, rs)
    }))?;
    e(l.func_wrap("env", "proxy_get_header_map_size", |mut c: Caller<'_, Host>, t: i32, rs: i32| -> i32 {
        let Some(m) = c.data_mut().map(t) else { return BAD_ARGUMENT };
        let n = serialize(m).len() as u32;
        if write_u32(&mut c, rs, n) {
            OK
        } else {
            INVALID_MEMORY
        }
    }))?;
    e(l.func_wrap("env", "proxy_get_header_map_value", |mut c: Caller<'_, Host>, t: i32, kp: i32, ks: i32, rp: i32, rs: i32| -> wasmtime::Result<i32> {
        let Some(k) = read_str(&mut c, kp, ks) else { return Ok(INVALID_MEMORY) };
        let Some(m) = c.data_mut().map(t) else { return Ok(BAD_ARGUMENT) };
        let Some(v) = m.iter().find(|(n, _)| n.eq_ignore_ascii_case(&k)).map(|(_, v)| v.clone()) else { return Ok(NOT_FOUND) };
        give(&mut c, v.as_bytes(), rp, rs)
    }))?;
    e(l.func_wrap("env", "proxy_add_header_map_value", |mut c: Caller<'_, Host>, t: i32, kp: i32, ks: i32, vp: i32, vs: i32| -> i32 {
        let (Some(k), Some(v)) = (read_str(&mut c, kp, ks), read_str(&mut c, vp, vs)) else { return INVALID_MEMORY };
        let Some(m) = c.data_mut().map(t) else { return BAD_ARGUMENT };
        m.push((k.to_ascii_lowercase(), v));
        OK
    }))?;
    e(l.func_wrap("env", "proxy_replace_header_map_value", |mut c: Caller<'_, Host>, t: i32, kp: i32, ks: i32, vp: i32, vs: i32| -> i32 {
        let (Some(k), Some(v)) = (read_str(&mut c, kp, ks), read_str(&mut c, vp, vs)) else { return INVALID_MEMORY };
        let Some(m) = c.data_mut().map(t) else { return BAD_ARGUMENT };
        let k = k.to_ascii_lowercase();
        match m.iter().position(|(n, _)| *n == k) {
            Some(i) => {
                m[i].1 = v;
                let mut j = i + 1;
                while j < m.len() {
                    if m[j].0 == k {
                        m.remove(j);
                    } else {
                        j += 1;
                    }
                }
            }
            None => m.push((k, v)),
        }
        OK
    }))?;
    e(l.func_wrap("env", "proxy_remove_header_map_value", |mut c: Caller<'_, Host>, t: i32, kp: i32, ks: i32| -> i32 {
        let Some(k) = read_str(&mut c, kp, ks) else { return INVALID_MEMORY };
        let Some(m) = c.data_mut().map(t) else { return BAD_ARGUMENT };
        m.retain(|(n, _)| !n.eq_ignore_ascii_case(&k));
        OK
    }))?;
    e(l.func_wrap("env", "proxy_set_header_map_pairs", |mut c: Caller<'_, Host>, t: i32, p: i32, s: i32| -> i32 {
        let Some(b) = read(&mut c, p, s) else { return INVALID_MEMORY };
        let Some(pairs) = deserialize(&b) else { return BAD_ARGUMENT };
        let Some(m) = c.data_mut().map(t) else { return BAD_ARGUMENT };
        *m = pairs.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect();
        OK
    }))?;
    e(l.func_wrap("env", "proxy_get_buffer_bytes", |mut c: Caller<'_, Host>, t: i32, start: i32, max: i32, rp: i32, rs: i32| -> wasmtime::Result<i32> {
        let Some(buf) = c.data_mut().buffer(t) else { return Ok(NOT_FOUND) };
        // sizes are u32 in the ABI (SDKs pass usize::MAX as "everything")
        let (s, m) = (start as u32 as usize, max as u32 as usize);
        let part = buf.get(s.min(buf.len())..s.saturating_add(m).min(buf.len())).unwrap_or(&[]).to_vec();
        give(&mut c, &part, rp, rs)
    }))?;
    e(l.func_wrap("env", "proxy_get_buffer_status", |mut c: Caller<'_, Host>, t: i32, lp: i32, fp: i32| -> i32 {
        let Some(n) = c.data_mut().buffer(t).map(|b| b.len()) else { return NOT_FOUND };
        if write_u32(&mut c, lp, n as u32) && write_u32(&mut c, fp, 1) {
            OK
        } else {
            INVALID_MEMORY
        }
    }))?;
    e(l.func_wrap("env", "proxy_set_buffer_bytes", |mut c: Caller<'_, Host>, t: i32, start: i32, len: i32, p: i32, n: i32| -> i32 {
        let Some(data) = read(&mut c, p, n) else { return INVALID_MEMORY };
        // bodies only (configurations and call responses are read-only)
        if !(0..=1).contains(&t) {
            return BAD_ARGUMENT;
        }
        let Some(buf) = c.data_mut().buffer(t) else { return BAD_ARGUMENT };
        // replaces [start, start + len) (clamped): start 0 + the whole length replaces the body, len 0 inserts
        let s = (start as u32 as usize).min(buf.len());
        let end = s.saturating_add(len as u32 as usize).min(buf.len());
        if buf.len() - (end - s) + data.len() > 64 << 20 {
            return BAD_ARGUMENT;
        }
        buf.splice(s..end, data);
        OK
    }))?;
    e(l.func_wrap(
        "env",
        "proxy_http_call",
        |mut c: Caller<'_, Host>, up: i32, ups: i32, hp: i32, hs: i32, bp: i32, bs: i32, _tp: i32, _ts: i32, timeout_ms: i32, token_ptr: i32| -> i32 {
            let (Some(authority), Some(hb), Some(body)) = (read_str(&mut c, up, ups), read(&mut c, hp, hs), read(&mut c, bp, bs)) else {
                return INVALID_MEMORY;
            };
            let authority = authority.to_ascii_lowercase();
            let plugin = c.data().plugin.clone();
            if !c.data().http_calls.contains(&authority) {
                log::warn!(target: "wasm", "[{plugin}] proxy_http_call to \"{authority}\" refused: not listed in http_calls=");
                return BAD_ARGUMENT;
            }
            let Some(headers) = deserialize(&hb) else { return BAD_ARGUMENT };
            let h = c.data_mut();
            if h.calls.len() >= MAX_CALLS {
                return INTERNAL_FAILURE;
            }
            h.next_token = h.next_token.wrapping_add(1).max(1);
            let token = h.next_token;
            let timeout = Duration::from_millis((timeout_ms as u32).clamp(1, 60_000) as u64);
            let ctx = h.cur_ctx;
            h.calls.push(PendingCall { token, ctx, authority, headers, body, timeout });
            if write_u32(&mut c, token_ptr, token) {
                OK
            } else {
                INVALID_MEMORY
            }
        },
    ))?;
    e(l.func_wrap("env", "proxy_register_shared_queue", |mut c: Caller<'_, Host>, np: i32, ns: i32, tp: i32| -> i32 {
        let Some(name) = read_str(&mut c, np, ns) else { return INVALID_MEMORY };
        let vm_id = c.data().plugin.clone();
        let owner = c.data().root_tx.clone();
        let token = {
            let mut q = QUEUES.lock().unwrap_or_else(|e| e.into_inner());
            match q.iter().position(|q| q.vm_id == vm_id && q.name == name) {
                Some(i) => {
                    if owner.is_some() {
                        q[i].owner = owner.clone();
                    }
                    i + 1
                }
                None if q.len() < MAX_QUEUES => {
                    q.push(Queue { vm_id, name, items: VecDeque::new(), owner: owner.clone() });
                    q.len()
                }
                None => return INTERNAL_FAILURE,
            }
        };
        if owner.is_some() {
            c.data_mut().owns_queue = true;
        }
        if write_u32(&mut c, tp, token as u32) {
            OK
        } else {
            INVALID_MEMORY
        }
    }))?;
    e(l.func_wrap("env", "proxy_resolve_shared_queue", |mut c: Caller<'_, Host>, vp: i32, vs: i32, np: i32, ns: i32, tp: i32| -> i32 {
        let (Some(vm_id), Some(name)) = (read_str(&mut c, vp, vs), read_str(&mut c, np, ns)) else { return INVALID_MEMORY };
        let vm_id = if vm_id.is_empty() { c.data().plugin.clone() } else { vm_id };
        let found = QUEUES.lock().unwrap_or_else(|e| e.into_inner()).iter().position(|q| q.vm_id == vm_id && q.name == name);
        match found {
            Some(i) if write_u32(&mut c, tp, (i + 1) as u32) => OK,
            Some(_) => INVALID_MEMORY,
            None => NOT_FOUND,
        }
    }))?;
    e(l.func_wrap("env", "proxy_enqueue_shared_queue", |mut c: Caller<'_, Host>, token: i32, dp: i32, ds: i32| -> i32 {
        let Some(data) = read(&mut c, dp, ds) else { return INVALID_MEMORY };
        if data.len() > 1 << 20 {
            return BAD_ARGUMENT;
        }
        let owner = {
            let mut q = QUEUES.lock().unwrap_or_else(|e| e.into_inner());
            let Some(q) = (token as u32 as usize).checked_sub(1).and_then(|i| q.get_mut(i)) else { return NOT_FOUND };
            if q.items.len() >= MAX_QUEUE_ITEMS {
                return INTERNAL_FAILURE;
            }
            q.items.push_back(data);
            q.owner.clone()
        };
        if let Some(tx) = owner {
            let _ = tx.send(RootMsg::QueueReady(token as u32));
        }
        OK
    }))?;
    e(l.func_wrap("env", "proxy_dequeue_shared_queue", |mut c: Caller<'_, Host>, token: i32, rp: i32, rs: i32| -> wasmtime::Result<i32> {
        let item = {
            let mut q = QUEUES.lock().unwrap_or_else(|e| e.into_inner());
            let Some(q) = (token as u32 as usize).checked_sub(1).and_then(|i| q.get_mut(i)) else { return Ok(NOT_FOUND) };
            q.items.pop_front()
        };
        match item {
            Some(v) => give(&mut c, &v, rp, rs),
            None => Ok(EMPTY),
        }
    }))?;
    e(l.func_wrap(
        "env",
        "proxy_send_local_response",
        |mut c: Caller<'_, Host>, status: i32, _dp: i32, _ds: i32, bp: i32, bs: i32, hp: i32, hs: i32, _grpc: i32| -> i32 {
            let Some(body) = read(&mut c, bp, bs) else { return INVALID_MEMORY };
            let Some(hb) = read(&mut c, hp, hs) else { return INVALID_MEMORY };
            let headers = if hb.is_empty() { Vec::new() } else { deserialize(&hb).unwrap_or_default() };
            let Ok(status) = u16::try_from(status) else { return BAD_ARGUMENT };
            if !(200..=599).contains(&status) {
                return BAD_ARGUMENT;
            }
            c.data_mut().local = Some(Response { status, headers, body });
            OK
        },
    ))?;
    e(l.func_wrap("env", "proxy_get_property", |mut c: Caller<'_, Host>, pp: i32, ps: i32, rp: i32, rs: i32| -> wasmtime::Result<i32> {
        let Some(path) = read(&mut c, pp, ps) else { return Ok(INVALID_MEMORY) };
        let key: Vec<String> = path.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
        let Some(v) = c.data().props.get(&key.join(".")).cloned() else { return Ok(NOT_FOUND) };
        give(&mut c, &v, rp, rs)
    }))?;
    e(l.func_wrap("env", "proxy_set_property", |mut c: Caller<'_, Host>, pp: i32, ps: i32, vp: i32, vs: i32| -> i32 {
        let (Some(path), Some(v)) = (read(&mut c, pp, ps), read_str(&mut c, vp, vs)) else { return INVALID_MEMORY };
        let key: Vec<String> = path.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
        match key.as_slice() {
            [edge, var] if edge == "edge" && !var.is_empty() => {
                c.data_mut().props.insert(format!("edge.{var}"), v.as_bytes().to_vec());
                c.data_mut().set_vars.push((var.clone(), v));
                OK
            }
            _ => UNIMPLEMENTED,
        }
    }))?;
    e(l.func_wrap("env", "proxy_get_shared_data", |mut c: Caller<'_, Host>, kp: i32, ks: i32, rp: i32, rs: i32, cas_ptr: i32| -> wasmtime::Result<i32> {
        let Some(k) = read_str(&mut c, kp, ks) else { return Ok(INVALID_MEMORY) };
        let key = (c.data().plugin.clone(), k);
        let Some((v, cas)) = SHARED.lock().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() else { return Ok(NOT_FOUND) };
        if !write_u32(&mut c, cas_ptr, cas) {
            return Ok(INVALID_MEMORY);
        }
        give(&mut c, &v, rp, rs)
    }))?;
    e(l.func_wrap("env", "proxy_set_shared_data", |mut c: Caller<'_, Host>, kp: i32, ks: i32, vp: i32, vs: i32, cas: i32| -> i32 {
        let (Some(k), Some(v)) = (read_str(&mut c, kp, ks), read(&mut c, vp, vs)) else { return INVALID_MEMORY };
        if v.len() > 1 << 20 {
            return BAD_ARGUMENT;
        }
        shared_set(c.data().plugin.clone(), k, v, cas as u32)
    }))?;
    e(l.func_wrap("env", "proxy_define_metric", |mut c: Caller<'_, Host>, kind: i32, np: i32, ns: i32, rid: i32| -> i32 {
        let Some(name) = read_str(&mut c, np, ns) else { return INVALID_MEMORY };
        let plugin = c.data().plugin.clone();
        let id = {
            let mut m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
            match m.iter().position(|(p, n, _, _)| *p == plugin && *n == name) {
                Some(i) => i,
                None if m.len() < 10_000 => {
                    m.push((plugin, name, kind as u32, AtomicU64::new(0)));
                    m.len() - 1
                }
                None => return BAD_ARGUMENT,
            }
        };
        if write_u32(&mut c, rid, id as u32) {
            OK
        } else {
            INVALID_MEMORY
        }
    }))?;
    e(l.func_wrap("env", "proxy_increment_metric", |_: Caller<'_, Host>, id: i32, by: i64| -> i32 {
        let m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(id as usize) {
            Some((_, _, _, v)) => {
                v.fetch_add(by as u64, Ordering::Relaxed);
                OK
            }
            None => NOT_FOUND,
        }
    }))?;
    e(l.func_wrap("env", "proxy_record_metric", |_: Caller<'_, Host>, id: i32, val: i64| -> i32 {
        let m = METRICS.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(id as usize) {
            Some((_, _, _, v)) => {
                v.store(val as u64, Ordering::Relaxed);
                OK
            }
            None => NOT_FOUND,
        }
    }))?;
    e(l.func_wrap("env", "proxy_get_metric", |mut c: Caller<'_, Host>, id: i32, rp: i32| -> i32 {
        let v = METRICS.lock().unwrap_or_else(|e| e.into_inner()).get(id as usize).map(|(_, _, _, v)| v.load(Ordering::Relaxed));
        match v {
            Some(v) if write_bytes_at(&mut c, rp, &v.to_le_bytes()) => OK,
            Some(_) => INVALID_MEMORY,
            None => NOT_FOUND,
        }
    }))?;
    // minimal WASI (Rust std / TinyGo runtimes): no files, no environment, no arguments
    const W: &str = "wasi_snapshot_preview1";
    e(l.func_wrap(W, "fd_write", |mut c: Caller<'_, Host>, fd: i32, iovs: i32, n: i32, written: i32| -> i32 {
        let Some(list) = read(&mut c, iovs, n.saturating_mul(8)) else { return 21 };
        let mut total = 0u32;
        for iov in list.chunks_exact(8) {
            let p = i32::from_le_bytes(iov[0..4].try_into().unwrap_or_default());
            let l = i32::from_le_bytes(iov[4..8].try_into().unwrap_or_default());
            let Some(b) = read(&mut c, p, l) else { return 21 };
            total += b.len() as u32;
            if fd == 1 || fd == 2 {
                let plugin = c.data().plugin.clone();
                let out = &mut c.data_mut().out;
                out.extend_from_slice(&b);
                while let Some(i) = out.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = out.drain(..=i).collect();
                    log::warn!(target: "wasm", "[{plugin}] {}", String::from_utf8_lossy(&line).trim_end());
                }
                if out.len() > 4096 {
                    out.clear();
                }
            }
        }
        if fd != 1 && fd != 2 {
            return 8; // EBADF
        }
        if write_u32(&mut c, written, total) {
            0
        } else {
            21
        }
    }))?;
    e(l.func_wrap(W, "random_get", |mut c: Caller<'_, Host>, p: i32, n: i32| -> i32 {
        let Ok(n) = usize::try_from(n) else { return 28 };
        if n > 1 << 16 {
            return 28;
        }
        let mut b = vec![0u8; n];
        if aws_lc_rs::rand::fill(&mut b).is_err() || !write_bytes_at(&mut c, p, &b) {
            return 21;
        }
        0
    }))?;
    e(l.func_wrap(W, "clock_time_get", |mut c: Caller<'_, Host>, id: i32, _precision: i64, rp: i32| -> i32 {
        let ns = if id == 0 {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
        } else {
            static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
            START.elapsed().as_nanos() as u64
        };
        if write_bytes_at(&mut c, rp, &ns.to_le_bytes()) {
            0
        } else {
            21
        }
    }))?;
    for name in ["environ_sizes_get", "args_sizes_get"] {
        e(l.func_wrap(W, name, |mut c: Caller<'_, Host>, a: i32, b: i32| -> i32 {
            if write_u32(&mut c, a, 0) && write_u32(&mut c, b, 0) {
                0
            } else {
                21
            }
        }))?;
    }
    for name in ["environ_get", "args_get"] {
        e(l.func_wrap(W, name, |_: Caller<'_, Host>, _a: i32, _b: i32| -> i32 { 0 }))?;
    }
    e(l.func_wrap(W, "sched_yield", |_: Caller<'_, Host>| -> i32 { 0 }))?;
    e(l.func_wrap(W, "proc_exit", |_: Caller<'_, Host>, code: i32| -> wasmtime::Result<()> { Err(wasmtime::format_err!("proc_exit({code})")) }))?;
    e(l.func_wrap(W, "fd_close", |_: Caller<'_, Host>, _fd: i32| -> i32 { 8 }))?;
    for name in ["fd_fdstat_get", "fd_prestat_get"] {
        e(l.func_wrap(W, name, |_: Caller<'_, Host>, _fd: i32, _p: i32| -> i32 { 8 }))?;
    }
    e(l.func_wrap(W, "fd_seek", |_: Caller<'_, Host>, _fd: i32, _o: i64, _w: i32, _r: i32| -> i32 { 8 }))?;
    Ok(())
}

// ───────────────────────────── VMs ─────────────────────────────

/// `proxy_on_http_call_response(context, token, headers, body size, trailers)`.
type CallResponseFn = TypedFunc<(i32, i32, i32, i32, i32), ()>;

/// One plugin instance with its root context (id 1) configured.
struct Vm {
    store: Store<Host>,
    on_context_create: TypedFunc<(i32, i32), ()>,
    on_request_headers: Option<TypedFunc<(i32, i32, i32), i32>>,
    on_request_body: Option<TypedFunc<(i32, i32, i32), i32>>,
    on_response_headers: Option<TypedFunc<(i32, i32, i32), i32>>,
    on_response_body: Option<TypedFunc<(i32, i32, i32), i32>>,
    on_http_call_response: Option<CallResponseFn>,
    on_tick: Option<TypedFunc<i32, ()>>,
    on_queue_ready: Option<TypedFunc<(i32, i32), ()>>,
    on_log: Option<TypedFunc<i32, ()>>,
    on_done: Option<TypedFunc<i32, i32>>,
    on_delete: Option<TypedFunc<i32, ()>>,
    next_ctx: i32,
}

impl std::fmt::Debug for Vm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmVm").field("next_ctx", &self.next_ctx).finish_non_exhaustive()
    }
}

fn func<P: wasmtime::WasmParams, R: wasmtime::WasmResults>(i: &WInstance, s: &mut Store<Host>, name: &str) -> Option<TypedFunc<P, R>> {
    i.get_typed_func::<P, R>(&mut *s, name).ok()
}

impl Filter {
    fn arm(&self, store: &mut Store<Host>) -> wasmtime::Result<()> {
        store.set_fuel(self.plugin.fuel)?;
        store.set_epoch_deadline(self.plugin.timeout_ms);
        Ok(())
    }

    /// A configured VM; `root_tx` makes it the root VM of the filter (timers, queue notifications).
    fn new_vm(&self, root_tx: Option<Sender<RootMsg>>) -> Result<Vm, String> {
        let p = &self.plugin;
        let host = Host {
            limits: StoreLimitsBuilder::new().memory_size(p.memory).instances(1).memories(1).tables(4).table_elements(100_000).build(),
            plugin: p.name.clone(),
            vm_config: p.vm_config.clone(),
            plugin_config: self.config.clone(),
            http_calls: p.http_calls.clone(),
            cur_ctx: 1,
            root_tx,
            ..Default::default()
        };
        let mut store = Store::new(engine()?, host);
        store.limiter(|h| &mut h.limits);
        // start-up (instantiation, _initialize, configuration) runs once per VM, not per request: a larger budget
        store.set_fuel(p.fuel.saturating_mul(10)).map_err(|e| format!("{e:#}"))?;
        store.set_epoch_deadline(p.timeout_ms.max(1000));
        let inst = p.pre.instantiate(&mut store).map_err(|e| format!("{e:#}"))?;
        for start in ["_initialize", "_start"] {
            if let Some(f) = func::<(), ()>(&inst, &mut store, start) {
                f.call(&mut store, ()).map_err(|e| format!("{start}: {e:#}"))?;
                break;
            }
        }
        let on_context_create = func::<(i32, i32), ()>(&inst, &mut store, "proxy_on_context_create").ok_or("missing export proxy_on_context_create")?;
        on_context_create.call(&mut store, (1, 0)).map_err(|e| format!("{e:#}"))?;
        if let Some(f) = func::<(i32, i32), i32>(&inst, &mut store, "proxy_on_vm_start") {
            if f.call(&mut store, (1, p.vm_config.len() as i32)).map_err(|e| format!("{e:#}"))? == 0 {
                return Err("proxy_on_vm_start refused the VM configuration".into());
            }
        }
        if let Some(f) = func::<(i32, i32), i32>(&inst, &mut store, "proxy_on_configure") {
            if f.call(&mut store, (1, self.config.len() as i32)).map_err(|e| format!("{e:#}"))? == 0 {
                return Err("proxy_on_configure refused the plugin configuration".into());
            }
        }
        Ok(Vm {
            on_request_headers: func(&inst, &mut store, "proxy_on_request_headers"),
            on_request_body: func(&inst, &mut store, "proxy_on_request_body"),
            on_response_headers: func(&inst, &mut store, "proxy_on_response_headers"),
            on_response_body: func(&inst, &mut store, "proxy_on_response_body"),
            on_http_call_response: func(&inst, &mut store, "proxy_on_http_call_response"),
            on_tick: func(&inst, &mut store, "proxy_on_tick"),
            on_queue_ready: func(&inst, &mut store, "proxy_on_queue_ready"),
            on_log: func(&inst, &mut store, "proxy_on_log"),
            on_done: func(&inst, &mut store, "proxy_on_done"),
            on_delete: func(&inst, &mut store, "proxy_on_delete"),
            on_context_create,
            store,
            next_ctx: 2,
        })
    }

    fn take(&self) -> Result<Vm, String> {
        if let Some(vm) = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop() {
            return Ok(vm);
        }
        self.new_vm(None)
    }

    fn give_back(&self, vm: Vm) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.len() < self.plugin.max_idle {
            idle.push(vm);
        }
    }

    /// End of a stream: log, done, delete; the VM goes back to the pool (dropped after a trap).
    fn end_stream(&self, mut vm: Vm, ctx: i32) {
        vm.store.data_mut().calls.clear();
        let end = self.arm(&mut vm.store).and_then(|_| {
            if let Some(h) = &vm.on_log {
                h.call(&mut vm.store, ctx)?;
            }
            if let Some(h) = &vm.on_done {
                h.call(&mut vm.store, ctx)?;
            }
            if let Some(h) = &vm.on_delete {
                h.call(&mut vm.store, ctx)?;
            }
            Ok(())
        });
        match end {
            Ok(()) => {
                let h = vm.store.data_mut();
                (h.req_body, h.resp_body, h.call_body) = (Vec::new(), Vec::new(), Vec::new());
                self.give_back(vm)
            }
            Err(e) => {
                let _ = trap(self, "proxy_on_log/done/delete", &format!("{e:#}"));
            }
        }
    }
}

/// Performs one HTTP call of a plugin. `:method` / `:path` / `:authority` / `:scheme` pseudo-headers set the request
/// line (defaults GET, `/`, the called authority, `http`); the connection goes to the authority of the allow-list.
async fn perform(c: &PendingCall) -> Result<crate::httpc::Response, String> {
    let pseudo = |n: &str| c.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    let method = pseudo(":method").unwrap_or_else(|| "GET".into());
    let path = pseudo(":path").filter(|p| p.starts_with('/')).unwrap_or_else(|| "/".into());
    let scheme = match pseudo(":scheme").as_deref() {
        Some("https") => "https",
        _ => "http",
    };
    let host = pseudo(":authority").unwrap_or_else(|| c.authority.clone());
    let mut b = http::Request::builder().method(method.as_str()).uri(format!("{scheme}://{}{path}", c.authority)).header("host", host);
    for (k, v) in c.headers.iter().filter(|(k, _)| !k.starts_with(':') && !k.eq_ignore_ascii_case("host")) {
        b = b.header(k.as_str(), v.as_str());
    }
    let req = b.body(http_body_util::Full::new(bytes::Bytes::from(c.body.clone()))).map_err(|e| e.to_string())?;
    crate::httpc::send(crate::httpc::client()?, req, c.timeout, 1 << 20).await
}

/// Runs the HTTP calls the plugin dispatched (concurrently) and delivers each response to
/// `proxy_on_http_call_response`; calls dispatched from those callbacks run in the next round.
async fn run_calls(f: &Filter, vm: &mut Vm) -> wasmtime::Result<()> {
    for _ in 0..MAX_CALL_ROUNDS {
        let calls = std::mem::take(&mut vm.store.data_mut().calls);
        if calls.is_empty() {
            return Ok(());
        }
        let results = futures_util::future::join_all(calls.into_iter().map(|c| async move {
            let r = perform(&c).await;
            (c, r)
        }))
        .await;
        for (c, r) in results {
            HTTP_CALLS.fetch_add(1, Ordering::Relaxed);
            let h = vm.store.data_mut();
            match r {
                Ok(resp) => {
                    h.call_headers = std::iter::once((":status".to_string(), resp.status.to_string()))
                        .chain(resp.headers.iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())))
                        .collect();
                    h.call_trailers = resp
                        .trailers
                        .iter()
                        .flat_map(|t| t.iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())))
                        .collect();
                    h.call_body = resp.body.to_vec();
                }
                Err(e) => {
                    // delivered without headers: the SDKs treat it as a failed call
                    HTTP_CALL_ERRORS.fetch_add(1, Ordering::Relaxed);
                    log::warn!(target: "wasm", "[{}] http call to {}: {e}", f.plugin.name, c.authority);
                    (h.call_headers, h.call_trailers, h.call_body) = (Vec::new(), Vec::new(), Vec::new());
                }
            }
            let (nh, nb, nt) = (h.call_headers.len() as i32, h.call_body.len() as i32, h.call_trailers.len() as i32);
            h.cur_ctx = c.ctx;
            if let Some(cb) = vm.on_http_call_response.clone() {
                f.arm(&mut vm.store)?;
                CALLS.fetch_add(1, Ordering::Relaxed);
                cb.call(&mut vm.store, (c.ctx, c.token as i32, nh, nb, nt))?;
            }
            let h = vm.store.data_mut();
            (h.call_headers, h.call_trailers, h.call_body) = (Vec::new(), Vec::new(), Vec::new());
        }
    }
    vm.store.data_mut().calls.clear();
    log::warn!(target: "wasm", "[{}] more than {MAX_CALL_ROUNDS} rounds of http calls in one phase: the rest is dropped", f.plugin.name);
    Ok(())
}

/// Calls dispatched where the edge cannot wait (response phase): dropped with a warning.
fn drop_calls(f: &Filter, vm: &mut Vm, phase: &str) {
    if !vm.store.data().calls.is_empty() {
        vm.store.data_mut().calls.clear();
        log::warn!(target: "wasm", "[{}] proxy_http_call in the {phase} phase is not supported; dropped", f.plugin.name);
    }
}

/// Starts the root VM of a filter when the plugin uses a timer or registers a shared queue: a thread that calls
/// `proxy_on_tick` / `proxy_on_queue_ready` on root context 1 (and runs the HTTP calls they dispatch) until the
/// filter is dropped (configuration replaced).
fn start_root(f: &Arc<Filter>) -> Result<(), String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let vm = f.new_vm(Some(tx))?;
    let h = vm.store.data();
    if h.tick_ms == 0 && !h.owns_queue {
        return Ok(());
    }
    let weak = Arc::downgrade(f);
    std::thread::Builder::new().name(format!("edge-wasm-{}", f.plugin.name)).spawn(move || root_loop(weak, vm, rx)).map_err(|e| e.to_string())?;
    Ok(())
}

fn root_loop(weak: Weak<Filter>, mut vm: Vm, rx: Receiver<RootMsg>) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        log::error!(target: "wasm", "cannot start the runtime of a root VM");
        return;
    };
    let tick = |vm: &Vm| (vm.store.data().tick_ms > 0).then(|| Duration::from_millis(vm.store.data().tick_ms as u64));
    let mut next_tick = tick(&vm).map(|t| Instant::now() + t);
    loop {
        let wait = next_tick.map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_secs(1)).min(Duration::from_secs(1));
        let msg = match rx.recv_timeout(wait) {
            Ok(m) => Some(m),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let Some(f) = weak.upgrade() else { return };
        vm.store.data_mut().cur_ctx = 1;
        let mut r: wasmtime::Result<()> = Ok(());
        if let (Some(RootMsg::QueueReady(token)), Some(cb)) = (msg, vm.on_queue_ready.clone()) {
            CALLS.fetch_add(1, Ordering::Relaxed);
            r = f.arm(&mut vm.store).and_then(|_| cb.call(&mut vm.store, (1, token as i32)));
        }
        if r.is_ok() && next_tick.is_some_and(|t| Instant::now() >= t) {
            if let Some(cb) = vm.on_tick.clone() {
                CALLS.fetch_add(1, Ordering::Relaxed);
                r = f.arm(&mut vm.store).and_then(|_| cb.call(&mut vm.store, 1));
            }
            next_tick = tick(&vm).map(|t| Instant::now() + t);
        } else if next_tick.is_none() {
            // the period may have been set from a queue callback
            next_tick = tick(&vm).map(|t| Instant::now() + t);
        }
        if r.is_ok() {
            r = rt.block_on(run_calls(&f, &mut vm));
        }
        if let Err(e) = r {
            // the root VM is lost with its state: stop timers and queue notifications of this filter
            let _ = trap(&f, "root context (proxy_on_tick / proxy_on_queue_ready)", &format!("{e:#}"));
            return;
        }
    }
}

/// A stream in progress: the VM and the context id, between the request and the response hooks.
struct Active {
    filter: Arc<Filter>,
    vm: Vm,
    ctx: i32,
}

/// Per-request state kept in the module slot: one entry per filter of the location.
#[derive(Default)]
struct Streams(Vec<Option<Active>>);

/// Streams that wait for the response body (after the response headers).
struct Pending(Vec<Active>);

fn trap(f: &Filter, what: &str, e: &dyn std::fmt::Display) -> Flow {
    TRAPS.fetch_add(1, Ordering::Relaxed);
    log::error!(target: "wasm", "[{}] {what}: {e}", f.plugin.name);
    match f.fail {
        Fail::Open => Flow::Continue,
        Fail::Closed => Flow::Respond(Response::status(500)),
    }
}

fn request_props(x: &mut dyn Exchange, f: &Filter) -> HashMap<String, Vec<u8>> {
    let mut p = HashMap::new();
    let full = if x.query().is_empty() { x.uri().to_string() } else { format!("{}?{}", x.uri(), x.query()) };
    p.insert("request.path".into(), full.into_bytes());
    p.insert("request.url_path".into(), x.uri().as_bytes().to_vec());
    p.insert("request.query".into(), x.query().as_bytes().to_vec());
    p.insert("request.method".into(), x.method().as_bytes().to_vec());
    p.insert("request.host".into(), x.host().as_bytes().to_vec());
    p.insert("request.scheme".into(), x.scheme().as_bytes().to_vec());
    let c = x.client_addr();
    p.insert("source.address".into(), c.to_string().into_bytes());
    p.insert("source.port".into(), (c.port() as i64).to_le_bytes().to_vec());
    if let Some(v) = x.var("server_addr") {
        p.insert("destination.address".into(), format!("{v}:{}", x.var("server_port").unwrap_or_default()).into_bytes());
    }
    if let Some(v) = x.var("ssl_protocol").filter(|v| !v.is_empty()) {
        p.insert("connection.tls_version".into(), v.into_bytes());
    }
    p.insert("plugin_name".into(), f.plugin.name.as_bytes().to_vec());
    p.insert("plugin_root_id".into(), b"1".to_vec());
    for v in &f.vars {
        if let Some(val) = x.var(v) {
            p.insert(format!("edge.{v}"), val.into_bytes());
        }
    }
    p
}

/// Applies the request header map of the plugin to the request (pseudo-headers are read-only) and the variables it
/// set.
fn apply_request(x: &mut dyn Exchange, vm: &mut Vm, original: &[(String, String)]) {
    let after: Vec<(String, String)> = vm.store.data().req.iter().filter(|(k, _)| !k.starts_with(':')).cloned().collect();
    let mut names: Vec<&String> = original.iter().map(|(k, _)| k).chain(after.iter().map(|(k, _)| k)).collect();
    names.sort();
    names.dedup();
    for name in names {
        let old: Vec<&str> = original.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect();
        let new: Vec<&str> = after.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect();
        if old != new {
            x.set_request_header(name, &new.join(", "));
        }
    }
    for (k, v) in std::mem::take(&mut vm.store.data_mut().set_vars) {
        x.set_var(&k, &v);
    }
}

/// The request header map as the request has it now (lower-case names).
fn current_headers(x: &dyn Exchange) -> Vec<(String, String)> {
    x.request_headers().iter().map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())).collect()
}

#[async_trait]
impl Hooks for Filters {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        let mut streams = Streams::default();
        let mut flow = Flow::Continue;
        for f in &self.0 {
            let mut vm = match f.take() {
                Ok(vm) => vm,
                Err(e) => {
                    flow = trap(f, "cannot start a VM", &e);
                    streams.0.push(None);
                    if flow != Flow::Continue {
                        break;
                    }
                    continue;
                }
            };
            let ctx = vm.next_ctx;
            vm.next_ctx = vm.next_ctx.wrapping_add(1).max(2);
            let original = current_headers(x);
            let mut req = vec![
                (":method".to_string(), x.method().to_string()),
                (":path".to_string(), if x.query().is_empty() { x.uri().to_string() } else { format!("{}?{}", x.uri(), x.query()) }),
                (":authority".to_string(), x.host().to_string()),
                (":scheme".to_string(), x.scheme().to_string()),
            ];
            req.extend(original.iter().cloned());
            let eos = i32::from(x.request_header("content-length").is_none_or(|v| v == "0") && x.request_header("transfer-encoding").is_none());
            {
                let h = vm.store.data_mut();
                h.props = request_props(x, f);
                h.req = req;
                h.resp.clear();
                h.local = None;
                h.set_vars.clear();
                h.calls.clear();
                h.cur_ctx = ctx;
            }
            let n = vm.store.data().req.len() as i32;
            let r = f.arm(&mut vm.store).and_then(|_| vm.on_context_create.call(&mut vm.store, (ctx, 1))).and_then(|_| match &vm.on_request_headers {
                Some(h) => h.call(&mut vm.store, (ctx, n, eos)).map(|_| ()),
                None => Ok(()),
            });
            CALLS.fetch_add(1, Ordering::Relaxed);
            // the request waits for the HTTP calls the plugin dispatched (Pause until their responses are handled)
            let r = match r {
                Ok(()) => run_calls(f, &mut vm).await,
                Err(e) => Err(e),
            };
            if let Err(e) = r {
                flow = trap(f, "proxy_on_request_headers", &format!("{e:#}"));
                streams.0.push(None);
                if flow != Flow::Continue {
                    break;
                }
                continue;
            }
            apply_request(x, &mut vm, &original);
            if let Some(resp) = vm.store.data_mut().local.take() {
                LOCAL_RESPONSES.fetch_add(1, Ordering::Relaxed);
                flow = Flow::Respond(resp);
            }
            streams.0.push(Some(Active { filter: f.clone(), vm, ctx }));
            if flow != Flow::Continue {
                break;
            }
        }
        if let Some(slot) = x.slot(ID) {
            *slot = Some(Box::new(Mutex::new(streams)));
        }
        flow
    }

    fn request_body_limit(&self) -> Option<usize> {
        self.0.iter().filter(|f| f.bodies.request).map(|f| f.body_limit).max()
    }

    async fn on_request_body(&self, x: &mut dyn Exchange, body: &mut Vec<u8>) -> Flow {
        let Some(mut streams) =
            x.slot(ID).and_then(|s| s.take()).and_then(|b| b.downcast::<Mutex<Streams>>().ok()).map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
        else {
            return Flow::Continue;
        };
        let mut flow = Flow::Continue;
        for a in streams.0.iter_mut() {
            let Some(Active { filter: f, vm, ctx }) = a.as_mut() else { continue };
            if !f.bodies.request || vm.on_request_body.is_none() {
                continue;
            }
            if body.len() > f.body_limit {
                BODY_OVERFLOWS.fetch_add(1, Ordering::Relaxed);
                log::warn!(target: "wasm", "[{}] request body larger than body_limit: not passed to the plugin", f.plugin.name);
                continue;
            }
            let original = current_headers(x);
            {
                let h = vm.store.data_mut();
                h.req_body = std::mem::take(body);
                h.local = None;
                h.cur_ctx = *ctx;
                // header changes are applied once, after the headers phase; this phase sees the result
                h.req.retain(|(k, _)| k.starts_with(':'));
                h.req.extend(original.iter().cloned());
            }
            let n = vm.store.data().req_body.len() as i32;
            let cb = vm.on_request_body.clone().expect("checked");
            let r = f.arm(&mut vm.store).and_then(|_| cb.call(&mut vm.store, (*ctx, n, 1)).map(|_| ()));
            CALLS.fetch_add(1, Ordering::Relaxed);
            let r = match r {
                Ok(()) => run_calls(f, vm).await,
                Err(e) => Err(e),
            };
            *body = std::mem::take(&mut vm.store.data_mut().req_body);
            if let Err(e) = r {
                let f = f.clone();
                *a = None;
                flow = trap(&f, "proxy_on_request_body", &format!("{e:#}"));
                if flow != Flow::Continue {
                    break;
                }
                continue;
            }
            apply_request(x, vm, &original);
            if let Some(resp) = vm.store.data_mut().local.take() {
                LOCAL_RESPONSES.fetch_add(1, Ordering::Relaxed);
                flow = Flow::Respond(resp);
                break;
            }
        }
        if let Some(slot) = x.slot(ID) {
            *slot = Some(Box::new(Mutex::new(streams)));
        }
        flow
    }

    fn on_response_headers(&self, x: &mut dyn Exchange, resp: &mut dyn ResponseHeaders) {
        let Some(slot) = x.slot(ID) else { return };
        let Some(state) = slot.take() else { return };
        let Ok(streams) = state.downcast::<Mutex<Streams>>() else { return };
        let streams = streams.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut pending = Vec::new();
        // response filters run in reverse order (the last request filter sees the response first)
        for a in streams.0.into_iter().rev().flatten() {
            let Active { filter: f, mut vm, ctx } = a;
            let original = resp.all();
            {
                let h = vm.store.data_mut();
                h.resp = std::iter::once((":status".to_string(), resp.status().to_string())).chain(original.iter().cloned()).collect();
                h.props.insert("response.code".into(), (resp.status() as i64).to_le_bytes().to_vec());
                h.local = None;
                h.cur_ctx = ctx;
            }
            let n = vm.store.data().resp.len() as i32;
            let r = f.arm(&mut vm.store).and_then(|_| match &vm.on_response_headers {
                Some(h) => h.call(&mut vm.store, (ctx, n, 0)).map(|_| ()),
                None => Ok(()),
            });
            CALLS.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = r {
                let _ = trap(&f, "proxy_on_response_headers", &format!("{e:#}"));
                continue;
            }
            drop_calls(&f, &mut vm, "response");
            if vm.store.data_mut().local.take().is_some() {
                log::warn!(target: "wasm", "[{}] send_local_response in the response phase is not supported; ignored", f.plugin.name);
            }
            let after: Vec<(String, String)> = vm.store.data().resp.iter().filter(|(k, _)| !k.starts_with(':')).cloned().collect();
            let mut names: Vec<String> = original.iter().map(|(k, _)| k.clone()).chain(after.iter().map(|(k, _)| k.clone())).collect();
            names.sort();
            names.dedup();
            for name in names {
                let old: Vec<&str> = original.iter().filter(|(k, _)| *k == name).map(|(_, v)| v.as_str()).collect();
                let new: Vec<&str> = after.iter().filter(|(k, _)| *k == name).map(|(_, v)| v.as_str()).collect();
                if old != new {
                    resp.remove(&name);
                    for v in new {
                        resp.append(&name, v);
                    }
                }
            }
            if f.bodies.response && vm.on_response_body.is_some() {
                // the stream ends after the body (Hooks::response_body)
                pending.push(Active { filter: f, vm, ctx });
            } else {
                f.end_stream(vm, ctx);
            }
        }
        if !pending.is_empty() {
            if let Some(slot) = x.slot(ID) {
                *slot = Some(Box::new(Mutex::new(Pending(pending))));
            }
        }
    }

    fn response_body(&self, x: &mut dyn Exchange, has_body: bool) -> Option<Box<dyn BodyFilter>> {
        let state = x.slot(ID)?.take()?;
        let pending = state.downcast::<Mutex<Pending>>().ok()?.into_inner().unwrap_or_else(|e| e.into_inner()).0;
        if !has_body {
            for a in pending {
                a.filter.end_stream(a.vm, a.ctx);
            }
            return None;
        }
        Some(Box::new(WasmBody(pending)))
    }
}

/// The response body phase of the streams that asked for it (`body=response|both`).
struct WasmBody(Vec<Active>);

impl BodyFilter for WasmBody {
    fn limit(&self) -> usize {
        self.0.iter().map(|a| a.filter.body_limit).max().unwrap_or(0)
    }

    fn on_body(&mut self, body: &mut Vec<u8>) {
        for a in std::mem::take(&mut self.0) {
            let Active { filter: f, mut vm, ctx } = a;
            if body.len() > f.body_limit {
                BODY_OVERFLOWS.fetch_add(1, Ordering::Relaxed);
                log::warn!(target: "wasm", "[{}] response body larger than body_limit: passed unchanged", f.plugin.name);
                f.end_stream(vm, ctx);
                continue;
            }
            {
                let h = vm.store.data_mut();
                h.resp_body = std::mem::take(body);
                h.local = None;
                h.cur_ctx = ctx;
            }
            let n = vm.store.data().resp_body.len() as i32;
            let cb = vm.on_response_body.clone().expect("checked");
            let r = f.arm(&mut vm.store).and_then(|_| cb.call(&mut vm.store, (ctx, n, 1)).map(|_| ()));
            CALLS.fetch_add(1, Ordering::Relaxed);
            *body = std::mem::take(&mut vm.store.data_mut().resp_body);
            if let Err(e) = r {
                // the headers are gone: the body passes as the plugin left it
                let _ = trap(&f, "proxy_on_response_body", &format!("{e:#}"));
                continue;
            }
            drop_calls(&f, &mut vm, "response body");
            if vm.store.data_mut().local.take().is_some() {
                log::warn!(target: "wasm", "[{}] send_local_response in the response phase is not supported; ignored", f.plugin.name);
            }
            f.end_stream(vm, ctx);
        }
    }

    fn on_overflow(&mut self) {
        for a in std::mem::take(&mut self.0) {
            BODY_OVERFLOWS.fetch_add(1, Ordering::Relaxed);
            log::warn!(target: "wasm", "[{}] response body larger than body_limit: passed unchanged", a.filter.plugin.name);
            a.filter.end_stream(a.vm, a.ctx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A proxy-wasm module in WebAssembly text: bump allocator, adds `x-wasm: <plugin config>` to the request,
    /// answers 403 when the request has `x-block`, sets `x-wasm-resp` on the response, loops forever when the request
    /// has `x-loop` (fuel / deadline), reads the `edge.host` property into `x-host`.
    pub const WAT: &str = r#"
(module
  (import "env" "proxy_add_header_map_value" (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_replace_header_map_value" (func $replace (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_get_header_map_value" (func $get (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_send_local_response" (func $local (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_get_buffer_bytes" (func $buf (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_get_property" (func $prop (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (global $heap (mut i32) (i32.const 4096))
  (data (i32.const 100) "x-wasm")
  (data (i32.const 120) "x-block")
  (data (i32.const 140) "blocked")
  (data (i32.const 160) "x-wasm-resp")
  (data (i32.const 180) "seen")
  (data (i32.const 200) "x-loop")
  (data (i32.const 220) "edge\00host")
  (data (i32.const 240) "x-host")
  (func (export "proxy_abi_version_0_2_1"))
  (func (export "proxy_on_memory_allocate") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (i32.add (local.get $n) (i32.const 8))))
    (local.get $p))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  ;; refuses the configuration "refuse"
  (func (export "proxy_on_configure") (param i32 i32) (result i32)
    (if (i32.eqz (local.get 1)) (then (return (i32.const 1))))
    (drop (call $buf (i32.const 7) (i32.const 0) (local.get 1) (i32.const 0) (i32.const 4)))
    (i32.ne (i32.load8_u (i32.load (i32.const 0))) (i32.const 114)))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    ;; x-loop: never returns
    (if (i32.eqz (call $get (i32.const 0) (i32.const 200) (i32.const 6) (i32.const 8) (i32.const 12)))
      (then (loop $l (br $l))))
    ;; x-block: local response 403
    (if (i32.eqz (call $get (i32.const 0) (i32.const 120) (i32.const 7) (i32.const 8) (i32.const 12)))
      (then
        (drop (call $local (i32.const 403) (i32.const 0) (i32.const 0) (i32.const 140) (i32.const 7) (i32.const 0) (i32.const 0) (i32.const -1)))
        (return (i32.const 1))))
    ;; x-wasm: <plugin configuration>
    (drop (call $buf (i32.const 7) (i32.const 0) (i32.const 1000) (i32.const 0) (i32.const 4)))
    (drop (call $add (i32.const 0) (i32.const 100) (i32.const 6) (i32.load (i32.const 0)) (i32.load (i32.const 4))))
    ;; x-host: edge.host property
    (if (i32.eqz (call $prop (i32.const 220) (i32.const 9) (i32.const 0) (i32.const 4)))
      (then (drop (call $add (i32.const 0) (i32.const 240) (i32.const 6) (i32.load (i32.const 0)) (i32.load (i32.const 4))))))
    (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
    (drop (call $replace (i32.const 2) (i32.const 160) (i32.const 11) (i32.const 180) (i32.const 4)))
    (i32.const 0))
  (func (export "proxy_on_done") (param i32) (result i32) (i32.const 1))
)
"#;

    #[test]
    fn header_map_serialization() {
        let pairs = vec![("a".to_string(), "1".to_string()), ("bb".to_string(), "".to_string())];
        let b = serialize(&pairs);
        assert_eq!(deserialize(&b).unwrap(), pairs);
        assert!(deserialize(&b[..b.len() - 3]).is_none());
    }

    fn plugin(dir: &std::path::Path, extra: &[&str]) -> Result<Plugin, ConfigError> {
        let path = dir.join("p.wasm");
        let bytes = wat_bytes();
        std::fs::write(&path, &bytes).unwrap();
        let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let mut args = vec!["p".to_string(), path.display().to_string(), format!("sha256={sha}")];
        args.extend(extra.iter().map(|s| s.to_string()));
        Plugin::load(&ConfigDirective { name: "wasm_plugin".into(), args, children: vec![], file: "t".into(), line: 1 }, "/tmp")
    }

    /// The file holds the text form (Module::new accepts it with the `wat` feature); the digest pins these bytes.
    fn wat_bytes() -> Vec<u8> {
        WAT.as_bytes().to_vec()
    }

    #[test]
    fn digest_is_pinned() {
        let dir = std::env::temp_dir().join(format!("edge-wasm-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(plugin(&dir, &[]).is_ok());
        std::fs::write(dir.join("q.wasm"), WAT).unwrap();
        let d = ConfigDirective {
            name: "wasm_plugin".into(),
            args: vec!["q".into(), dir.join("q.wasm").display().to_string(), format!("sha256={}", "0".repeat(64))],
            children: vec![],
            file: "t".into(),
            line: 1,
        };
        assert!(Plugin::load(&d, "/tmp").unwrap_err().0.contains("the configuration pins"));
        let mut no = d.clone();
        no.args.truncate(2);
        no.args.push("memory=1m".into());
        assert!(Plugin::load(&no, "/tmp").unwrap_err().0.contains("needs sha256"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    struct X {
        headers: Vec<(String, String)>,
        set: Vec<(String, String)>,
        slot: Option<Box<dyn std::any::Any + Send + Sync>>,
    }

    impl Exchange for X {
        fn method(&self) -> &str {
            "GET"
        }
        fn uri(&self) -> &str {
            "/p"
        }
        fn query(&self) -> &str {
            "a=1"
        }
        fn host(&self) -> &str {
            "h.example"
        }
        fn scheme(&self) -> &str {
            "https"
        }
        fn client_addr(&self) -> std::net::SocketAddr {
            "192.0.2.1:5000".parse().unwrap()
        }
        fn request_header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
        fn request_headers(&self) -> Vec<(&str, &str)> {
            self.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
        }
        fn var(&mut self, name: &str) -> Option<String> {
            (name == "host").then(|| "h.example".to_string())
        }
        fn eval(&mut self, t: &str) -> String {
            t.to_string()
        }
        fn add_response_header(&mut self, _: &str, _: &str) {}
        fn set_request_header(&mut self, name: &str, value: &str) {
            self.set.push((name.into(), value.into()));
        }
        fn slot(&mut self, _: &'static str) -> Option<&mut Option<Box<dyn std::any::Any + Send + Sync>>> {
            Some(&mut self.slot)
        }
    }

    struct R(Vec<(String, String)>);

    impl ResponseHeaders for R {
        fn status(&self) -> u16 {
            200
        }
        fn get(&self, n: &str) -> Option<String> {
            self.0.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone())
        }
        fn set(&mut self, n: &str, v: &str) {
            self.remove(n);
            self.append(n, v);
        }
        fn append(&mut self, n: &str, v: &str) {
            self.0.push((n.into(), v.into()));
        }
        fn remove(&mut self, n: &str) {
            self.0.retain(|(k, _)| k != n);
        }
        fn all(&self) -> Vec<(String, String)> {
            self.0.clone()
        }
    }

    fn filters(p: Plugin, config: &str, fail: Fail) -> Filters {
        let f = Filter {
            plugin: Arc::new(p),
            config: config.as_bytes().to_vec(),
            fail,
            vars: vec!["host".into()],
            bodies: Bodies::default(),
            body_limit: 1 << 20,
            idle: Mutex::new(Vec::new()),
        };
        Filters(vec![Arc::new(f)])
    }

    fn x(h: &[(&str, &str)]) -> X {
        X { headers: h.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), set: vec![], slot: None }
    }

    #[tokio::test]
    async fn request_response_local_and_limits() {
        let dir = std::env::temp_dir().join(format!("edge-wasm-run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fs = filters(plugin(&dir, &["timeout=20ms", "fuel=1000000000"]).unwrap(), "prod", Fail::Closed);

        // request: header added from the configuration and the edge.host property; response header replaced
        let mut ex = x(&[("user-agent", "t")]);
        assert_eq!(fs.on_access(&mut ex).await, Flow::Continue);
        assert!(ex.set.contains(&("x-wasm".into(), "prod".into())) && ex.set.contains(&("x-host".into(), "h.example".into())), "{:?}", ex.set);
        let mut r = R(vec![("content-type".into(), "text/plain".into())]);
        fs.on_response_headers(&mut ex, &mut r);
        assert_eq!(r.get("x-wasm-resp").as_deref(), Some("seen"));
        assert_eq!(r.get("content-type").as_deref(), Some("text/plain"));
        // the VM went back to the pool and is reused
        assert_eq!(fs.0[0].idle.lock().unwrap().len(), 1);

        // local response
        let mut ex = x(&[("x-block", "1")]);
        match fs.on_access(&mut ex).await {
            Flow::Respond(resp) => assert_eq!((resp.status, resp.body.as_slice()), (403, b"blocked".as_slice())),
            other => panic!("{other:?}"),
        }

        // an endless loop hits the deadline / fuel: fail=closed answers 500 and the VM is dropped
        let t0 = std::time::Instant::now();
        let mut ex = x(&[("x-loop", "1")]);
        assert_eq!(fs.on_access(&mut ex).await, Flow::Respond(Response::status(500)));
        assert!(t0.elapsed() < Duration::from_secs(5));
        // fail=open continues
        let open = filters(plugin(&dir, &["timeout=5ms"]).unwrap(), "x", Fail::Open);
        assert_eq!(open.on_access(&mut x(&[("x-loop", "1")])).await, Flow::Continue);

        // a refused configuration fails the VM creation
        let refuse = filters(plugin(&dir, &[]).unwrap(), "refuse", Fail::Closed);
        assert!(refuse.0[0].new_vm(None).unwrap_err().contains("refused"));

        // memory limit below the module's initial memory (2 pages): instantiation fails
        let small = filters(plugin(&dir, &["memory=64k"]).unwrap(), "", Fail::Closed);
        assert!(small.0[0].new_vm(None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Bodies, an HTTP call, a timer and a shared queue: replaces the request body with `changed-req`, prepends `<<`
    /// to the response body, calls the authority of its plugin configuration when the request has `x-call` and adds
    /// `x-call-result: <response body>` (503 when the call failed), enqueues `tick` on every timer tick and stores
    /// what its root context dequeues in the shared data key `got`.
    pub const WAT_FULL: &str = r#"
(module
  (import "env" "proxy_add_header_map_value" (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_get_header_map_value" (func $get (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_get_buffer_bytes" (func $buf (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_set_buffer_bytes" (func $setbuf (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_http_call" (func $call (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_send_local_response" (func $local (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_continue_request" (func $cont (result i32)))
  (import "env" "proxy_set_tick_period_milliseconds" (func $tick (param i32) (result i32)))
  (import "env" "proxy_register_shared_queue" (func $reg (param i32 i32 i32) (result i32)))
  (import "env" "proxy_enqueue_shared_queue" (func $enq (param i32 i32 i32) (result i32)))
  (import "env" "proxy_dequeue_shared_queue" (func $deq (param i32 i32 i32) (result i32)))
  (import "env" "proxy_set_shared_data" (func $sset (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (global $heap (mut i32) (i32.const 4096))
  (data (i32.const 100) "x-call")
  (data (i32.const 120) "x-call-result")
  (data (i32.const 140) "changed-req")
  (data (i32.const 160) "<<")
  (data (i32.const 180) "q")
  (data (i32.const 200) "tick")
  (data (i32.const 220) "got")
  (data (i32.const 400) "\03\00\00\00\07\00\00\00\03\00\00\00\05\00\00\00\05\00\00\00\0a\00\00\00\09\00\00\00:method\00GET\00:path\00/auth\00:authority\00auth.test\00")
  (func (export "proxy_abi_version_0_2_1"))
  (func (export "proxy_on_memory_allocate") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (i32.add (local.get $n) (i32.const 8))))
    (local.get $p))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32)
    (drop (call $tick (i32.const 10)))
    (drop (call $reg (i32.const 180) (i32.const 1) (i32.const 300)))
    (i32.const 1))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    (if (i32.eqz (call $get (i32.const 0) (i32.const 100) (i32.const 6) (i32.const 8) (i32.const 12)))
      (then
        (drop (call $buf (i32.const 7) (i32.const 0) (i32.const 1000) (i32.const 0) (i32.const 4)))
        (drop (call $call (i32.load (i32.const 0)) (i32.load (i32.const 4)) (i32.const 400) (i32.const 73)
          (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 5000) (i32.const 600)))
        (return (i32.const 1))))
    (i32.const 0))
  (func (export "proxy_on_http_call_response") (param i32 i32 i32 i32 i32)
    (if (i32.eqz (local.get 3))
      (then
        (drop (call $local (i32.const 503) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const -1)))
        (return)))
    (drop (call $buf (i32.const 4) (i32.const 0) (local.get 3) (i32.const 0) (i32.const 4)))
    (drop (call $add (i32.const 0) (i32.const 120) (i32.const 13) (i32.load (i32.const 0)) (i32.load (i32.const 4))))
    (drop (call $cont)))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32)
    (drop (call $setbuf (i32.const 0) (i32.const 0) (local.get 1) (i32.const 140) (i32.const 11)))
    (i32.const 0))
  (func (export "proxy_on_response_body") (param i32 i32 i32) (result i32)
    (drop (call $setbuf (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 160) (i32.const 2)))
    (i32.const 0))
  (func (export "proxy_on_tick") (param i32)
    (drop (call $enq (i32.load (i32.const 300)) (i32.const 200) (i32.const 4))))
  (func (export "proxy_on_queue_ready") (param i32 i32)
    (if (i32.eqz (call $deq (local.get 1) (i32.const 0) (i32.const 4)))
      (then (drop (call $sset (i32.const 220) (i32.const 3) (i32.load (i32.const 0)) (i32.load (i32.const 4)) (i32.const 0))))))
  (func (export "proxy_on_done") (param i32) (result i32) (i32.const 1))
)
"#;

    fn plugin_named(dir: &std::path::Path, name: &str, wat: &str, extra: &[&str]) -> Plugin {
        let path = dir.join(format!("{name}.wasm"));
        std::fs::write(&path, wat).unwrap();
        let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, wat.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let mut args = vec![name.to_string(), path.display().to_string(), format!("sha256={sha}")];
        args.extend(extra.iter().map(|s| s.to_string()));
        Plugin::load(&ConfigDirective { name: "wasm_plugin".into(), args, children: vec![], file: "t".into(), line: 1 }, "/tmp").unwrap()
    }

    fn full_filter(p: Plugin, config: &str) -> Arc<Filter> {
        Arc::new(Filter {
            plugin: Arc::new(p),
            config: config.as_bytes().to_vec(),
            fail: Fail::Closed,
            vars: vec![],
            bodies: Bodies { request: true, response: true },
            body_limit: 64,
            idle: Mutex::new(Vec::new()),
        })
    }

    #[test]
    fn http_call_bodies_tick_and_queue() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let dir = std::env::temp_dir().join(format!("edge-wasm-full-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // the called service: answers "ok" to GET /auth with Host auth.test
        let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let authority = l.local_addr().unwrap().to_string();
        rt.spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut b = vec![0u8; 4096];
                    let n = s.read(&mut b).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&b[..n]).to_ascii_lowercase();
                    let ok = req.starts_with("get /auth http/1.1") && req.contains("host: auth.test");
                    let r: &[u8] = if ok { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" } else { b"HTTP/1.1 400 X\r\nContent-Length: 3\r\n\r\nbad" };
                    let _ = s.write_all(r).await;
                });
            }
        });
        let allowed = format!("http_calls={authority}");
        let f = full_filter(plugin_named(&dir, "full", WAT_FULL, &[&allowed]), &authority);
        let fs = Filters(vec![f.clone()]);
        assert_eq!(fs.request_body_limit(), Some(64));
        rt.block_on(async {
            // HTTP call: the request waits for the response, the callback adds a header
            let mut ex = x(&[("x-call", "1")]);
            assert_eq!(fs.on_access(&mut ex).await, Flow::Continue);
            assert!(ex.set.contains(&("x-call-result".into(), "ok".into())), "{:?}", ex.set);
            // request body replaced
            let mut body = b"original".to_vec();
            assert_eq!(fs.on_request_body(&mut ex, &mut body).await, Flow::Continue);
            assert_eq!(body, b"changed-req");
            // response body: the stream waits for it after the headers
            let mut r = R(vec![("content-type".into(), "text/plain".into())]);
            fs.on_response_headers(&mut ex, &mut r);
            let mut bf = fs.response_body(&mut ex, true).expect("body filter");
            assert_eq!(bf.limit(), 64);
            let mut b = b"hello".to_vec();
            bf.on_body(&mut b);
            assert_eq!(b, b"<<hello");
            assert_eq!(f.idle.lock().unwrap().len(), 1, "VM back in the pool after the body");
            // a response without body ends the stream without the filter
            let mut ex = x(&[]);
            fs.on_access(&mut ex).await;
            fs.on_response_headers(&mut ex, &mut R(vec![]));
            assert!(fs.response_body(&mut ex, false).is_none());
            // over the limit: unchanged, stream ended
            let mut ex = x(&[]);
            fs.on_access(&mut ex).await;
            fs.on_response_headers(&mut ex, &mut R(vec![]));
            let mut bf = fs.response_body(&mut ex, true).unwrap();
            bf.on_overflow();
            assert!(BODY_OVERFLOWS.load(Ordering::Relaxed) >= 1);
        });
        // a call to an authority missing from http_calls= is refused: no response callback, the request goes on
        let closed = full_filter(plugin_named(&dir, "closed", WAT_FULL, &[]), &authority);
        let cfs = Filters(vec![closed]);
        let mut ex = x(&[("x-call", "1")]);
        assert_eq!(rt.block_on(cfs.on_access(&mut ex)), Flow::Continue);
        assert!(!ex.set.iter().any(|(k, _)| k == "x-call-result"), "{:?}", ex.set);
        // a failed call (nothing listens) is delivered without headers: the plugin answers 503
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
        let df = full_filter(plugin_named(&dir, "dead", WAT_FULL, &[&format!("http_calls={dead}")]), &dead);
        let mut ex = x(&[("x-call", "1")]);
        match rt.block_on(Filters(vec![df]).on_access(&mut ex)) {
            Flow::Respond(r) => assert_eq!(r.status, 503),
            other => panic!("{other:?}"),
        }
        // timer + queue on the root VM: tick → enqueue → queue ready → shared data
        start_root(&f).unwrap();
        let t0 = Instant::now();
        loop {
            let got = SHARED.lock().unwrap().get(&("full".to_string(), "got".to_string())).map(|(v, _)| v.clone());
            if got.as_deref() == Some(b"tick".as_slice()) {
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(5), "no tick delivered through the queue");
            std::thread::sleep(Duration::from_millis(20));
        }
        // the root thread stops once the filter is gone
        drop(fs);
        drop(f);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shared_data_cas() {
        let set = |cas: u32, v: &[u8]| shared_set("cas".into(), "k".into(), v.to_vec(), cas);
        assert_eq!(set(7, b"a"), OK, "a new key ignores the cas");
        assert_eq!(set(5, b"b"), CAS_MISMATCH);
        assert_eq!(set(1, b"c"), OK);
        assert_eq!(set(1, b"d"), CAS_MISMATCH, "the version moved to 2");
        assert_eq!(set(0, b"e"), OK);
        assert_eq!(SHARED.lock().unwrap()[&("cas".to_string(), "k".to_string())], (b"e".to_vec(), 3));
    }
}
