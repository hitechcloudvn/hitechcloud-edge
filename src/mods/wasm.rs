//! Module `http.middleware.wasm`: proxy-wasm filters (ABI 0.2.1, the ABI of the Envoy / Istio / Kong ecosystem) on
//! wasmtime, compiled in with the `wasm` Cargo feature.
//!
//! ```text
//! http {
//!     wasm_plugin hdr /etc/hitechcloud-edge/wasm/add_header.wasm sha256=<hex> memory=32m timeout=5ms fuel=50000000;
//!     server {
//!         location /api/ {
//!             wasm_filter hdr config='{"header":"X-Env","value":"prod"}' fail=closed vars=host,remote_user;
//!             proxy_pass http://app;
//!         }
//!     }
//! }
//! ```
//!
//! MVP scope (v1.5): request and response headers (`proxy_on_request_headers` / `proxy_on_response_headers`, header
//! map get/add/replace/remove/set pairs), `send_local_response` in the request phase, plugin and VM configuration,
//! properties (`request.*`, `source.*`, `destination.*`, `plugin_name`, `response.code`, `edge.<var>` for the
//! variables listed in `vars=`), logging, metrics (counter/gauge/histogram as gauges), process-wide shared data with
//! CAS, the minimal WASI the Rust/Go SDKs need (random, clock, stdout/stderr to the log). Not yet: bodies, HTTP/gRPC
//! calls, timers, queues, pause/resume.
//!
//! Safety: the file must match its `sha256=` (required); every VM has a memory limit, a fuel budget and an epoch
//! deadline per callback; a trap discards the VM and applies the filter's `fail=` policy (`closed` = 500, `open` =
//! continue). No file system, network or environment access is offered to plugins.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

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
        ModuleInfo::new(ID, env!("CARGO_PKG_VERSION"), "proxy-wasm filters (ABI 0.2.1, HTTP headers) on wasmtime")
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
        Ok(Box::new(Provisioned { plugins, check_only: cx.check_only }))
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

/// Metrics defined by plugins: (plugin, name) → value.
#[allow(clippy::type_complexity)]
static METRICS: LazyLock<Mutex<Vec<(String, String, u32, AtomicU64)>>> = LazyLock::new(Mutex::default);

/// Process-wide shared data: (plugin, key) → (value, cas).
#[allow(clippy::type_complexity)]
static SHARED: LazyLock<Mutex<HashMap<(String, String), (Vec<u8>, u32)>>> = LazyLock::new(Mutex::default);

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
}

impl Plugin {
    fn load(d: &ConfigDirective, conf_dir: &str) -> Result<Plugin, ConfigError> {
        let name = d.args[0].clone();
        let path = &d.args[1];
        let path = if path.starts_with('/') { path.clone() } else { format!("{conf_dir}/{path}") };
        let (mut memory, mut fuel, mut timeout_ms, mut sha, mut vm_config, mut max_idle) = (64usize << 20, 100_000_000u64, 10u64, None, Vec::new(), 64usize);
        for a in &d.args[2..] {
            let (k, v) = a.split_once('=').ok_or_else(|| d.error(format!("invalid parameter \"{a}\"")))?;
            match k {
                "sha256" => sha = Some(v.to_ascii_lowercase()),
                "memory" => memory = size(v).filter(|m| *m >= 1 << 16).ok_or_else(|| d.error("invalid memory (at least 64k)"))?,
                "fuel" => fuel = v.parse().ok().filter(|f| *f > 0).ok_or_else(|| d.error("invalid fuel"))?,
                "timeout" => timeout_ms = millis(v).filter(|t| *t > 0 && *t <= 60_000).ok_or_else(|| d.error("invalid timeout (1ms-60s)"))?,
                "vm_config" => vm_config = value(v, conf_dir).map_err(|e| d.error(e))?,
                "instances" => max_idle = v.parse().ok().filter(|n| *n > 0 && *n <= 4096).ok_or_else(|| d.error("invalid instances"))?,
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
        Ok(Plugin { name, pre, memory, fuel, timeout_ms, vm_config, max_idle })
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
            let plugin = self.plugins.get(name).ok_or_else(|| d.error(format!("unknown wasm plugin \"{name}\"")))?.clone();
            let (mut config, mut fail, mut vars) = (Vec::new(), Fail::Closed, Vec::new());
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
                    _ => return Err(d.error(format!("invalid parameter \"{a}\""))),
                }
            }
            let f = Filter { plugin, config, fail, vars, idle: Mutex::new(Vec::new()) };
            if !self.check_only {
                // a VM now: a plugin that refuses its configuration fails the load, not the first request
                let vm = f.new_vm().map_err(|e| d.error(format!("wasm plugin \"{name}\": {e}")))?;
                f.give_back(vm);
            }
            filters.push(Arc::new(f));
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
}

impl Host {
    fn map(&mut self, t: i32) -> Option<&mut Vec<(String, String)>> {
        match t {
            0 => Some(&mut self.req),
            2 => Some(&mut self.resp),
            _ => None,
        }
    }
}

// proxy-wasm status codes
const OK: i32 = 0;
const NOT_FOUND: i32 = 1;
const BAD_ARGUMENT: i32 = 2;
const INVALID_MEMORY: i32 = 6;
const EMPTY: i32 = 7;
const CAS_MISMATCH: i32 = 8;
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
    e(l.func_wrap("env", "proxy_set_tick_period_milliseconds", |_: Caller<'_, Host>, _ms: i32| -> i32 { UNIMPLEMENTED }))?;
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
        let buf = match t {
            6 => c.data().vm_config.clone(),
            7 => c.data().plugin_config.clone(),
            // bodies are not passed to plugins yet
            0 | 1 => return Ok(EMPTY),
            _ => return Ok(NOT_FOUND),
        };
        // sizes are u32 in the ABI (SDKs pass usize::MAX as "everything")
        let (s, m) = (start as u32 as usize, max as u32 as usize);
        let part = buf.get(s.min(buf.len())..s.saturating_add(m).min(buf.len())).unwrap_or(&[]).to_vec();
        give(&mut c, &part, rp, rs)
    }))?;
    e(l.func_wrap("env", "proxy_get_buffer_status", |mut c: Caller<'_, Host>, t: i32, lp: i32, fp: i32| -> i32 {
        let n = match t {
            6 => c.data().vm_config.len(),
            7 => c.data().plugin_config.len(),
            0 | 1 => 0,
            _ => return NOT_FOUND,
        };
        if write_u32(&mut c, lp, n as u32) && write_u32(&mut c, fp, 1) {
            OK
        } else {
            INVALID_MEMORY
        }
    }))?;
    e(l.func_wrap("env", "proxy_set_buffer_bytes", |_: Caller<'_, Host>, _t: i32, _s: i32, _l: i32, _p: i32, _n: i32| -> i32 { UNIMPLEMENTED }))?;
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
        let mut m = SHARED.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= 100_000 {
            return BAD_ARGUMENT;
        }
        let e = m.entry((c.data().plugin.clone(), k)).or_insert((Vec::new(), 0));
        if cas != 0 && cas as u32 != e.1 {
            return CAS_MISMATCH;
        }
        *e = (v, e.1.wrapping_add(1).max(1));
        OK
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

/// One plugin instance with its root context (id 1) configured.
struct Vm {
    store: Store<Host>,
    on_context_create: TypedFunc<(i32, i32), ()>,
    on_request_headers: Option<TypedFunc<(i32, i32, i32), i32>>,
    on_response_headers: Option<TypedFunc<(i32, i32, i32), i32>>,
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

    fn new_vm(&self) -> Result<Vm, String> {
        let p = &self.plugin;
        let host = Host {
            limits: StoreLimitsBuilder::new().memory_size(p.memory).instances(1).memories(1).tables(4).table_elements(100_000).build(),
            plugin: p.name.clone(),
            vm_config: p.vm_config.clone(),
            plugin_config: self.config.clone(),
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
            on_response_headers: func(&inst, &mut store, "proxy_on_response_headers"),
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
        self.new_vm()
    }

    fn give_back(&self, vm: Vm) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.len() < self.plugin.max_idle {
            idle.push(vm);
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
            let original: Vec<(String, String)> = x.request_headers().iter().map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())).collect();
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
            }
            let n = vm.store.data().req.len() as i32;
            let r = f.arm(&mut vm.store).and_then(|_| vm.on_context_create.call(&mut vm.store, (ctx, 1))).and_then(|_| match &vm.on_request_headers {
                Some(h) => h.call(&mut vm.store, (ctx, n, eos)),
                None => Ok(0),
            });
            CALLS.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = r {
                flow = trap(f, "proxy_on_request_headers", &format!("{e:#}"));
                streams.0.push(None);
                if flow != Flow::Continue {
                    break;
                }
                continue;
            }
            // header changes (pseudo-headers are read-only) and variables set by the plugin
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

    fn on_response_headers(&self, x: &mut dyn Exchange, resp: &mut dyn ResponseHeaders) {
        let Some(slot) = x.slot(ID) else { return };
        let Some(state) = slot.take() else { return };
        let Ok(streams) = state.downcast::<Mutex<Streams>>() else { return };
        let streams = streams.into_inner().unwrap_or_else(|e| e.into_inner());
        // response filters run in reverse order (the last request filter sees the response first)
        for a in streams.0.into_iter().rev().flatten() {
            let Active { filter: f, mut vm, ctx } = a;
            let original = resp.all();
            {
                let h = vm.store.data_mut();
                h.resp = std::iter::once((":status".to_string(), resp.status().to_string())).chain(original.iter().cloned()).collect();
                h.props.insert("response.code".into(), (resp.status() as i64).to_le_bytes().to_vec());
                h.local = None;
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
            // end of the stream: log, done, delete; the VM goes back to the pool
            let end = f.arm(&mut vm.store).and_then(|_| {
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
                Ok(()) => f.give_back(vm),
                Err(e) => {
                    let _ = trap(&f, "proxy_on_log/done/delete", &format!("{e:#}"));
                }
            }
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
        let f = Filter { plugin: Arc::new(p), config: config.as_bytes().to_vec(), fail, vars: vec!["host".into()], idle: Mutex::new(Vec::new()) };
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
        assert!(refuse.0[0].new_vm().unwrap_err().contains("refused"));

        // memory limit below the module's initial memory (2 pages): instantiation fails
        let small = filters(plugin(&dir, &["memory=64k"]).unwrap(), "", Fail::Closed);
        assert!(small.0[0].new_vm().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
