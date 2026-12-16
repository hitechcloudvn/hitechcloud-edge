//! Module system: directive registry (core table + modules), configuration check, module provisioning and the
//! per-location hook pipelines.
//!
//! Modules are compiled in (see `build.rs`: the module table is generated from the `example-module` feature and the
//! `EDGE_MODULES` variable that `edge-build` sets). At load time every directive of the configuration is checked
//! against the registry; each module is provisioned once and asked for its hooks at every server and location.
//! Locations whose pipeline is empty are not in the table, so requests there pay one hash lookup at most.

pub mod builtin;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use edge_api::{Block, ConfigDirective, Contexts, DirectiveSpec, Flow, Hooks, Instance, Module, ProvisionCx, Response, Support};
use futures_util::FutureExt;

use crate::conf::model::{Http, Location};
use crate::conf::parse::Directive;
use crate::engine::request::Ctx;

mod generated {
    include!(concat!(env!("OUT_DIR"), "/modules.rs"));
}

/// A compiled-in module and the crate it comes from.
pub struct Compiled {
    pub module: Box<dyn Module>,
    pub krate: &'static str,
}

/// The modules of this binary (first-party and from `edge-build`).
pub fn compiled() -> Vec<Compiled> {
    #[allow(unused_mut)]
    // the CrowdSec bouncer runs before the bot challenge (a `captcha` decision is handed to it)
    let mut list = vec![
        crate::mods::headers::module(),
        crate::mods::forward_auth::module(),
        crate::mods::jwt::module(),
        crate::mods::crowdsec::module(),
        crate::mods::challenge::module(),
        crate::mods::oidc::module(),
        crate::mods::ext_authz::module(),
        crate::mods::ext_proc::module(),
    ];
    #[cfg(feature = "wasm")]
    list.push(crate::mods::wasm::module());
    let first_party = list.into_iter().map(|module| Compiled { module, krate: "hitechcloud-edge" });
    first_party.chain(generated::modules().into_iter().map(|(module, krate)| Compiled { module, krate })).collect()
}

/// What to do with directives the registry does not know (`--unknown-directives`, main-level
/// `unknown_directives`). 1.5 default: warn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownPolicy {
    Ignore,
    Warn,
    Error,
}

impl UnknownPolicy {
    pub fn parse(v: &str) -> Option<UnknownPolicy> {
        match v {
            "ignore" => Some(UnknownPolicy::Ignore),
            "warn" => Some(UnknownPolicy::Warn),
            "error" => Some(UnknownPolicy::Error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Owner {
    Core,
    Module(usize),
}

#[derive(Clone, Copy)]
struct Entry {
    spec: &'static DirectiveSpec,
    owner: Owner,
}

/// Every known directive: the core table plus the directives of the compiled-in modules.
pub struct Registry {
    by_name: HashMap<&'static str, Vec<Entry>>,
    modules: Vec<Compiled>,
}

/// Result of the configuration check.
#[derive(Debug, Default)]
pub struct Report {
    /// Refuse the configuration.
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    /// Directives accepted without effect, with their number of uses (`-t --stats`).
    pub no_effect: BTreeMap<&'static str, usize>,
}

impl Registry {
    pub fn new(modules: Vec<Compiled>) -> Result<Registry, String> {
        let mut by_name: HashMap<&'static str, Vec<Entry>> = HashMap::new();
        for spec in builtin::all() {
            by_name.entry(spec.name).or_default().push(Entry { spec, owner: Owner::Core });
        }
        for (i, m) in modules.iter().enumerate() {
            let id = m.module.info().id;
            if m.module.info().api.major != edge_api::API_VERSION.major {
                return Err(format!("module {id} was built against edge-api {}, this edge provides {}", m.module.info().api, edge_api::API_VERSION));
            }
            for spec in m.module.directives() {
                if let Some(prev) = by_name.get(spec.name).and_then(|v| v.first()) {
                    let other = match prev.owner {
                        Owner::Core => "the core".to_string(),
                        Owner::Module(j) => format!("module {}", modules[j].module.info().id),
                    };
                    return Err(format!("directive \"{}\" of module {id} is already declared by {other}", spec.name));
                }
                by_name.entry(spec.name).or_default().push(Entry { spec, owner: Owner::Module(i) });
            }
        }
        Ok(Registry { by_name, modules })
    }

    /// Checks names, levels and (for module directives) the number of arguments of the whole tree.
    pub fn check(&self, tree: &[Directive], policy: UnknownPolicy) -> Report {
        let mut r = Report::default();
        self.walk(tree, Contexts::MAIN, policy, &mut r);
        r
    }

    fn walk(&self, ds: &[Directive], ctx: Contexts, policy: UnknownPolicy, r: &mut Report) {
        for d in ds {
            let Some(entries) = self.by_name.get(d.name.as_str()) else {
                let msg = format!("unknown directive \"{}\" in {}{}", d.name, d.at(), self.suggest(&d.name));
                match policy {
                    UnknownPolicy::Ignore => {}
                    UnknownPolicy::Warn => r.warnings.push(format!("{msg}; ignored")),
                    UnknownPolicy::Error => r.errors.push(msg),
                }
                continue;
            };
            // Names used at several levels (server in http and in upstream) have one entry per meaning.
            let Some(e) = entries.iter().find(|e| e.spec.contexts.contains(ctx)).or(entries.first()) else { continue };
            let module = matches!(e.owner, Owner::Module(_));
            if !e.spec.contexts.contains(ctx) {
                let msg = format!("\"{}\" directive is not allowed in {} context in {}", d.name, ctx.name(), d.at());
                if module {
                    r.errors.push(msg);
                } else if policy != UnknownPolicy::Ignore {
                    r.warnings.push(msg);
                }
            }
            if module && !e.spec.args.accepts(d.args.len()) {
                r.errors.push(format!("invalid number of arguments in \"{}\" directive in {}", d.name, d.at()));
            }
            match e.spec.support {
                Support::Supported => {}
                Support::NoEffect => *r.no_effect.entry(e.spec.name).or_default() += 1,
                Support::Unsupported => {
                    if policy != UnknownPolicy::Ignore {
                        r.warnings.push(format!("directive \"{}\" is not implemented in {}; ignored", d.name, d.at()));
                    }
                }
            }
            if e.spec.block == Block::Directives {
                let inner = match d.name.as_str() {
                    "http" => Contexts::HTTP,
                    "stream" => Contexts::STREAM,
                    "server" if ctx == Contexts::STREAM => Contexts::STREAM_SERVER,
                    "upstream" if ctx == Contexts::STREAM => Contexts::STREAM_UPSTREAM,
                    "server" => Contexts::SERVER,
                    "location" => Contexts::LOCATION,
                    "if" => Contexts::IF,
                    "upstream" => Contexts::UPSTREAM,
                    "events" => Contexts::EVENTS,
                    "limit_except" => Contexts::LIMIT_EXCEPT,
                    // a module block: its children are checked as module directives of the same level
                    _ => ctx,
                };
                self.walk(d.children(), inner, policy, r);
            }
        }
    }

    /// ` (did you mean "x"?)` for a close known name.
    fn suggest(&self, name: &str) -> String {
        let limit = (name.len() / 4).clamp(1, 3);
        self.by_name
            .keys()
            .map(|k| (distance(name, k), *k))
            .filter(|(dist, _)| *dist <= limit)
            .min()
            .map(|(_, k)| format!(" (did you mean \"{k}\"?)"))
            .unwrap_or_default()
    }
}

/// Levenshtein distance (short directive names only).
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != *cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Converts the parser's directives to the API's view.
pub fn to_api(ds: &[Directive]) -> Vec<ConfigDirective> {
    ds.iter()
        .map(|d| ConfigDirective { name: d.name.clone(), args: d.args.clone(), children: to_api(d.children()), file: d.file.clone(), line: d.line })
        .collect()
}

/// Counters of one module (metrics).
#[derive(Default)]
pub struct Stats {
    pub access_calls: AtomicU64,
    pub access_responses: AtomicU64,
    pub header_calls: AtomicU64,
    /// Calls of the request body hook.
    pub body_calls: AtomicU64,
    pub panics: AtomicU64,
    /// Stream hooks: sessions seen and sessions rejected.
    pub stream_calls: AtomicU64,
    pub stream_rejects: AtomicU64,
}

/// One hook of a pipeline.
#[derive(Clone)]
struct Step {
    module: usize,
    hooks: Arc<dyn Hooks>,
}

impl Registry {
    /// DNS provider `name` of a compiled-in module (ACME DNS-01).
    pub fn dns_provider(&self, name: &str, params: &[(String, String)]) -> Option<Result<Box<dyn edge_api::DnsProvider>, String>> {
        self.modules.iter().find_map(|m| m.module.dns_provider(name, params)).map(|r| r.map_err(|e| e.to_string()))
    }
}

/// Provisioned modules and the hook pipelines of the configuration.
#[derive(Default)]
pub struct Extensions {
    /// (id, version, crate, api) of every module, in table order.
    pub info: Vec<(String, String, String, String)>,
    pub stats: Arc<Vec<Stats>>,
    /// Instances, kept alive for the lifetime of the configuration.
    _instances: Vec<Box<dyn Instance>>,
    /// Pipeline per server / location, keyed by the address of the `Arc<Server>` / `Arc<Location>`.
    pipelines: HashMap<usize, Arc<[Step]>>,
    /// Pipeline of the `if` blocks of a location that hold module directives, keyed by [`if_key`].
    if_pipelines: HashMap<(usize, usize, usize), Arc<[Step]>>,
}

/// Key of an `if` block of a location: the location, then the block's file and line.
fn if_key(l: &Arc<Location>, d: &Directive) -> (usize, usize, usize) {
    (Arc::as_ptr(l) as usize, Arc::as_ptr(&d.file) as *const u8 as usize, d.line)
}

impl std::fmt::Debug for Extensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extensions").field("modules", &self.info).field("pipelines", &self.pipelines.len()).finish()
    }
}

impl Extensions {
    /// Provisions every module of `reg` and compiles the pipelines of every server and location.
    pub fn build(reg: Registry, http: &Http, conf_dir: &str, check_only: bool) -> Result<Extensions, String> {
        let modules = reg.modules;
        if modules.is_empty() {
            return Ok(Extensions::default());
        }
        let main = to_api(&http.main);
        let http_ds = to_api(&http.directives);
        let cx = ProvisionCx::new(&main, &http_ds, conf_dir, check_only);
        let mut instances = Vec::with_capacity(modules.len());
        for m in &modules {
            let inst = m.module.provision(&cx).map_err(|e| format!("{}: {e}", m.module.info().id))?;
            instances.push(inst);
        }
        let owned = modules.iter().flat_map(|m| m.module.directives().iter().map(|d| d.name)).collect();
        let mut p = Pipelines { instances: &instances, modules: &modules, owned, by_scope: HashMap::new(), by_if: HashMap::new() };
        for s in &http.servers {
            let server_ds = to_api(&s.directives);
            let levels: [&[ConfigDirective]; 2] = [&server_ds, &http_ds];
            p.add(Arc::as_ptr(s) as usize, &levels)?;
            for d in s.directives.iter().filter(|d| d.name == "if" && p.has_module_directive(d)) {
                log::warn!("module directives in an \"if\" block at the server level have no effect (put the \"if\" in a location) in {}", d.at());
            }
            let mut outer: Vec<Vec<ConfigDirective>> = Vec::new();
            for l in s.locations.iter().chain(s.named.values()) {
                p.walk_location(l, &mut outer, &server_ds, &http_ds)?;
            }
        }
        let (pipelines, if_pipelines) = (p.by_scope, p.by_if);
        let info = modules
            .iter()
            .map(|m| {
                let i = m.module.info();
                (i.id.to_string(), i.version.to_string(), m.krate.to_string(), i.api.to_string())
            })
            .collect();
        let stats = Arc::new(modules.iter().map(|_| Stats::default()).collect());
        Ok(Extensions { info, stats, _instances: instances, pipelines, if_pipelines })
    }

    /// Stream hooks of the modules for one stream `server` block (`stream` = the directives of the stream level).
    pub fn stream_pipeline(&self, server: &Directive, stream: &[Directive]) -> Result<Option<StreamPipeline>, String> {
        if self._instances.is_empty() {
            return Ok(None);
        }
        let (server_ds, stream_ds) = (to_api(server.children()), to_api(stream));
        let levels: [&[ConfigDirective]; 2] = [&server_ds, &stream_ds];
        let scope = edge_api::Scope::new(&levels);
        let mut steps = Vec::new();
        for (i, inst) in self._instances.iter().enumerate() {
            if let Some(h) = inst.stream_hooks(&scope).map_err(|e| format!("{}: {e}", self.info[i].0))? {
                steps.push((i, self.info[i].0.clone(), h));
            }
        }
        Ok((!steps.is_empty()).then(|| StreamPipeline { steps, stats: self.stats.clone() }))
    }

    /// Hands an event of the bus to every module (`Instance::on_event`); a panic is caught and counted.
    pub fn dispatch_event(&self, ev: &crate::events::Event) {
        if self._instances.is_empty() {
            return;
        }
        let api = edge_api::Event::new(ev.kind.name(), ev.id, ev.json().to_string());
        for (i, inst) in self._instances.iter().enumerate() {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inst.on_event(&api))).is_err() {
                self.stats[i].panics.fetch_add(1, Ordering::Relaxed);
                log::error!("module {}: panic in on_event", self.info[i].0);
            }
        }
    }

    fn pipeline(&self, ctx: &Ctx, scope: &crate::engine::phase::Scope) -> Option<Arc<[Step]>> {
        if self.pipelines.is_empty() && self.if_pipelines.is_empty() {
            return None;
        }
        if let (Some(i), Some(l)) = (&scope.if_block, scope.chain.last()) {
            if let Some(p) = self.if_pipelines.get(&if_key(l, i)) {
                return Some(p.clone());
            }
        }
        let key = match scope.chain.last() {
            Some(l) => Arc::as_ptr(l) as usize,
            None => Arc::as_ptr(&ctx.server) as usize,
        };
        self.pipelines.get(&key).cloned()
    }
}

/// Builds the hook pipelines of a configuration.
struct Pipelines<'a> {
    instances: &'a [Box<dyn Instance>],
    modules: &'a [Compiled],
    /// Names of the module directives.
    owned: std::collections::HashSet<&'static str>,
    by_scope: HashMap<usize, Arc<[Step]>>,
    by_if: HashMap<(usize, usize, usize), Arc<[Step]>>,
}

impl Pipelines<'_> {
    fn has_module_directive(&self, d: &Directive) -> bool {
        d.children().iter().any(|c| self.owned.contains(c.name.as_str()))
    }

    fn walk_location(
        &mut self,
        l: &Arc<Location>,
        outer: &mut Vec<Vec<ConfigDirective>>,
        server_ds: &[ConfigDirective],
        http_ds: &[ConfigDirective],
    ) -> Result<(), String> {
        let own = to_api(&l.directives);
        {
            let mut levels: Vec<&[ConfigDirective]> = vec![&own];
            levels.extend(outer.iter().rev().map(Vec::as_slice));
            levels.push(server_ds);
            levels.push(http_ds);
            self.add(Arc::as_ptr(l) as usize, &levels)?;
            // An `if` block holding module directives gets its own pipeline (the block is the innermost level);
            // other `if` blocks use the location's pipeline.
            let mut ifs: Vec<&Directive> = l.directives.iter().filter(|d| d.name == "if").collect();
            while let Some(d) = ifs.pop() {
                ifs.extend(d.children().iter().filter(|c| c.name == "if"));
                if !self.has_module_directive(d) {
                    continue;
                }
                let inner = to_api(d.children());
                let mut if_levels = vec![inner.as_slice()];
                if_levels.extend_from_slice(&levels);
                if let Some(steps) = self.steps(&if_levels)? {
                    self.by_if.insert(if_key(l, d), steps);
                }
            }
        }
        outer.push(own);
        for c in &l.children {
            self.walk_location(c, outer, server_ds, http_ds)?;
        }
        outer.pop();
        Ok(())
    }

    fn add(&mut self, key: usize, levels: &[&[ConfigDirective]]) -> Result<(), String> {
        if let Some(steps) = self.steps(levels)? {
            self.by_scope.insert(key, steps);
        }
        Ok(())
    }

    fn steps(&self, levels: &[&[ConfigDirective]]) -> Result<Option<Arc<[Step]>>, String> {
        let scope = edge_api::Scope::new(levels);
        let mut steps = Vec::new();
        for (i, inst) in self.instances.iter().enumerate() {
            if let Some(h) = inst.hooks(&scope).map_err(|e| format!("{}: {e}", self.modules[i].module.info().id))? {
                steps.push(Step { module: i, hooks: h });
            }
        }
        Ok((!steps.is_empty()).then(|| steps.into()))
    }
}

/// [`edge_api::Exchange`] over the request context.
struct Exch<'a>(&'a mut Ctx);

impl edge_api::Exchange for Exch<'_> {
    fn method(&self) -> &str {
        &self.0.method
    }
    fn uri(&self) -> &str {
        &self.0.uri
    }
    fn query(&self) -> &str {
        &self.0.args
    }
    fn host(&self) -> &str {
        &self.0.host
    }
    fn scheme(&self) -> &str {
        self.0.scheme()
    }
    fn client_addr(&self) -> std::net::SocketAddr {
        self.0.remote
    }
    fn request_header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.0.req.header(&name)
    }
    fn request_headers(&self) -> Vec<(&str, &str)> {
        self.0.req.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect()
    }
    fn var(&mut self, name: &str) -> Option<String> {
        crate::engine::vars::Resolver::var(self.0, name)
    }
    fn eval(&mut self, template: &str) -> String {
        crate::engine::vars::Template::new(template).eval(self.0)
    }
    fn add_response_header(&mut self, name: &str, value: &str) {
        self.0.extra_headers.push((name.to_string(), value.to_string()));
    }
    fn set_request_header(&mut self, name: &str, value: &str) {
        let n = name.to_ascii_lowercase();
        let h = &mut self.0.req.headers;
        h.retain(|(k, _)| *k != n);
        if !value.is_empty() {
            h.push((n.clone(), value.to_string()));
        }
        self.0.req_edits.retain(|(k, _)| *k != n);
        self.0.req_edits.push((n, value.to_string()));
    }
    fn set_var(&mut self, name: &str, value: &str) {
        self.0.vars.insert(name.trim_start_matches('$').to_string(), value.to_string());
    }
    fn slot(&mut self, module: &'static str) -> Option<&mut Option<Box<dyn std::any::Any + Send + Sync>>> {
        let slots = &mut self.0.module_slots;
        let i = match slots.iter().position(|(m, _)| *m == module) {
            Some(i) => i,
            None => {
                slots.push((module, None));
                slots.len() - 1
            }
        };
        Some(&mut slots[i].1)
    }
}

/// [`edge_api::ResponseHeaders`] over a Pingora response header.
struct Resp<'a>(&'a mut pingora::http::ResponseHeader);

impl edge_api::ResponseHeaders for Resp<'_> {
    fn status(&self) -> u16 {
        self.0.status.as_u16()
    }
    fn get(&self, name: &str) -> Option<String> {
        self.0.headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
    }
    fn set(&mut self, name: &str, value: &str) {
        if let Err(e) = self.0.insert_header(name.to_string(), value.to_string()) {
            log::warn!("module response header {name}: {e}");
        }
    }
    fn append(&mut self, name: &str, value: &str) {
        if let Err(e) = self.0.append_header(name.to_string(), value.to_string()) {
            log::warn!("module response header {name}: {e}");
        }
    }
    fn remove(&mut self, name: &str) {
        self.0.remove_header(name);
    }
    fn all(&self) -> Vec<(String, String)> {
        self.0.headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect()
    }
}

/// Runs the access hooks of the scope. `Some(response)` = answer with it.
pub async fn access(ctx: &mut Ctx, scope: &crate::engine::phase::Scope) -> Option<Response> {
    let rt = ctx.rt.clone();
    let steps = rt.ext.pipeline(ctx, scope)?;
    for s in steps.iter() {
        let stats = &rt.ext.stats[s.module];
        stats.access_calls.fetch_add(1, Ordering::Relaxed);
        let mut x = Exch(ctx);
        match std::panic::AssertUnwindSafe(s.hooks.on_access(&mut x)).catch_unwind().await {
            Ok(Flow::Continue) => {}
            Ok(Flow::Respond(r)) => {
                stats.access_responses.fetch_add(1, Ordering::Relaxed);
                return Some(r);
            }
            Err(_) => {
                stats.panics.fetch_add(1, Ordering::Relaxed);
                log::error!("module {}: panic in the access hook ({} {})", rt.ext.info[s.module].0, ctx.method, ctx.uri);
                return Some(Response::status(500));
            }
        }
    }
    None
}

/// Runs the response-header hooks of the scope (last step of every response).
pub fn response_headers(ctx: &mut Ctx, scope: &crate::engine::phase::Scope, resp: &mut pingora::http::ResponseHeader) {
    let rt = ctx.rt.clone();
    let Some(steps) = rt.ext.pipeline(ctx, scope) else { return };
    for s in steps.iter() {
        let stats = &rt.ext.stats[s.module];
        stats.header_calls.fetch_add(1, Ordering::Relaxed);
        let mut x = Exch(ctx);
        let mut r = Resp(resp);
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.hooks.on_response_headers(&mut x, &mut r))).is_err() {
            stats.panics.fetch_add(1, Ordering::Relaxed);
            log::error!("module {}: panic in the response header hook", rt.ext.info[s.module].0);
        }
    }
    response_body_filters(ctx, &steps, resp);
}

/// Whether a hook of the scope wants the upstream response header (`Hooks::upstream_response_hook`): the request is
/// then proxied through the buffered path.
pub fn wants_upstream_response(ctx: &Ctx, scope: &crate::engine::phase::Scope) -> bool {
    ctx.rt.ext.pipeline(ctx, scope).is_some_and(|steps| steps.iter().any(|s| s.hooks.upstream_response_hook()))
}

/// Runs the upstream response hooks of the scope (buffered proxy path). `Some(response)` = answer with it instead.
pub async fn upstream_response(ctx: &mut Ctx, scope: &crate::engine::phase::Scope, resp: &mut pingora::http::ResponseHeader) -> Option<Response> {
    let rt = ctx.rt.clone();
    let steps = rt.ext.pipeline(ctx, scope)?;
    for s in steps.iter().filter(|s| s.hooks.upstream_response_hook()) {
        let stats = &rt.ext.stats[s.module];
        stats.header_calls.fetch_add(1, Ordering::Relaxed);
        let mut x = Exch(ctx);
        let mut r = Resp(resp);
        match std::panic::AssertUnwindSafe(s.hooks.on_upstream_response(&mut x, &mut r)).catch_unwind().await {
            Ok(Flow::Continue) => {}
            Ok(Flow::Respond(r)) => {
                stats.access_responses.fetch_add(1, Ordering::Relaxed);
                return Some(r);
            }
            Err(_) => {
                stats.panics.fetch_add(1, Ordering::Relaxed);
                log::error!("module {}: panic in the upstream response hook ({} {})", rt.ext.info[s.module].0, ctx.method, ctx.uri);
                return Some(Response::status(500));
            }
        }
    }
    None
}

/// Largest request body the hooks of the scope want to see whole (`Hooks::request_body_limit`); None = none does.
pub fn request_body_limit(ctx: &Ctx, scope: &crate::engine::phase::Scope) -> Option<usize> {
    let steps = ctx.rt.ext.pipeline(ctx, scope)?;
    steps.iter().filter_map(|s| s.hooks.request_body_limit()).max()
}

/// Runs the request-body hooks of the scope over the complete body. `Some(response)` = answer with it.
pub async fn request_body(ctx: &mut Ctx, scope: &crate::engine::phase::Scope, body: &mut Vec<u8>) -> Option<Response> {
    let rt = ctx.rt.clone();
    let steps = rt.ext.pipeline(ctx, scope)?;
    for s in steps.iter().filter(|s| s.hooks.request_body_limit().is_some()) {
        let stats = &rt.ext.stats[s.module];
        stats.body_calls.fetch_add(1, Ordering::Relaxed);
        let mut x = Exch(ctx);
        match std::panic::AssertUnwindSafe(s.hooks.on_request_body(&mut x, body)).catch_unwind().await {
            Ok(Flow::Continue) => {}
            Ok(Flow::Respond(r)) => {
                stats.access_responses.fetch_add(1, Ordering::Relaxed);
                return Some(r);
            }
            Err(_) => {
                stats.panics.fetch_add(1, Ordering::Relaxed);
                log::error!("module {}: panic in the request body hook ({} {})", rt.ext.info[s.module].0, ctx.method, ctx.uri);
                return Some(Response::status(500));
            }
        }
    }
    None
}

/// Marker header between [`response_headers`] and the [`BodyModule`] of the same response (removed before sending).
const BODY_MARKER: &str = "x-hitechcloud-edge-module-body";

/// Body filters waiting for their response, by marker id.
#[allow(clippy::type_complexity)]
fn body_registry() -> &'static std::sync::Mutex<HashMap<u64, Vec<(usize, Box<dyn edge_api::BodyFilter>)>>> {
    static R: std::sync::OnceLock<std::sync::Mutex<HashMap<u64, Vec<(usize, Box<dyn edge_api::BodyFilter>)>>>> = std::sync::OnceLock::new();
    R.get_or_init(Default::default)
}

static BODY_SEQ: AtomicU64 = AtomicU64::new(1);

/// Asks the hooks of the scope for response body filters and marks the response for the [`BodyModule`].
fn response_body_filters(ctx: &mut Ctx, steps: &[Step], resp: &mut pingora::http::ResponseHeader) {
    let status = resp.status.as_u16();
    let has_body = ctx.method != "HEAD" && !(status < 200 || status == 204 || status == 304);
    let rt = ctx.rt.clone();
    let mut filters = Vec::new();
    for s in steps {
        let mut x = Exch(ctx);
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.hooks.response_body(&mut x, has_body))) {
            Ok(Some(f)) if has_body => filters.push((s.module, f)),
            Ok(_) => {}
            Err(_) => {
                rt.ext.stats[s.module].panics.fetch_add(1, Ordering::Relaxed);
                log::error!("module {}: panic in the response body hook", rt.ext.info[s.module].0);
            }
        }
    }
    if filters.is_empty() {
        return;
    }
    let id = BODY_SEQ.fetch_add(1, Ordering::Relaxed);
    {
        let mut reg = body_registry().lock().unwrap_or_else(|e| e.into_inner());
        if reg.len() > 65_536 {
            // responses that never reached the module (connection lost before the header was written)
            reg.clear();
        }
        reg.insert(id, filters);
    }
    resp.remove_header("content-length");
    let _ = resp.insert_header(BODY_MARKER, id.to_string());
}

/// Downstream module running the response body filters of the hooks (after the WAF, before sub_filter and
/// compression): buffers the body up to the largest filter limit, then runs every filter once.
pub struct BodyModule {
    /// (the module needs `Sync`; filters only need `Send`)
    filters: std::sync::Mutex<Vec<(usize, Box<dyn edge_api::BodyFilter>)>>,
    buf: Vec<u8>,
    /// Over the limit: passing the rest through.
    overflow: bool,
}

impl BodyModule {
    fn filters(&mut self) -> &mut Vec<(usize, Box<dyn edge_api::BodyFilter>)> {
        self.filters.get_mut().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl pingora::modules::http::HttpModule for BodyModule {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    async fn response_header_filter(&mut self, resp: &mut pingora::http::ResponseHeader, end: bool) -> pingora::Result<()> {
        let id = resp.headers.get(BODY_MARKER).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
        resp.remove_header(BODY_MARKER);
        let Some(filters) = id.and_then(|id| body_registry().lock().unwrap_or_else(|e| e.into_inner()).remove(&id)) else { return Ok(()) };
        if end || resp.status.is_informational() {
            return Ok(());
        }
        *self.filters() = filters;
        Ok(())
    }

    fn response_body_filter(&mut self, body: &mut Option<bytes::Bytes>, end: bool) -> pingora::Result<()> {
        if self.overflow || self.filters().is_empty() {
            return Ok(());
        }
        if let Some(b) = body.take() {
            self.buf.extend_from_slice(&b);
        }
        let limit = self.filters().iter().map(|(_, f)| f.limit()).max().unwrap_or(0);
        if self.buf.len() > limit {
            // too large for the filters: pass everything on unchanged from here
            self.overflow = true;
            for (_, f) in self.filters().iter_mut() {
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.on_overflow())).is_err() {
                    log::error!("module: panic in a response body filter");
                }
            }
            *body = Some(std::mem::take(&mut self.buf).into());
            return Ok(());
        }
        if !end {
            return Ok(());
        }
        let mut data = std::mem::take(&mut self.buf);
        for (m, f) in self.filters().iter_mut() {
            let limit = f.limit();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if data.len() > limit {
                    f.on_overflow();
                } else {
                    f.on_body(&mut data);
                }
            }));
            if r.is_err() {
                log::error!("module #{m}: panic in a response body filter");
            }
        }
        *body = Some(data.into());
        Ok(())
    }
}

/// Builder of [`BodyModule`] (order 15: after the WAF (20), before sub_filter (10) and compression (0)).
pub struct BodyModuleBuilder;

impl pingora::modules::http::HttpModuleBuilder for BodyModuleBuilder {
    fn order(&self) -> i16 {
        15
    }
    fn init(&self) -> pingora::modules::http::Module {
        Box::new(BodyModule { filters: Default::default(), buf: Vec::new(), overflow: false })
    }
}

/// Stream hooks of one stream server: (module index, module id, hooks), with the module counters.
pub struct StreamPipeline {
    steps: Vec<(usize, String, Arc<dyn edge_api::StreamHooks>)>,
    stats: Arc<Vec<Stats>>,
}

impl std::fmt::Debug for StreamPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.steps.iter().map(|(_, id, _)| id)).finish()
    }
}

impl StreamPipeline {
    /// Runs `on_stream_connect` of every module in order; false = a module rejected the session (or panicked).
    pub async fn connect(&self, s: &mut dyn edge_api::StreamSession) -> bool {
        for (i, id, h) in &self.steps {
            self.stats[*i].stream_calls.fetch_add(1, Ordering::Relaxed);
            match std::panic::AssertUnwindSafe(h.on_stream_connect(s)).catch_unwind().await {
                Ok(edge_api::StreamFlow::Continue) => {}
                Ok(_) => {
                    self.stats[*i].stream_rejects.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                Err(_) => {
                    self.stats[*i].panics.fetch_add(1, Ordering::Relaxed);
                    log::error!("module {id}: panic in the stream connect hook");
                    return false;
                }
            }
        }
        true
    }

    /// Runs `on_stream_close` of every module.
    pub fn close(&self, s: &mut dyn edge_api::StreamSession, status: u16, received: u64, sent: u64) {
        for (i, id, h) in &self.steps {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.on_stream_close(s, status, received, sent))).is_err() {
                self.stats[*i].panics.fetch_add(1, Ordering::Relaxed);
                log::error!("module {id}: panic in the stream close hook");
            }
        }
    }
}

/// `hitechcloud-edge list-modules`.
pub fn list_modules() -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let core = builtin::all().count();
    let _ = writeln!(o, "edge-api {}", edge_api::API_VERSION);
    let _ = writeln!(o, "core\t{}\t{core} directives", env!("CARGO_PKG_VERSION"));
    for m in compiled() {
        let i = m.module.info();
        let names: Vec<&str> = m.module.directives().iter().map(|d| d.name).collect();
        let _ = writeln!(o, "{}\t{}\tapi {}\tcrate {}\t{}\t{}", i.id, i.version, i.api, m.krate, i.description, names.join(" "));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    fn check(src: &str, policy: UnknownPolicy) -> Report {
        let tree = parse_text(src, "t", std::path::Path::new("/tmp")).unwrap();
        Registry::new(Vec::new()).unwrap().check(&tree, policy)
    }

    #[test]
    fn unknown_directives_warn_with_suggestion() {
        let r = check(
            "events { worker_connections 1024; }
             http {
               sendfile on; secure_link $arg_s;
               map $x $y { default 1; bot 2; }
               server { listen 80; location / { proxy_cache_lockk on; proxy_pass http://a; } }
               upstream a { server 127.0.0.1:1; zone a 64k; }
             }",
            UnknownPolicy::Warn,
        );
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(r.warnings[0].starts_with("directive \"secure_link\" is not implemented in t:3"), "{}", r.warnings[0]);
        assert_eq!(r.warnings[1], "unknown directive \"proxy_cache_lockk\" in t:5 (did you mean \"proxy_cache_lock\"?); ignored");
        assert_eq!(r.no_effect.get("sendfile"), Some(&1));
        assert_eq!(r.no_effect.get("worker_connections"), Some(&1));
        let strict = check("http { server { foo_bar 1; } }", UnknownPolicy::Error);
        assert_eq!(strict.errors, ["unknown directive \"foo_bar\" in t:1"]);
        assert!(check("http { server { foo_bar 1; } }", UnknownPolicy::Ignore).warnings.is_empty());
    }

    #[test]
    fn context_warnings_for_core_directives() {
        let r = check("http { server { listen 80; location / { listen 81; } } }", UnknownPolicy::Warn);
        assert_eq!(r.warnings, ["\"listen\" directive is not allowed in location context in t:1"]);
    }

    #[test]
    fn edit_distance() {
        assert_eq!(distance("gzip_typs", "gzip_types"), 1);
        assert_eq!(distance("abc", "abc"), 0);
        assert_eq!(distance("", "ab"), 2);
    }
}
