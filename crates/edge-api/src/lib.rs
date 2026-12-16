//! Module API of hitechcloud-edge.
//!
//! A *module* is a Rust crate compiled into the edge binary (statically: there is no run-time loading of native
//! code). It declares the configuration directives it owns ([`DirectiveSpec`]), turns them into typed, pre-compiled
//! values when the configuration is loaded ([`Module::provision`], [`Instance::hooks`]) and runs request hooks
//! ([`Hooks`]) on the locations where its directives appear. Requests of locations without module directives pay
//! nothing for the module system.
//!
//! The API does not expose Pingora or the edge's internal types: a request is seen through [`Exchange`], a response
//! header through [`ResponseHeaders`], the configuration through [`ConfigDirective`] and [`Scope`].
//!
//! A module crate exports a constructor that the generated module table calls:
//!
//! ```
//! use edge_api::*;
//!
//! struct Hello;
//!
//! impl Module for Hello {
//!     fn info(&self) -> ModuleInfo {
//!         ModuleInfo::new("http.middleware.hello", env!("CARGO_PKG_VERSION"), "adds a greeting header")
//!     }
//!     fn directives(&self) -> &'static [DirectiveSpec] {
//!         const D: &[DirectiveSpec] = &[DirectiveSpec::new("hello", Contexts::HTTP_SERVER_LOCATION, Arity::Exact(1))];
//!         D
//!     }
//!     fn provision(&self, _cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
//!         Ok(Box::new(HelloInstance))
//!     }
//! }
//!
//! struct HelloInstance;
//!
//! impl Instance for HelloInstance {
//!     fn hooks(&self, scope: &Scope) -> Result<Option<std::sync::Arc<dyn Hooks>>, ConfigError> {
//!         Ok(scope.get("hello").map(|d| std::sync::Arc::new(Greeting(d.args[0].clone())) as std::sync::Arc<dyn Hooks>))
//!     }
//! }
//!
//! struct Greeting(String);
//!
//! #[async_trait::async_trait]
//! impl Hooks for Greeting {
//!     fn on_response_headers(&self, _x: &mut dyn Exchange, resp: &mut dyn ResponseHeaders) {
//!         resp.append("X-Hello", &self.0);
//!     }
//! }
//!
//! pub fn module() -> Box<dyn Module> {
//!     Box::new(Hello)
//! }
//! # assert_eq!(module().info().id, "http.middleware.hello");
//! ```
//!
//! # Stability
//!
//! `edge-api` follows semantic versioning independently of the edge. While it is 0.x, a minor version may change the
//! API (listed in the edge's release notes); [`API_VERSION`] records the version a module was built against. Trait
//! methods added later always get a default implementation.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

pub use async_trait::async_trait;

/// Version of this API (major, minor).
pub const API_VERSION: ApiVersion = ApiVersion { major: 0, minor: 1 };

/// Version of the module API a module was built against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApiVersion {
    /// Incompatible changes.
    pub major: u16,
    /// Compatible additions (for 0.x: may change the API).
    pub minor: u16,
}

impl fmt::Display for ApiVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Identity of a module (shown by `hitechcloud-edge list-modules`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModuleInfo {
    /// Namespaced identifier, e.g. `http.middleware.headers`, `tls.dns.cloudflare`.
    pub id: &'static str,
    /// Version of the module crate.
    pub version: &'static str,
    /// API version the module was built against.
    pub api: ApiVersion,
    /// One line of description.
    pub description: &'static str,
}

impl ModuleInfo {
    /// Module identity built against this [`API_VERSION`].
    pub const fn new(id: &'static str, version: &'static str, description: &'static str) -> ModuleInfo {
        ModuleInfo { id, version, api: API_VERSION, description }
    }
}

/// Configuration levels where a directive may appear (a bit set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Contexts(u16);

impl Contexts {
    /// Top level of the configuration file.
    pub const MAIN: Contexts = Contexts(1);
    /// `http { }`.
    pub const HTTP: Contexts = Contexts(1 << 1);
    /// `server { }` inside `http`.
    pub const SERVER: Contexts = Contexts(1 << 2);
    /// `location { }` (also nested and named locations).
    pub const LOCATION: Contexts = Contexts(1 << 3);
    /// `if ( ) { }` inside a server or a location.
    pub const IF: Contexts = Contexts(1 << 4);
    /// `upstream { }`.
    pub const UPSTREAM: Contexts = Contexts(1 << 5);
    /// `events { }`.
    pub const EVENTS: Contexts = Contexts(1 << 6);
    /// `limit_except { }`.
    pub const LIMIT_EXCEPT: Contexts = Contexts(1 << 7);
    /// `stream { }` (TCP/UDP proxy). Added in edge-api 0.1.2.
    pub const STREAM: Contexts = Contexts(1 << 8);
    /// `server { }` inside `stream`. Added in edge-api 0.1.2.
    pub const STREAM_SERVER: Contexts = Contexts(1 << 9);
    /// `upstream { }` inside `stream`. Added in edge-api 0.1.2.
    pub const STREAM_UPSTREAM: Contexts = Contexts(1 << 10);
    /// http, server and location: the usual inherited directive.
    pub const HTTP_SERVER_LOCATION: Contexts = Contexts(Self::HTTP.0 | Self::SERVER.0 | Self::LOCATION.0);
    /// Any level.
    pub const ANY: Contexts = Contexts(u16::MAX);

    /// Both sets.
    pub const fn union(self, o: Contexts) -> Contexts {
        Contexts(self.0 | o.0)
    }

    /// Whether every level of `o` is in this set.
    pub const fn contains(self, o: Contexts) -> bool {
        self.0 & o.0 == o.0
    }

    /// Name of a single level (configuration messages).
    pub fn name(self) -> &'static str {
        match self {
            Contexts::MAIN => "main",
            Contexts::HTTP => "http",
            Contexts::SERVER => "server",
            Contexts::LOCATION => "location",
            Contexts::IF => "if",
            Contexts::UPSTREAM => "upstream",
            Contexts::EVENTS => "events",
            Contexts::LIMIT_EXCEPT => "limit_except",
            Contexts::STREAM => "stream",
            Contexts::STREAM_SERVER => "stream server",
            Contexts::STREAM_UPSTREAM => "stream upstream",
            _ => "several",
        }
    }
}

/// Number of arguments a directive takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arity {
    /// Exactly n.
    Exact(usize),
    /// Between min and max (inclusive).
    Range(usize, usize),
    /// At least n.
    AtLeast(usize),
    /// Not checked.
    Any,
}

impl Arity {
    /// Whether `n` arguments are accepted.
    pub const fn accepts(self, n: usize) -> bool {
        match self {
            Arity::Exact(x) => n == x,
            Arity::Range(a, b) => n >= a && n <= b,
            Arity::AtLeast(a) => n >= a,
            Arity::Any => true,
        }
    }
}

/// What a block directive contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    /// Not a block (`name args;`).
    None,
    /// A block of directives (checked against the registry, e.g. `server { }`).
    Directives,
    /// A block of data entries that are not directives (e.g. the `key value;` lines of `map { }`).
    Data,
}

/// How the edge supports a directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// Implemented.
    Supported,
    /// Accepted for compatibility; the edge reaches the same goal differently (e.g. buffer sizes): silent.
    NoEffect,
    /// Accepted but not implemented although it changes behaviour: a warning at load time.
    Unsupported,
}

/// A directive owned by a module or by the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirectiveSpec {
    /// Name, e.g. `add_header`.
    pub name: &'static str,
    /// Levels where it may appear.
    pub contexts: Contexts,
    /// Number of arguments.
    pub args: Arity,
    /// Block kind.
    pub block: Block,
    /// Level of support.
    pub support: Support,
}

impl DirectiveSpec {
    /// A supported directive that is not a block.
    pub const fn new(name: &'static str, contexts: Contexts, args: Arity) -> DirectiveSpec {
        DirectiveSpec { name, contexts, args, block: Block::None, support: Support::Supported }
    }

    /// The same directive as a block of directives (`with_block(Block::Directives)`) or of data.
    pub const fn with_block(mut self, block: Block) -> DirectiveSpec {
        self.block = block;
        self
    }

    /// The same directive with another level of support.
    pub const fn with_support(mut self, support: Support) -> DirectiveSpec {
        self.support = support;
        self
    }
}

/// A configuration directive as written (after `include` expansion).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDirective {
    /// Name.
    pub name: String,
    /// Arguments, quotes removed; variables (`$x`) are not expanded.
    pub args: Vec<String>,
    /// Directives of its block (empty if it is not a block).
    pub children: Vec<ConfigDirective>,
    /// File and line, for messages.
    pub file: Arc<str>,
    /// Line in `file`.
    pub line: usize,
}

impl ConfigDirective {
    /// Argument `i`.
    pub fn arg(&self, i: usize) -> Option<&str> {
        self.args.get(i).map(String::as_str)
    }

    /// A configuration error pointing at this directive.
    pub fn error(&self, msg: impl fmt::Display) -> ConfigError {
        ConfigError(format!("{msg} in {}:{}", self.file, self.line))
    }
}

/// Configuration levels in effect at one point (a server or a location), innermost first.
///
/// Inheritance follows the classic rule: the innermost level that has a directive supplies all of its occurrences.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    levels: &'a [&'a [ConfigDirective]],
}

impl<'a> Scope<'a> {
    /// Levels innermost first (location chain innermost first, then server, then http).
    pub fn new(levels: &'a [&'a [ConfigDirective]]) -> Scope<'a> {
        Scope { levels }
    }

    /// All occurrences of `name` at the innermost level that has it.
    pub fn all(&self, name: &str) -> Vec<&'a ConfigDirective> {
        for l in self.levels {
            let v: Vec<&ConfigDirective> = l.iter().filter(|d| d.name == name).collect();
            if !v.is_empty() {
                return v;
            }
        }
        Vec::new()
    }

    /// The first occurrence of `name` at the innermost level that has it.
    pub fn get(&self, name: &str) -> Option<&'a ConfigDirective> {
        self.levels.iter().find_map(|l| l.iter().find(|d| d.name == name))
    }

    /// Directives of the innermost level only (this server or location).
    pub fn own(&self) -> &'a [ConfigDirective] {
        self.levels.first().copied().unwrap_or(&[])
    }
}

/// What [`Module::provision`] sees of the configuration.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProvisionCx<'a> {
    /// Top-level directives (outside `http`).
    pub main: &'a [ConfigDirective],
    /// Directives of `http { }` (servers excluded).
    pub http: &'a [ConfigDirective],
    /// Directory of the main configuration file (relative paths).
    pub conf_dir: &'a str,
    /// `-t` run: check only, do not start background work or touch external systems.
    pub check_only: bool,
}

impl<'a> ProvisionCx<'a> {
    /// Builds the provisioning context (used by the edge and by module tests).
    pub fn new(main: &'a [ConfigDirective], http: &'a [ConfigDirective], conf_dir: &'a str, check_only: bool) -> ProvisionCx<'a> {
        ProvisionCx { main, http, conf_dir, check_only }
    }
}

/// A configuration error (the configuration is refused).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// A module: identity, owned directives and provisioning.
pub trait Module: Send + Sync + 'static {
    /// Identity.
    fn info(&self) -> ModuleInfo;

    /// Directives owned by the module (unknown names are reported by the configuration check).
    fn directives(&self) -> &'static [DirectiveSpec] {
        &[]
    }

    /// Called once per configuration load, after the directives were checked against
    /// [`Module::directives`]. Returns the module's compiled state.
    fn provision(&self, cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError>;

    /// A DNS provider of this module for `acme_dns <name> key=value…;` (ACME DNS-01). `None`: the module has no
    /// provider of that name.
    fn dns_provider(&self, name: &str, params: &[(String, String)]) -> Option<Result<Box<dyn DnsProvider>, ConfigError>> {
        let _ = (name, params);
        None
    }
}

/// The compiled state of a module for one configuration.
pub trait Instance: Send + Sync + 'static {
    /// Hooks for a server (when no location matches) or a location, compiled once at load time. `None` = the
    /// module does nothing there (no cost per request).
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let _ = scope;
        Ok(None)
    }
    /// An event of the edge's event bus (certificates, upstream peers, configuration), delivered in order from a
    /// background task of the serving process. Must not block: spawn work that takes time. Added in edge-api 0.1.2.
    fn on_event(&self, event: &Event) {
        let _ = event;
    }
    /// Hooks for a stream (TCP/UDP) server, compiled once at load time from its directives (`scope`: the server
    /// block, then the `stream` block). `None` = the module does nothing there. Added in edge-api 0.1.3.
    fn stream_hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn StreamHooks>>, ConfigError> {
        let _ = scope;
        Ok(None)
    }
}

/// A stream (layer 4) session as module hooks see it. Added in edge-api 0.1.3.
pub trait StreamSession: Send {
    /// Client address (from the PROXY protocol header when the listener accepts one).
    fn client_addr(&self) -> SocketAddr;
    /// Local address of the accepted connection.
    fn local_addr(&self) -> SocketAddr;
    /// `TCP` or `UDP`.
    fn protocol(&self) -> &str;
    /// Server name of the client's TLS ClientHello (`ssl_preread`) or of the terminated TLS session, else empty.
    fn server_name(&self) -> &str;
    /// A stream variable (`$remote_addr`, `$ssl_preread_server_name`, a `map` / `geo` variable…).
    fn var(&mut self, name: &str) -> Option<String>;
    /// Sets a variable of the session (read by `proxy_pass $name`, `map`, logs). Names without `$`.
    fn set_var(&mut self, name: &str, value: &str);
}

/// Outcome of [`StreamHooks::on_stream_connect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamFlow {
    /// Go on (next module, then the proxy).
    Continue,
    /// Close the session (logged with status 403).
    Reject,
}

/// Hooks of a module for stream sessions. Every method has a default that does nothing. A panic is caught: the
/// session is closed and `hitechcloud_edge_module_panics_total{module}` counts it. Added in edge-api 0.1.3.
#[async_trait]
pub trait StreamHooks: Send + Sync + 'static {
    /// After `allow`/`deny`, the connection limits and `ssl_preread`, before the upstream is chosen.
    async fn on_stream_connect(&self, s: &mut dyn StreamSession) -> StreamFlow {
        let _ = s;
        StreamFlow::Continue
    }

    /// The session ended: its status (200, 400, 403, 500, 502, 503) and the bytes received from and sent to the
    /// client.
    fn on_stream_close(&self, s: &mut dyn StreamSession, status: u16, received: u64, sent: u64) {
        let _ = (s, status, received, sent);
    }
}

/// An event of the edge's internal bus (see [`Instance::on_event`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Event {
    /// Type: `cert.issued`, `cert.renewed`, `cert.failed`, `upstream.peer_up`, `upstream.peer_down`,
    /// `config.reloaded`, `config.failed` (more may be added).
    pub kind: String,
    /// Sequence number in the process.
    pub id: u64,
    /// The whole event as JSON (`{"id":…,"type":…,"time":…,"pid":…,"data":{…}}`).
    pub json: String,
}

impl Event {
    /// Builds an event (used by the edge and by module tests).
    pub fn new(kind: impl Into<String>, id: u64, json: impl Into<String>) -> Event {
        Event { kind: kind.into(), id, json: json.into() }
    }
}

/// A response produced by a hook instead of the location's content.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Header fields (added to the response; `Content-Length` is set by the edge).
    pub headers: Vec<(String, String)>,
    /// Body (empty: the edge's default page for error statuses).
    pub body: Vec<u8>,
}

impl Response {
    /// A response with a status and no body.
    pub fn status(status: u16) -> Response {
        Response { status, ..Default::default() }
    }

    /// Adds a header field.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Response {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the body.
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Response {
        self.body = body.into();
        self
    }
}

/// Outcome of a request hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flow {
    /// Go on with the next hook, then the location's content.
    Continue,
    /// Answer with this response (`error_page` applies to bodiless error statuses).
    Respond(Response),
}

/// A request as seen by hooks.
pub trait Exchange: Send {
    /// Method (`GET`…).
    fn method(&self) -> &str;
    /// Current URI path (normalized, decoded; changes with rewrites).
    fn uri(&self) -> &str;
    /// Query string without `?`.
    fn query(&self) -> &str;
    /// Host of the request (port removed).
    fn host(&self) -> &str;
    /// `http` or `https`.
    fn scheme(&self) -> &str;
    /// Client address (after the real IP rules).
    fn client_addr(&self) -> SocketAddr;
    /// First value of a request header (case-insensitive name).
    fn request_header(&self, name: &str) -> Option<&str>;
    /// All request header fields in order.
    fn request_headers(&self) -> Vec<(&str, &str)>;
    /// A configuration variable without `$` (`host`, `cookie_x`, `arg_y`, map/geo variables …).
    fn var(&mut self, name: &str) -> Option<String>;
    /// Evaluates a string with `$variables`, like a directive argument.
    fn eval(&mut self, template: &str) -> String;
    /// Adds a header field to the response that will be sent (any status).
    fn add_response_header(&mut self, name: &str, value: &str);
    /// Replaces a request header field for the rest of the processing: variables (`$http_…`), the request sent to
    /// the upstream and FastCGI parameters. An empty value removes the field.
    fn set_request_header(&mut self, name: &str, value: &str) {
        let _ = (name, value);
    }
    /// Sets a request variable (name without `$`), visible to the configuration after the hook (`$name` in
    /// `proxy_set_header`, `add_header`, log formats…). Added in edge-api 0.1.1.
    fn set_var(&mut self, name: &str, value: &str) {
        let _ = (name, value);
    }
    /// Per-request storage of a module, shared by its hooks of the same request (from `on_access` to
    /// `on_response_headers`), keyed by the module's id; dropped with the request. `None` when the edge offers no
    /// storage. Added in edge-api 0.1.2.
    fn slot(&mut self, module: &'static str) -> Option<&mut Option<Box<dyn std::any::Any + Send + Sync>>> {
        let _ = module;
        None
    }
}

/// Header fields of the response being sent.
pub trait ResponseHeaders {
    /// Status code.
    fn status(&self) -> u16;
    /// First value of a field.
    fn get(&self, name: &str) -> Option<String>;
    /// Replaces every value of a field.
    fn set(&mut self, name: &str, value: &str);
    /// Adds a value.
    fn append(&mut self, name: &str, value: &str);
    /// Removes a field.
    fn remove(&mut self, name: &str);
    /// Every field in order (lowercase names). Empty when the edge does not provide it. Added in edge-api 0.1.2.
    fn all(&self) -> Vec<(String, String)> {
        Vec::new()
    }
}

/// Request hooks of a module at one server or location. Every method has a default that does nothing.
///
/// Hooks must not block (use `tokio::task::spawn_blocking` for blocking work). A panic is caught: the request gets
/// 500 and `hitechcloud_edge_module_panics_total{module}` counts it.
#[async_trait]
pub trait Hooks: Send + Sync + 'static {
    /// After the location is chosen and the built-in access checks (`allow`/`deny`, `auth_basic`, limits) passed,
    /// before the content (proxy, FastCGI, static files). May answer instead.
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        let _ = x;
        Flow::Continue
    }

    /// Final header fields of every response of this scope (proxied, static, error pages, `return`).
    fn on_response_headers(&self, x: &mut dyn Exchange, resp: &mut dyn ResponseHeaders) {
        let _ = (x, resp);
    }

    /// Whether the hook wants the whole request body ([`Hooks::on_request_body`]): `Some(limit)` = the edge reads the
    /// body completely before the content phase, at most `limit` bytes (a larger body is answered with 413). The
    /// request is then passed upstream with the (possibly changed) body and a recomputed `Content-Length`.
    fn request_body_limit(&self) -> Option<usize> {
        None
    }

    /// The complete request body, after [`Hooks::on_access`] (only when [`Hooks::request_body_limit`] is `Some`). The
    /// hook may change it in place or answer instead.
    async fn on_request_body(&self, x: &mut dyn Exchange, body: &mut Vec<u8>) -> Flow {
        let _ = (x, body);
        Flow::Continue
    }

    /// Called once per response right after [`Hooks::on_response_headers`]. `has_body` is false for responses that
    /// carry no body (`HEAD`, 1xx, 204, 304). A returned filter receives the whole response body once it is complete
    /// (the `Content-Length` header is removed: the body is sent chunked or framed by HTTP/2 and HTTP/3).
    fn response_body(&self, x: &mut dyn Exchange, has_body: bool) -> Option<Box<dyn BodyFilter>> {
        let _ = (x, has_body);
        None
    }

    /// Whether [`Hooks::on_upstream_response`] must run in this scope. When a hook of the scope returns true, the
    /// edge proxies through its buffered path there (the request body is read before the upstream is contacted,
    /// as with `proxy_intercept_errors`). Added in edge-api 0.1.4.
    fn upstream_response_hook(&self) -> bool {
        false
    }

    /// The response header of the upstream of a proxied request (`proxy_pass`, `grpc_pass`), before the edge's own
    /// header processing (`proxy_hide_header`, `add_header`, [`Hooks::on_response_headers`]); only called when
    /// [`Hooks::upstream_response_hook`] is true. Unlike [`Hooks::on_response_headers`] it may wait (an external
    /// call). It may change the header fields, or answer instead: [`Flow::Respond`] discards the upstream response.
    /// Not called for responses served from `proxy_cache` or produced by the edge (static files, `return`, error
    /// pages). Added in edge-api 0.1.4.
    async fn on_upstream_response(&self, x: &mut dyn Exchange, resp: &mut (dyn ResponseHeaders + Send)) -> Flow {
        let _ = (x, resp);
        Flow::Continue
    }
}

/// A filter over one complete response body (see [`Hooks::response_body`]).
pub trait BodyFilter: Send + 'static {
    /// Largest body the filter accepts. A longer body is passed on unchanged and [`BodyFilter::on_overflow`] is
    /// called instead of [`BodyFilter::on_body`].
    fn limit(&self) -> usize {
        1 << 20
    }

    /// The complete body; may be changed in place.
    fn on_body(&mut self, body: &mut Vec<u8>);

    /// The body exceeded [`BodyFilter::limit`] and was passed on unchanged.
    fn on_overflow(&mut self) {}
}

/// A DNS provider for ACME DNS-01 challenges: creates and deletes the `_acme-challenge` TXT records.
///
/// Implemented by the edge for its built-in providers; a module adds providers with [`Module::dns_provider`].
#[async_trait]
pub trait DnsProvider: Send + Sync + 'static {
    /// Creates the TXT record `name` (fully qualified, without the trailing dot, e.g. `_acme-challenge.example.com`)
    /// with `value`. Returns an identifier given back to [`DnsProvider::cleanup`].
    async fn present(&self, name: &str, value: &str) -> Result<String, String>;
    /// Deletes the record created by [`DnsProvider::present`].
    async fn cleanup(&self, name: &str, value: &str, id: &str) -> Result<(), String>;
    /// How long to wait after `present` before asking the CA to validate (propagation to the authoritative
    /// servers); `acme_dns_propagation` overrides it.
    fn propagation(&self) -> std::time::Duration {
        std::time::Duration::from_secs(30)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str, args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: name.into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn scope_inheritance() {
        let http = [d("a", &["h"]), d("b", &["h1"]), d("b", &["h2"])];
        let server = [d("b", &["s"])];
        let loc: [ConfigDirective; 0] = [];
        let levels: [&[ConfigDirective]; 3] = [&loc, &server, &http];
        let s = Scope::new(&levels);
        assert_eq!(s.get("a").unwrap().args, ["h"]);
        assert_eq!(s.all("b").len(), 1, "innermost level with the directive wins");
        assert!(s.get("c").is_none() && s.own().is_empty());
    }

    #[test]
    fn arity_and_contexts() {
        assert!(Arity::Range(1, 2).accepts(2) && !Arity::Exact(1).accepts(0) && Arity::AtLeast(1).accepts(9));
        let c = Contexts::HTTP_SERVER_LOCATION;
        assert!(c.contains(Contexts::SERVER) && !c.contains(Contexts::IF) && Contexts::ANY.contains(Contexts::UPSTREAM));
        assert_eq!(Contexts::LOCATION.name(), "location");
        assert_eq!(API_VERSION.to_string(), "0.1");
    }

    #[test]
    fn response_builder() {
        let r = Response::status(403).header("X-A", "1").body("no");
        assert_eq!((r.status, r.headers.len(), r.body.as_slice()), (403, 1, b"no".as_slice()));
    }
}
