//! classic request phases up to the content handler: server rewrite → find location → location rewrite (with
//! `rewrite … last` re-search) → result. Also `error_page` (internal redirect / named location / redirect).
//!
//! Rewrite-module directives (`set`, `rewrite`, `return`, `if`, `break`) are compiled into [`Script`]s at load time.
//! An `if` that matches inside a location becomes the request's configuration level (classic "if pseudo-location"):
//! its non-rewrite directives override the location's, everything else is inherited.

use std::collections::HashMap;
use std::sync::Arc;

use super::request::Ctx;
use super::vars::{Cond, Template};
use crate::conf::model::{Location, Server};
use crate::conf::parse::Directive;
use crate::conf::pattern::Pattern;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RwFlag {
    None,
    Last,
    Break,
    Redirect,
    Permanent,
}

#[derive(Debug)]
pub enum Op {
    Set(String, Template),
    Rewrite(Pattern, Template, RwFlag, Arc<Directive>),
    Return(u16, Option<Template>),
    If(Cond, Script, Arc<Directive>),
    Break,
}

#[derive(Debug, Default)]
pub struct Script(pub Vec<Op>);

impl Script {
    pub fn compile(ds: &[Directive]) -> Result<Script, String> {
        let mut ops = Vec::new();
        for d in ds {
            match d.name.as_str() {
                "set" => {
                    let (Some(v), Some(val)) = (d.arg(0), d.arg(1)) else {
                        return Err(format!("invalid number of arguments in \"set\" in {}", d.at()));
                    };
                    let v = v.strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{v}\" in {}", d.at()))?;
                    ops.push(Op::Set(v.to_string(), Template::new(val)));
                }
                "rewrite" => {
                    let (Some(re), Some(rep)) = (d.arg(0), d.arg(1)) else {
                        return Err(format!("invalid number of arguments in \"rewrite\" in {}", d.at()));
                    };
                    let flag = match d.arg(2) {
                        None => RwFlag::None,
                        Some("last") => RwFlag::Last,
                        Some("break") => RwFlag::Break,
                        Some("redirect") => RwFlag::Redirect,
                        Some("permanent") => RwFlag::Permanent,
                        Some(f) => return Err(format!("invalid parameter \"{f}\" in {}", d.at())),
                    };
                    let p = Pattern::new(re, false).map_err(|e| format!("{e} in {}", d.at()))?;
                    ops.push(Op::Rewrite(p, Template::new(rep), flag, Arc::new(Directive { block: None, ..d.clone() })));
                }
                "return" => {
                    let (code, text) = match d.args.as_slice() {
                        [c] if c.parse::<u16>().is_ok() => (c.parse().expect("checked"), None),
                        [c, t] => (c.parse::<u16>().map_err(|_| format!("invalid return code \"{c}\" in {}", d.at()))?, Some(Template::new(t))),
                        // `return URL;` = 302
                        [u] => (302, Some(Template::new(u))),
                        _ => return Err(format!("invalid number of arguments in \"return\" in {}", d.at())),
                    };
                    ops.push(Op::Return(code, text));
                }
                "if" => {
                    let cond = Cond::parse(d)?;
                    let inner = Script::compile(d.children())?;
                    ops.push(Op::If(cond, inner, Arc::new(d.clone())));
                }
                "break" => ops.push(Op::Break),
                _ => {}
            }
        }
        Ok(Script(ops))
    }
}

/// Directives that belong to the rewrite module (not inherited through scopes).
pub fn is_rewrite_directive(name: &str) -> bool {
    matches!(name, "set" | "rewrite" | "return" | "if" | "break" | "rewrite_log" | "uninitialized_variable_warn")
}

/// Compiled scripts of every server/location, keyed by the Arc pointer.
#[derive(Debug, Default)]
pub struct Scripts {
    servers: HashMap<usize, Script>,
    locations: HashMap<usize, Script>,
}

impl Scripts {
    pub fn build(servers: &[Arc<Server>]) -> Result<Scripts, String> {
        let mut s = Scripts::default();
        fn walk(s: &mut Scripts, l: &Arc<Location>) -> Result<(), String> {
            s.locations.insert(Arc::as_ptr(l) as usize, Script::compile(&l.directives)?);
            for c in &l.children {
                walk(s, c)?;
            }
            Ok(())
        }
        for srv in servers {
            s.servers.insert(Arc::as_ptr(srv) as usize, Script::compile(&srv.directives)?);
            for l in srv.locations.iter().chain(srv.named.values()) {
                walk(&mut s, l)?;
            }
        }
        Ok(s)
    }

    fn server(&self, s: &Arc<Server>) -> Option<&Script> {
        self.servers.get(&(Arc::as_ptr(s) as usize))
    }

    fn location(&self, l: &Arc<Location>) -> Option<&Script> {
        self.locations.get(&(Arc::as_ptr(l) as usize))
    }
}

/// Effective configuration levels for the request, innermost first: [if block] → location chain → server → http.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub if_block: Option<Arc<Directive>>,
    pub chain: Vec<Arc<Location>>,
}

impl Scope {
    /// classic merge rule: the innermost level that has `name` wins and supplies all of its occurrences.
    pub fn get<'a>(&'a self, ctx: &'a Ctx, name: &str) -> Vec<&'a Directive> {
        let pick = |ds: &'a [Directive]| -> Vec<&'a Directive> { ds.iter().filter(|d| d.name == name).collect() };
        if let Some(i) = &self.if_block {
            let v = pick(i.children());
            if !v.is_empty() {
                return v;
            }
        }
        for l in self.chain.iter().rev() {
            let v = pick(&l.directives);
            if !v.is_empty() {
                return v;
            }
        }
        let v = pick(&ctx.server.directives);
        if !v.is_empty() {
            return v;
        }
        pick(&ctx.rt.http.directives)
    }

    pub fn first<'a>(&'a self, ctx: &'a Ctx, name: &str) -> Option<&'a Directive> {
        self.get(ctx, name).into_iter().next()
    }

    pub fn location(&self) -> Option<&Arc<Location>> {
        self.chain.last()
    }
}

/// Outcome of the rewrite/location phases.
#[derive(Debug)]
pub enum Decision {
    /// Respond directly (return / redirect / error without body).
    Respond { status: u16, body: Option<String>, location: Option<String> },
    /// `return 444`: close the connection without a response.
    Close,
    /// Run the content phase with this configuration scope.
    Content(Scope),
}

enum Flow {
    Next,
    Stop,
    Relocate,
    Done(Decision),
}

const MAX_CYCLES: u8 = 10;

fn is_redirect_code(c: u16) -> bool {
    matches!(c, 301 | 302 | 303 | 307 | 308)
}

/// Applies a rewrite replacement to the context. Returns Some(redirect decision) for external redirects.
fn apply_rewrite(ctx: &mut Ctx, new: String, flag: RwFlag) -> Option<Decision> {
    let external = new.starts_with("http://") || new.starts_with("https://");
    if external || matches!(flag, RwFlag::Redirect | RwFlag::Permanent) {
        let mut url = new.clone();
        // Args are appended unless the replacement ends with "?" (then it is stripped).
        if let Some(stripped) = url.strip_suffix('?') {
            url = stripped.to_string();
        } else if !ctx.args.is_empty() {
            url.push(if url.contains('?') { '&' } else { '?' });
            url.push_str(&ctx.args);
        }
        let status = if flag == RwFlag::Permanent { 301 } else { 302 };
        return Some(Decision::Respond { status, body: None, location: Some(url) });
    }
    let (path, q) = match new.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (new, None),
    };
    ctx.uri = path;
    if let Some(q) = q {
        let ends_q = q.is_empty();
        if ends_q {
            ctx.args.clear();
        } else if ctx.args.is_empty() {
            ctx.args = q;
        } else {
            ctx.args = format!("{q}&{}", ctx.args);
        }
    }
    None
}

fn run_script(ctx: &mut Ctx, script: &Script, in_location: bool, scope: &mut Scope) -> Flow {
    for op in &script.0 {
        match op {
            Op::Set(n, t) => {
                let v = t.eval(ctx);
                ctx.vars.insert(n.clone(), v);
            }
            Op::Rewrite(p, rep, flag, _) => {
                let Some(caps) = p.captures(&ctx.uri) else { continue };
                ctx.caps = Some(caps);
                let new = rep.eval(ctx);
                if let Some(d) = apply_rewrite(ctx, new, *flag) {
                    return Flow::Done(d);
                }
                match flag {
                    RwFlag::Last if in_location => return Flow::Relocate,
                    RwFlag::Last | RwFlag::Break => return Flow::Stop,
                    _ => {}
                }
            }
            Op::Return(code, text) => {
                let code = *code;
                if code == 444 {
                    return Flow::Done(Decision::Close);
                }
                let t = text.as_ref().map(|t| t.eval(ctx));
                return Flow::Done(if is_redirect_code(code) {
                    Decision::Respond { status: code, body: None, location: t }
                } else {
                    Decision::Respond { status: code, body: t, location: None }
                });
            }
            Op::If(cond, inner, decl) => {
                let (ok, caps) = cond.eval(ctx);
                if !ok {
                    continue;
                }
                if caps.is_some() {
                    ctx.caps = caps;
                }
                if in_location {
                    scope.if_block = Some(decl.clone());
                }
                match run_script(ctx, inner, in_location, scope) {
                    Flow::Next => {}
                    other => return other,
                }
            }
            Op::Break => return Flow::Stop,
        }
    }
    Flow::Next
}

/// Runs the phases for the current ctx.uri from the server rewrite phase (fresh request or internal redirect).
pub fn process(ctx: &mut Ctx) -> Decision {
    let rt = ctx.rt.clone();
    let server = ctx.server.clone();
    let mut scope = Scope::default();
    let original_uri = ctx.uri.clone();
    if let Some(s) = rt.scripts.server(&server) {
        if let Flow::Done(d) = run_script(ctx, s, false, &mut scope) {
            return d;
        }
    }
    // A URI changed by `rewrite` (server level or `last` in a location) may reach `internal` locations.
    let mut rewritten = ctx.uri != original_uri;
    for _ in 0..MAX_CYCLES {
        let chain = server.find_location(&ctx.uri);
        if chain.last().is_some_and(|l| l.internal) && !ctx.internal && !rewritten {
            return Decision::Respond { status: 404, body: None, location: None };
        }
        if let Some(last) = chain.last() {
            if let Some(p) = &last.regex {
                if let Some(c) = p.captures(&ctx.uri) {
                    ctx.caps = Some(c);
                }
            }
        }
        scope = Scope { if_block: None, chain };
        let flow = match scope.location().and_then(|l| rt.scripts.location(l)) {
            Some(script) => run_script(ctx, script, true, &mut scope),
            None => Flow::Next,
        };
        match flow {
            Flow::Done(d) => {
                ctx.scope_hint = Some(scope);
                return d;
            }
            Flow::Relocate => {
                rewritten = true;
                continue;
            }
            Flow::Next | Flow::Stop => return Decision::Content(scope),
        }
    }
    Decision::Respond { status: 500, body: None, location: None }
}

/// Runs a named location (`@name`): its rewrite phase then content; no location search.
pub fn process_named(ctx: &mut Ctx, name: &str) -> Decision {
    let rt = ctx.rt.clone();
    let Some(loc) = ctx.server.named.get(name).cloned() else {
        return Decision::Respond { status: 500, body: None, location: None };
    };
    let mut scope = Scope { if_block: None, chain: vec![loc.clone()] };
    match rt.scripts.location(&loc).map(|s| run_script(ctx, s, true, &mut scope)) {
        Some(Flow::Done(d)) => {
            ctx.scope_hint = Some(scope);
            d
        }
        Some(Flow::Relocate) => process(ctx),
        _ => Decision::Content(scope),
    }
}

/// `error_page` handling for `status` in `scope`. None = no error_page applies (send the status as is).
/// Some((status override, decision)) = the internal redirect / redirect to perform.
pub fn error_page(ctx: &mut Ctx, scope: &Scope, status: u16) -> Option<(Option<u16>, Decision)> {
    if ctx.redirects >= MAX_CYCLES {
        return None;
    }
    // An error_page that ran in a location with `recursive_error_pages off` blocks later ones. The flag is decided
    // where the first error_page runs (so `recursive_error_pages on` + `error_page 418 = @named` lets the named
    // location use its own error_page), matching the reference behaviour.
    if ctx.vars.contains_key("\0error_page") {
        return None;
    }
    let recursive = scope.first(ctx, "recursive_error_pages").and_then(|d| d.arg(0)) == Some("on");
    let target = scope.get(ctx, "error_page").into_iter().find_map(|d| {
        let n = d.args.len();
        if n < 2 {
            return None;
        }
        let (codes, rest) = d.args.split_at(n - 1);
        let (codes, over) = match codes.last().map(String::as_str) {
            Some(o) if o.starts_with('=') => (&codes[..codes.len() - 1], Some(o[1..].to_string())),
            _ => (codes, None),
        };
        if codes.iter().any(|c| c.parse::<u16>().ok() == Some(status)) {
            Some((over, rest[0].clone()))
        } else {
            None
        }
    })?;
    let (over, uri) = target;
    let over_code: Option<u16> = match over.as_deref() {
        Some("") => None, // "=" alone: the target's own status
        Some(c) => c.parse().ok(),
        None => Some(status),
    };
    ctx.redirects += 1;
    if !recursive {
        ctx.vars.insert("\0error_page".into(), "1".into());
    }
    let uri = Template::new(&uri).eval(ctx);
    if uri.starts_with("http://") || uri.starts_with("https://") {
        let code = over_code.filter(|c| is_redirect_code(*c)).unwrap_or(302);
        return Some((None, Decision::Respond { status: code, body: None, location: Some(uri) }));
    }
    ctx.internal = true;
    if ctx.method != "HEAD" {
        ctx.method = "GET".into();
    }
    if let Some(name) = uri.strip_prefix('@') {
        let d = process_named(ctx, &format!("@{name}"));
        return Some((over_code, d));
    }
    let (p, q) = match uri.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (uri, String::new()),
    };
    ctx.uri = p;
    ctx.args = q;
    ctx.caps = None;
    Some((over_code, process(ctx)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::model::{Http, VirtualHosts};
    use crate::conf::parse::parse_text;
    use crate::engine::request::{Ctx, ReqInfo};
    use crate::engine::Runtime;
    use std::time::{Instant, SystemTime};

    fn rt(src: &str) -> Arc<Runtime> {
        let tree = parse_text(src, "t", std::path::Path::new("/tmp")).unwrap();
        Arc::new(Runtime::build(Http::build(&tree).unwrap()).unwrap())
    }

    fn ctx(rt: &Arc<Runtime>, host: &str, uri: &str) -> Ctx {
        let (l, servers) = rt.http.sockets().remove(0);
        let vh = VirtualHosts::new(l.addr, false, servers).unwrap();
        let server = vh.find(host).clone();
        let req = ReqInfo {
            method: "GET".into(),
            https: true,
            protocol: "HTTP/1.1".into(),
            request_uri: uri.into(),
            headers: vec![("host".into(), host.into())],
            peer: "1.2.3.4:5555".parse().unwrap(),
            local: "10.0.0.1:443".parse().unwrap(),
            tls: None,
            request_id: "id".into(),
            started: Instant::now(),
            started_wall: SystemTime::now(),
            connection: 1,
            connection_requests: 1,
        };
        let remote = req.peer;
        Ctx::new(rt.clone(), req, server, remote)
    }

    fn loc_of(d: &Decision) -> String {
        match d {
            Decision::Content(s) => s.location().map(|l| l.decl.args.join(" ")).unwrap_or_default(),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn rewrite_last_and_return() {
        let r = rt("http { server { listen 80; server_name a.vn;
            if ($host = a.vn) { set $s 1; }
            rewrite ^/old/(.*)$ /new/$1 permanent;
            location / { rewrite ^/r/(.*)$ /b/$1 last; }
            location /b/ { return 200 \"b:$uri:$s\"; }
            location = /x { return 301 https://$host/y; }
            location = /gone { return 444; }
        } }");
        let mut c = ctx(&r, "a.vn", "/r/z?q=1");
        match process(&mut c) {
            Decision::Respond { status: 200, body: Some(b), .. } => assert_eq!(b, "b:/b/z:1"),
            o => panic!("{o:?}"),
        }
        let mut c = ctx(&r, "a.vn", "/old/p?k=v");
        match process(&mut c) {
            Decision::Respond { status: 301, location: Some(l), .. } => assert_eq!(l, "/new/p?k=v"),
            o => panic!("{o:?}"),
        }
        let mut c = ctx(&r, "a.vn", "/x");
        match process(&mut c) {
            Decision::Respond { status: 301, location: Some(l), .. } => assert_eq!(l, "https://a.vn/y"),
            o => panic!("{o:?}"),
        }
        assert!(matches!(process(&mut ctx(&r, "a.vn", "/gone")), Decision::Close));
    }

    #[test]
    fn recursive_flag_comes_from_first_error_page() {
        let r = rt("http { server { listen 80; server_name a.vn;
            location / { recursive_error_pages on; error_page 418 = @p; return 418; }
            location @p { error_page 404 /nf; return 404; }
            location /x { error_page 418 = @p; return 418; }
        } }");
        let mut c = ctx(&r, "a.vn", "/");
        let s = match process(&mut c) {
            Decision::Respond { .. } => c.scope_hint.clone().unwrap(),
            o => panic!("{o:?}"),
        };
        assert!(error_page(&mut c, &s, 418).is_some());
        // after a recursive-on hop, a further error_page applies
        assert!(error_page(&mut c, &s, 418).is_some());
        // without recursive_error_pages, the second one is refused
        let mut c = ctx(&r, "a.vn", "/x");
        let s = match process(&mut c) {
            Decision::Respond { .. } => c.scope_hint.clone().unwrap(),
            o => panic!("{o:?}"),
        };
        assert!(error_page(&mut c, &s, 418).is_some());
        assert!(error_page(&mut c, &s, 418).is_none());
    }

    #[test]
    fn rewrite_reaches_internal_location() {
        let r = rt("http { server { listen 80; server_name a.vn;
            if ($uri ~ ^/api/) { rewrite ^/api/ /__pf last; }
            location = /__pf { internal; return 204; }
            location / { rewrite ^/l/ /__pf last; return 404; }
        } }");
        assert!(matches!(process(&mut ctx(&r, "a.vn", "/api/x")), Decision::Respond { status: 204, .. }));
        assert!(matches!(process(&mut ctx(&r, "a.vn", "/l/x")), Decision::Respond { status: 204, .. }));
        assert!(matches!(process(&mut ctx(&r, "a.vn", "/__pf")), Decision::Respond { status: 404, .. }));
    }

    #[test]
    fn if_pseudo_location_and_error_page() {
        let r = rt("http { server { listen 80;
            error_page 404 = @nf;
            location / { proxy_pass http://up; if ($arg_x) { add_header X-If 1; } }
            location @nf { return 200 nf; }
            location /int/ { internal; }
        } }");
        let mut c = ctx(&r, "h", "/p?x=1");
        let d = process(&mut c);
        match &d {
            Decision::Content(s) => {
                assert!(s.if_block.is_some());
                assert_eq!(s.first(&c, "add_header").unwrap().args, vec!["X-If", "1"]);
                assert_eq!(s.first(&c, "proxy_pass").unwrap().args, vec!["http://up"]);
            }
            o => panic!("{o:?}"),
        }
        let mut c = ctx(&r, "h", "/int/a");
        let d = process(&mut c);
        assert!(matches!(d, Decision::Respond { status: 404, .. }));
        let s = Scope::default();
        let (over, d) = error_page(&mut c, &s, 404).unwrap();
        assert_eq!(over, None);
        assert!(matches!(d, Decision::Respond { status: 200, .. }));
        assert_eq!(loc_of(&process(&mut ctx(&r, "h", "/q"))), "/");
    }
}
