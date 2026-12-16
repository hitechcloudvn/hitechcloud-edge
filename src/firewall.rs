//! Custom firewall rules with Cloudflare's wirefilter (the engine behind Cloudflare's Firewall Rules).
//!
//! Rules live in `/etc/hitechcloud-edge/rules.d/*.rules` (override: `HITECHCLOUD_EDGE_RULES_DIR`), one per line:
//!
//! ```text
//! # comment
//! block      ip.src in {203.0.113.0/24} and http.host eq "admin.example.com"
//! block=444  http.request.uri.path matches "^/wp-(login|admin)"
//! log        ip.src.country in {"CN" "RU"} and http.request.uri.path contains "/manage"
//! allow      ip.src in {198.51.100.10}
//! ```
//!
//! Actions: `block` (403) / `block=<status>` (444 closes the connection), `log` (count + log only — use it
//! to try a rule before blocking), `allow` (stop evaluating further rules). Rules run once per main request,
//! in file-name then line order, before ModSecurity. Files are re-read when their mtime changes (checked at
//! most every 5 s); a file with a syntax error is rejected as a whole and the previous rules stay active.
//!
//! The compiled filters of wirefilter 0.6 are not `Send`, so every worker thread compiles its own copy of
//! the current rule set (cheap) and recompiles when the generation changes.

use std::cell::RefCell;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Instant, SystemTime};

use wirefilter::{ExecutionContext, Filter, Scheme, Type};

use crate::engine::request::Ctx;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Block(u16),
    Log,
    Allow,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub action: Action,
    pub expr: String,
    pub hits: AtomicU64,
}

#[derive(Default)]
struct Set {
    rules: Vec<Arc<Rule>>,
    files: Vec<(PathBuf, Option<SystemTime>)>,
    /// rules per file, so a broken file keeps its previous rules.
    by_file: Vec<(PathBuf, Vec<Arc<Rule>>)>,
}

static SET: OnceLock<RwLock<Set>> = OnceLock::new();
static GEN: AtomicU64 = AtomicU64::new(0);
static CHECKED: RwLock<Option<Instant>> = RwLock::new(None);
pub static EVALUATED: AtomicU64 = AtomicU64::new(0);
pub static ERRORS: AtomicU64 = AtomicU64::new(0);

const FIELDS: &[(&str, Type)] = &[
    ("ip.src", Type::Ip),
    ("ip.src.country", Type::Bytes),
    ("ip.src.cdn", Type::Bytes),
    ("http.host", Type::Bytes),
    ("http.request.method", Type::Bytes),
    ("http.request.uri", Type::Bytes),
    ("http.request.uri.path", Type::Bytes),
    ("http.request.uri.query", Type::Bytes),
    ("http.request.version", Type::Bytes),
    ("http.user_agent", Type::Bytes),
    ("http.referer", Type::Bytes),
    ("http.cookie", Type::Bytes),
    ("http.x_forwarded_for", Type::Bytes),
    ("ssl", Type::Bool),
    ("tls.version", Type::Bytes),
    ("tls.post_quantum", Type::Bool),
    ("tls.ja4", Type::Bytes),
    ("edge.server_port", Type::Int),
];

pub fn scheme() -> &'static Scheme {
    static S: OnceLock<Scheme> = OnceLock::new();
    S.get_or_init(|| {
        let mut s = Scheme::new();
        for (name, ty) in FIELDS {
            s.add_field((*name).to_string(), *ty).expect("unique field");
        }
        s
    })
}

fn dir() -> PathBuf {
    std::env::var_os("HITECHCLOUD_EDGE_RULES_DIR").map(PathBuf::from).unwrap_or_else(|| "/etc/hitechcloud-edge/rules.d".into())
}

fn parse_action(a: &str) -> Option<Action> {
    match a {
        "block" => Some(Action::Block(403)),
        "log" => Some(Action::Log),
        "allow" => Some(Action::Allow),
        _ => {
            let code: u16 = a.strip_prefix("block=")?.parse().ok()?;
            (400..=599).contains(&code).then_some(Action::Block(code))
        }
    }
}

/// Parses one rules file. Err = first problem (file:line: message).
pub fn parse_file(name: &str, text: &str) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let id = format!("{name}:{}", n + 1);
        let (a, expr) = line.split_once(char::is_whitespace).ok_or_else(|| format!("{id}: missing expression"))?;
        let action = parse_action(a).ok_or_else(|| format!("{id}: unknown action {a:?} (block, block=<4xx/5xx>, log, allow)"))?;
        let expr = expr.trim();
        scheme().parse(expr).map_err(|e| format!("{id}: {e}"))?;
        out.push(Rule { id, action, expr: expr.to_string(), hits: AtomicU64::new(0) });
    }
    Ok(out)
}

fn listing() -> Vec<(PathBuf, Option<SystemTime>)> {
    let mut v: Vec<_> = std::fs::read_dir(dir())
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "rules"))
                .map(|p| {
                    let m = std::fs::metadata(&p).and_then(|m| m.modified()).ok();
                    (p, m)
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Re-reads the rule files when something changed (rate-limited to every 5 s).
pub fn refresh() {
    {
        let c = CHECKED.read().unwrap();
        if c.is_some_and(|t| t.elapsed().as_secs() < 5) {
            return;
        }
    }
    *CHECKED.write().unwrap() = Some(Instant::now());
    let set = SET.get_or_init(Default::default);
    let now = listing();
    if set.read().unwrap().files == now {
        return;
    }
    let mut s = set.write().unwrap();
    let mut by_file = Vec::new();
    for (p, _) in &now {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let parsed = std::fs::read_to_string(p).map_err(|e| format!("{name}: {e}")).and_then(|t| parse_file(&name, &t));
        match parsed {
            Ok(rules) => {
                // keep hit counters of unchanged rules
                let old: Vec<Arc<Rule>> = s.by_file.iter().find(|(f, _)| f == p).map(|(_, r)| r.clone()).unwrap_or_default();
                let rules = rules
                    .into_iter()
                    .map(|r| old.iter().find(|o| o.id == r.id && o.expr == r.expr && o.action == r.action).cloned().unwrap_or_else(|| Arc::new(r)))
                    .collect();
                by_file.push((p.clone(), rules));
            }
            Err(e) => {
                ERRORS.fetch_add(1, Ordering::Relaxed);
                log::error!("firewall rules rejected, keeping previous version: {e}");
                if let Some(prev) = s.by_file.iter().find(|(f, _)| f == p) {
                    by_file.push(prev.clone());
                }
            }
        }
    }
    s.rules = by_file.iter().flat_map(|(_, r)| r.iter().cloned()).collect();
    s.by_file = by_file;
    s.files = now;
    GEN.fetch_add(1, Ordering::Release);
    log::warn!("firewall rules loaded: {} rules", s.rules.len());
}

/// Validates every rules file (for `-t`). Ok = number of rules.
pub fn check_dir() -> Result<usize, String> {
    let mut n = 0;
    for (p, _) in listing() {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{name}: {e}"))?;
        n += parse_file(&name, &text)?.len();
    }
    Ok(n)
}

pub fn rules() -> Vec<Arc<Rule>> {
    SET.get().map(|s| s.read().unwrap().rules.clone()).unwrap_or_default()
}

/// Generation of the rule set + its filters compiled for this thread.
type CompiledRules = (u64, Vec<(Arc<Rule>, Filter<'static>)>);

thread_local! {
    static COMPILED: RefCell<CompiledRules> = const { RefCell::new((u64::MAX, Vec::new())) };
}

pub enum Verdict {
    Pass,
    Block(u16),
}

/// Evaluates the rules against a request. The matching rule id is put in `$edge_fw_rule`.
pub fn check(ctx: &mut Ctx) -> Verdict {
    refresh();
    let gen = GEN.load(Ordering::Acquire);
    if gen == 0 && SET.get().is_none_or(|s| s.read().unwrap().rules.is_empty()) {
        return Verdict::Pass;
    }
    COMPILED.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != gen {
            let compiled = rules().into_iter().filter_map(|r| scheme().parse(&r.expr).ok().map(|ast| (r.clone(), ast.compile()))).collect();
            *c = (gen, compiled);
        }
        if c.1.is_empty() {
            return Verdict::Pass;
        }
        EVALUATED.fetch_add(1, Ordering::Relaxed);
        let country = ctx.rt.geoip.as_ref().and_then(|g| g.var("geoip2_data_country_code", ctx.remote.ip())).unwrap_or_default();
        let cdn = ctx.vars.get("\0edge_cdn").cloned().unwrap_or_default();
        let (path, query) = match ctx.req.request_uri.split_once('?') {
            Some((p, q)) => (p, q),
            None => (ctx.req.request_uri.as_str(), ""),
        };
        let h = |n: &str| ctx.req.header(n).unwrap_or("");
        let tls = ctx.req.tls.as_ref();
        let pq = tls.and_then(|t| t.group.as_deref()).is_some_and(|g| g.contains("MLKEM"));
        let ip: IpAddr = ctx.remote.ip();
        let mut ex = ExecutionContext::new(scheme());
        macro_rules! set {
            ($ex:expr, $n:expr, $v:expr) => {{
                let v: &str = $v;
                let _ = $ex.set_field_value($n, v.as_bytes());
            }};
        }
        let _ = ex.set_field_value("ip.src", ip);
        let (country, cdn) = (country.as_str(), cdn.as_str());
        set!(ex, "ip.src.country", country);
        set!(ex, "ip.src.cdn", cdn);
        set!(ex, "http.host", &ctx.host);
        set!(ex, "http.request.method", &ctx.req.method);
        set!(ex, "http.request.uri", &ctx.req.request_uri);
        set!(ex, "http.request.uri.path", path);
        set!(ex, "http.request.uri.query", query);
        set!(ex, "http.request.version", &ctx.req.protocol);
        set!(ex, "http.user_agent", h("user-agent"));
        set!(ex, "http.referer", h("referer"));
        set!(ex, "http.cookie", h("cookie"));
        set!(ex, "http.x_forwarded_for", h("x-forwarded-for"));
        let _ = ex.set_field_value("ssl", tls.is_some());
        set!(ex, "tls.version", tls.map(|t| t.protocol.as_str()).unwrap_or(""));
        let _ = ex.set_field_value("tls.post_quantum", pq);
        let ja4 = ctx.req.ja4.as_ref().map(|f| f.ja4.as_str()).unwrap_or("");
        set!(ex, "tls.ja4", ja4);
        let _ = ex.set_field_value("edge.server_port", ctx.req.local.port() as i32);
        let mut verdict = Verdict::Pass;
        let mut matched: Option<String> = None;
        for (rule, f) in c.1.iter() {
            // SAFETY: a Filter<'static> only accepts ExecutionContext<'static>; `execute` reads the values during
            // the call and keeps no reference, and every borrowed value outlives `ex` (dropped below).
            let exs = unsafe { std::mem::transmute::<&ExecutionContext<'_>, &ExecutionContext<'static>>(&ex) };
            if !f.execute(exs).unwrap_or(false) {
                continue;
            }
            rule.hits.fetch_add(1, Ordering::Relaxed);
            match rule.action {
                Action::Log => {
                    log::warn!("firewall log rule {} matched {} {}{}", rule.id, ip, ctx.host, path);
                    matched.get_or_insert_with(|| rule.id.clone());
                }
                Action::Allow => {
                    matched = Some(rule.id.clone());
                    break;
                }
                Action::Block(code) => {
                    matched = Some(rule.id.clone());
                    verdict = Verdict::Block(code);
                    break;
                }
            }
        }
        drop(ex);
        if let Some(m) = matched {
            ctx.vars.insert("\0edge_fw_rule".into(), m);
        }
        verdict
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_actions_and_rejects_bad_rules() {
        let r = parse_file(
            "t.rules",
            "# c\nblock ip.src in {10.0.0.0/8}\nblock=444  http.request.uri.path matches \"^/wp-\"\nlog ip.src.country in {\"CN\"}\nallow ssl\n",
        )
        .unwrap();
        assert_eq!(r.len(), 4);
        assert_eq!(r[1].action, Action::Block(444));
        assert_eq!(r[1].id, "t.rules:3");
        assert!(parse_file("t", "deny ssl").is_err());
        assert!(parse_file("t", "block http.nope eq \"x\"").is_err());
        assert!(parse_file("t", "block=200 ssl").is_err());
    }

    /// Error messages come from the vendored wirefilter (failure replaced by thiserror).
    #[test]
    fn parse_error_messages() {
        let e = scheme().parse("http.nope eq \"x\"").unwrap_err().to_string();
        assert!(e.contains("unknown field"), "{e}");
        let e = scheme().parse("ip.src in {10.0.0.0/99}").unwrap_err().to_string();
        assert!(!e.is_empty());
        let e = scheme().parse("http.request.uri.path matches \"(\"").unwrap_err().to_string();
        assert!(e.contains("regex") || e.contains("parse") || e.contains("unclosed"), "{e}");
        let mut ex = ExecutionContext::new(scheme());
        let err = ex.set_field_value("ssl", 1).unwrap_err().to_string();
        assert!(err.contains("Bool") && err.contains("Int"), "{err}");
    }

    #[test]
    fn executes() {
        let ast = scheme().parse("ip.src in {10.0.0.0/8} and http.request.uri.path matches \"^/wp-\"").unwrap();
        let f = ast.compile();
        let mut ex = ExecutionContext::new(scheme());
        for (n, ty) in FIELDS {
            match ty {
                Type::Bytes => ex.set_field_value(n, &b""[..]).unwrap(),
                Type::Bool => ex.set_field_value(n, false).unwrap(),
                Type::Int => ex.set_field_value(n, 0).unwrap(),
                Type::Ip => ex.set_field_value(n, "10.1.2.3".parse::<IpAddr>().unwrap()).unwrap(),
            }
        }
        ex.set_field_value("http.request.uri.path", &b"/wp-login.php"[..]).unwrap();
        assert!(f.execute(&ex).unwrap());
        ex.set_field_value("ip.src", "11.1.2.3".parse::<IpAddr>().unwrap()).unwrap();
        assert!(!f.execute(&ex).unwrap());
    }
}
