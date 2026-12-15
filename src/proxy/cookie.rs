//! `Set-Cookie` rewriting of proxied responses: `proxy_cookie_domain`, `proxy_cookie_path`, `proxy_cookie_flags`.
//!
//! - `proxy_cookie_domain off | <domain> <replacement>;` — the `Domain` attribute (case-insensitive, a leading dot
//!   ignored) equal to `<domain>` becomes `<replacement>`; `~<regex>` matches with captures (`$1`…) usable in the
//!   replacement.
//! - `proxy_cookie_path off | <path> <replacement>;` — a `Path` attribute starting with `<path>` gets that prefix
//!   replaced; `~` / `~*` regexes (case-sensitive / insensitive) match the whole value.
//! - `proxy_cookie_flags off | <cookie> [secure] [httponly] [samesite=strict|lax|none] [nosecure] [nohttponly]
//!   [nosamesite];` — flags of the cookies named `<cookie>` (or matching `~<regex>`; a lone `~` matches every
//!   cookie) are added, replaced or removed. A flag already present is not duplicated.
//!
//! Several directives of a kind may be given; the first that matches a cookie applies. All three take values with
//! variables. They are inherited from the enclosing level when the location has none of that kind, and `off`
//! cancels the inherited ones.

use std::sync::Arc;

use pingora::http::ResponseHeader;

use crate::conf::pattern::Pattern;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;

/// Compiled patterns (per pattern text and case mode), so a response does not recompile them.
fn pattern(re: &str, caseless: bool) -> Option<Arc<Pattern>> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type Compiled = HashMap<(String, bool), Option<Arc<Pattern>>>;
    static CACHE: OnceLock<Mutex<Compiled>> = OnceLock::new();
    let mut c = CACHE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    if c.len() > 4096 {
        c.clear();
    }
    c.entry((re.to_string(), caseless)).or_insert_with(|| Pattern::new(re, caseless).ok().map(Arc::new)).clone()
}

/// `~re` / `~*re` / plain text.
enum Matcher {
    Text(String),
    Regex(Arc<Pattern>),
}

fn matcher(ctx: &mut Ctx, raw: &str) -> Option<Matcher> {
    if let Some(re) = raw.strip_prefix("~*") {
        pattern(re, true).map(Matcher::Regex)
    } else if let Some(re) = raw.strip_prefix('~') {
        pattern(re, false).map(Matcher::Regex)
    } else {
        Some(Matcher::Text(Template::new(raw).eval(ctx)))
    }
}

/// One `Set-Cookie` value split into the name=value pair and its attributes (kept as written).
#[derive(Debug, Clone, PartialEq)]
pub struct SetCookie {
    pub pair: String,
    pub attrs: Vec<String>,
}

impl SetCookie {
    pub fn parse(v: &str) -> SetCookie {
        let mut it = v.split(';');
        let pair = it.next().unwrap_or("").trim().to_string();
        SetCookie { pair, attrs: it.map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect() }
    }

    pub fn name(&self) -> &str {
        self.pair.split_once('=').map(|(n, _)| n.trim()).unwrap_or(self.pair.as_str())
    }

    fn attr_index(&self, name: &str) -> Option<usize> {
        self.attrs.iter().position(|a| a.split_once('=').map(|(n, _)| n).unwrap_or(a).trim().eq_ignore_ascii_case(name))
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        let i = self.attr_index(name)?;
        Some(self.attrs[i].split_once('=').map(|(_, v)| v.trim()).unwrap_or(""))
    }

    fn set_attr(&mut self, name: &str, value: Option<&str>) {
        let text = match value {
            Some(v) => format!("{name}={v}"),
            None => name.to_string(),
        };
        match self.attr_index(name) {
            Some(i) => self.attrs[i] = text,
            None => self.attrs.push(text),
        }
    }

    fn remove_attr(&mut self, name: &str) {
        if let Some(i) = self.attr_index(name) {
            self.attrs.remove(i);
        }
    }

    pub fn render(&self) -> String {
        let mut o = self.pair.clone();
        for a in &self.attrs {
            o.push_str("; ");
            o.push_str(a);
        }
        o
    }
}

/// Rewrites the `Set-Cookie` headers of `resp` per the scope's directives.
pub fn rewrite(ctx: &mut Ctx, scope: &Scope, resp: &mut ResponseHeader) {
    if !resp.headers.contains_key("set-cookie") {
        return;
    }
    let domains: Vec<Vec<String>> = active(ctx, scope, "proxy_cookie_domain");
    let paths: Vec<Vec<String>> = active(ctx, scope, "proxy_cookie_path");
    let flags: Vec<Vec<String>> = active(ctx, scope, "proxy_cookie_flags");
    if domains.is_empty() && paths.is_empty() && flags.is_empty() {
        return;
    }
    let values: Vec<String> = resp.headers.get_all("set-cookie").iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let mut c = SetCookie::parse(&v);
        if let Some(d) = c.attr("domain").map(str::to_string) {
            if let Some(nd) = replace_domain(ctx, &domains, &d) {
                c.set_attr("Domain", Some(&nd));
            }
        }
        if let Some(p) = c.attr("path").map(str::to_string) {
            if let Some(np) = replace_path(ctx, &paths, &p) {
                c.set_attr("Path", Some(&np));
            }
        }
        apply_flags(ctx, &flags, &mut c);
        out.push(c.render());
    }
    resp.remove_header("set-cookie");
    for v in out {
        let _ = resp.append_header("Set-Cookie", v);
    }
}

/// Argument lists of the effective directives of a kind (empty when `off` or none).
fn active(ctx: &Ctx, scope: &Scope, name: &str) -> Vec<Vec<String>> {
    let ds = scope.get(ctx, name);
    if ds.iter().any(|d| d.arg(0) == Some("off") && d.args.len() == 1) {
        return Vec::new();
    }
    ds.into_iter().map(|d| d.args.clone()).filter(|a| !a.is_empty()).collect()
}

fn with_caps(ctx: &mut Ctx, caps: Option<crate::conf::pattern::Caps>, tpl: &str) -> String {
    let next = caps.or_else(|| ctx.caps.clone());
    let saved = std::mem::replace(&mut ctx.caps, next);
    let v = Template::new(tpl).eval(ctx);
    ctx.caps = saved;
    v
}

fn replace_domain(ctx: &mut Ctx, rules: &[Vec<String>], domain: &str) -> Option<String> {
    let bare = domain.trim_start_matches('.');
    for r in rules {
        let (Some(pat), Some(rep)) = (r.first(), r.get(1)) else { continue };
        match matcher(ctx, pat)? {
            Matcher::Text(t) => {
                if t.trim_start_matches('.').eq_ignore_ascii_case(bare) {
                    return Some(with_caps(ctx, None, rep));
                }
            }
            Matcher::Regex(p) => {
                if let Some(caps) = p.captures(bare) {
                    return Some(with_caps(ctx, Some(caps), rep));
                }
            }
        }
    }
    None
}

fn replace_path(ctx: &mut Ctx, rules: &[Vec<String>], path: &str) -> Option<String> {
    for r in rules {
        let (Some(pat), Some(rep)) = (r.first(), r.get(1)) else { continue };
        match matcher(ctx, pat)? {
            Matcher::Text(t) => {
                if let Some(rest) = path.strip_prefix(t.as_str()) {
                    return Some(format!("{}{rest}", with_caps(ctx, None, rep)));
                }
            }
            Matcher::Regex(p) => {
                if let Some(caps) = p.captures(path) {
                    return Some(with_caps(ctx, Some(caps), rep));
                }
            }
        }
    }
    None
}

fn apply_flags(ctx: &mut Ctx, rules: &[Vec<String>], c: &mut SetCookie) {
    let name = c.name().to_string();
    for r in rules {
        let Some(pat) = r.first() else { continue };
        let hit = match matcher(ctx, pat) {
            Some(Matcher::Text(t)) => t == name,
            Some(Matcher::Regex(p)) => p.is_match(&name),
            None => false,
        };
        if !hit {
            continue;
        }
        for f in &r[1..] {
            let f = Template::new(f).eval(ctx).to_ascii_lowercase();
            match f.as_str() {
                "secure" => c.set_attr("Secure", None),
                "httponly" => c.set_attr("HttpOnly", None),
                "nosecure" => c.remove_attr("secure"),
                "nohttponly" => c.remove_attr("httponly"),
                "nosamesite" => c.remove_attr("samesite"),
                s => {
                    if let Some(v) = s.strip_prefix("samesite=") {
                        let v = match v {
                            "strict" => "Strict",
                            "lax" => "Lax",
                            "none" => "None",
                            _ => continue,
                        };
                        c.set_attr("SameSite", Some(v));
                    }
                }
            }
        }
        return;
    }
}

/// Configuration check of the three directives (values and flags).
pub fn validate(d: &crate::conf::parse::Directive) -> Result<(), String> {
    let bad = |m: &str| Err(format!("{m} in \"{}\" in {}", d.name, d.at()));
    match (d.name.as_str(), d.args.len()) {
        (_, 1) if d.arg(0) == Some("off") => Ok(()),
        ("proxy_cookie_domain" | "proxy_cookie_path", 2) | ("proxy_cookie_flags", 1..) => {
            let pat = d.arg(0).unwrap_or("");
            if let Some(re) = pat.strip_prefix("~*").or_else(|| pat.strip_prefix('~')) {
                Pattern::new(re, false).map_err(|e| format!("{e} in {}", d.at()))?;
            }
            if d.name == "proxy_cookie_flags" {
                for f in &d.args[1..] {
                    let ok = f.contains('$')
                        || matches!(
                            f.to_ascii_lowercase().as_str(),
                            "secure" | "httponly" | "nosecure" | "nohttponly" | "nosamesite" | "samesite=strict" | "samesite=lax" | "samesite=none"
                        );
                    if !ok {
                        return bad(&format!("invalid flag \"{f}\""));
                    }
                }
            }
            Ok(())
        }
        _ => bad("invalid number of arguments"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_cookie_attributes() {
        let mut c = SetCookie::parse("sid=abc=1; Path=/app; Domain=.Backend.local; secure; SameSite=None");
        assert_eq!(c.name(), "sid");
        assert_eq!(c.attr("domain"), Some(".Backend.local"));
        assert_eq!(c.attr("Secure"), Some(""));
        c.set_attr("Secure", None);
        c.set_attr("HttpOnly", None);
        c.set_attr("SameSite", Some("Lax"));
        c.remove_attr("path");
        assert_eq!(c.render(), "sid=abc=1; Domain=.Backend.local; Secure; SameSite=Lax; HttpOnly");
    }

    #[test]
    fn directive_check() {
        let d = |src: &str| crate::conf::parse::parse_text(src, "t", std::path::Path::new("/tmp")).unwrap().remove(0);
        assert!(validate(&d("proxy_cookie_flags ~ secure httponly samesite=lax;")).is_ok());
        assert!(validate(&d("proxy_cookie_flags off;")).is_ok());
        assert!(validate(&d("proxy_cookie_flags sid sticky;")).unwrap_err().starts_with("invalid flag \"sticky\""));
        assert!(validate(&d("proxy_cookie_path /a/;")).is_err());
        assert!(validate(&d("proxy_cookie_domain ~(unclosed x;")).is_err());
    }
}
