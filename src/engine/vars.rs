//! classic variables: compiled templates ("complex values"), `map`, `geo`, and `if` conditions.
//!
//! A [`Template`] is compiled once at config load: literal text and `$name` / `${name}` references. Evaluation asks a
//! [`Resolver`] (the request context) for each variable; unknown variables expand to "" (classic refuses unknown
//! variables at config time — [`Tables::check`] reports them the same way).

use std::collections::HashMap;
use std::net::IpAddr;

use crate::conf::parse::Directive;
use crate::conf::pattern::{Caps, Pattern};

#[derive(Debug, Clone, PartialEq)]
enum Seg {
    Lit(String),
    Var(String),
}

/// A string with embedded variables.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Template {
    segs: Vec<Seg>,
}

impl Template {
    pub fn new(src: &str) -> Template {
        let b = src.as_bytes();
        let mut segs = Vec::new();
        let mut lit = String::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'$' && i + 1 < b.len() {
                let (name, next) = if b[i + 1] == b'{' {
                    match src[i + 2..].find('}') {
                        Some(end) => (&src[i + 2..i + 2 + end], i + 3 + end),
                        None => {
                            lit.push('$');
                            i += 1;
                            continue;
                        }
                    }
                } else {
                    let start = i + 1;
                    let mut j = start;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                        j += 1;
                    }
                    // `$1`…`$9`: a capture reference is one digit.
                    if j > start && b[start].is_ascii_digit() {
                        j = start + 1;
                    }
                    (&src[start..j], j)
                };
                if name.is_empty() {
                    lit.push('$');
                    i += 1;
                    continue;
                }
                if !lit.is_empty() {
                    segs.push(Seg::Lit(std::mem::take(&mut lit)));
                }
                segs.push(Seg::Var(name.to_string()));
                i = next;
            } else {
                let ch = src[i..].chars().next().expect("in bounds");
                lit.push(ch);
                i += ch.len_utf8();
            }
        }
        if !lit.is_empty() {
            segs.push(Seg::Lit(lit));
        }
        Template { segs }
    }

    pub fn is_static(&self) -> bool {
        self.segs.iter().all(|s| matches!(s, Seg::Lit(_)))
    }

    pub fn eval(&self, r: &mut dyn Resolver) -> String {
        let mut out = String::new();
        for s in &self.segs {
            match s {
                Seg::Lit(l) => out.push_str(l),
                Seg::Var(v) => {
                    if let Some(x) = r.var(v) {
                        out.push_str(&x);
                    }
                }
            }
        }
        out
    }

    /// Evaluates with a per-variable formatter (access log escaping / "-" for missing values).
    pub fn eval_with(&self, r: &mut dyn Resolver, f: &mut dyn FnMut(Option<String>, &mut String)) -> String {
        let mut out = String::new();
        for s in &self.segs {
            match s {
                Seg::Lit(l) => out.push_str(l),
                Seg::Var(v) => {
                    let x = r.var(v);
                    f(x, &mut out);
                }
            }
        }
        out
    }
}

/// Supplies variable values (the request context implements it).
pub trait Resolver {
    fn var(&mut self, name: &str) -> Option<String>;
}

// ───────────────────────────── map ─────────────────────────────

#[derive(Debug)]
pub struct MapVar {
    pub source: Template,
    hostnames: bool,
    exact: HashMap<String, Template>,
    /// hostnames: leading wildcard suffixes (".example.com") / trailing prefixes ("www.example.").
    lead: Vec<(String, Template)>,
    trail: Vec<(String, Template)>,
    regex: Vec<(Pattern, Template)>,
    default: Template,
    pub volatile: bool,
}

/// Result of a map lookup: the value template and the regex captures it may reference.
pub struct MapHit<'a> {
    pub value: &'a Template,
    pub caps: Option<Caps>,
}

impl MapVar {
    pub fn build(d: &Directive) -> Result<(String, MapVar), String> {
        let (Some(src), Some(dst)) = (d.arg(0), d.arg(1)) else {
            return Err(format!("invalid number of arguments in \"map\" in {}", d.at()));
        };
        let name = dst.strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{dst}\" in {}", d.at()))?;
        let mut m = MapVar {
            source: Template::new(src),
            hostnames: false,
            exact: HashMap::new(),
            lead: Vec::new(),
            trail: Vec::new(),
            regex: Vec::new(),
            default: Template::default(),
            volatile: false,
        };
        for e in d.children() {
            let key = e.name.as_str();
            match (key, e.args.as_slice()) {
                ("hostnames", []) => m.hostnames = true,
                ("volatile", []) => m.volatile = true,
                ("default", [v]) => m.default = Template::new(v),
                (k, [v]) => {
                    let val = Template::new(v);
                    if let Some(re) = k.strip_prefix("~*") {
                        m.regex.push((Pattern::new(re, true).map_err(|x| format!("{x} in {}", e.at()))?, val));
                    } else if let Some(re) = k.strip_prefix('~') {
                        m.regex.push((Pattern::new(re, false).map_err(|x| format!("{x} in {}", e.at()))?, val));
                    } else {
                        // A leading backslash escapes a key that starts with ~ or a keyword (classic).
                        let k = k.strip_prefix('\\').unwrap_or(k);
                        if m.hostnames {
                            let k = k.to_ascii_lowercase();
                            if let Some(s) = k.strip_prefix("*.") {
                                m.lead.push((format!(".{s}"), val));
                                continue;
                            }
                            if let Some(s) = k.strip_prefix('.') {
                                m.exact.insert(s.to_string(), val.clone());
                                m.lead.push((format!(".{s}"), val));
                                continue;
                            }
                            if let Some(p) = k.strip_suffix(".*") {
                                m.trail.push((format!("{p}."), val));
                                continue;
                            }
                            m.exact.entry(k).or_insert(val);
                        } else {
                            // First definition wins for duplicates (classic warns "conflicting parameter").
                            m.exact.entry(k.to_string()).or_insert(val);
                        }
                    }
                }
                _ => return Err(format!("invalid number of the map parameters in {}", e.at())),
            }
        }
        Ok((name.to_string(), m))
    }

    pub fn lookup(&self, key: &str) -> MapHit<'_> {
        let k = if self.hostnames { key.trim_end_matches('.').to_ascii_lowercase() } else { key.to_string() };
        if let Some(v) = self.exact.get(&k) {
            return MapHit { value: v, caps: None };
        }
        if self.hostnames {
            if let Some((_, v)) = self.lead.iter().filter(|(s, _)| k.ends_with(s.as_str())).max_by_key(|(s, _)| s.len()) {
                return MapHit { value: v, caps: None };
            }
            if let Some((_, v)) = self.trail.iter().filter(|(p, _)| k.starts_with(p.as_str())).max_by_key(|(p, _)| p.len()) {
                return MapHit { value: v, caps: None };
            }
        }
        for (re, v) in &self.regex {
            if let Some(c) = re.captures(&k) {
                return MapHit { value: v, caps: Some(c) };
            }
        }
        MapHit { value: &self.default, caps: None }
    }
}

// ───────────────────────────── geo ─────────────────────────────

/// An IPv4 or IPv6 network as a 128-bit prefix (IPv4 mapped into ::ffff:0:0/96).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cidr {
    net: u128,
    len: u8,
}

fn ip128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u128::from(v.to_ipv6_mapped()),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => u128::from(v4.to_ipv6_mapped()),
            None => u128::from(v),
        },
    }
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (ip, len) = match s.split_once('/') {
            Some((ip, l)) => (ip.parse::<IpAddr>().ok()?, Some(l.parse::<u8>().ok()?)),
            None => (s.parse::<IpAddr>().ok()?, None),
        };
        let len = match ip {
            IpAddr::V4(_) => 96 + len.unwrap_or(32).min(32),
            IpAddr::V6(_) => len.unwrap_or(128).min(128),
        };
        let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
        Some(Cidr { net: ip128(ip) & mask, len })
    }

    /// Prefix length (in bits of the IPv6-mapped form).
    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let mask = if self.len == 0 { 0 } else { u128::MAX << (128 - self.len) };
        ip128(ip) & mask == self.net
    }
}

#[derive(Debug)]
pub struct GeoVar {
    /// Source address variable (default $remote_addr).
    pub source: Template,
    nets: Vec<(Cidr, Template)>,
    default: Template,
}

impl GeoVar {
    pub fn build(d: &Directive) -> Result<(String, GeoVar), String> {
        let (src, dst) = match d.args.as_slice() {
            [dst] => ("$remote_addr", dst.as_str()),
            [src, dst] => (src.as_str(), dst.as_str()),
            _ => return Err(format!("invalid number of arguments in \"geo\" in {}", d.at())),
        };
        let name = dst.strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{dst}\" in {}", d.at()))?;
        let mut g = GeoVar { source: Template::new(src), nets: Vec::new(), default: Template::default() };
        for e in d.children() {
            match (e.name.as_str(), e.args.as_slice()) {
                ("default", [v]) => g.default = Template::new(v),
                // proxy/proxy_recursive/ranges/delete: not used by this configuration; refuse rather than guess.
                ("proxy" | "proxy_recursive" | "ranges" | "delete", _) => return Err(format!("geo \"{}\" is not supported in {}", e.name, e.at())),
                (k, [v]) => {
                    let c = Cidr::parse(k).ok_or_else(|| format!("invalid network \"{k}\" in {}", e.at()))?;
                    g.nets.push((c, Template::new(v)));
                }
                _ => return Err(format!("invalid number of the geo parameters in {}", e.at())),
            }
        }
        // Longest prefix first; stable sort keeps the first of equal networks like the classic server's radix tree insert.
        g.nets.sort_by_key(|n| std::cmp::Reverse(n.0.len));
        Ok((name.to_string(), g))
    }

    pub fn lookup(&self, addr: &str) -> &Template {
        let ip = addr.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>();
        if let Ok(ip) = ip {
            if let Some((_, v)) = self.nets.iter().find(|(c, _)| c.contains(ip)) {
                return v;
            }
        }
        &self.default
    }
}

/// MurmurHash2 (32 bit, seed = length) as used by the classic `split_clients`, so a key lands in the same bucket.
pub fn murmur2(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let mut h: u32 = data.len() as u32;
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(M);
        k ^= k >> 24;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M);
        h ^= k;
    }
    let rest = chunks.remainder();
    if !rest.is_empty() {
        if rest.len() >= 3 {
            h ^= (rest[2] as u32) << 16;
        }
        if rest.len() >= 2 {
            h ^= (rest[1] as u32) << 8;
        }
        h ^= rest[0] as u32;
        h = h.wrapping_mul(M);
    }
    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

/// `split_clients <key> $var { 10% a; 5.5% b; * c; }`: the MurmurHash2 of the evaluated key picks a bucket; the
/// percentages are cumulative shares of the 32-bit hash space, `*` takes the rest. No match = empty value.
#[derive(Debug)]
pub struct SplitVar {
    pub source: Template,
    /// (upper bound of the hash, exclusive; None = `*`), value.
    parts: Vec<(Option<u32>, Template)>,
}

impl SplitVar {
    pub fn build(d: &Directive) -> Result<(String, SplitVar), String> {
        let (src, dst) = match d.args.as_slice() {
            [src, dst] => (src.as_str(), dst.as_str()),
            _ => return Err(format!("invalid number of arguments in \"split_clients\" in {}", d.at())),
        };
        let name = dst.strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{dst}\" in {}", d.at()))?;
        let mut parts = Vec::new();
        // shares in hundredths of a percent (10000 = 100%)
        let mut sum: u64 = 0;
        for e in d.children() {
            let [v] = e.args.as_slice() else { return Err(format!("invalid number of arguments in a split_clients entry in {}", e.at())) };
            if e.name == "*" {
                parts.push((None, Template::new(v)));
                sum = 10_000;
                continue;
            }
            let pct = e
                .name
                .strip_suffix('%')
                .and_then(parse_percent)
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("invalid percent value \"{}\" in {}", e.name, e.at()))?;
            sum += pct;
            if sum > 10_000 {
                return Err(format!("percent total is greater than 100% in {}", e.at()));
            }
            parts.push((Some((sum * 0xffff_ffff / 10_000) as u32), Template::new(v)));
        }
        Ok((name.to_string(), SplitVar { source: Template::new(src), parts }))
    }

    /// Template of the bucket of an evaluated key (None = no bucket).
    pub fn lookup(&self, key: &str) -> Option<&Template> {
        let h = murmur2(key.as_bytes());
        self.parts.iter().find(|(bound, _)| bound.is_none_or(|b| h < b)).map(|(_, t)| t)
    }
}

/// "10", "5.5", "0.25" → hundredths of a percent (at most two decimals).
fn parse_percent(v: &str) -> Option<u64> {
    let (int, frac) = v.split_once('.').unwrap_or((v, ""));
    if int.is_empty() && frac.is_empty() || frac.len() > 2 || !int.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let i: u64 = if int.is_empty() { 0 } else { int.parse().ok()? };
    let f: u64 = if frac.is_empty() { 0 } else { format!("{frac:0<2}").parse().ok()? };
    Some(i * 100 + f)
}

// ───────────────────────────── if ─────────────────────────────

#[derive(Debug)]
pub enum Cond {
    /// `($var)`: true unless "" or "0".
    Truthy(Template),
    Eq(Template, Template, bool),
    Match(Template, Pattern, bool),
    File(Template, FileTest, bool),
}

#[derive(Debug, Clone, Copy)]
pub enum FileTest {
    File,
    Dir,
    Exists,
    Exec,
}

impl Cond {
    /// Parses the raw `if` arguments as the lexer produced them: `($a`, `=`, `b)` (parens attached).
    pub fn parse(d: &Directive) -> Result<Cond, String> {
        let mut args: Vec<String> = d.args.clone();
        let err = || format!("invalid condition in \"if\" in {}", d.at());
        let first = args.first_mut().ok_or_else(err)?;
        *first = first.strip_prefix('(').ok_or_else(err)?.to_string();
        // "( $x = y )" spacing: a lone "(" / ")" word is dropped; a quoted "" value is kept. A quoted last word
        // already lost its ")" in the lexer.
        if args[0].is_empty() && args.len() > 1 {
            args.remove(0);
        }
        if args.len() > 1 && args.last().map(String::as_str) == Some(")") {
            args.pop();
        } else if let Some(last) = args.last_mut() {
            if let Some(s) = last.strip_suffix(')') {
                *last = s.to_string();
            }
        }
        let v = |s: &str| Template::new(s);
        match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            [x] => Ok(Cond::Truthy(v(x))),
            [x, "=", y] => Ok(Cond::Eq(v(x), v(y), false)),
            [x, "!=", y] => Ok(Cond::Eq(v(x), v(y), true)),
            [x, op @ ("~" | "~*" | "!~" | "!~*"), re] => {
                let p = Pattern::new(re, op.ends_with('*')).map_err(|e| format!("{e} in {}", d.at()))?;
                Ok(Cond::Match(v(x), p, op.starts_with('!')))
            }
            [op, x] if op.trim_start_matches('!').starts_with('-') => {
                let neg = op.starts_with('!');
                let t = match op.trim_start_matches('!') {
                    "-f" => FileTest::File,
                    "-d" => FileTest::Dir,
                    "-e" => FileTest::Exists,
                    "-x" => FileTest::Exec,
                    _ => return Err(err()),
                };
                Ok(Cond::File(v(x), t, neg))
            }
            _ => Err(err()),
        }
    }

    /// Evaluates; a regex match returns its captures (they become $1…$9 for the if block, as in classic).
    pub fn eval(&self, r: &mut dyn Resolver) -> (bool, Option<Caps>) {
        match self {
            Cond::Truthy(t) => {
                let s = t.eval(r);
                (!(s.is_empty() || s == "0"), None)
            }
            Cond::Eq(a, b, neg) => ((a.eval(r) == b.eval(r)) != *neg, None),
            Cond::Match(a, p, neg) => {
                let s = a.eval(r);
                if *neg {
                    (!p.is_match(&s), None)
                } else {
                    match p.captures(&s) {
                        Some(c) => (true, Some(c)),
                        None => (false, None),
                    }
                }
            }
            Cond::File(a, t, neg) => {
                let path = a.eval(r);
                let m = std::fs::metadata(&path);
                let ok = match t {
                    FileTest::File => m.map(|m| m.is_file()).unwrap_or(false),
                    FileTest::Dir => m.map(|m| m.is_dir()).unwrap_or(false),
                    FileTest::Exists => m.is_ok(),
                    FileTest::Exec => {
                        use std::os::unix::fs::PermissionsExt;
                        m.map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
                    }
                };
                (ok != *neg, None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    #[test]
    fn murmur2_matches_the_classic_hash() {
        let v: Vec<u32> = ["", "a", "ab", "abc", "abcd", "hello world", "127.0.0.1"].iter().map(|s| murmur2(s.as_bytes())).collect();
        assert_eq!(v, [0, 2456313694, 446775395, 324500635, 646393889, 1151865881, 3054706065]);
    }

    #[test]
    fn split_clients_buckets() {
        let d = &parse_text("split_clients $k $v { 10% canary; 5.5% beta; * stable; }", "t", std::path::Path::new("/tmp")).unwrap()[0];
        let (name, sp) = SplitVar::build(d).unwrap();
        assert_eq!(name, "v");
        let mut n = HashMap::new();
        for i in 0..20000 {
            let t = sp.lookup(&format!("client-{i}")).unwrap();
            *n.entry(t.eval(&mut R(HashMap::new()))).or_insert(0u32) += 1;
        }
        assert!((1800..=2200).contains(&n["canary"]), "{n:?}");
        assert!((900..=1300).contains(&n["beta"]), "{n:?}");
        assert_eq!(n.values().sum::<u32>(), 20000);
        // no `*`: the rest gets an empty value; shares above 100% are an error
        let d = &parse_text("split_clients $k $v { 50% a; }", "t", std::path::Path::new("/tmp")).unwrap()[0];
        let (_, sp) = SplitVar::build(d).unwrap();
        assert!((0..100).any(|i| sp.lookup(&i.to_string()).is_none()));
        for bad in
            ["split_clients $k $v { 60% a; 50% b; }", "split_clients $k $v { 0% a; }", "split_clients $k $v { 1.234% a; }", "split_clients $k v { * a; }"]
        {
            let d = &parse_text(bad, "t", std::path::Path::new("/tmp")).unwrap()[0];
            assert!(SplitVar::build(d).is_err(), "{bad}");
        }
        assert_eq!((parse_percent("5.5"), parse_percent("0.25"), parse_percent("100"), parse_percent("x")), (Some(550), Some(25), Some(10000), None));
    }

    struct R(HashMap<String, String>);
    impl Resolver for R {
        fn var(&mut self, n: &str) -> Option<String> {
            self.0.get(n).cloned()
        }
    }

    fn d(src: &str) -> Directive {
        parse_text(src, "t", std::path::Path::new("/tmp")).unwrap().remove(0)
    }

    #[test]
    fn templates() {
        let mut r = R([("host".into(), "a.vn".into()), ("1".into(), "X".into())].into());
        assert_eq!(Template::new("$scheme://${host}/p$1y$").eval(&mut r), "://a.vn/pXy$");
        assert!(Template::new("plain").is_static());
    }

    #[test]
    fn map_lookup() {
        let (n, m) = MapVar::build(&d("map $host $x { hostnames; default d; a.com A; *.b.com B; ~^c(?<n>\\d+)\\.com$ C$n; }")).unwrap();
        assert_eq!(n, "x");
        let mut r = R(HashMap::new());
        assert_eq!(m.lookup("A.com.").value.eval(&mut r), "A");
        assert_eq!(m.lookup("x.b.com").value.eval(&mut r), "B");
        let hit = m.lookup("c12.com");
        assert_eq!(hit.caps.unwrap().named[0].1.as_deref(), Some("12"));
        assert_eq!(m.lookup("zz").value.eval(&mut r), "d");
    }

    #[test]
    fn geo_lookup() {
        let (_, g) = GeoVar::build(&d("geo $ok { default 0; 10.0.0.0/8 1; 10.1.0.0/16 2; 2001:db8::/32 6; ::1 L; }")).unwrap();
        let mut r = R(HashMap::new());
        assert_eq!(g.lookup("10.1.2.3").eval(&mut r), "2");
        assert_eq!(g.lookup("10.9.9.9").eval(&mut r), "1");
        assert_eq!(g.lookup("2001:db8::5").eval(&mut r), "6");
        assert_eq!(g.lookup("::1").eval(&mut r), "L");
        assert_eq!(g.lookup("8.8.8.8").eval(&mut r), "0");
        assert_eq!(g.lookup("::ffff:10.1.0.1").eval(&mut r), "2");
    }

    #[test]
    fn if_conditions() {
        let mut r = R([("a".into(), "POST".into()), ("u".into(), "/x/12".into())].into());
        let c = Cond::parse(&d("if ($a = \"POST\") { }")).unwrap();
        assert!(c.eval(&mut r).0);
        let c = Cond::parse(&d("if ($u ~ ^/x/(\\d+)$) { }")).unwrap();
        let (ok, caps) = c.eval(&mut r);
        assert!(ok && caps.unwrap().groups[1].as_deref() == Some("12"));
        assert!(!Cond::parse(&d("if ($missing) { }")).unwrap().eval(&mut r).0);
        assert!(Cond::parse(&d("if (!-f /nonexistent) { }")).unwrap().eval(&mut r).0);
        assert!(!Cond::parse(&d("if ($missing != \"\") { }")).unwrap().eval(&mut r).0);
        assert!(Cond::parse(&d("if ( $a = POST ) { }")).unwrap().eval(&mut r).0);
    }
}
