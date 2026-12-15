//! JSON form of the configuration and the classic-syntax writer (`hitechcloud-edge adapt`, admin API `GET /config`,
//! `-c file.json`).
//!
//! The JSON form is the directive tree after `include` expansion:
//!
//! ```json
//! {"format": "hitechcloud-edge-config", "version": 1,
//!  "config": [{"directive": "http", "block": [{"directive": "server", "block": [
//!      {"directive": "listen", "args": ["80"]}, {"directive": "return", "args": ["200", "ok"]}]}]}]}
//! ```
//!
//! `args` is omitted when empty, `block` is present only on block directives (possibly empty). Conversions in both
//! directions keep the tree identical (names, arguments, nesting and order); comments and the original layout are
//! not kept.

use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};

use super::parse::{Directive, ParseError};

pub const FORMAT: &str = "hitechcloud-edge-config";
pub const VERSION: u64 = 1;

fn node(d: &Directive) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("directive".into(), Value::String(d.name.clone()));
    if !d.args.is_empty() {
        m.insert("args".into(), Value::Array(d.args.iter().cloned().map(Value::String).collect()));
    }
    if let Some(b) = &d.block {
        m.insert("block".into(), Value::Array(b.iter().map(node).collect()));
    }
    Value::Object(m)
}

/// The tree as the JSON document.
pub fn to_json(tree: &[Directive]) -> Value {
    json!({"format": FORMAT, "version": VERSION, "config": tree.iter().map(node).collect::<Vec<_>>()})
}

fn perr(file: &str, msg: impl Into<String>) -> ParseError {
    ParseError { file: file.to_string(), line: 0, msg: msg.into() }
}

fn from_node(v: &Value, file: &Arc<str>, path: &str, prefix: &Path, out: &mut Vec<Directive>) -> Result<(), ParseError> {
    let o = v.as_object().ok_or_else(|| perr(file, format!("{path}: a directive must be an object")))?;
    for k in o.keys() {
        if !matches!(k.as_str(), "directive" | "args" | "block") {
            return Err(perr(file, format!("{path}: unknown field \"{k}\"")));
        }
    }
    let name = o.get("directive").and_then(Value::as_str).ok_or_else(|| perr(file, format!("{path}: \"directive\" must be a string")))?;
    let args = match o.get("args") {
        None => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().map(str::to_string).ok_or_else(|| perr(file, format!("{path}: \"args\" must hold strings"))))
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(perr(file, format!("{path}: \"args\" must be an array"))),
    };
    let block = match o.get("block") {
        None => None,
        Some(Value::Array(a)) => {
            let mut kids = Vec::new();
            for (i, c) in a.iter().enumerate() {
                from_node(c, file, &format!("{path}.{name}[{i}]"), prefix, &mut kids)?;
            }
            Some(kids)
        }
        Some(_) => return Err(perr(file, format!("{path}: \"block\" must be an array"))),
    };
    if name == "include" && block.is_none() && args.len() == 1 {
        // same expansion as the classic reader: files (classic syntax, or JSON when they end in .json)
        for p in super::parse::expand_include(&args[0], prefix).map_err(|m| perr(file, m))? {
            out.extend(load_any(&p, prefix)?);
        }
        return Ok(());
    }
    out.push(Directive { name: name.to_string(), args, block, file: file.clone(), line: 0 });
    Ok(())
}

/// Parses a JSON document (the `config` array, or a bare array of directives).
pub fn from_json(v: &Value, file: &str, prefix: &Path) -> Result<Vec<Directive>, ParseError> {
    let list = match v {
        Value::Array(a) => a,
        Value::Object(o) => {
            if let Some(f) = o.get("format").and_then(Value::as_str).filter(|f| *f != FORMAT) {
                return Err(perr(file, format!("unknown format \"{f}\" (expected \"{FORMAT}\")")));
            }
            if let Some(ver) = o.get("version").and_then(Value::as_u64).filter(|v| *v != VERSION) {
                return Err(perr(file, format!("unsupported version {ver} (expected {VERSION})")));
            }
            o.get("config").and_then(Value::as_array).ok_or_else(|| perr(file, "missing \"config\" array"))?
        }
        _ => return Err(perr(file, "the document must be an object or an array")),
    };
    let f: Arc<str> = file.into();
    let mut out = Vec::new();
    for (i, d) in list.iter().enumerate() {
        from_node(d, &f, &format!("config[{i}]"), prefix, &mut out)?;
    }
    Ok(out)
}

/// Text of a JSON configuration.
pub fn parse_json_str(src: &str, file: &str, prefix: &Path) -> Result<Vec<Directive>, ParseError> {
    let v: Value = serde_json::from_str(src).map_err(|e| ParseError { file: file.to_string(), line: e.line(), msg: format!("invalid JSON: {e}") })?;
    from_json(&v, file, prefix)
}

/// Reads a configuration file: JSON when the name ends in `.json`, the classic syntax otherwise.
pub fn load_any(path: &Path, prefix: &Path) -> Result<Vec<Directive>, ParseError> {
    thread_local!(static DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });
    let depth = DEPTH.with(|d| {
        d.set(d.get() + 1);
        d.get()
    });
    let r = if depth > 32 { Err(perr(&path.display().to_string(), "include loop")) } else { load_one(path, prefix) };
    DEPTH.with(|d| d.set(d.get() - 1));
    r
}

fn load_one(path: &Path, prefix: &Path) -> Result<Vec<Directive>, ParseError> {
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if matches!(ext.as_str(), "json" | "yaml" | "yml") {
        let src = std::fs::read_to_string(path).map_err(|e| perr(&path.display().to_string(), format!("cannot read: {e}")))?;
        if ext == "json" {
            parse_json_str(&src, &path.display().to_string(), prefix)
        } else {
            super::yaml::parse_yaml_str(&src, &path.display().to_string(), prefix)
        }
    } else {
        super::parse::parse_file(path, prefix)
    }
}

/// A word in the classic syntax: bare when the reader gives it back unchanged, double-quoted otherwise.
fn word(w: &str) -> String {
    let bare = !w.is_empty()
        && !w.starts_with(['"', '\'', '#'])
        && !w.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b';' | b'{' | b'}' | b'\\' | b'"' | b'\''))
        || is_var_brace(w);
    if bare {
        return w.to_string();
    }
    let mut o = String::with_capacity(w.len() + 2);
    o.push('"');
    for c in w.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// `${name}` braces are read as part of a bare word; any other `{`/`}` needs quotes.
fn is_var_brace(w: &str) -> bool {
    if w.is_empty() || w.starts_with(['"', '\'', '#']) || w.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b';' | b'\\' | b'"' | b'\'')) {
        return false;
    }
    let b = w.as_bytes();
    let mut i = 0;
    let mut saw = false;
    while i < b.len() {
        match b[i] {
            b'{' if i > 0 && b[i - 1] == b'$' => match w[i..].find('}') {
                Some(e) => {
                    saw = true;
                    i += e + 1;
                    continue;
                }
                None => return false,
            },
            b'{' | b'}' => return false,
            _ => {}
        }
        i += 1;
    }
    saw
}

fn write(ds: &[Directive], depth: usize, o: &mut String) {
    for d in ds {
        o.push_str(&"    ".repeat(depth));
        o.push_str(&word(&d.name));
        for a in &d.args {
            o.push(' ');
            o.push_str(&word(a));
        }
        match &d.block {
            None => o.push_str(";\n"),
            Some(b) if b.is_empty() => o.push_str(" { }\n"),
            Some(b) => {
                o.push_str(" {\n");
                write(b, depth + 1, o);
                o.push_str(&"    ".repeat(depth));
                o.push_str("}\n");
            }
        }
    }
}

/// The tree in the classic syntax (4-space indentation).
pub fn to_conf(tree: &[Directive]) -> String {
    let mut o = String::new();
    write(tree, 0, &mut o);
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip(ds: &[Directive]) -> Vec<(String, Vec<String>, Option<Vec<Directive>>)> {
        ds.iter().map(|d| (d.name.clone(), d.args.clone(), d.block.as_ref().map(|b| b.iter().map(clean).collect()))).collect()
    }

    fn clean(d: &Directive) -> Directive {
        Directive { name: d.name.clone(), args: d.args.clone(), block: d.block.as_ref().map(|b| b.iter().map(clean).collect()), file: "".into(), line: 0 }
    }

    const SRC: &str = r#"
        user nobody;
        events { }
        http {
            log_format main '$remote_addr - "$request" ${status}x';
            map $http_upgrade $connection_upgrade { default upgrade; '' close; "~^a b" "x;y"; }
            server {
                listen 80 default_server;
                server_name example.com *.example.com;
                location ~ ^/(a|b)\.php$ { return 200 "line1\nline2\ttab \"q\" \\ end"; }
                location / { add_header X-A "{json}"; set $x ${host}y; if ($host ~* ^www\.) { return 301 https://$host$request_uri; } }
            }
        }
        stream { server { listen 1234 udp; proxy_pass 127.0.0.1:53; } }
    "#;

    #[test]
    fn round_trip_conf_json_conf() {
        let prefix = Path::new("/tmp");
        let a = super::super::parse::parse_text(SRC, "a", prefix).unwrap();
        let j = to_json(&a);
        let b = from_json(&j, "b.json", prefix).unwrap();
        assert_eq!(strip(&a), strip(&b));
        let text = to_conf(&b);
        let c = super::super::parse::parse_text(&text, "c", prefix).unwrap();
        assert_eq!(strip(&a), strip(&c), "{text}");
        // JSON text round trip
        let d = parse_json_str(&serde_json::to_string_pretty(&to_json(&c)).unwrap(), "d.json", prefix).unwrap();
        assert_eq!(strip(&a), strip(&d));
        assert_eq!(to_json(&a), to_json(&d));
    }

    #[test]
    fn quoting() {
        assert_eq!(word("abc"), "abc");
        assert_eq!(word(""), "\"\"");
        assert_eq!(word("a b"), "\"a b\"");
        assert_eq!(word("${host}x"), "${host}x");
        assert_eq!(word("{x}"), "\"{x}\"");
        assert_eq!(word("^/a\\.php$"), "\"^/a\\\\.php$\"");
        assert_eq!(word("#x"), "\"#x\"");
    }

    #[test]
    fn json_errors() {
        let p = Path::new("/tmp");
        assert!(parse_json_str("[{\"directive\": 1}]", "x", p).is_err());
        assert!(parse_json_str("[{\"directive\": \"a\", \"args\": [1]}]", "x", p).is_err());
        assert!(parse_json_str("[{\"directive\": \"a\", \"extra\": 1}]", "x", p).is_err());
        assert!(parse_json_str("{\"format\": \"other\", \"config\": []}", "x", p).is_err());
        assert!(parse_json_str("{\"version\": 2, \"config\": []}", "x", p).is_err());
        assert!(parse_json_str("{nope", "x", p).is_err());
        assert_eq!(parse_json_str("[]", "x", p).unwrap().len(), 0);
    }
}
