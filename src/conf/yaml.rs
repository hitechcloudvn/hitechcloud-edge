//! YAML form of the configuration (`-c file.yaml`, `include *.yaml`, `hitechcloud-edge adapt --from yaml|--to yaml`).
//!
//! The same tree as the JSON form ([`super::json`]), written in YAML:
//!
//! ```yaml
//! format: hitechcloud-edge-config
//! version: 1
//! config:
//!   - directive: http
//!     block:
//!       - directive: server
//!         block:
//!           - directive: listen
//!             args: [80]
//!           - directive: return
//!             args: [200, ok]
//! ```
//!
//! A bare sequence of directives is accepted too. Arguments are read as text exactly as written (`80`, `on`, `off`,
//! `1.0` stay the strings `"80"`, `"on"`, `"off"`, `"1.0"`), so they need no quoting. The parser (serde-saphyr) has
//! limits on nesting, aliases and document size, so a hostile file cannot blow up memory.

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use super::parse::{Directive, ParseError};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    directive: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    block: Option<Vec<Node>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    version: Option<u64>,
    config: Vec<Node>,
}

fn value(n: Node) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("directive".into(), Value::String(n.directive));
    if !n.args.is_empty() {
        m.insert("args".into(), Value::Array(n.args.into_iter().map(Value::String).collect()));
    }
    if let Some(b) = n.block {
        m.insert("block".into(), Value::Array(b.into_iter().map(value).collect()));
    }
    Value::Object(m)
}

fn options() -> serde_saphyr::Options {
    let mut o = serde_saphyr::Options::default();
    o.null_as_string = true;
    o
}

/// Parses the YAML form (then the same checks and `include` expansion as the JSON form).
pub fn parse_yaml_str(src: &str, file: &str, prefix: &Path) -> Result<Vec<Directive>, ParseError> {
    let err = |e: serde_saphyr::Error| ParseError { file: file.to_string(), line: 0, msg: format!("invalid YAML: {e}") };
    let doc = match serde_saphyr::from_str_with_options::<Doc>(src, options()) {
        Ok(d) => {
            let mut o = serde_json::Map::new();
            if let Some(f) = d.format {
                o.insert("format".into(), Value::String(f));
            }
            if let Some(v) = d.version {
                o.insert("version".into(), Value::from(v));
            }
            o.insert("config".into(), Value::Array(d.config.into_iter().map(value).collect()));
            Value::Object(o)
        }
        // a bare sequence of directives; otherwise report the error of the documented (mapping) form
        Err(e) => match serde_saphyr::from_str_with_options::<Vec<Node>>(src, options()) {
            Ok(list) => Value::Array(list.into_iter().map(value).collect()),
            Err(_) => return Err(err(e)),
        },
    };
    super::json::from_json(&doc, file, prefix)
}

/// The tree as the YAML document (same content as [`super::json::to_json`]).
pub fn to_yaml(tree: &[Directive]) -> String {
    serde_saphyr::to_string(&super::json::to_json(tree)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse::parse_text;

    fn tree(ds: &[Directive]) -> Vec<(String, Vec<String>, usize)> {
        fn walk(ds: &[Directive], depth: usize, out: &mut Vec<(String, Vec<String>, usize)>) {
            for d in ds {
                out.push((d.name.clone(), d.args.clone(), depth));
                if let Some(b) = &d.block {
                    walk(b, depth + 1, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(ds, 0, &mut out);
        out
    }

    #[test]
    fn plain_scalars_stay_text() {
        let src = "config:\n  - directive: http\n    block:\n      - directive: gzip\n        args: [on]\n      - directive: server\n        block:\n          - directive: listen\n            args: [8080, 1.0, yes, ~, '#x']\n";
        let t = parse_yaml_str(src, "t.yaml", Path::new("/tmp")).unwrap();
        let b = t[0].block.as_ref().unwrap();
        assert_eq!(b[0].args, ["on"]);
        assert_eq!(b[1].block.as_ref().unwrap()[0].args, ["8080", "1.0", "yes", "~", "#x"]);
        // a bare sequence is accepted, unknown fields are not
        assert_eq!(parse_yaml_str("- directive: events\n  block: []\n", "t.yaml", Path::new("/tmp")).unwrap()[0].name, "events");
        assert!(parse_yaml_str("config:\n  - directive: x\n    argz: [1]\n", "t.yaml", Path::new("/tmp")).is_err());
        assert!(parse_yaml_str("format: other\nconfig: []\n", "t.yaml", Path::new("/tmp")).is_err());
    }

    #[test]
    fn round_trip() {
        let src = r##"http { map $http_x $y { default "a b"; "~^on$" '{x}'; } server { listen 80; location / { return 200 "yes: no"; add_header X-T "#"; set $v ""; } } }"##;
        let t = parse_text(src, "t.conf", Path::new("/tmp")).unwrap();
        let y = to_yaml(&t);
        let back = parse_yaml_str(&y, "t.yaml", Path::new("/tmp")).unwrap();
        assert_eq!(tree(&t), tree(&back), "{y}");
    }
}
