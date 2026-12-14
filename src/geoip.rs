//! geoip2 variables: `geoip2 <mmdb> { $var [default=X] path…; }`.
//! Each variable walks the record by its path (map keys / array indexes) for the client address ($remote_addr).

use std::net::IpAddr;

use crate::conf::parse::Directive;

struct GeoVarDef {
    name: String,
    default: Option<String>,
    path: Vec<String>,
}

struct Db {
    reader: maxminddb::Reader<Vec<u8>>,
    vars: Vec<GeoVarDef>,
}

pub struct GeoIp {
    dbs: Vec<Db>,
}

impl std::fmt::Debug for GeoIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeoIp({} dbs)", self.dbs.len())
    }
}

impl GeoIp {
    /// Builds from every http-level `geoip2` block; None when there is none.
    pub fn build(http: &[Directive]) -> Result<Option<GeoIp>, String> {
        let mut dbs = Vec::new();
        for d in http.iter().filter(|d| d.name == "geoip2") {
            let path = d.arg(0).ok_or_else(|| format!("geoip2 without database in {}", d.at()))?;
            let reader = maxminddb::Reader::open_readfile(path).map_err(|e| format!("geoip2 {path}: {e} in {}", d.at()))?;
            let mut vars = Vec::new();
            for v in d.children() {
                let name = v.name.strip_prefix('$').ok_or_else(|| format!("invalid variable in {}", v.at()))?.to_string();
                let mut default = None;
                let mut path = Vec::new();
                for a in &v.args {
                    if let Some(x) = a.strip_prefix("default=") {
                        default = Some(x.to_string());
                    } else if a.starts_with("source=") {
                        return Err(format!("geoip2 source= is not supported in {}", v.at()));
                    } else {
                        path.push(a.clone());
                    }
                }
                vars.push(GeoVarDef { name, default, path });
            }
            dbs.push(Db { reader, vars });
        }
        Ok(if dbs.is_empty() { None } else { Some(GeoIp { dbs }) })
    }

    pub fn var(&self, name: &str, ip: IpAddr) -> Option<String> {
        for db in &self.dbs {
            if let Some(def) = db.vars.iter().find(|v| v.name == name) {
                let found: Option<serde_json::Value> = db.reader.lookup(ip).ok().and_then(|r| r.decode().ok().flatten());
                let mut cur = found.as_ref();
                for k in &def.path {
                    cur = match cur {
                        Some(serde_json::Value::Object(m)) => m.get(k),
                        Some(serde_json::Value::Array(a)) => k.parse::<usize>().ok().and_then(|i| a.get(i)),
                        _ => None,
                    };
                }
                return match cur {
                    Some(serde_json::Value::String(s)) => Some(s.clone()),
                    Some(serde_json::Value::Number(n)) => Some(n.to_string()),
                    Some(serde_json::Value::Bool(b)) => Some(if *b { "1".into() } else { "0".into() }),
                    _ => def.default.clone().or(Some(String::new())),
                };
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// maxminddb 0.27 lookup/decode path, against the database installed on the build host when
    /// there is one (CI runners have none: the test is then a no-op).
    #[test]
    fn country_lookup() {
        let Some(db) = ["/usr/share/GeoIP/dbip-country-lite-2026-10.mmdb", "/usr/share/GeoIP/GeoLite2-Country.mmdb"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        else {
            eprintln!("no GeoIP database on this host, skipped");
            return;
        };
        let src = format!("geoip2 {db} {{ $cc default=ZZ country iso_code; $missing default=none no such path; }}");
        let tree = crate::conf::parse::parse_text(&src, "test", std::path::Path::new("/")).unwrap();
        let g = GeoIp::build(&tree).unwrap().unwrap();
        let cc = g.var("cc", "8.8.8.8".parse().unwrap()).unwrap();
        assert_eq!(cc.len(), 2, "{cc}");
        assert_eq!(g.var("missing", "8.8.8.8".parse().unwrap()).as_deref(), Some("none"));
        assert_eq!(g.var("cc", "10.0.0.1".parse().unwrap()).as_deref(), Some("ZZ"));
        assert!(g.var("unknown", "8.8.8.8".parse().unwrap()).is_none());
    }
}
