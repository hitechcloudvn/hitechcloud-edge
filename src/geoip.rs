//! geoip2 (ngx_http_geoip2_module) variables: `geoip2 <mmdb> { $var [default=X] path…; }`.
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
                let found: Option<serde_json::Value> = db.reader.lookup(ip).ok().flatten();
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
