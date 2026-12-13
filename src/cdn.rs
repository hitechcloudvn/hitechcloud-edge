//! CDN / WAF node address lists (better than the classic server's static set_real_ip_from):
//!
//! `/etc/hitechcloud-edge/cdn-ips.d/<name>.list` — one CIDR (IPv4/IPv6) per line, `#` comments. Re-read every
//! 10 s when a file's mtime changes, so adding or removing CDN nodes needs no reload.
//! A TCP peer in any list is (1) trusted by realip like `set_real_ip_from`, and (2) exposed as `$edge_cdn` ("1"/"")
//! and `$edge_cdn_name` (list name) for whitelists (rate-limit bypass, origin guard, admin gates).
//! Only lists that are present are used: no provider ranges are trusted implicitly.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::engine::vars::Cidr;

pub const DIR: &str = "/etc/hitechcloud-edge/cdn-ips.d";

#[derive(Default)]
struct Lists {
    nets: Vec<(Cidr, Arc<str>)>,
    stamps: HashMap<PathBuf, SystemTime>,
    checked: Option<Instant>,
}

fn lists() -> &'static RwLock<Lists> {
    static L: OnceLock<RwLock<Lists>> = OnceLock::new();
    L.get_or_init(|| RwLock::new(Lists::default()))
}

fn dir() -> PathBuf {
    std::env::var("HITECHCLOUD_EDGE_CDN_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(DIR))
}

fn scan() -> HashMap<PathBuf, SystemTime> {
    let mut m = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("list") {
                if let Ok(t) = e.metadata().and_then(|m| m.modified()) {
                    m.insert(p, t);
                }
            }
        }
    }
    m
}

/// Reloads when any list changed (checked at most every 10 s, off the hot path's lock when unchanged).
pub fn refresh() {
    {
        let l = lists().read().unwrap();
        if l.checked.is_some_and(|c| c.elapsed() < Duration::from_secs(10)) {
            return;
        }
    }
    let stamps = scan();
    let mut l = lists().write().unwrap();
    l.checked = Some(Instant::now());
    if stamps == l.stamps {
        return;
    }
    let mut nets = Vec::new();
    for p in stamps.keys() {
        let name: Arc<str> = p.file_stem().and_then(|s| s.to_str()).unwrap_or("cdn").into();
        let Ok(txt) = std::fs::read_to_string(p) else { continue };
        for line in txt.lines() {
            let t = line.split('#').next().unwrap_or("").trim();
            if t.is_empty() {
                continue;
            }
            match Cidr::parse(t) {
                Some(c) => nets.push((c, name.clone())),
                None => log::warn!("cdn list {}: invalid address \"{t}\" ignored", p.display()),
            }
        }
    }
    log::warn!("cdn lists loaded: {} ranges from {} files", nets.len(), stamps.len());
    l.nets = nets;
    l.stamps = stamps;
}

/// Name of the CDN list containing `ip`.
pub fn lookup(ip: IpAddr) -> Option<Arc<str>> {
    refresh();
    lists().read().unwrap().nets.iter().find(|(c, _)| c.contains(ip)).map(|(_, n)| n.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_lists() {
        let d = std::env::temp_dir().join(format!("hitechcloud-edge-cdn-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("safeline.list"), "# nodes\n198.51.100.7/32\n2001:db8:137::29/128 # v6\nbad\n").unwrap();
        std::env::set_var("HITECHCLOUD_EDGE_CDN_DIR", &d);
        assert_eq!(lookup("198.51.100.7".parse().unwrap()).as_deref(), Some("safeline"));
        assert_eq!(lookup("2001:db8:137::29".parse().unwrap()).as_deref(), Some("safeline"));
        assert!(lookup("1.1.1.1".parse().unwrap()).is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
