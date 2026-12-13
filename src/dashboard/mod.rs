//! Built-in dashboard for the admin listener (served publicly as cloudflare.hitechcloud.vn behind the admin
//! IP allow-list). The page reads /metrics itself and computes rates in the browser; the server only adds
//! what Prometheus text cannot carry: certificate inventory and firewall rule definitions.

use std::collections::BTreeMap;

use x509_parser::prelude::*;

pub const INDEX_HTML: &str = include_str!("index.html");
pub const APP_JS: &str = include_str!("app.js");
pub const STYLE_CSS: &str = include_str!("style.css");

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Every certificate referenced by the configuration: subject, SANs, issuer, expiry, the hosts using it.
pub fn certs_json(rt: &crate::engine::Runtime) -> String {
    let mut by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let http_level: Vec<String> =
        rt.http.directives.iter().filter(|d| d.name == "ssl_certificate").filter_map(|d| d.arg(0)).map(crate::tls::abs).collect();
    for s in &rt.http.servers {
        let own: Vec<String> =
            s.directives.iter().filter(|d| d.name == "ssl_certificate").filter_map(|d| d.arg(0)).map(crate::tls::abs).collect();
        for p in if own.is_empty() { http_level.clone() } else { own } {
            by_path.entry(p).or_default().push(s.primary_name.clone());
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut items = Vec::new();
    for (path, mut hosts) in by_path {
        hosts.sort();
        hosts.dedup();
        let hosts_json = hosts.iter().map(|h| format!("\"{}\"", esc(h))).collect::<Vec<_>>().join(",");
        let parsed = std::fs::read(&path).ok().and_then(|pem| {
            let (_, p) = parse_x509_pem(&pem).ok()?;
            let (_, c) = X509Certificate::from_der(&p.contents).ok()?;
            let cn = |n: &X509Name| n.iter_common_name().next().and_then(|a| a.as_str().ok()).unwrap_or("").to_string();
            let sans: Vec<String> = c
                .subject_alternative_name()
                .ok()
                .flatten()
                .map(|e| {
                    e.value
                        .general_names
                        .iter()
                        .filter_map(|g| match g {
                            GeneralName::DNSName(d) => Some(d.to_string()),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let not_after = c.validity().not_after.timestamp();
            let algo = match c.public_key().parsed() {
                Ok(x509_parser::public_key::PublicKey::RSA(r)) => format!("RSA-{}", r.key_size()),
                Ok(x509_parser::public_key::PublicKey::EC(e)) => format!("EC-{}", e.key_size()),
                _ => "other".into(),
            };
            Some(format!(
                "\"subject\":\"{}\",\"issuer\":\"{}\",\"sans\":[{}],\"not_after\":{},\"days_left\":{},\"key\":\"{}\"",
                esc(&cn(c.subject())),
                esc(&cn(c.issuer())),
                sans.iter().map(|s| format!("\"{}\"", esc(s))).collect::<Vec<_>>().join(","),
                not_after,
                (not_after - now).div_euclid(86400),
                algo
            ))
        });
        items.push(match parsed {
            Some(p) => format!("{{\"path\":\"{}\",\"hosts\":[{hosts_json}],{p}}}", esc(&path)),
            None => format!("{{\"path\":\"{}\",\"hosts\":[{hosts_json}],\"error\":\"unreadable\"}}", esc(&path)),
        });
    }
    format!("[{}]", items.join(","))
}

/// Firewall rules with their actions, expressions and hit counters.
pub fn firewall_json() -> String {
    let items: Vec<String> = crate::firewall::rules()
        .iter()
        .map(|r| {
            let action = match r.action {
                crate::firewall::Action::Block(c) => format!("block={c}"),
                crate::firewall::Action::Log => "log".into(),
                crate::firewall::Action::Allow => "allow".into(),
            };
            format!(
                "{{\"id\":\"{}\",\"action\":\"{action}\",\"expr\":\"{}\",\"hits\":{}}}",
                esc(&r.id),
                esc(&r.expr),
                r.hits.load(std::sync::atomic::Ordering::Relaxed)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}
