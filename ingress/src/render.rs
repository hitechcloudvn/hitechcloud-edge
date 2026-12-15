//! Snapshot → `ingress.conf` (+ TLS files). Pure and deterministic: the same cluster state always yields the same
//! bytes, so an unchanged state never makes the edge reload.
//!
//! Directives used (all implemented by the edge): `map`, `limit_req_zone`, `upstream` / `server … resolve`, `server`,
//! `listen … [ssl] [default_server]`, `http2 on`, `server_name`, `ssl_certificate`, `ssl_certificate_key`,
//! `location [=]`, `return`, `proxy_pass`, `proxy_set_header`, `proxy_connect_timeout`, `proxy_read_timeout`,
//! `proxy_send_timeout`, `client_max_body_size`, `allow`, `deny`, `limit_req`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use k8s_openapi::api::core::v1::{Secret, Service};
use k8s_openapi::api::networking::v1::{HTTPIngressPath, Ingress, IngressBackend};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::model::{ClassFilter, Snapshot, key};
use crate::validate;

/// Annotation prefix of this controller.
pub const ANNOTATION_PREFIX: &str = "hitechcloud-edge.io/";
/// Variable set by the generated `map` (websocket upgrade → `Connection: upgrade`).
const CONNECTION_VAR: &str = "$hitechcloud_ingress_connection";

/// Port of a backend Service: number or name (resolved through the Service spec).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortRef {
    Number(i32),
    Name(String),
}

/// `--default-backend NS/NAME:PORT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultBackend {
    pub namespace: String,
    pub name: String,
    pub port: PortRef,
}

impl std::str::FromStr for DefaultBackend {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let err = || format!("expected NAMESPACE/NAME:PORT, got \"{s}\"");
        let (ns, rest) = s.split_once('/').ok_or_else(err)?;
        let (name, port) = rest.rsplit_once(':').ok_or_else(err)?;
        if !validate::is_dns_label(ns) || !validate::is_dns_label(name) {
            return Err(err());
        }
        let port = match port.parse::<i32>() {
            Ok(n) if (1..=65535).contains(&n) => PortRef::Number(n),
            Ok(_) => return Err(err()),
            Err(_) if validate::is_dns_label(port) => PortRef::Name(port.to_string()),
            Err(_) => return Err(err()),
        };
        Ok(DefaultBackend { namespace: ns.into(), name: name.into(), port })
    }
}

/// Rendering options (from the command line).
#[derive(Debug, Clone)]
pub struct Options {
    pub class: ClassFilter,
    /// Absolute, validated with [`validate::is_safe_dir`].
    pub output_dir: String,
    pub http_port: u16,
    pub https_port: u16,
    pub cluster_domain: String,
    pub default_backend: Option<DefaultBackend>,
}

/// A TLS file to write under `<output-dir>/tls/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFile {
    pub contents: Vec<u8>,
    /// Private key: written with mode 0600.
    pub private: bool,
}

/// Result of one render.
#[derive(Debug, Default)]
pub struct Rendered {
    pub conf: String,
    /// File name (no directory) → contents.
    pub tls_files: BTreeMap<String, TlsFile>,
    /// Problems found in the cluster objects (rules skipped, annotations ignored…), sorted.
    pub warnings: Vec<String>,
    /// Ingresses handled by this controller (namespace, name), sorted.
    pub ingresses: Vec<(String, String)>,
}

/// Per-Ingress settings from `hitechcloud-edge.io/*` annotations.
#[derive(Debug, Default, Clone)]
struct Annotations {
    body_size: Option<String>,
    connect_timeout: Option<u64>,
    read_timeout: Option<u64>,
    send_timeout: Option<u64>,
    https_backend: bool,
    /// `proxy-ssl-verify: "on"`: verify the certificate of an HTTPS backend (off by default: in-cluster
    /// backends usually serve self-signed certificates).
    ssl_verify: bool,
    rewrite_target: Option<String>,
    /// Some(empty) = annotation present but invalid: fail closed (403).
    allow: Option<Vec<String>>,
    rate_zone: Option<(String, u32)>,
    ssl_redirect: Option<bool>,
}

fn parse_annotations(ing: &Ingress, who: &str, warn: &mut Vec<String>) -> Annotations {
    let mut a = Annotations::default();
    let Some(map) = ing.metadata.annotations.as_ref() else { return a };
    for (k, v) in map {
        let Some(name) = k.strip_prefix(ANNOTATION_PREFIX) else { continue };
        let mut bad = || warn.push(format!("{who}: invalid value for annotation {ANNOTATION_PREFIX}{name}, ignored"));
        match name {
            "proxy-body-size" => match validate::size(v) {
                Some(s) => a.body_size = Some(s),
                None => bad(),
            },
            "proxy-connect-timeout" | "proxy-read-timeout" | "proxy-send-timeout" => match validate::seconds(v) {
                Some(n) if name == "proxy-connect-timeout" => a.connect_timeout = Some(n),
                Some(n) if name == "proxy-read-timeout" => a.read_timeout = Some(n),
                Some(n) => a.send_timeout = Some(n),
                None => bad(),
            },
            "backend-protocol" => match v.trim().to_ascii_uppercase().as_str() {
                "HTTP" => a.https_backend = false,
                "HTTPS" => a.https_backend = true,
                _ => bad(),
            },
            "proxy-ssl-verify" => match v.trim() {
                "on" | "true" => a.ssl_verify = true,
                "off" | "false" => a.ssl_verify = false,
                _ => bad(),
            },
            "rewrite-target" => match v.trim() {
                t if validate::is_safe_path(t) => a.rewrite_target = Some(t.to_string()),
                _ => bad(),
            },
            "whitelist-source-range" => {
                let list: Option<Vec<String>> = v.split(',').filter(|s| !s.trim().is_empty()).map(validate::cidr).collect();
                match list {
                    Some(l) if !l.is_empty() => a.allow = Some(l),
                    _ => {
                        warn.push(format!("{who}: invalid {ANNOTATION_PREFIX}whitelist-source-range, all requests are denied"));
                        a.allow = Some(Vec::new());
                    }
                }
            }
            "limit-rps" => match v.trim().parse::<u32>() {
                Ok(n) if (1..=1_000_000).contains(&n) => {
                    let (ns, nm) = key(&ing.metadata);
                    let id = format!("{ns}/{nm}");
                    a.rate_zone = Some((format!("hitechcloud_ing_{}_{:08x}", validate::ident(&id), validate::fnv32(&id)), n));
                }
                _ => bad(),
            },
            "ssl-redirect" => match v.trim() {
                "true" => a.ssl_redirect = Some(true),
                "false" => a.ssl_redirect = Some(false),
                _ => bad(),
            },
            _ => tracing::debug!(ingress = who, annotation = %k, "unknown annotation ignored"),
        }
    }
    a
}

/// What a location does.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    Proxy {
        upstream: String,
    },
    /// No usable backend (missing Service, unknown port…).
    Status(u16),
}

#[derive(Debug, Clone)]
struct Loc {
    action: Action,
    ann: Annotations,
    origin: String,
}

/// One virtual host (`None` = default server).
#[derive(Debug, Default)]
struct Host {
    /// (path, exact) → location. A Prefix path `/p` yields `/p/` (prefix) and `/p` (exact).
    locs: BTreeMap<(String, bool), Loc>,
    /// TLS file base name (`<ns>_<secret>`) and the Ingress that declared it.
    tls: Option<String>,
}

struct Ctx<'a> {
    opts: &'a Options,
    services: BTreeMap<(String, String), &'a Service>,
    upstreams: BTreeMap<String, String>,
    warnings: Vec<String>,
}

impl Ctx<'_> {
    /// Upstream for a Service backend; Err(status) when unusable (a warning is recorded).
    fn backend(&mut self, ns: &str, svc: &str, port: &PortRef, who: &str) -> Action {
        if !validate::is_dns_label(svc) {
            self.warnings.push(format!("{who}: invalid service name \"{}\"", validate::comment(svc)));
            return Action::Status(503);
        }
        let Some(s) = self.services.get(&(ns.to_string(), svc.to_string())).copied() else {
            self.warnings.push(format!("{who}: service {ns}/{svc} not found"));
            return Action::Status(503);
        };
        let spec = s.spec.as_ref();
        let external = spec.filter(|s| s.type_.as_deref() == Some("ExternalName")).and_then(|s| s.external_name.as_deref());
        let number = match port {
            PortRef::Number(n) if (1..=65535).contains(n) => Some(*n),
            PortRef::Number(_) => None,
            PortRef::Name(name) => {
                spec.and_then(|s| s.ports.as_ref()).and_then(|ps| ps.iter().find(|p| p.name.as_deref() == Some(name.as_str()))).map(|p| p.port)
            }
        };
        let Some(number) = number else {
            self.warnings.push(format!("{who}: service {ns}/{svc} has no port {}", validate::comment(&format!("{port:?}"))));
            return Action::Status(503);
        };
        let server = match external {
            // An address is used as is (the edge only re-resolves names).
            Some(ext) if ext.parse::<std::net::Ipv4Addr>().is_ok() => format!("{ext}:{number}"),
            Some(ext) => match validate::external_name(ext) {
                Some(h) => format!("{h}:{number} resolve"),
                None => {
                    self.warnings.push(format!("{who}: service {ns}/{svc} has an invalid externalName"));
                    return Action::Status(503);
                }
            },
            None => format!("{svc}.{ns}.svc.{}:{number} resolve", self.opts.cluster_domain),
        };
        let name = format!("{}_{}_{number}", validate::ident(ns), validate::ident(svc));
        self.upstreams.insert(name.clone(), server);
        Action::Proxy { upstream: name }
    }

    fn ingress_backend(&mut self, ns: &str, b: &IngressBackend, who: &str) -> Action {
        let Some(svc) = b.service.as_ref() else {
            self.warnings.push(format!("{who}: resource backends are not supported"));
            return Action::Status(503);
        };
        let port = match svc.port.as_ref() {
            Some(p) => match (p.number, p.name.as_deref()) {
                (Some(n), _) => PortRef::Number(n),
                (None, Some(n)) if validate::is_dns_label(n) => PortRef::Name(n.to_string()),
                _ => {
                    self.warnings.push(format!("{who}: backend {} without a valid port", validate::comment(&svc.name)));
                    return Action::Status(503);
                }
            },
            None => {
                self.warnings.push(format!("{who}: backend {} without a port", validate::comment(&svc.name)));
                return Action::Status(503);
            }
        };
        self.backend(ns, &svc.name, &port, who)
    }
}

/// Validated TLS key pair of a Secret, or a reason.
fn tls_pair(secret: Option<&Secret>) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let s = secret.ok_or("not found")?;
    let data = s.data.as_ref().ok_or("has no data")?;
    let crt = data.get("tls.crt").ok_or("has no tls.crt")?;
    let k = data.get("tls.key").ok_or("has no tls.key")?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&crt.0).collect::<Result<_, _>>().map_err(|_| "tls.crt is not valid PEM")?;
    if certs.is_empty() {
        return Err("tls.crt has no certificate");
    }
    PrivateKeyDer::from_pem_slice(&k.0).map_err(|_| "tls.key is not a valid PEM private key")?;
    Ok((crt.0.clone(), k.0.clone()))
}

/// Ingress order: oldest first, then namespace/name (conflicts are won by the oldest, like other controllers).
fn ordered<'a>(snap: &'a Snapshot, opts: &Options) -> Vec<&'a Ingress> {
    let mut v: Vec<&Ingress> = snap.ingresses.iter().filter(|i| opts.class.accepts(i, &snap.classes)).collect();
    v.sort_by(|a, b| {
        let ta = a.metadata.creation_timestamp.as_ref().map(|t| t.0);
        let tb = b.metadata.creation_timestamp.as_ref().map(|t| t.0);
        ta.cmp(&tb).then_with(|| key(&a.metadata).cmp(&key(&b.metadata)))
    });
    v
}

pub fn render(snap: &Snapshot, opts: &Options) -> Rendered {
    let mut ctx = Ctx { opts, services: BTreeMap::new(), upstreams: BTreeMap::new(), warnings: Vec::new() };
    for s in &snap.services {
        ctx.services.insert(key(&s.metadata), s);
    }
    let secrets: BTreeMap<(String, String), &Secret> = snap.secrets.iter().map(|s| (key(&s.metadata), s)).collect();
    let ingresses = ordered(snap, opts);
    let mut out = Rendered { ingresses: ingresses.iter().map(|i| key(&i.metadata)).collect(), ..Default::default() };
    out.ingresses.sort();

    let mut hosts: BTreeMap<Option<String>, Host> = BTreeMap::new();
    hosts.insert(None, Host::default());
    let mut zones: BTreeMap<String, u32> = BTreeMap::new();
    let mut default_backend: Option<Loc> = None;

    // Pass 1: annotations, TLS, default backends. Pass 2/3: Exact paths, then Prefix paths, so an Exact path wins over
    // the `= /p` location a Prefix path `/p` also produces.
    let mut anns = Vec::new();
    for ing in &ingresses {
        let (ns, name) = key(&ing.metadata);
        let who = format!("ingress {}", validate::comment(&format!("{ns}/{name}")));
        if !validate::is_dns_subdomain(&ns) {
            ctx.warnings.push(format!("{who}: invalid namespace, skipped"));
            anns.push(None);
            continue;
        }
        let ann = parse_annotations(ing, &who, &mut ctx.warnings);
        if let Some((z, rps)) = &ann.rate_zone {
            zones.insert(z.clone(), *rps);
        }
        let spec = ing.spec.as_ref();
        for t in spec.and_then(|s| s.tls.as_ref()).into_iter().flatten() {
            let Some(sec) = t.secret_name.as_deref() else {
                ctx.warnings.push(format!("{who}: tls entry without secretName, skipped"));
                continue;
            };
            if !validate::is_dns_subdomain(sec) {
                ctx.warnings.push(format!("{who}: invalid secret name, TLS skipped"));
                continue;
            }
            let (crt, k) = match tls_pair(secrets.get(&(ns.clone(), sec.to_string())).copied()) {
                Ok(p) => p,
                Err(why) => {
                    ctx.warnings.push(format!("{who}: secret {ns}/{sec} {why}, TLS skipped"));
                    continue;
                }
            };
            let base = format!("{ns}_{sec}");
            out.tls_files.insert(format!("{base}.crt"), TlsFile { contents: crt, private: false });
            out.tls_files.insert(format!("{base}.key"), TlsFile { contents: k, private: true });
            for h in t.hosts.iter().flatten() {
                if !validate::is_ingress_host(h) {
                    ctx.warnings.push(format!("{who}: invalid tls host \"{}\", skipped", validate::comment(h)));
                    continue;
                }
                let host = hosts.entry(Some(h.clone())).or_default();
                match &host.tls {
                    None => host.tls = Some(base.clone()),
                    Some(b) if *b != base => ctx.warnings.push(format!("{who}: host {h} already uses TLS secret {b}, {base} ignored")),
                    Some(_) => {}
                }
            }
        }
        if let Some(b) = spec.and_then(|s| s.default_backend.as_ref())
            && default_backend.is_none()
        {
            let action = ctx.ingress_backend(&ns, b, &who);
            default_backend = Some(Loc { action, ann: ann.clone(), origin: format!("{ns}/{name}") });
        }
        anns.push(Some(ann));
    }
    if default_backend.is_none()
        && let Some(d) = &opts.default_backend
    {
        let action = ctx.backend(&d.namespace, &d.name, &d.port, "--default-backend");
        default_backend = Some(Loc { action, ann: Annotations::default(), origin: "--default-backend".into() });
    }

    for exact_pass in [true, false] {
        for (ing, ann) in ingresses.iter().zip(&anns) {
            let Some(ann) = ann else { continue };
            let (ns, name) = key(&ing.metadata);
            let who = format!("ingress {}", validate::comment(&format!("{ns}/{name}")));
            for rule in ing.spec.as_ref().and_then(|s| s.rules.as_ref()).into_iter().flatten() {
                let host = match rule.host.as_deref().filter(|h| !h.is_empty()) {
                    Some(h) if validate::is_ingress_host(h) => Some(h.to_string()),
                    Some(h) => {
                        if exact_pass {
                            ctx.warnings.push(format!("{who}: invalid host \"{}\", rule skipped", validate::comment(h)));
                        }
                        continue;
                    }
                    None => None,
                };
                for p in rule.http.as_ref().map(|h| h.paths.as_slice()).unwrap_or_default() {
                    let exact = p.path_type == "Exact";
                    if exact != exact_pass {
                        continue;
                    }
                    add_path(&mut ctx, &mut hosts, host.clone(), p, &ns, &name, ann, &who);
                }
            }
        }
    }

    out.conf = emit(opts, &hosts, &ctx.upstreams, &zones, default_backend.as_ref());
    ctx.warnings.sort();
    ctx.warnings.dedup();
    out.warnings = ctx.warnings;
    out
}

#[allow(clippy::too_many_arguments)]
fn add_path(
    ctx: &mut Ctx,
    hosts: &mut BTreeMap<Option<String>, Host>,
    host: Option<String>,
    p: &HTTPIngressPath,
    ns: &str,
    name: &str,
    ann: &Annotations,
    who: &str,
) {
    let raw = p.path.as_deref().unwrap_or("/");
    if !validate::is_safe_path(raw) {
        ctx.warnings.push(format!("{who}: unsupported path \"{}\", skipped", validate::comment(raw)));
        return;
    }
    let exact = p.path_type == "Exact";
    // Prefix / ImplementationSpecific: Kubernetes matches whole path elements, so `/p` matches `/p` and `/p/…` but not
    // `/pq` — `location /p/` + `location = /p` (the latter is implicit: an Exact `/p` takes it over silently).
    let base = raw.trim_end_matches('/');
    let keys: Vec<(String, bool, bool)> = if exact {
        vec![(raw.to_string(), true, false)]
    } else if base.is_empty() {
        vec![("/".into(), false, false)]
    } else {
        vec![(format!("{base}/"), false, false), (base.to_string(), true, true)]
    };
    let origin = format!("{ns}/{name}");
    let h = hosts.entry(host.clone()).or_default();
    let mut free = Vec::new();
    for (path, exact, implicit) in keys {
        match h.locs.get(&(path.clone(), exact)) {
            None => free.push((path, exact)),
            Some(prev) if prev.origin == origin || implicit => {}
            Some(prev) => {
                ctx.warnings.push(format!("{who}: path {path} on {} already defined by {}, skipped", host.as_deref().unwrap_or("default server"), prev.origin))
            }
        }
    }
    if free.is_empty() {
        return;
    }
    let action = ctx.ingress_backend(ns, &p.backend, who);
    let h = hosts.entry(host).or_default();
    for k in free {
        h.locs.insert(k, Loc { action: action.clone(), ann: ann.clone(), origin: origin.clone() });
    }
}

fn emit(
    opts: &Options,
    hosts: &BTreeMap<Option<String>, Host>,
    upstreams: &BTreeMap<String, String>,
    zones: &BTreeMap<String, u32>,
    def: Option<&Loc>,
) -> String {
    let mut o = String::new();
    o.push_str("# Generated by hitechcloud-edge-ingress. Do not edit: this file is rewritten on every change.\n\n");
    let _ = writeln!(o, "map $http_upgrade {CONNECTION_VAR} {{\n    default upgrade;\n    '' close;\n}}\n");
    for (z, rps) in zones {
        let _ = writeln!(o, "limit_req_zone $binary_remote_addr zone={z}:10m rate={rps}r/s;");
    }
    if !zones.is_empty() {
        o.push('\n');
    }
    for (name, server) in upstreams {
        let _ = writeln!(o, "upstream {name} {{\n    server {server};\n}}\n");
    }
    let any_tls = hosts.values().any(|h| h.tls.is_some());
    let tls_dir = format!("{}/tls", opts.output_dir.trim_end_matches('/'));
    for (name, host) in hosts {
        let server_name = name.as_deref().unwrap_or("_");
        let default = name.is_none();
        let dflt = if default { " default_server" } else { "" };
        // Default backend for paths no rule matches (Kubernetes semantics), else 404.
        let root_fallback = (!host.locs.contains_key(&("/".to_string(), false)))
            .then(|| def.cloned().unwrap_or(Loc { action: Action::Status(404), ann: Annotations::default(), origin: "default".into() }));
        let tls = host.tls.as_ref().map(|b| (format!("{tls_dir}/{b}.crt"), format!("{tls_dir}/{b}.key")));
        let redirect = |l: &Loc| tls.is_some() && l.ann.ssl_redirect.unwrap_or(true);
        let split = tls.is_some() && (host.locs.values().any(redirect) || root_fallback.as_ref().is_some_and(redirect));
        if split {
            // Plain-HTTP server: redirects for TLS hosts, other locations served as is.
            let _ = writeln!(o, "server {{\n    listen {}{dflt};\n    server_name {server_name};\n", opts.http_port);
            emit_locations(&mut o, host, root_fallback.as_ref(), Some(&redirect));
            o.push_str("}\n\n");
        }
        o.push_str("server {\n");
        if !split {
            let _ = writeln!(o, "    listen {}{dflt};", opts.http_port);
        }
        if tls.is_some() || (default && any_tls) {
            let _ = writeln!(o, "    listen {} ssl{dflt};\n    http2 on;", opts.https_port);
        }
        let _ = writeln!(o, "    server_name {server_name};");
        if let Some((crt, k)) = &tls {
            let _ = writeln!(o, "    ssl_certificate {crt};\n    ssl_certificate_key {k};");
        }
        o.push('\n');
        emit_locations(&mut o, host, root_fallback.as_ref(), None);
        o.push_str("}\n\n");
    }
    o.truncate(o.trim_end().len());
    o.push('\n');
    o
}

fn emit_locations(o: &mut String, host: &Host, fallback: Option<&Loc>, redirect: Option<&dyn Fn(&Loc) -> bool>) {
    let mut all: Vec<(&str, bool, &Loc)> = host.locs.iter().map(|((p, e), l)| (p.as_str(), *e, l)).collect();
    if let Some(f) = fallback {
        all.push(("/", false, f));
    }
    // Exact before prefix for the same path; paths sorted (the edge picks exact, then longest prefix: order is cosmetic).
    all.sort_by(|a, b| a.0.cmp(b.0).then(b.1.cmp(&a.1)));
    // Plain-HTTP side of a TLS host where every location redirects: one catch-all redirect.
    if let Some(r) = redirect
        && all.iter().all(|(_, _, l)| r(l))
    {
        o.push_str("    location / {\n        return 308 https://$host$request_uri;\n    }\n");
        return;
    }
    let mut first = true;
    for (path, exact, l) in all {
        if !first {
            o.push('\n');
        }
        first = false;
        let _ = writeln!(o, "    # {}", validate::comment(&l.origin));
        let _ = writeln!(o, "    location {}{path} {{", if exact { "= " } else { "" });
        if redirect.is_some_and(|r| r(l)) {
            o.push_str("        return 308 https://$host$request_uri;\n    }\n");
            continue;
        }
        emit_body(o, l, exact);
        o.push_str("    }\n");
    }
}

fn emit_body(o: &mut String, l: &Loc, exact: bool) {
    let a = &l.ann;
    if let Some(allow) = &a.allow {
        for c in allow {
            let _ = writeln!(o, "        allow {c};");
        }
        o.push_str("        deny all;\n");
    }
    if let Some((z, rps)) = &a.rate_zone {
        let _ = writeln!(o, "        limit_req zone={z} burst={} nodelay;", rps.saturating_mul(5));
    }
    let upstream = match &l.action {
        Action::Status(s) => {
            let _ = writeln!(o, "        return {s};");
            return;
        }
        Action::Proxy { upstream } => upstream,
    };
    if let Some(s) = &a.body_size {
        let _ = writeln!(o, "        client_max_body_size {s};");
    }
    for (d, v) in [("proxy_connect_timeout", a.connect_timeout), ("proxy_read_timeout", a.read_timeout), ("proxy_send_timeout", a.send_timeout)] {
        if let Some(v) = v {
            let _ = writeln!(o, "        {d} {v}s;");
        }
    }
    o.push_str("        proxy_set_header Host $host;\n");
    o.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
    o.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
    o.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
    let _ = writeln!(o, "        proxy_set_header Connection {CONNECTION_VAR};");
    // rewrite-target: the URI part of proxy_pass replaces the matched location prefix (`/p/` → target + `/`).
    let uri = match &a.rewrite_target {
        None => String::new(),
        Some(t) if !exact => format!("{}/", t.trim_end_matches('/')),
        Some(t) => t.clone(),
    };
    let scheme = if a.https_backend { "https" } else { "http" };
    if a.https_backend && !a.ssl_verify {
        // the edge verifies TLS upstreams by default
        o.push_str("        proxy_ssl_verify off;\n");
    }
    let _ = writeln!(o, "        proxy_pass {scheme}://{upstream}{uri};");
}

#[cfg(test)]
mod tests;
