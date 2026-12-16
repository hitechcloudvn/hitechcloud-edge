//! Request-processing engine: variables, rewrite phases, location selection, content handlers.
pub mod phase;
pub mod request;
pub mod vars;

use std::collections::HashMap;
use std::sync::Arc;

use crate::conf::model::Http;
use vars::{GeoVar, MapVar, SplitVar};

/// http-level variable tables (map, geo) compiled from the configuration.
#[derive(Debug, Default)]
pub struct Tables {
    pub maps: HashMap<String, Arc<MapVar>>,
    pub geos: HashMap<String, Arc<GeoVar>>,
    pub splits: HashMap<String, Arc<SplitVar>>,
}

impl Tables {
    pub fn build(http: &Http) -> Result<Tables, String> {
        let mut t = Tables::default();
        for d in &http.directives {
            match d.name.as_str() {
                "map" => {
                    let (n, m) = MapVar::build(d)?;
                    t.maps.insert(n, Arc::new(m));
                }
                "geo" => {
                    let (n, g) = GeoVar::build(d)?;
                    t.geos.insert(n, Arc::new(g));
                }
                "split_clients" => {
                    let (n, sp) = SplitVar::build(d)?;
                    t.splits.insert(n, Arc::new(sp));
                }
                _ => {}
            }
        }
        Ok(t)
    }
}

/// Everything a request needs from the loaded configuration (swapped atomically on reload).
#[derive(Debug)]
pub struct Runtime {
    pub http: Http,
    pub tables: Tables,
    pub geoip: Option<crate::geoip::GeoIp>,
    pub scripts: phase::Scripts,
    pub upstreams: std::sync::Arc<crate::proxy::upstream::Upstreams>,
    pub types: crate::content::Types,
    pub cache_zones: crate::cache::Zones,
    pub limits: crate::limit::Zones,
    pub waf: crate::waf::Rules,
    pub log_formats: std::collections::HashMap<String, crate::log::Format>,
    pub hostname: String,
    /// Provisioned modules and their per-location hook pipelines.
    pub ext: crate::ext::Extensions,
    /// Automatic certificates (`acme`), when any server uses them.
    pub acme: Option<std::sync::Arc<crate::acme::Acme>>,
    /// OpenTelemetry span exporter (`otel_exporter`; not started by `-t`).
    pub otel: Option<std::sync::Arc<crate::otel::Exporter>>,
    /// `stream { }` (TCP/UDP proxy).
    pub stream: Option<std::sync::Arc<crate::stream::Stream>>,
    /// `event_sink` lines.
    pub sinks: Vec<crate::events::Sink>,
    /// `admin_api` (None = off).
    pub admin: Option<crate::admin::Conf>,
    /// Fingerprint variables used by the configuration (`$ja4`…).
    pub fingerprints: crate::ja4::Usage,
}

impl Runtime {
    /// Runtime with the compiled-in modules (tests).
    #[cfg(test)]
    pub fn build(http: Http) -> Result<Runtime, String> {
        Self::build_with(http, crate::ext::Registry::new(crate::ext::compiled())?, false)
    }

    /// `reg`: the directive registry with the modules to provision; `check_only`: `-t` (modules must not start
    /// background work or touch external systems).
    pub fn build_with(http: Http, reg: crate::ext::Registry, check_only: bool) -> Result<Runtime, String> {
        crate::proxy::pass::validate(&http.directives)?;
        crate::server::h2_windows(&http.directives)?;
        fn locations(ls: &[std::sync::Arc<crate::conf::model::Location>]) -> Result<(), String> {
            for l in ls {
                crate::proxy::pass::validate(&l.directives)?;
                locations(&l.children)?;
            }
            Ok(())
        }
        for s in &http.servers {
            crate::proxy::pass::validate(s.decl.children())?;
            locations(&s.locations)?;
            locations(&s.named.values().cloned().collect::<Vec<_>>())?;
        }
        let tables = Tables::build(&http)?;
        let geoip = crate::geoip::GeoIp::build(&http.directives)?;
        let scripts = phase::Scripts::build(&http.servers)?;
        let upstreams = std::sync::Arc::new(crate::proxy::upstream::Upstreams::build(&http.directives)?);
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_default();
        let types = crate::content::Types::build(&http.directives);
        let log_formats = crate::log::formats(&http.directives);
        let cache_zones = crate::cache::Zones::build(&http.directives)?;
        let limits = crate::limit::Zones::build(&http.directives)?;
        let waf = crate::waf::Rules::build(&http.directives, &http.servers)?;
        let acme = crate::acme::Acme::build(&http, &|name, params| reg.dns_provider(name, params))?.map(std::sync::Arc::new);
        let ext = crate::ext::Extensions::build(reg, &http, &crate::util::conf_dir(), check_only)?;
        let otel = crate::otel::ExporterConf::parse(&http.directives)?.filter(|_| !check_only).map(crate::otel::Exporter::start);
        let stream = crate::stream::Stream::build(&http.main, &hostname, &ext)?.map(std::sync::Arc::new);
        let sinks = crate::events::sinks(&http.main)?;
        let admin = crate::admin::Conf::build(&http.main)?;
        let fingerprints = crate::ja4::Usage::scan(&http);
        #[cfg(not(feature = "wasm"))]
        if let Some(d) = find_wasm(&http) {
            return Err(format!("\"{}\" needs a binary built with the \"wasm\" feature in {}", d.name, d.at()));
        }
        Ok(Runtime {
            http,
            tables,
            geoip,
            scripts,
            upstreams,
            types,
            cache_zones,
            limits,
            waf,
            log_formats,
            hostname,
            ext,
            acme,
            otel,
            stream,
            sinks,
            admin,
            fingerprints,
        })
    }
}

/// First `wasm_plugin` / `wasm_filter` of the http block (refused without the `wasm` feature).
#[cfg(not(feature = "wasm"))]
fn find_wasm(http: &Http) -> Option<crate::conf::parse::Directive> {
    fn walk(ds: &[crate::conf::parse::Directive]) -> Option<crate::conf::parse::Directive> {
        ds.iter().find_map(|d| if d.name == "wasm_plugin" || d.name == "wasm_filter" { Some(d.clone()) } else { walk(d.children()) })
    }
    walk(&http.directives).or_else(|| http.servers.iter().find_map(|s| walk(s.decl.children())))
}
