//! hitechcloud-edge — HiTechCloud edge proxy on Pingora, running the classic-syntax configuration.

mod auth;
mod cache;
mod cdn;
mod conf;
mod content;
mod engine;
mod fastcgi;
mod firewall;
mod geoip;
mod gzip;
mod h3;
mod limit;
mod log;
mod metrics;
mod proxy;
mod server;
mod subfilter;
mod tls;
mod util;
mod waf;
mod waf_module;
mod xdp;

use std::collections::BTreeMap;
use std::path::PathBuf;

fn count(ds: &[conf::parse::Directive], out: &mut BTreeMap<String, usize>) {
    for d in ds {
        *out.entry(d.name.clone()).or_default() += 1;
        count(d.children(), out);
    }
}

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}

/// `hitechcloud-edge serve [-c conf] [--port-offset N] [--plain-tls] [--threads N]`
fn serve(args: &[String], rt: engine::Runtime) -> ! {
    use pingora::listeners::TcpSocketOptions;
    use pingora::server::configuration::ServerConf;
    use pingora::server::Server;
    use std::sync::Arc;

    let offset: u16 = opt(args, "--port-offset").and_then(|v| v.parse().ok()).unwrap_or(0);
    let plain_tls = args.iter().any(|a| a == "--plain-tls");
    let threads = opt(args, "--threads").and_then(|v| v.parse().ok()).unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4));
    // Zero-downtime reload/upgrade (Pingora fd hand-over): the new process starts with -u and receives the
    // listening sockets from the old one, which drains on SIGQUIT. -d daemonizes (systemd Type=forking).
    let upgrade = args.iter().any(|a| a == "-u" || a == "--upgrade");
    let daemon = args.iter().any(|a| a == "-d" || a == "--daemon");
    let conf = ServerConf {
        threads,
        upstream_keepalive_pool_size: 1024,
        max_retries: 4,
        grace_period_seconds: Some(opt(args, "--grace").and_then(|v| v.parse().ok()).unwrap_or(30)),
        graceful_shutdown_timeout_seconds: Some(opt(args, "--shutdown-timeout").and_then(|v| v.parse().ok()).unwrap_or(30)),
        pid_file: opt(args, "--pid").unwrap_or("/run/hitechcloud-edge.pid").to_string(),
        upgrade_sock: opt(args, "--upgrade-sock").unwrap_or("/run/hitechcloud-edge-upgrade.sock").to_string(),
        error_log: daemon.then(|| opt(args, "--error-log").unwrap_or("/var/log/hitechcloud-edge/daemon.log").to_string()),
        daemon,
        ..Default::default()
    };
    let popt = pingora::server::configuration::Opt { upgrade, daemon, ..Default::default() };
    let mut server = Server::new_with_opt_and_conf(Some(popt), conf);
    server.bootstrap();
    let rt = Arc::new(rt);
    let connector = Arc::new(pingora::connectors::http::Connector::new(None));
    let seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let h2_windows = match server::h2_windows(&rt.http.directives) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("hitechcloud-edge: [emerg] {e}");
            std::process::exit(1);
        }
    };
    let mut n = 0;
    let mut quic = Vec::new();
    for (l, servers) in rt.http.sockets() {
        if l.quic {
            // HTTP/3: same engine (HttpProxy<Edge>) behind a QUIC socket; not in --plain-tls test mode.
            if plain_tls {
                continue;
            }
            let Some(vh) = conf::model::VirtualHosts::new(l.addr, true, servers) else { continue };
            let vh = Arc::new(vh);
            let tls = match tls::QuicTls::build(vh.clone(), &rt.http.directives) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("hitechcloud-edge: [emerg] {e} (listen {} quic)", l.addr);
                    std::process::exit(1);
                }
            };
            if !tls.skipped.is_empty() {
                eprintln!("hitechcloud-edge: [warn] not offered over QUIC (ssl_verify_client): {}", tls.skipped.join(" "));
            }
            let edge = server::Edge { rt: rt.clone(), vhosts: vh, https: true, connector: connector.clone(), conn_seq: seq.clone() };
            let mut addr = l.addr;
            addr.set_port(addr.port().checked_add(offset).expect("port overflow"));
            let app = Arc::new(pingora::proxy::http_proxy(&server.configuration, edge));
            quic.push(h3::Listener { addr, app, tls: Arc::new(tls) });
            continue;
        }
        let Some(vh) = conf::model::VirtualHosts::new(l.addr, false, servers) else { continue };
        let vh = Arc::new(vh);
        let edge = server::Edge { rt: rt.clone(), vhosts: vh.clone(), https: l.ssl, connector: connector.clone(), conn_seq: seq.clone() };
        let mut addr = l.addr;
        addr.set_port(addr.port().checked_add(offset).expect("port overflow"));
        let mut svc = pingora::proxy::http_proxy_service_with_name(&server.configuration, edge, &format!("edge {addr}"));
        if let Some(app) = svc.app_logic_mut() {
            let mut o = pingora::apps::HttpServerOptions::default();
            o.h2_windows = Some(h2_windows);
            app.server_options = Some(o);
        }
        let mut so = TcpSocketOptions::default();
        if addr.is_ipv6() {
            so.ipv6_only = Some(true);
        }
        so.tcp_fastopen = Some(256);
        if l.ssl && !plain_tls {
            match tls::acceptor(vh.clone(), &rt.http.directives, l.http2) {
                Ok(acc) => svc.add_tls_with_settings(&addr.to_string(), Some(so), pingora::listeners::tls::TlsSettings::from_acceptor(acc)),
                Err(e) => {
                    eprintln!("hitechcloud-edge: [emerg] {e} (listen {})", l.addr);
                    std::process::exit(1);
                }
            }
        } else {
            svc.add_tcp_with_settings(&addr.to_string(), so);
        }
        server.add_service(svc);
        n += 1;
    }
    let n_quic = quic.len();
    if !quic.is_empty() {
        let idle = server::keepalive_timeout(&rt).map(std::time::Duration::from_secs).unwrap_or(std::time::Duration::from_secs(75));
        let header_timeout = rt
            .http
            .directives
            .iter()
            .find(|d| d.name == "client_header_timeout")
            .and_then(|d| d.arg(0))
            .and_then(proxy::upstream::parse_time)
            .unwrap_or(std::time::Duration::from_secs(60));
        server.add_service(h3::H3Service::new(quic, server.watch_execution_phase(), idle, header_timeout));
    }
    if let Some(m) = opt(args, "--metrics") {
        let mut svc = pingora::services::listening::Service::new("hitechcloud-edge admin".into(), metrics::Admin(rt.clone()));
        svc.add_tcp(m);
        server.add_service(svc);
    }
    // Threads must be started after daemonize (fork keeps only the calling thread): a background service does that.
    server.add_service(pingora::services::background::background_service(
        "hitechcloud-edge startup",
        Startup { rt: rt.clone(), xdp: opt(args, "--xdp").map(str::to_string) },
    ));
    eprintln!("hitechcloud-edge: {n} listeners + {n_quic} quic, offset {offset}, threads {threads}");
    server.run_forever()
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let args: Vec<String> = std::env::args().collect();
    let conf_path =
        args.windows(2).find(|w| w[0] == "-c").map(|w| PathBuf::from(&w[1])).unwrap_or_else(|| "/etc/hitechcloud-edge/hitechcloud-edge.conf".into());
    let prefix = conf_path.parent().map(PathBuf::from).unwrap_or_else(|| "/etc/hitechcloud-edge".into());
    util::set_conf_dir(&prefix.to_string_lossy());
    match conf::parse::parse_file(&conf_path, &prefix) {
        Ok(tree) => {
            let http = match conf::model::Http::build(&tree) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("hitechcloud-edge: [emerg] {e}");
                    std::process::exit(1);
                }
            };
            let sockets = if args.iter().any(|a| a == "--sockets") { Some(http.sockets()) } else { None };
            match engine::Runtime::build(http) {
                Ok(rt) => {
                    if args.get(1).map(String::as_str) == Some("serve") {
                        serve(&args, rt);
                    }
                    if args.iter().any(|a| a == "--stats") {
                        eprintln!("maps={} geos={} geoip={}", rt.tables.maps.len(), rt.tables.geos.len(), rt.geoip.is_some());
                    }
                }
                Err(e) => {
                    eprintln!("hitechcloud-edge: [emerg] {e}");
                    std::process::exit(1);
                }
            }
            if let Some(sockets) = sockets {
                for (l, servers) in sockets {
                    println!(
                        "{}{}{}{} servers={}",
                        l.addr,
                        if l.ssl { " ssl" } else { "" },
                        if l.quic { " quic" } else { "" },
                        if l.http2 { " h2" } else { "" },
                        servers.len()
                    );
                }
            }
            if args.iter().any(|a| a == "--stats") {
                let mut c = BTreeMap::new();
                count(&tree, &mut c);
                for (k, v) in c {
                    println!("{k}\t{v}");
                }
            }
            match firewall::check_dir() {
                Ok(n) => eprintln!("hitechcloud-edge: firewall rules ok ({n} rules)"),
                Err(e) => {
                    eprintln!("hitechcloud-edge: [emerg] firewall rules: {e}");
                    std::process::exit(1);
                }
            }
            eprintln!("hitechcloud-edge: the configuration file {} syntax is ok", conf_path.display());
        }
        Err(e) => {
            eprintln!("hitechcloud-edge: [emerg] {e}");
            std::process::exit(1);
        }
    }
}

/// Work that needs threads, run once the server is up (after daemonize): cache index load, upstream health
/// checks, XDP attach.
struct Startup {
    rt: std::sync::Arc<engine::Runtime>,
    xdp: Option<String>,
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for Startup {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        self.rt.cache_zones.load_all();
        if let Some(iface) = &self.xdp {
            xdp::start(iface.clone());
        }
        let ups = self.rt.upstreams.clone();
        tokio::select! {
            _ = ups.health_loop(std::time::Duration::from_secs(5)) => {}
            _ = shutdown.changed() => {}
        }
    }
}
