//! hitechcloud-edge — HiTechCloud edge proxy on Pingora, running the classic-syntax configuration.

mod acme;
mod auth;
mod autoindex;
mod cache;
mod cdn;
mod compress;
mod conf;
mod content;
mod engine;
mod ext;
mod fastcgi;
mod firewall;
mod geoip;
mod h3;
mod httpc;
mod limit;
mod log;
mod metrics;
mod mods;
mod otel;
mod proxy;
mod proxyproto;
mod server;
mod subfilter;
mod supervise;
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
        // idle upstream connections: the sum of the `keepalive` of every upstream group (at least 1024)
        upstream_keepalive_pool_size: proxy::upstream::Upstreams::pool_size(&rt.http.directives),
        // attempts per request; proxy_next_upstream_tries / _timeout and the number of peers limit it further
        max_retries: 16,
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
    let connector = Arc::new(pingora::connectors::http::Connector::new(Some(pingora::connectors::ConnectorOptions::new(
        proxy::upstream::Upstreams::pool_size(&rt.http.directives),
    ))));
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
            let tls = match tls::QuicTls::build(vh.clone(), &rt.http.directives, rt.acme.as_deref()) {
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
            // classic keepalive_timeout (default 75s) also closes idle HTTP/2 connections (before, an HTTP/2
            // connection without streams stayed open until the client closed it); keepalive_requests caps
            // the requests of one connection when set.
            o.h2_idle_timeout = Some(std::time::Duration::from_secs(server::keepalive_timeout(&rt).unwrap_or(75))).filter(|d| !d.is_zero());
            o.keepalive_request_limit = server::keepalive_requests(&rt);
            app.server_options = Some(o);
        }
        if l.proxy_protocol {
            svc.endpoints().set_pre_tls_callback(Arc::new(proxyproto::ProxyProtocol));
        }
        let mut so = TcpSocketOptions::default();
        if addr.is_ipv6() {
            so.ipv6_only = Some(true);
        }
        so.tcp_fastopen = Some(256);
        if l.ssl && !plain_tls {
            match tls::acceptor(vh.clone(), &rt.http.directives, l.http2, rt.acme.clone()) {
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
        Startup { rt: rt.clone(), xdp: opt(args, "--xdp").map(str::to_string), phase: std::sync::Mutex::new(Some(server.watch_execution_phase())) },
    ));
    eprintln!("hitechcloud-edge: {n} listeners + {n_quic} quic, offset {offset}, threads {threads}");
    server.run_forever()
}

const USAGE: &str = "\
usage: hitechcloud-edge -t [-c FILE]                    check the configuration and firewall rules
       hitechcloud-edge serve [-c FILE] [OPTIONS]        run the server
       hitechcloud-edge run [-c FILE] [OPTIONS]          run the server under a supervisor that reloads it without
                                                         downtime when the configuration changes (containers)
       hitechcloud-edge list-modules                     list the modules compiled into this binary
       hitechcloud-edge -v | --version

serve options: -d (daemon), -u (take over the sockets of the running process), --threads N, --metrics ADDR,
  --xdp IFACE (Linux), --pid FILE, --upgrade-sock FILE, --error-log FILE, --log-timezone local|utc,
  --grace S, --shutdown-timeout S, --port-offset N, --log-format text|json
check and serve options: --unknown-directives warn|error|ignore (default warn, or the main-level
  `unknown_directives` directive), --stats (with -t: directive counts and directives without effect)
run options: --watch-interval S (default 2), --watch PATH (more files or directories to watch; repeatable)
default FILE: /etc/hitechcloud-edge/hitechcloud-edge.conf
";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("-v" | "--version") => {
            println!("hitechcloud-edge {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("-h" | "--help") => {
            print!("{USAGE}");
            return;
        }
        Some("list-modules") => {
            print!("{}", ext::list_modules());
            return;
        }
        _ => {}
    }
    init_logger(&args);
    if args.get(1).map(String::as_str) == Some("run") {
        std::process::exit(supervise::run(&args));
    }
    let conf_path =
        args.windows(2).find(|w| w[0] == "-c").map(|w| PathBuf::from(&w[1])).unwrap_or_else(|| "/etc/hitechcloud-edge/hitechcloud-edge.conf".into());
    let prefix = conf_path.parent().map(PathBuf::from).unwrap_or_else(|| "/etc/hitechcloud-edge".into());
    util::set_conf_dir(&prefix.to_string_lossy());
    match conf::parse::parse_file(&conf_path, &prefix) {
        Ok(tree) => {
            let registry = match check_directives(&args, &tree) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("hitechcloud-edge: [emerg] {e}");
                    std::process::exit(1);
                }
            };
            let http = match conf::model::Http::build(&tree) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("hitechcloud-edge: [emerg] {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = apply_log_timezone(&args, &http) {
                eprintln!("hitechcloud-edge: [emerg] {e}");
                std::process::exit(1);
            }
            let sockets = if args.iter().any(|a| a == "--sockets") { Some(http.sockets()) } else { None };
            let serving = args.get(1).map(String::as_str) == Some("serve");
            match engine::Runtime::build_with(http, registry, !serving) {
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

/// Checks every directive against the registry (core + compiled-in modules): unknown or unimplemented directives
/// are reported according to `--unknown-directives` / `unknown_directives` (default `warn`); module directives in a
/// wrong place or with a wrong number of arguments are errors.
fn check_directives(args: &[String], tree: &[conf::parse::Directive]) -> Result<ext::Registry, String> {
    let (value, source) = match opt(args, "--unknown-directives") {
        Some(v) => (Some(v.to_string()), "--unknown-directives"),
        None => (tree.iter().rev().find(|d| d.name == "unknown_directives").and_then(|d| d.arg(0)).map(str::to_string), "unknown_directives"),
    };
    let policy = match value {
        Some(v) => ext::UnknownPolicy::parse(&v).ok_or_else(|| format!("invalid value \"{v}\" in \"{source}\" (expected warn, error or ignore)"))?,
        None => ext::UnknownPolicy::Warn,
    };
    let registry = ext::Registry::new(ext::compiled())?;
    let report = registry.check(tree, policy);
    for w in &report.warnings {
        eprintln!("hitechcloud-edge: [warn] {w}");
    }
    if args.iter().any(|a| a == "--stats") && !report.no_effect.is_empty() {
        let list: Vec<String> = report.no_effect.iter().map(|(k, v)| format!("{k}({v})")).collect();
        eprintln!("hitechcloud-edge: [info] accepted without effect: {}", list.join(" "));
    }
    if let Some(e) = report.errors.first() {
        let more = if report.errors.len() > 1 { format!(" (and {} more)", report.errors.len() - 1) } else { String::new() };
        return Err(format!("{e}{more}"));
    }
    Ok(registry)
}

/// Daemon/error log (stderr, `daemon.log` when daemonized): `[2026-12-15T12:01:28.855+07:00 WARN  target] message`.
/// The time zone is the host's local one unless `log_timezone utc` / `--log-timezone utc`.
/// `--log-format json` (or `EDGE_LOG_FORMAT=json`): one JSON object per line
/// (`{"time":"…","level":"WARN","target":"…","msg":"…"}`) for container log collectors.
fn init_logger(args: &[String]) {
    use std::io::Write;
    let json = opt(args, "--log-format").map(str::to_string).or_else(|| std::env::var("EDGE_LOG_FORMAT").ok()).is_some_and(|f| f.eq_ignore_ascii_case("json"));
    let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"));
    if json {
        b.format(|buf, record| {
            let line = serde_json::json!({
                "time": util::log_timestamp(std::time::SystemTime::now()),
                "level": record.level().as_str(),
                "target": record.target(),
                "msg": record.args().to_string(),
            });
            writeln!(buf, "{line}")
        });
    } else {
        b.format(|buf, record| {
            writeln!(buf, "[{} {:<5} {}] {}", util::log_timestamp(std::time::SystemTime::now()), record.level(), record.target(), record.args())
        });
    }
    b.init();
}

/// `--log-timezone local|utc` overrides the main-context directive `log_timezone local|utc` (default `local`).
fn apply_log_timezone(args: &[String], http: &conf::model::Http) -> Result<(), String> {
    let directive = http.main.iter().rev().find(|d| d.name == "log_timezone");
    if let Some(d) = directive {
        if d.args.len() != 1 {
            return Err("invalid number of arguments in \"log_timezone\" directive".into());
        }
    }
    let (value, source) = match opt(args, "--log-timezone") {
        Some(v) => (v.to_string(), "--log-timezone"),
        None => match directive.and_then(|d| d.arg(0)) {
            Some(v) => (v.to_string(), "log_timezone"),
            None => return Ok(()),
        },
    };
    let utc = util::parse_log_timezone(&value).ok_or_else(|| format!("invalid value \"{value}\" in \"{source}\" (expected local or utc)"))?;
    util::set_log_utc(utc);
    Ok(())
}

/// Work that needs threads, run once the server is up (after daemonize): cache index load, upstream health
/// checks and DNS re-resolution, XDP attach, readiness.
struct Startup {
    rt: std::sync::Arc<engine::Runtime>,
    xdp: Option<String>,
    phase: std::sync::Mutex<Option<tokio::sync::broadcast::Receiver<pingora::server::ExecutionPhase>>>,
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for Startup {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        self.rt.cache_zones.load_all();
        if let Some(iface) = &self.xdp {
            xdp::start(iface.clone());
        }
        // Not ready any more once a graceful shutdown (SIGTERM) or a hand-over (SIGQUIT) begins.
        if let Some(mut rx) = self.phase.lock().expect("lock").take() {
            tokio::spawn(async move {
                use pingora::server::ExecutionPhase as P;
                loop {
                    match rx.recv().await {
                        Ok(P::GracefulTerminate | P::GracefulUpgradeTransferringFds | P::ShutdownStarted) => {
                            metrics::READY.store(false, std::sync::atomic::Ordering::Relaxed);
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }
        metrics::READY.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(a) = &self.rt.acme {
            tokio::spawn(acme::run(a.clone(), shutdown.clone()));
        }
        let ups = self.rt.upstreams.clone();
        tokio::select! {
            _ = ups.clone().health_loop() => {}
            _ = ups.resolve_loop() => {}
            _ = shutdown.changed() => {}
        }
        metrics::READY.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}
