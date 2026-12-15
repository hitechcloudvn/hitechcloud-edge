//! hitechcloud-edge-ingress: Kubernetes Ingress controller for hitechcloud-edge.
//!
//! Watches Ingress / IngressClass / Service / TLS Secret objects and renders them into `<output-dir>/ingress.conf`
//! (+ `<output-dir>/tls/`), which the edge includes and hot-reloads. The controller never talks to the edge directly.

mod controller;
mod health;
mod model;
mod output;
mod render;
mod validate;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// Kubernetes Ingress controller for hitechcloud-edge.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Ingress class handled (spec.ingressClassName or the legacy kubernetes.io/ingress.class annotation). IngressClasses
    /// whose spec.controller is hitechcloud-edge.io/ingress-controller are handled too.
    #[arg(long, default_value = "hitechcloud-edge")]
    ingress_class: String,
    /// Also handle Ingresses without any class.
    #[arg(long)]
    watch_ingress_without_class: bool,
    /// Directory receiving ingress.conf and tls/ (shared with the edge container).
    #[arg(long, default_value = "/etc/hitechcloud-edge/generated")]
    output_dir: String,
    /// Watch only this namespace (default: all namespaces).
    #[arg(long)]
    namespace: Option<String>,
    /// Full re-render interval in seconds (also re-checks Ingress status).
    #[arg(long, default_value_t = 60)]
    resync: u64,
    /// NAMESPACE/NAME of the Service exposing the edge; its load-balancer addresses are copied into Ingress status.
    #[arg(long)]
    publish_service: Option<String>,
    /// Address of /healthz and /readyz.
    #[arg(long, default_value = "0.0.0.0:9181")]
    health_addr: SocketAddr,
    /// Port of the generated plain-HTTP `listen` lines.
    #[arg(long, default_value_t = 8080)]
    http_port: u16,
    /// Port of the generated `listen … ssl` lines.
    #[arg(long, default_value_t = 8443)]
    https_port: u16,
    /// Cluster DNS domain used to build Service addresses.
    #[arg(long, default_value = "cluster.local")]
    cluster_domain: String,
    /// Backend for requests no rule matches: NAMESPACE/NAME:PORT (port number or name).
    #[arg(long)]
    default_backend: Option<render::DefaultBackend>,
    /// Render once and exit.
    #[arg(long)]
    once: bool,
    /// Render offline from a multi-document YAML of Ingress/IngressClass/Service/Secret objects (implies --once).
    #[arg(long)]
    from_file: Option<PathBuf>,
    /// With --from-file: print ingress.conf on stdout instead of writing the output directory.
    #[arg(long)]
    print: bool,
    /// Check every new configuration with `<EDGE_BINARY> -t` before writing it (keeps the previous one on failure).
    #[arg(long)]
    edge_binary: Option<PathBuf>,
    /// Log format on stderr.
    #[arg(long, value_enum, default_value = "text")]
    log_format: LogFormat,
}

fn init_logging(f: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let b = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    match f {
        LogFormat::Text => b.init(),
        LogFormat::Json => b.json().init(),
    }
}

fn options(cli: &Cli) -> anyhow::Result<render::Options> {
    if !validate::is_safe_dir(&cli.output_dir) {
        bail!("--output-dir must be an absolute path of [A-Za-z0-9/._-] characters");
    }
    if !validate::is_dns_subdomain(&cli.cluster_domain) {
        bail!("--cluster-domain must be a DNS name");
    }
    if cli.http_port == 0 || cli.https_port == 0 || cli.http_port == cli.https_port {
        bail!("--http-port and --https-port must be distinct non-zero ports");
    }
    Ok(render::Options {
        class: model::ClassFilter { class: cli.ingress_class.clone(), watch_without_class: cli.watch_ingress_without_class },
        output_dir: cli.output_dir.trim_end_matches('/').to_string(),
        http_port: cli.http_port,
        https_port: cli.https_port,
        cluster_domain: cli.cluster_domain.clone(),
        default_backend: cli.default_backend.clone(),
    })
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM received"),
        _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received"),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    init_logging(cli.log_format);
    let opts = options(&cli)?;
    let validator = cli.edge_binary.clone().map(|edge_binary| output::Validator { edge_binary });

    if let Some(path) = &cli.from_file {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let snap = model::Snapshot::from_yaml(&text)?;
        let r = render::render(&snap, &opts);
        for w in &r.warnings {
            tracing::warn!("{w}");
        }
        if cli.print {
            print!("{}", r.conf);
        } else {
            let w = output::write(std::path::Path::new(&opts.output_dir), &r, validator.as_ref())?;
            tracing::info!(conf_changed = w.conf_changed, tls_changed = w.tls_changed, tls_removed = w.tls_removed, "configuration written");
        }
        return Ok(());
    }

    let publish_service = match &cli.publish_service {
        Some(s) => {
            let (ns, name) = s
                .split_once('/')
                .filter(|(n, m)| validate::is_dns_label(n) && validate::is_dns_label(m))
                .context("--publish-service must be NAMESPACE/NAME")?;
            Some((ns.to_string(), name.to_string()))
        }
        None => None,
    };
    let ready = Arc::new(AtomicBool::new(false));
    if !cli.once {
        let (addr, r) = (cli.health_addr, ready.clone());
        tokio::spawn(async move {
            if let Err(e) = health::serve(addr, r).await {
                tracing::error!(error = %e, "health endpoint failed");
                std::process::exit(1);
            }
        });
    }
    let client = kube::Client::try_default().await.context("connecting to the Kubernetes API")?;
    let cfg = controller::Config {
        namespace: cli.namespace.clone(),
        resync: Duration::from_secs(cli.resync.max(1)),
        publish_service,
        once: cli.once,
        output_dir: PathBuf::from(&opts.output_dir),
        validator,
    };
    tracing::info!(class = %cli.ingress_class, output = %opts.output_dir, namespace = cli.namespace.as_deref().unwrap_or("*"), "starting");
    controller::run(client, opts, cfg, ready, shutdown_signal()).await
}
