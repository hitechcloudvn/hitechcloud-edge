//! Cluster mode: reflectors for Ingress, IngressClass, Service and TLS Secrets; re-render (debounced) on any change and
//! every `--resync`; optional Ingress status from the published Service.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::{FutureExt, Stream, StreamExt};
use k8s_openapi::api::core::v1::{Secret, Service};
use k8s_openapi::api::networking::v1::{Ingress, IngressClass, IngressLoadBalancerIngress};
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::reflector::{self, Store};
use kube::runtime::{WatchStreamExt, watcher};
use kube::{Client, Resource};
use tokio::sync::Notify;

use crate::model::Snapshot;
use crate::output::{self, Validator};
use crate::render::{self, Options};

/// Debounce window: a burst of changes yields one render.
const DEBOUNCE: Duration = Duration::from_secs(1);

pub struct Config {
    pub namespace: Option<String>,
    pub resync: Duration,
    pub publish_service: Option<(String, String)>,
    pub once: bool,
    pub output_dir: PathBuf,
    pub validator: Option<Validator>,
}

fn api<K>(client: &Client, ns: Option<&str>) -> Api<K>
where
    K: Resource<Scope = k8s_openapi::NamespaceResourceScope>,
    K::DynamicType: Default,
{
    match ns {
        Some(n) => Api::namespaced(client.clone(), n),
        None => Api::all(client.clone()),
    }
}

/// Drives one reflector stream; every event wakes the render loop.
fn spawn_watch<S, K>(what: &'static str, stream: S, notify: Arc<Notify>)
where
    S: Stream<Item = Result<watcher::Event<K>, watcher::Error>> + Send + 'static,
    K: Send + 'static,
{
    tokio::spawn(async move {
        let mut stream = std::pin::pin!(stream);
        while let Some(ev) = stream.next().await {
            match ev {
                Ok(_) => notify.notify_one(),
                Err(e) => tracing::warn!(resource = what, error = %e, "watch error (retrying)"),
            }
        }
    });
}

struct Stores {
    ingresses: Store<Ingress>,
    classes: Store<IngressClass>,
    services: Store<Service>,
    secrets: Store<Secret>,
}

impl Stores {
    fn snapshot(&self) -> Snapshot {
        fn all<K: Clone + kube::runtime::reflector::Lookup>(s: &Store<K>) -> Vec<K>
        where
            K::DynamicType: Eq + std::hash::Hash + Clone,
        {
            s.state().iter().map(|o| (**o).clone()).collect()
        }
        Snapshot { ingresses: all(&self.ingresses), classes: all(&self.classes), services: all(&self.services), secrets: all(&self.secrets) }
    }

    async fn ready(&self) -> anyhow::Result<()> {
        self.ingresses.wait_until_ready().await?;
        self.classes.wait_until_ready().await?;
        self.services.wait_until_ready().await?;
        self.secrets.wait_until_ready().await?;
        Ok(())
    }
}

pub async fn run(client: Client, opts: Options, cfg: Config, ready: Arc<AtomicBool>, shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
    let ns = cfg.namespace.as_deref();
    let notify = Arc::new(Notify::new());
    let wc = watcher::Config::default;

    let (ingresses, w) = reflector::store::<Ingress>();
    spawn_watch("ingresses", reflector::reflector(w, watcher(api(&client, ns), wc())).default_backoff(), notify.clone());
    let (classes, w) = reflector::store::<IngressClass>();
    spawn_watch("ingressclasses", reflector::reflector(w, watcher(Api::all(client.clone()), wc())).default_backoff(), notify.clone());
    let (services, w) = reflector::store::<Service>();
    spawn_watch("services", reflector::reflector(w, watcher(api(&client, ns), wc())).default_backoff(), notify.clone());
    // Only TLS Secrets are cached (field selector); the renderer reads the ones referenced by spec.tls.
    let (secrets, w) = reflector::store::<Secret>();
    spawn_watch("secrets", reflector::reflector(w, watcher(api(&client, ns), wc().fields("type=kubernetes.io/tls"))).default_backoff(), notify.clone());
    let stores = Stores { ingresses, classes, services, secrets };

    let mut shutdown = std::pin::pin!(shutdown.fuse());
    tokio::select! {
        r = stores.ready() => r?,
        _ = &mut shutdown => return Ok(()),
    }
    tracing::info!("initial sync done");

    let mut last_warnings: Vec<String> = Vec::new();
    let mut resync = tokio::time::interval(cfg.resync);
    resync.tick().await;
    loop {
        let snap = stores.snapshot();
        let rendered = render::render(&snap, &opts);
        if rendered.warnings != last_warnings {
            for w in &rendered.warnings {
                tracing::warn!("{w}");
            }
            last_warnings = rendered.warnings.clone();
        }
        match output::write(&cfg.output_dir, &rendered, cfg.validator.as_ref()) {
            Ok(w) => {
                if w.conf_changed || w.tls_changed > 0 || w.tls_removed > 0 {
                    tracing::info!(
                        ingresses = rendered.ingresses.len(),
                        conf_changed = w.conf_changed,
                        tls_changed = w.tls_changed,
                        tls_removed = w.tls_removed,
                        "configuration written"
                    );
                }
                ready.store(true, Ordering::Relaxed);
            }
            Err(e) => tracing::error!(error = format!("{e:#}"), "writing configuration failed; previous configuration kept"),
        }
        if let Some((pns, pname)) = &cfg.publish_service
            && let Err(e) = update_status(&client, pns, pname, &snap, &rendered.ingresses).await
        {
            tracing::warn!(error = format!("{e:#}"), "updating ingress status failed");
        }
        if cfg.once {
            return Ok(());
        }
        tokio::select! {
            _ = notify.notified() => {
                tokio::select! {
                    _ = tokio::time::sleep(DEBOUNCE) => {}
                    _ = &mut shutdown => break,
                }
                // Events that arrived during the debounce window are covered by this render.
                let _ = notify.notified().now_or_never();
            }
            _ = resync.tick() => {}
            _ = &mut shutdown => break,
        }
    }
    tracing::info!("shutting down");
    Ok(())
}

/// Desired `status.loadBalancer.ingress` from the published Service.
fn lb_of(svc: &Service) -> Vec<IngressLoadBalancerIngress> {
    let mut v: Vec<IngressLoadBalancerIngress> = svc
        .status
        .as_ref()
        .and_then(|s| s.load_balancer.as_ref())
        .and_then(|l| l.ingress.as_ref())
        .into_iter()
        .flatten()
        .map(|i| IngressLoadBalancerIngress { ip: i.ip.clone(), hostname: i.hostname.clone(), ..Default::default() })
        .collect();
    if v.is_empty() {
        // No load balancer (NodePort / ClusterIP): fall back to externalIPs.
        v = svc
            .spec
            .as_ref()
            .and_then(|s| s.external_ips.as_ref())
            .into_iter()
            .flatten()
            .map(|ip| IngressLoadBalancerIngress { ip: Some(ip.clone()), ..Default::default() })
            .collect();
    }
    v.sort_by(|a, b| (&a.ip, &a.hostname).cmp(&(&b.ip, &b.hostname)));
    v
}

async fn update_status(client: &Client, ns: &str, name: &str, snap: &Snapshot, ours: &[(String, String)]) -> anyhow::Result<()> {
    let svc = Api::<Service>::namespaced(client.clone(), ns).get(name).await?;
    let want = lb_of(&svc);
    for ing in &snap.ingresses {
        let k = crate::model::key(&ing.metadata);
        if ours.binary_search(&k).is_err() {
            continue;
        }
        let mut have: Vec<IngressLoadBalancerIngress> = ing
            .status
            .as_ref()
            .and_then(|s| s.load_balancer.as_ref())
            .and_then(|l| l.ingress.clone())
            .unwrap_or_default()
            .into_iter()
            .map(|i| IngressLoadBalancerIngress { ip: i.ip, hostname: i.hostname, ..Default::default() })
            .collect();
        have.sort_by(|a, b| (&a.ip, &a.hostname).cmp(&(&b.ip, &b.hostname)));
        if have == want {
            continue;
        }
        let patch = serde_json::json!({ "status": { "loadBalancer": { "ingress": want } } });
        Api::<Ingress>::namespaced(client.clone(), &k.0).patch_status(&k.1, &PatchParams::default(), &Patch::Merge(&patch)).await?;
        tracing::info!(ingress = format!("{}/{}", k.0, k.1), "status updated");
    }
    Ok(())
}
