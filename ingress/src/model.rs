//! Cluster state the renderer works on, and which Ingresses belong to this controller.

use std::collections::BTreeMap;

use anyhow::{Context, bail};
use k8s_openapi::api::core::v1::{Secret, Service};
use k8s_openapi::api::networking::v1::{Ingress, IngressClass};
use serde::Deserialize;

/// Value of `IngressClass.spec.controller` handled by this controller.
pub const CONTROLLER_NAME: &str = "hitechcloud-edge.io/ingress-controller";
/// Legacy class annotation (pre `spec.ingressClassName`).
pub const LEGACY_CLASS_ANNOTATION: &str = "kubernetes.io/ingress.class";
const DEFAULT_CLASS_ANNOTATION: &str = "ingressclass.kubernetes.io/is-default-class";

/// Everything the renderer reads.
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    pub ingresses: Vec<Ingress>,
    pub classes: Vec<IngressClass>,
    pub services: Vec<Service>,
    pub secrets: Vec<Secret>,
}

/// Ingress class selection.
#[derive(Debug, Clone)]
pub struct ClassFilter {
    pub class: String,
    pub watch_without_class: bool,
}

impl ClassFilter {
    /// True if `ing` is handled by this controller.
    pub fn accepts(&self, ing: &Ingress, classes: &[IngressClass]) -> bool {
        let ours = |name: &str| {
            name == self.class
                || classes
                    .iter()
                    .any(|c| c.metadata.name.as_deref() == Some(name) && c.spec.as_ref().and_then(|s| s.controller.as_deref()) == Some(CONTROLLER_NAME))
        };
        if let Some(name) = ing.spec.as_ref().and_then(|s| s.ingress_class_name.as_deref()) {
            return ours(name);
        }
        if let Some(name) = ing.metadata.annotations.as_ref().and_then(|a| a.get(LEGACY_CLASS_ANNOTATION)) {
            return ours(name);
        }
        // No class at all: ours when asked to, or when one of our IngressClasses is the cluster default.
        self.watch_without_class
            || classes.iter().any(|c| {
                c.spec.as_ref().and_then(|s| s.controller.as_deref()) == Some(CONTROLLER_NAME)
                    && c.metadata.annotations.as_ref().and_then(|a| a.get(DEFAULT_CLASS_ANNOTATION)).map(String::as_str) == Some("true")
            })
    }
}

/// Namespace/name key of an object.
pub fn key(meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> (String, String) {
    (meta.namespace.clone().unwrap_or_else(|| "default".into()), meta.name.clone().unwrap_or_default())
}

#[derive(Deserialize)]
struct Head {
    kind: Option<String>,
}

#[derive(Deserialize)]
struct List {
    items: Vec<serde_yaml_ng::Value>,
}

impl Snapshot {
    /// Loads Ingress / IngressClass / Service / Secret objects from a multi-document YAML file (`kind: List` documents
    /// are expanded; other kinds are ignored). Objects without a namespace get `default`.
    pub fn from_yaml(text: &str) -> anyhow::Result<Snapshot> {
        let mut snap = Snapshot::default();
        for (i, doc) in serde_yaml_ng::Deserializer::from_str(text).enumerate() {
            let v = serde_yaml_ng::Value::deserialize(doc).with_context(|| format!("YAML document {}", i + 1))?;
            snap.add(v).with_context(|| format!("YAML document {}", i + 1))?;
        }
        Ok(snap)
    }

    fn add(&mut self, v: serde_yaml_ng::Value) -> anyhow::Result<()> {
        if v.is_null() {
            return Ok(());
        }
        let head: Head = serde_yaml_ng::from_value(v.clone())?;
        fn ns<T>(mut o: T, meta: impl FnOnce(&mut T) -> &mut Option<String>) -> T {
            meta(&mut o).get_or_insert_with(|| "default".into());
            o
        }
        match head.kind.as_deref() {
            Some("List") => {
                for item in serde_yaml_ng::from_value::<List>(v)?.items {
                    self.add(item)?;
                }
            }
            Some("Ingress") => self.ingresses.push(ns(serde_yaml_ng::from_value::<Ingress>(v)?, |o| &mut o.metadata.namespace)),
            Some("IngressClass") => self.classes.push(serde_yaml_ng::from_value(v)?),
            Some("Service") => self.services.push(ns(serde_yaml_ng::from_value::<Service>(v)?, |o| &mut o.metadata.namespace)),
            Some("Secret") => {
                let mut s: Secret = ns(serde_yaml_ng::from_value(v)?, |o| &mut o.metadata.namespace);
                // stringData (write-only in the API) is merged into data like the API server does.
                if let Some(sd) = s.string_data.take() {
                    let data = s.data.get_or_insert_with(BTreeMap::new);
                    for (k, val) in sd {
                        data.insert(k, k8s_openapi::ByteString(val.into_bytes()));
                    }
                }
                self.secrets.push(s)
            }
            Some(_) => {}
            None => bail!("document without kind"),
        }
        Ok(())
    }
}
