//! Configuration check shared by the admin API (`POST /config/validate`, `POST /reload`): the same steps as `-t`
//! (directive registry, model, run-time objects in check mode, stream, event sinks, admin API settings) without
//! printing.

use crate::conf::parse::Directive;

/// Ok(warnings) when the tree would load; Err(first error) otherwise.
pub fn validate(tree: &[Directive]) -> Result<Vec<String>, String> {
    let policy = match tree.iter().rev().find(|d| d.name == "unknown_directives").and_then(|d| d.arg(0)) {
        Some(v) => crate::ext::UnknownPolicy::parse(v).ok_or_else(|| format!("invalid value \"{v}\" in \"unknown_directives\""))?,
        None => crate::ext::UnknownPolicy::Warn,
    };
    let registry = crate::ext::Registry::new(crate::ext::compiled())?;
    let report = registry.check(tree, policy);
    if let Some(e) = report.errors.first() {
        return Err(e.clone());
    }
    let http = crate::conf::model::Http::build(tree).map_err(|e| e.to_string())?;
    crate::engine::Runtime::build_with(http, registry, true)?;
    crate::firewall::check_dir().map_err(|e| format!("firewall rules: {e}"))?;
    Ok(report.warnings)
}
