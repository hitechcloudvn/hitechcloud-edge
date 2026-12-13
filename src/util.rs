//! Small shared helpers (time formats of classic log variables).

use std::time::SystemTime;

use chrono::{DateTime, Local};

/// $time_local: "12/Dec/2026:10:56:13 +0700".
pub fn time_local(t: SystemTime) -> String {
    let d: DateTime<Local> = t.into();
    d.format("%d/%b/%Y:%H:%M:%S %z").to_string()
}

/// $time_iso8601: "2026-12-12T10:56:13+07:00".
pub fn time_iso8601(t: SystemTime) -> String {
    let d: DateTime<Local> = t.into();
    d.format("%Y-%m-%dT%H:%M:%S%:z").to_string()
}

static CONF_DIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Records the directory of the loaded configuration file (relative paths in the config resolve against it).
pub fn set_conf_dir(dir: &str) {
    let _ = CONF_DIR.set(dir.trim_end_matches('/').to_string());
}

/// Absolute path for a path written in the configuration.
pub fn conf_path(p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("{}/{p}", CONF_DIR.get().map(String::as_str).unwrap_or("/etc/hitechcloud-edge"))
    }
}
