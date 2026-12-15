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

/// Directory of the loaded configuration file.
pub fn conf_dir() -> String {
    CONF_DIR.get().cloned().unwrap_or_else(|| "/etc/hitechcloud-edge".to_string())
}

/// Absolute path for a path written in the configuration.
pub fn conf_path(p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("{}/{p}", CONF_DIR.get().map(String::as_str).unwrap_or("/etc/hitechcloud-edge"))
    }
}

/// Time zone of the daemon/error log (the access log has its own `$time_local` / `$time_iso8601`).
/// `false` (default) = local time of the host (TZ / localtime), `true` = UTC.
static LOG_UTC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Parses a `log_timezone` value: `local` or `utc`.
pub fn parse_log_timezone(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "local" => Some(false),
        "utc" => Some(true),
        _ => None,
    }
}

pub fn set_log_utc(utc: bool) {
    LOG_UTC.store(utc, std::sync::atomic::Ordering::Relaxed);
}

/// Timestamp of a daemon/error log line, RFC 3339 with milliseconds and an explicit offset:
/// "2026-12-15T12:01:28.855+07:00" (local) or "2026-12-15T05:01:28.855Z" (UTC).
pub fn log_timestamp(t: SystemTime) -> String {
    format_log_timestamp(t, LOG_UTC.load(std::sync::atomic::Ordering::Relaxed))
}

fn format_log_timestamp(t: SystemTime, utc: bool) -> String {
    if utc {
        let d: DateTime<chrono::Utc> = t.into();
        d.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
    } else {
        let d: DateTime<Local> = t.into();
        d.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
    }
}

/// A secret given as `file:/path` (relative paths: configuration directory; surrounding white space trimmed) or
/// `env:NAME`. Literal values are refused so secrets stay out of the configuration files.
pub fn secret(v: &str) -> Result<String, String> {
    let s = if let Some(var) = v.strip_prefix("env:") {
        std::env::var(var).map_err(|_| format!("environment variable \"{var}\" is not set"))?
    } else if let Some(p) = v.strip_prefix("file:") {
        let p = conf_path(p);
        std::fs::read_to_string(&p).map_err(|e| format!("cannot read \"{p}\": {e}"))?.trim().to_string()
    } else {
        return Err("a secret must be given as file:/path or env:NAME".into());
    };
    if s.is_empty() {
        return Err(format!("the secret of \"{v}\" is empty"));
    }
    Ok(s)
}

#[cfg(test)]
mod log_time_tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn utc_and_local_formats() {
        let t = UNIX_EPOCH + Duration::from_millis(1_797_310_888_855);
        assert_eq!(format_log_timestamp(t, true), "2026-12-15T05:01:28.855Z");
        let local = format_log_timestamp(t, false);
        let parsed = DateTime::parse_from_rfc3339(&local).expect("rfc3339");
        assert_eq!(parsed.timestamp_millis(), 1_797_310_888_855);
        // explicit numeric offset, never a bare "Z"
        assert!(local.ends_with(&parsed.offset().to_string()), "{local}");
    }

    #[test]
    fn parse_values() {
        assert_eq!(parse_log_timezone("local"), Some(false));
        assert_eq!(parse_log_timezone("UTC"), Some(true));
        assert_eq!(parse_log_timezone("+07:00"), None);
    }
}
