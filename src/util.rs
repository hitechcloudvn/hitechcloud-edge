//! Small shared helpers (time formats of nginx log variables).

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
