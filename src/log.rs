//! Access log compatible with classic `log_format` / `access_log` (same files and line format — CrowdSec reads them).
//! Lines go through a channel to one writer thread that batches writes, flushes every second and reopens a file
//! when logrotate moved it (inode changed), so no USR1 is needed.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::conf::parse::Directive;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::{Cond, Template};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Escape {
    Default,
    Json,
    None,
}

#[derive(Debug)]
pub struct Format {
    pub escape: Escape,
    pub tpl: Template,
}

pub const COMBINED: &str = "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";

/// All log_format definitions (http level).
pub fn formats(http: &[Directive]) -> HashMap<String, Format> {
    let mut m = HashMap::new();
    m.insert("combined".to_string(), Format { escape: Escape::Default, tpl: Template::new(COMBINED) });
    for d in http.iter().filter(|d| d.name == "log_format") {
        let Some(name) = d.arg(0) else { continue };
        let mut rest = &d.args[1..];
        let mut escape = Escape::Default;
        if let Some(e) = rest.first().and_then(|a| a.strip_prefix("escape=")) {
            escape = match e {
                "json" => Escape::Json,
                "none" => Escape::None,
                _ => Escape::Default,
            };
            rest = &rest[1..];
        }
        m.insert(name.to_string(), Format { escape, tpl: Template::new(&rest.concat()) });
    }
    m
}

fn escape_default(v: &str, out: &mut String) {
    for &b in v.as_bytes() {
        if b == b'"' || b == b'\\' || !(0x20..0x7f).contains(&b) {
            out.push_str(&format!("\\x{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
}

fn escape_json(v: &str, out: &mut String) {
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

pub fn render(ctx: &mut Ctx, f: &Format) -> String {
    let esc = f.escape;
    f.tpl.eval_with(ctx, &mut |v, out| match (esc, v) {
        (Escape::Json, Some(v)) => escape_json(&v, out),
        (Escape::Json, None) => {}
        (_, None) => out.push('-'),
        (_, Some(v)) if v.is_empty() => out.push('-'),
        (Escape::Default, Some(v)) => escape_default(&v, out),
        (Escape::None, Some(v)) => out.push_str(&v),
    })
}

enum Msg {
    Line(String, String),
}

fn writer() -> &'static Sender<Msg> {
    static TX: OnceLock<Sender<Msg>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = channel::<Msg>();
        std::thread::Builder::new()
            .name("hitechcloud-edge-log".into())
            .spawn(move || {
                let mut files: HashMap<String, (File, u64, Vec<u8>)> = HashMap::new();
                let mut last_flush = Instant::now();
                loop {
                    let msg = rx.recv_timeout(Duration::from_millis(500));
                    match msg {
                        Ok(Msg::Line(path, line)) => {
                            if !files.contains_key(&path) {
                                match OpenOptions::new().create(true).append(true).open(&path) {
                                    Ok(f) => {
                                        let ino = f.metadata().map(|m| m.ino()).unwrap_or(0);
                                        files.insert(path.clone(), (f, ino, Vec::new()));
                                    }
                                    Err(e) => {
                                        log::error!("open() \"{path}\" failed: {e}");
                                        continue;
                                    }
                                }
                            }
                            let e = files.get_mut(&path).expect("inserted");
                            e.2.extend_from_slice(line.as_bytes());
                            e.2.push(b'\n');
                            if e.2.len() >= 64 * 1024 {
                                let _ = e.0.write_all(&e.2);
                                e.2.clear();
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                    if last_flush.elapsed() >= Duration::from_secs(1) {
                        last_flush = Instant::now();
                        let mut reopen = Vec::new();
                        for (p, (f, ino, buf)) in files.iter_mut() {
                            if !buf.is_empty() {
                                let _ = f.write_all(buf);
                                buf.clear();
                            }
                            // logrotate: file moved/removed → reopen on next line.
                            if std::fs::metadata(p).map(|m| m.ino()).ok() != Some(*ino) {
                                reopen.push(p.clone());
                            }
                        }
                        for p in reopen {
                            files.remove(&p);
                        }
                    }
                }
            })
            .expect("log thread");
        tx
    })
}

/// Appends one line to a log file through the log writer thread (stream access log, admin audit log).
pub fn write_line(path: &str, line: String) {
    let _ = writer().send(Msg::Line(path.to_string(), line));
}

/// Writes the request's access log lines (access_log of the innermost level that has it).
pub fn write(ctx: &mut Ctx, scope: &Scope) {
    let ds: Vec<Directive> = scope.get(ctx, "access_log").into_iter().cloned().collect();
    let ds = if ds.is_empty() {
        vec![Directive { name: "access_log".into(), args: vec!["/var/log/hitechcloud-edge/access.log".into(), "combined".into()], ..Default::default() }]
    } else {
        ds
    };
    let rt = ctx.rt.clone();
    for d in ds {
        let Some(path) = d.arg(0) else { continue };
        if path == "off" {
            continue;
        }
        let fmt = d.arg(1).filter(|a| !a.contains('=')).unwrap_or("combined");
        if let Some(c) = d.args.iter().find_map(|a| a.strip_prefix("if=")) {
            let v = Template::new(c).eval(ctx);
            if v.is_empty() || v == "0" {
                continue;
            }
        }
        let Some(f) = rt.log_formats.get(fmt) else { continue };
        let line = render(ctx, f);
        let path = Template::new(path).eval(ctx);
        let path = crate::util::conf_path(&path);
        let _ = writer().send(Msg::Line(path, line));
    }
    let _ = Cond::parse;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        let mut s = String::new();
        escape_default("a\"b\\c\u{1}é", &mut s);
        assert_eq!(s, "a\\x22b\\x5Cc\\x01\\xC3\\xA9");
        let mut j = String::new();
        escape_json("a\"\n\u{1}é", &mut j);
        assert_eq!(j, "a\\\"\\n\\u0001é");
    }
}
