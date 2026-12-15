//! `autoindex on`: directory listings for locations served from files, when no index file exists.
//!
//! - `autoindex_format html | json` (default html);
//! - `autoindex_exact_size on | off` (html, default on): sizes in bytes, or rounded to K / M / G;
//! - `autoindex_localtime on | off` (html, default off): dates in the local time zone instead of UTC.
//!
//! Names starting with a dot are not listed. Every name is escaped for its context (HTML text, href attribute,
//! JSON string), so file names cannot inject markup. Directories come first, then files, by name.

use std::time::SystemTime;

use bytes::Bytes;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::proxy::Session;

use crate::content::Outcome;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::proxy::pass::finish_headers;

/// Most entries listed (bounded work per request); the listing says when it was cut.
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    pub mtime: SystemTime,
}

/// Entries of `dir` (sorted, dot files skipped) and whether the list was truncated.
pub fn read(dir: &str) -> std::io::Result<(Vec<Entry>, bool)> {
    let mut v = Vec::new();
    let mut truncated = false;
    for e in std::fs::read_dir(dir)? {
        let Ok(e) = e else { continue };
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if v.len() == MAX_ENTRIES {
            truncated = true;
            break;
        }
        // follows symbolic links like the file handler does; broken links are skipped
        let Ok(m) = std::fs::metadata(e.path()) else { continue };
        v.push(Entry { name, dir: m.is_dir(), size: if m.is_dir() { 0 } else { m.len() }, mtime: m.modified().unwrap_or(SystemTime::UNIX_EPOCH) });
    }
    v.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.cmp(&b.name)));
    Ok((v, truncated))
}

pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// Percent-encodes a path segment for an href (everything but unreserved characters).
pub fn href(name: &str) -> String {
    let mut o = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn human(n: u64) -> String {
    const UNITS: [(u64, &str); 3] = [(1 << 30, "G"), (1 << 20, "M"), (1 << 10, "K")];
    for (u, s) in UNITS {
        if n >= u {
            return format!("{}{s}", n.div_ceil(u));
        }
    }
    n.to_string()
}

fn date(t: SystemTime, local: bool) -> String {
    let t: chrono::DateTime<chrono::Utc> = t.into();
    if local {
        t.with_timezone(&chrono::Local).format("%d-%b-%Y %H:%M").to_string()
    } else {
        t.format("%d-%b-%Y %H:%M").to_string()
    }
}

pub fn render_html(uri: &str, entries: &[Entry], truncated: bool, exact: bool, local: bool) -> String {
    use std::fmt::Write;
    let title = html_escape(uri);
    let mut o = format!("<html>\r\n<head><meta charset=\"utf-8\"><title>Index of {title}</title></head>\r\n<body>\r\n<h1>Index of {title}</h1><hr><pre>");
    if uri != "/" {
        o.push_str("<a href=\"../\">../</a>\r\n");
    }
    for e in entries {
        let slash = if e.dir { "/" } else { "" };
        let shown = format!("{}{slash}", e.name);
        let pad = 50usize.saturating_sub(shown.chars().count()).max(1);
        let size = if e.dir {
            "-".to_string()
        } else if exact {
            e.size.to_string()
        } else {
            human(e.size)
        };
        let _ = write!(o, "<a href=\"{}{slash}\">{}</a>{}{} {size:>19}\r\n", href(&e.name), html_escape(&shown), " ".repeat(pad), date(e.mtime, local));
    }
    if truncated {
        let _ = write!(o, "(listing truncated after {MAX_ENTRIES} entries)\r\n");
    }
    o.push_str("</pre><hr></body>\r\n</html>\r\n");
    o
}

pub fn render_json(entries: &[Entry]) -> String {
    let v: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            let mut m = serde_json::Map::new();
            m.insert("name".into(), e.name.clone().into());
            m.insert("type".into(), if e.dir { "directory" } else { "file" }.into());
            m.insert("mtime".into(), httpdate::fmt_http_date(e.mtime).into());
            if !e.dir {
                m.insert("size".into(), e.size.into());
            }
            serde_json::Value::Object(m)
        })
        .collect();
    serde_json::Value::Array(v).to_string()
}

pub async fn serve(ctx: &mut Ctx, scope: &Scope, session: &mut Session, dir: &str) -> Result<Outcome> {
    let d = dir.to_string();
    let listed = tokio::task::spawn_blocking(move || read(&d)).await.unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
    let (entries, truncated) = match listed {
        Ok(x) => x,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(Outcome::Status(403)),
        Err(e) => {
            log::error!("autoindex \"{dir}\": {e}");
            return Ok(Outcome::Status(500));
        }
    };
    let arg = |ctx: &mut Ctx, n: &str| scope.first(ctx, n).and_then(|d| d.arg(0)).map(str::to_string);
    let json = arg(ctx, "autoindex_format").as_deref() == Some("json");
    let (ct, body) = if json {
        ("application/json", render_json(&entries))
    } else {
        let exact = arg(ctx, "autoindex_exact_size").as_deref() != Some("off");
        let local = arg(ctx, "autoindex_localtime").as_deref() == Some("on");
        ("text/html", render_html(&ctx.uri, &entries, truncated, exact, local))
    };
    let mut resp = ResponseHeader::build(200, None)?;
    resp.insert_header("Content-Type", ct)?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    finish_headers(ctx, scope, &mut resp);
    let head = ctx.method == "HEAD";
    session.write_response_header(Box::new(resp), head).await?;
    if !head {
        ctx.resp.body_bytes_sent += body.len() as u64;
        session.write_response_body(Some(Bytes::from(body)), true).await?;
    }
    Ok(Outcome::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_rendering() {
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let e = vec![Entry { name: "sub".into(), dir: true, size: 0, mtime: t }, Entry { name: "<script>\"a&b'.txt".into(), dir: false, size: 2048, mtime: t }];
        let h = render_html("/x/<i>/", &e, false, false, false);
        assert!(h.contains("<title>Index of /x/&lt;i&gt;/</title>"), "{h}");
        assert!(h.contains("<a href=\"sub/\">sub/</a>"), "{h}");
        assert!(h.contains("<a href=\"%3Cscript%3E%22a%26b%27.txt\">&lt;script&gt;&quot;a&amp;b&#39;.txt</a>"), "{h}");
        assert!(h.contains("14-Nov-2023 22:13") && h.contains(" 2K\r\n"), "{h}");
        assert!(!h.contains("<script>"));
        let j: serde_json::Value = serde_json::from_str(&render_json(&e)).unwrap();
        assert_eq!(j[1]["name"], "<script>\"a&b'.txt");
        assert_eq!(j[1]["size"], 2048);
        assert_eq!(j[0]["type"], "directory");
        assert!(j[0].get("size").is_none());
        assert_eq!(human(1), "1");
        assert_eq!(human(1025), "2K");
        assert_eq!(human(5 << 20), "5M");
    }

    #[test]
    fn listing_order_hides_dot_files() {
        let dir = std::env::temp_dir().join(format!("edge-autoindex-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("zdir")).unwrap();
        std::fs::write(dir.join("a.txt"), "a").unwrap();
        std::fs::write(dir.join(".hidden"), "h").unwrap();
        let (v, t) = read(dir.to_str().unwrap()).unwrap();
        let names: Vec<&str> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["zdir", "a.txt"]);
        assert!(!t);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
