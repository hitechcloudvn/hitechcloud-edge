//! v1.6 end to end, cache group: `proxy_cache_revalidate` (conditional request with the entry's validators only,
//! 304 → REVALIDATED, 200 → entry replaced, MISS/HIT unchanged, also with use_stale updating + background_update +
//! lock), `proxy_cache_purge` (key and prefix), unbuffered responses (`proxy_buffering off`, `X-Accel-Buffering: no`,
//! server-sent events) compressed chunk by chunk, the YAML configuration form, and DNS SRV discovery against a fake
//! DNS server.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::free_port;

const BIN: &str = env!("CARGO_BIN_EXE_hitechcloud-edge");

struct Edge {
    child: Child,
    dir: PathBuf,
}

impl Drop for Edge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hitechcloud-edge-v16c-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Resp {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(|v| v.trim().to_string()))
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(i) = b.windows(2).position(|w| w == b"\r\n") else { return out };
        let Ok(n) = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap_or("0").split(';').next().unwrap().trim(), 16) else { return out };
        if n == 0 || b.len() < i + 2 + n {
            return out;
        }
        out.extend_from_slice(&b[i + 2..i + 2 + n]);
        b = &b[(i + 4 + n).min(b.len())..];
    }
}

fn request(port: u16, method: &str, path: &str, extra: &str) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: v16.example.test\r\n{extra}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let i = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(out.len());
    let head = String::from_utf8_lossy(&out[..i]).to_ascii_lowercase();
    let body = if head.contains("transfer-encoding: chunked") { dechunk(&out[i..]) } else { out[i..].to_vec() };
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Resp { status, head, body }
}

fn get(port: u16, path: &str) -> Resp {
    request(port, "GET", path, "")
}

/// Requests seen by the origin: (path, lowercase head).
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Origin with validators:
/// - `/c/page`, `/p/page`, `/n/page`: ETag "v1" + Last-Modified; 304 when If-None-Match is "v1";
/// - `/c/changed`: first answer ETag "a" (body one), any conditional request gets 200 ETag "b" (body two);
/// - `/sse`: text/event-stream, one event, 1.5 s pause, a second event; `/accel`: same with X-Accel-Buffering: no;
/// - `/slow`: plain text, same pause (location with proxy_buffering off).
fn origin(seen: Seen) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || serve(s, seen));
        }
    });
    port
}

fn serve(mut s: TcpStream, seen: Seen) {
    let mut req = Vec::new();
    let mut buf = [0u8; 4096];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let req = String::from_utf8_lossy(&req).to_string();
    let path = req.split(' ').nth(1).unwrap_or("/").to_string();
    let head = req.to_ascii_lowercase();
    seen.lock().unwrap().push((path.clone(), head.clone()));
    let inm = head.lines().find_map(|l| l.strip_prefix("if-none-match:").map(|v| v.trim().to_string()));
    let ok = |headers: &str, body: &str| format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let lm = "Last-Modified: Mon, 14 Dec 2026 10:00:00 GMT\r\n";
    let resp = match path.as_str() {
        "/c/page" | "/p/page" | "/n/page" if inm.as_deref() == Some("\"v1\"") => {
            format!("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nX-Origin: revalidated\r\n{lm}Connection: close\r\n\r\n")
        }
        "/c/page" | "/p/page" | "/n/page" => ok(&format!("Content-Type: text/plain\r\nETag: \"v1\"\r\nX-Origin: full\r\n{lm}"), "page body v1"),
        "/c/changed" if inm.is_some() => ok("Content-Type: text/plain\r\nETag: \"b\"\r\n", "changed body two"),
        "/c/changed" => ok("Content-Type: text/plain\r\nETag: \"a\"\r\n", "changed body one"),
        "/c/noval" => ok("Content-Type: text/plain\r\n", "no validators"),
        "/sse" | "/accel" | "/slow" | "/buffered" => {
            let ct = if path == "/sse" { "text/event-stream" } else { "text/plain" };
            let extra = if path == "/accel" { "X-Accel-Buffering: no\r\n" } else { "" };
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n{extra}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes());
            let ev = format!("data: {}\n\n", "first event ".repeat(20));
            let _ = s.write_all(format!("{:x}\r\n{ev}\r\n", ev.len()).as_bytes());
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(1500));
            let ev = "data: second\n\n";
            let _ = s.write_all(format!("{:x}\r\n{ev}\r\n0\r\n\r\n", ev.len()).as_bytes());
            return;
        }
        p => ok("Content-Type: text/plain\r\n", &format!("origin {p}")),
    };
    let _ = s.write_all(resp.as_bytes());
}

fn start(conf: &str, dir: &Path, port: u16, envs: &[(&str, String)], file: &str) -> Child {
    let path = dir.join(file);
    if !conf.is_empty() {
        std::fs::write(&path, conf).unwrap();
    }
    let mut check = Command::new(BIN);
    check.args(["-t", "-c"]).arg(&path).env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache")).env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"));
    for (k, v) in envs {
        check.env(k, v);
    }
    let out = check.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !err.contains("[warn]"), "{err}");
    let mut cmd = Command::new(BIN);
    cmd.args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--pid"])
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let child = cmd.spawn().unwrap();
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    child
}

fn count(seen: &Seen, path: &str) -> usize {
    seen.lock().unwrap().iter().filter(|(p, _)| p == path).count()
}

fn last(seen: &Seen, path: &str) -> String {
    seen.lock().unwrap().iter().rev().find(|(p, _)| p == path).map(|(_, h)| h.clone()).unwrap_or_default()
}

#[test]
fn revalidate_and_purge() {
    let seen: Seen = Arc::default();
    let (port, backend) = (free_port(), origin(seen.clone()));
    let dir = tmpdir("reval");
    let conf = format!(
        r#"
events {{ }}
http {{
    proxy_cache_path {cache} keys_zone=C:1m;
    proxy_cache_revalidate on;
    proxy_ignore_headers Cache-Control;
    map $request_method $purge {{ PURGE 1; default 0; }}
    server {{
        listen 127.0.0.1:{port};
        location /c/ {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_cache C;
            proxy_cache_key "$scheme$host$uri";
            proxy_cache_valid 200 2s;
            proxy_cache_purge $purge;
        }}
        location /p/ {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_cache C;
            proxy_cache_key "$scheme$request_method$host$request_uri";
            proxy_cache_valid 200 2s;
            proxy_cache_use_stale updating error timeout http_500;
            proxy_cache_background_update on;
            proxy_cache_lock on;
            proxy_cache_lock_timeout 5s;
        }}
        location /n/ {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_cache C;
            proxy_cache_valid 200 2s;
            proxy_cache_revalidate off;
        }}
    }}
}}
"#,
        cache = dir.join("cache").display()
    );
    let _e = Edge { child: start(&conf, &dir, port, &[], "edge.conf"), dir: dir.clone() };

    // MISS → HIT unchanged; the first request carries no validator
    let r = get(port, "/c/page");
    assert_eq!((r.status, r.header("x-cache").as_deref(), r.text().as_str()), (200, Some("miss"), "page body v1"));
    assert!(!last(&seen, "/c/page").contains("if-none-match"));
    let r = get(port, "/c/page");
    assert_eq!((r.status, r.header("x-cache").as_deref()), (200, Some("hit")));
    assert_eq!(count(&seen, "/c/page"), 1);

    // cache times have a resolution of one second: entries live 2 s, so a HIT right after a store is certain
    // (with 1 s, an entry stored at x.9 s expires 0.1 s later) and 3.1 s later the entry has expired
    // expired: conditional request with the entry's validators only (not the client's), 304 → REVALIDATED
    std::thread::sleep(Duration::from_millis(3100));
    let r = request(port, "GET", "/c/page", "If-None-Match: \"client-tag\"\r\nIf-Modified-Since: Tue, 01 Dec 2026 00:00:00 GMT\r\n");
    assert_eq!((r.status, r.header("x-cache").as_deref(), r.text().as_str()), (200, Some("revalidated"), "page body v1"));
    let h = last(&seen, "/c/page");
    assert!(h.contains("if-none-match: \"v1\""), "{h}");
    assert!(h.contains("if-modified-since: mon, 14 dec 2026 10:00:00 gmt"), "{h}");
    assert!(!h.contains("client-tag") && !h.contains("01 dec 2026"), "{h}");
    // the 304's fields update the entry; it is fresh again
    assert_eq!(r.header("x-origin").as_deref(), Some("revalidated"));
    let r = get(port, "/c/page");
    assert_eq!((r.header("x-cache").as_deref(), r.text().as_str()), (Some("hit"), "page body v1"));
    assert_eq!(count(&seen, "/c/page"), 2);

    // expired and changed: 200 replaces the entry
    assert_eq!(get(port, "/c/changed").text(), "changed body one");
    std::thread::sleep(Duration::from_millis(3100));
    let r = get(port, "/c/changed");
    assert_eq!((r.header("x-cache").as_deref(), r.text().as_str()), (Some("expired"), "changed body two"));
    assert!(last(&seen, "/c/changed").contains("if-none-match: \"a\""));
    let r = get(port, "/c/changed");
    assert_eq!((r.header("x-cache").as_deref(), r.text().as_str()), (Some("hit"), "changed body two"));

    // no validator: a plain request
    assert_eq!(get(port, "/c/noval").header("x-cache").as_deref(), Some("miss"));
    std::thread::sleep(Duration::from_millis(3100));
    assert_eq!(get(port, "/c/noval").header("x-cache").as_deref(), Some("expired"));
    assert!(!last(&seen, "/c/noval").contains("if-"));

    // revalidate with use_stale updating + background_update + lock (the micro-cache setup)
    assert_eq!(get(port, "/p/page").header("x-cache").as_deref(), Some("miss"));
    assert_eq!(get(port, "/p/page").header("x-cache").as_deref(), Some("hit"));
    std::thread::sleep(Duration::from_millis(3100));
    let r = get(port, "/p/page");
    assert_eq!((r.header("x-cache").as_deref(), r.text().as_str()), (Some("revalidated"), "page body v1"));
    assert_eq!(get(port, "/p/page").header("x-cache").as_deref(), Some("hit"));
    assert_eq!(count(&seen, "/p/page"), 2);

    // revalidate off: no conditional request
    get(port, "/n/page");
    std::thread::sleep(Duration::from_millis(3100));
    assert_eq!(get(port, "/n/page").header("x-cache").as_deref(), Some("expired"));
    assert!(!last(&seen, "/n/page").contains("if-none-match"));

    // purge by key: 204, then 404; the next GET is a MISS
    assert_eq!(request(port, "PURGE", "/c/page", "").status, 204);
    assert_eq!(request(port, "PURGE", "/c/page", "").status, 404);
    assert_eq!(get(port, "/c/page").header("x-cache").as_deref(), Some("miss"));
    // purge by prefix ("*" at the end of the key)
    // (the 2 s entry may have expired by now: fetch it again so it is in the cache, possibly stale)
    get(port, "/c/changed");
    assert_eq!(request(port, "PURGE", "/c/*", "").status, 204);
    assert_eq!(get(port, "/c/changed").header("x-cache").as_deref(), Some("miss"));
    // (a prefix purge drops what was stored up to its second: store again in a later second)
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(get(port, "/c/page").header("x-cache").as_deref(), Some("miss"));
    // a GET is not a purge
    assert_eq!(get(port, "/c/page").header("x-cache").as_deref(), Some("hit"));
}

/// Reads the response until `needle` appears in the gzip-decoded body (sync-flushed stream) or `limit` passes.
fn first_event_after(port: u16, path: &str, needle: &str, limit: Duration) -> Option<Duration> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: v16.example.test\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let t0 = Instant::now();
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    while t0.elapsed() < limit {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
        let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
        let head = String::from_utf8_lossy(&raw[..i]).to_ascii_lowercase();
        assert!(head.contains("content-encoding: gzip"), "{head}");
        let body = dechunk(&raw[i + 4..]);
        let mut d = flate2::read::GzDecoder::new(&body[..]);
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = d.read(&mut chunk) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        if String::from_utf8_lossy(&out).contains(needle) {
            return Some(t0.elapsed());
        }
    }
    None
}

#[test]
fn unbuffered_responses_flush_compressed_chunks() {
    let seen: Seen = Arc::default();
    let (port, backend) = (free_port(), origin(seen));
    let dir = tmpdir("flush");
    let conf = format!(
        r#"
events {{ }}
http {{
    gzip on;
    gzip_types text/plain text/event-stream;
    gzip_min_length 1;
    server {{
        listen 127.0.0.1:{port};
        location / {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_buffering on;
            proxy_buffers 64 32k;
        }}
        location /slow {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_buffering off;
        }}
    }}
}}
"#
    );
    let _e = Edge { child: start(&conf, &dir, port, &[], "edge.conf"), dir: dir.clone() };
    // the first event arrives (compressed) long before the second one is sent
    for path in ["/sse", "/accel", "/slow"] {
        let t = first_event_after(port, path, "first event", Duration::from_millis(1200));
        assert!(t.is_some_and(|t| t < Duration::from_millis(1200)), "{path}: first event held back");
    }
    // a buffered (default) text response under gzip keeps the classic behaviour: complete and correct
    let r = request(port, "GET", "/buffered", "Accept-Encoding: gzip\r\n");
    let mut out = String::new();
    flate2::read::GzDecoder::new(&r.body[..]).read_to_string(&mut out).unwrap();
    assert!(out.contains("first event") && out.contains("data: second"));
    // the hop header is not passed to the client
    assert!(request(port, "GET", "/accel", "").header("x-accel-buffering").is_none());
}

#[test]
fn yaml_configuration() {
    let port = free_port();
    let dir = tmpdir("yaml");
    std::fs::create_dir_all(dir.join("conf.d")).unwrap();
    let conf = format!(
        r#"events {{ worker_connections 64; }}
http {{
    map $http_x_mode $m {{ default "a b"; "~^on$" '{{x}}'; }}
    include conf.d/*.yml;
    server {{
        listen 127.0.0.1:{port};
        location / {{ add_header X-M $m; return 200 "yes: no #1"; }}
    }}
}}
"#
    );
    std::fs::write(dir.join("conf.d/extra.yml"), "- directive: server_tokens\n  args: [off]\n").unwrap();
    let path = dir.join("edge.conf");
    std::fs::write(&path, &conf).unwrap();
    // classic → YAML → classic gives the same tree (compared through the JSON form)
    let yaml = dir.join("edge.yaml");
    let st = Command::new(BIN).args(["adapt", "--from", "conf", "--to", "yaml", "-c"]).arg(&path).arg("-o").arg(&yaml).status().unwrap();
    assert!(st.success());
    let y = std::fs::read_to_string(&yaml).unwrap();
    assert!(y.contains("hitechcloud-edge-config") && y.contains("server_tokens"), "{y}");
    let j1 = Command::new(BIN).args(["adapt", "--to", "json", "-c"]).arg(&path).output().unwrap().stdout;
    let j2 = Command::new(BIN).args(["adapt", "--from", "yaml", "--to", "json", "-i"]).arg(&yaml).output().unwrap().stdout;
    assert!(!j1.is_empty());
    assert_eq!(String::from_utf8_lossy(&j1), String::from_utf8_lossy(&j2));
    let back = Command::new(BIN).args(["adapt", "--from", "yaml", "--to", "conf", "-i"]).arg(&yaml).output().unwrap();
    assert!(back.status.success());
    std::fs::write(dir.join("back.conf"), &back.stdout).unwrap();
    let j3 = Command::new(BIN).args(["adapt", "--to", "json", "-c"]).arg(dir.join("back.conf")).output().unwrap().stdout;
    assert_eq!(String::from_utf8_lossy(&j1), String::from_utf8_lossy(&j3));
    // a YAML main file serves (and passes -t)
    let _e = Edge { child: start("", &dir, port, &[], "edge.yaml"), dir: dir.clone() };
    let r = request(port, "GET", "/", "X-Mode: on\r\n");
    assert_eq!((r.status, r.text().as_str(), r.header("x-m").as_deref()), (200, "yes: no #1", Some("{x}")));
    // invalid YAML is reported with the file name
    std::fs::write(dir.join("bad.yaml"), "config:\n  - directive: [\n").unwrap();
    let out = Command::new(BIN).args(["-t", "-c"]).arg(dir.join("bad.yaml")).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("bad.yaml"));
}

/// Fake DNS server: answers every SRV query with `records` (priority, weight, port, target).
/// SRV records served by [`fake_dns`]: (priority, weight, port, target).
type Records = Arc<Mutex<Vec<(u16, u16, u16, String)>>>;

fn fake_dns(records: Records) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let q = &buf[..n];
            let mut i = 12;
            while q[i] != 0 {
                i += q[i] as usize + 1;
            }
            let qend = i + 5;
            let recs = records.lock().unwrap().clone();
            let mut r = q[..qend].to_vec();
            r[2] = 0x81;
            r[3] = 0x80;
            r[6..8].copy_from_slice(&(recs.len() as u16).to_be_bytes());
            for (prio, weight, port, target) in recs {
                r.extend_from_slice(&[0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 30]);
                let mut rd = Vec::new();
                rd.extend_from_slice(&prio.to_be_bytes());
                rd.extend_from_slice(&weight.to_be_bytes());
                rd.extend_from_slice(&port.to_be_bytes());
                for l in target.split('.') {
                    rd.push(l.len() as u8);
                    rd.extend_from_slice(l.as_bytes());
                }
                rd.push(0);
                r.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                r.extend_from_slice(&rd);
            }
            let _ = sock.send_to(&r, from);
        }
    });
    addr
}

fn named_origin(name: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{name}", name.len()).as_bytes());
            });
        }
    });
    port
}

#[test]
fn dns_srv_discovery() {
    let (a, b, c) = (named_origin("a"), named_origin("b"), named_origin("c"));
    let records = Arc::new(Mutex::new(vec![(10, 3, a, "127.0.0.1".to_string()), (10, 1, b, "127.0.0.1".to_string()), (20, 1, c, "127.0.0.1".to_string())]));
    let ns = fake_dns(records.clone());
    let port = free_port();
    let dir = tmpdir("srv");
    std::fs::write(dir.join("resolv.conf"), format!("nameserver {ns}\n")).unwrap();
    let conf = format!(
        r#"
events {{ }}
http {{
    upstream app {{
        server app.service.test service=http resolve;
        resolver_interval 1s;
    }}
    server {{
        listen 127.0.0.1:{port};
        location / {{ proxy_pass http://app; }}
    }}
}}
"#
    );
    let envs = [("HITECHCLOUD_EDGE_RESOLV_CONF", dir.join("resolv.conf").display().to_string())];
    let _e = Edge { child: start(&conf, &dir, port, &envs, "edge.conf"), dir: dir.clone() };
    // weights 3:1 between the priority-10 records; the priority-20 one is a backup (unused while they are up)
    let mut n = std::collections::HashMap::new();
    for _ in 0..40 {
        *n.entry(get(port, "/").text()).or_insert(0) += 1;
    }
    assert_eq!(n.get("a"), Some(&30), "{n:?}");
    assert_eq!(n.get("b"), Some(&10), "{n:?}");
    assert_eq!(n.get("c"), None, "{n:?}");
    // the answer changes: only the former backup is left → it becomes primary after the next lookup
    *records.lock().unwrap() = vec![(5, 1, c, "127.0.0.1".to_string())];
    let t0 = Instant::now();
    while get(port, "/").text() != "c" {
        assert!(t0.elapsed() < Duration::from_secs(10), "SRV change not applied");
        std::thread::sleep(Duration::from_millis(200));
    }
}
