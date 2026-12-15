//! proxy-wasm end to end with a plugin built from the Rust SDK (examples/wasm/add-header). Needs the `wasm` feature
//! and `EDGE_WASM_EXAMPLE` pointing at the built `.wasm` (CI builds it for wasm32-wasip1); skipped otherwise.
#![cfg(feature = "wasm")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Edge(Child, std::path::PathBuf);

impl Drop for Edge {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn get(port: u16, path: &str, extra: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: w.example\r\n{extra}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_ascii_lowercase(), body.to_string())
}

#[test]
fn rust_sdk_plugin() {
    let Ok(wasm) = std::env::var("EDGE_WASM_EXAMPLE") else {
        eprintln!("EDGE_WASM_EXAMPLE not set: skipped");
        return;
    };
    let bytes = std::fs::read(&wasm).unwrap();
    let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("edge-wasm-e2e-{}", std::process::id()));
    for d in ["rules", "cdn"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let (port, backend, metrics) = (free_port(), free_port(), free_port());
    let conf = format!(
        "http {{
    access_log off;
    wasm_plugin hdr {wasm} sha256={sha} memory=32m timeout=50ms;
    server {{ listen 127.0.0.1:{backend}; location / {{ return 200 \"seen=$http_x_wasm_filter\"; }} }}
    server {{
        listen 127.0.0.1:{port};
        location / {{ wasm_filter hdr config=prod fail=closed; proxy_pass http://127.0.0.1:{backend}; }}
        location /plain/ {{ proxy_pass http://127.0.0.1:{backend}; }}
    }}
}}
"
    );
    let path = dir.join("edge.conf");
    std::fs::write(&path, &conf).unwrap();
    let env = |c: &mut Command| {
        c.env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules")).env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"));
    };
    let bin = env!("CARGO_BIN_EXE_hitechcloud-edge");
    let mut c = Command::new(bin);
    c.arg("-t").arg("-c").arg(&path);
    env(&mut c);
    let out = c.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // a different digest is refused
    std::fs::write(dir.join("bad.conf"), conf.replace(&sha, &"0".repeat(64))).unwrap();
    let mut c = Command::new(bin);
    c.arg("-t").arg("-c").arg(dir.join("bad.conf"));
    env(&mut c);
    let out = c.output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("pins"), "{}", String::from_utf8_lossy(&out.stderr));

    let mut c = Command::new(bin);
    c.args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--metrics", &format!("127.0.0.1:{metrics}"), "--pid"])
        .arg(dir.join("e.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("u.sock"))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    env(&mut c);
    let _edge = Edge(c.spawn().unwrap(), dir.clone());
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    let (st, head, body) = get(port, "/x?a=1", "");
    assert_eq!((st, body.as_str()), (200, "seen=prod"), "{head}");
    assert!(head.contains("\r\nx-wasm-filter: prod") && head.contains("\r\nx-wasm-path: /x?a=1"), "{head}");
    let (st, head, body) = get(port, "/x", "X-Wasm-Block: 1\r\n");
    assert_eq!((st, body.as_str()), (403, "blocked by wasm\n"), "{head}");
    assert!(head.contains("\r\nx-wasm-filter: prod"), "{head}");
    let (st, head, body) = get(port, "/plain/", "");
    assert_eq!((st, body.as_str()), (200, "seen="), "{head}");
    assert!(!head.contains("x-wasm-filter"), "{head}");
    let (_, _, m) = {
        let mut s = TcpStream::connect(("127.0.0.1", metrics)).unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        (0, String::new(), out)
    };
    assert!(m.contains("hitechcloud_edge_wasm_metric{plugin=\"hdr\",name=\"requests\"} 2"), "{m}");
    assert!(m.contains("hitechcloud_edge_wasm_traps_total 0"), "{m}");
}

/// proxy-wasm plugin in WebAssembly text for the end-to-end test: adds `x-wasm: 1` to the request, answers 403
/// `blocked` to `x-block`, replaces the request body with `changed-req`, adds `x-wasm-resp: seen` to the response and
/// prepends `<<` to the response body.
const WAT_E2E: &str = r#"
(module
  (import "env" "proxy_add_header_map_value" (func $add (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_get_header_map_value" (func $get (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_set_buffer_bytes" (func $setbuf (param i32 i32 i32 i32 i32) (result i32)))
  (import "env" "proxy_send_local_response" (func $local (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (global $heap (mut i32) (i32.const 4096))
  (data (i32.const 100) "x-wasm")
  (data (i32.const 110) "1")
  (data (i32.const 120) "x-block")
  (data (i32.const 140) "blocked")
  (data (i32.const 160) "x-wasm-resp")
  (data (i32.const 180) "seen")
  (data (i32.const 200) "changed-req")
  (data (i32.const 220) "<<")
  (func (export "proxy_abi_version_0_2_1"))
  (func (export "proxy_on_memory_allocate") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (i32.add (local.get $n) (i32.const 8))))
    (local.get $p))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    (if (i32.eqz (call $get (i32.const 0) (i32.const 120) (i32.const 7) (i32.const 8) (i32.const 12)))
      (then
        (drop (call $local (i32.const 403) (i32.const 0) (i32.const 0) (i32.const 140) (i32.const 7) (i32.const 0) (i32.const 0) (i32.const -1)))
        (return (i32.const 1))))
    (drop (call $add (i32.const 0) (i32.const 100) (i32.const 6) (i32.const 110) (i32.const 1)))
    (i32.const 0))
  (func (export "proxy_on_request_body") (param i32 i32 i32) (result i32)
    (drop (call $setbuf (i32.const 0) (i32.const 0) (local.get 1) (i32.const 200) (i32.const 11)))
    (i32.const 0))
  (func (export "proxy_on_response_headers") (param i32 i32 i32) (result i32)
    (drop (call $add (i32.const 2) (i32.const 160) (i32.const 11) (i32.const 180) (i32.const 4)))
    (i32.const 0))
  (func (export "proxy_on_response_body") (param i32 i32 i32) (result i32)
    (drop (call $setbuf (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 220) (i32.const 2)))
    (i32.const 0))
  (func (export "proxy_on_done") (param i32) (result i32) (i32.const 1))
)
"#;

/// A request; returns (status, lower-case head, de-chunked body).
fn exchange(port: u16, method: &str, path: &str, extra: &str, body: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let len = if method == "GET" { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
    s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: w.example\r\n{extra}{len}Connection: close\r\n\r\n{body}").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, raw) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let head = head.to_ascii_lowercase();
    let body = if head.contains("transfer-encoding: chunked") {
        let mut b = String::new();
        let mut rest = raw;
        while let Some((size, after)) = rest.split_once("\r\n") {
            let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
            if n == 0 {
                break;
            }
            b.push_str(&after[..n]);
            rest = &after[n + 2..];
        }
        b
    } else {
        raw.to_string()
    };
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head, body)
}

/// Origin answering `got:<request body>;x-wasm=<header>` (reads the body by Content-Length).
fn echo_origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let head_end = loop {
                    let Ok(n) = s.read(&mut b) else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                let field = |name: &str| head.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(str::to_string)).unwrap_or_default();
                let len: usize = field("content-length").parse().unwrap_or(0);
                while buf.len() < head_end + len {
                    let Ok(n) = s.read(&mut b) else { return };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&b[..n]);
                }
                let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
                let reply = format!("got:{body};x-wasm={}", field("x-wasm"));
                let _ = s.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).as_bytes(),
                );
            });
        }
    });
    port
}

#[test]
fn bodies_and_return() {
    let dir = std::env::temp_dir().join(format!("edge-wasm-body-{}", std::process::id()));
    for d in ["rules", "cdn"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let wasm = dir.join("body.wat");
    std::fs::write(&wasm, WAT_E2E).unwrap();
    let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, WAT_E2E.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let (port, metrics, backend) = (free_port(), free_port(), echo_origin());
    let conf = format!(
        "http {{
    access_log off;
    wasm_plugin w {} sha256={sha} timeout=50ms;
    server {{
        listen 127.0.0.1:{port};
        location /both/ {{ wasm_filter w body=both; proxy_pass http://127.0.0.1:{backend}; }}
        location /small/ {{ wasm_filter w body=request body_limit=4; proxy_pass http://127.0.0.1:{backend}; }}
        location /ret {{ wasm_filter w body=response; return 200 \"fixed\"; }}
        location /plain/ {{ proxy_pass http://127.0.0.1:{backend}; }}
    }}
}}
",
        wasm.display()
    );
    let path = dir.join("edge.conf");
    std::fs::write(&path, &conf).unwrap();
    let bin = env!("CARGO_BIN_EXE_hitechcloud-edge");
    let mut c = Command::new(bin);
    c.args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--metrics", &format!("127.0.0.1:{metrics}"), "--pid"])
        .arg(dir.join("e.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("u.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let _edge = Edge(c.spawn().unwrap(), dir.clone());
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    // request body replaced (Content-Length recomputed), request header added, response header and body changed
    let (st, head, body) = exchange(port, "POST", "/both/x", "", "original-body");
    assert_eq!((st, body.as_str()), (200, "<<got:changed-req;x-wasm=1"), "{head}");
    assert!(head.contains("\r\nx-wasm-resp: seen"), "{head}");
    // the filter runs for a location that answers with `return`: access phase (local response) and response phases
    let (st, head, body) = exchange(port, "GET", "/ret", "", "");
    assert_eq!((st, body.as_str()), (200, "<<fixed"), "{head}");
    assert!(head.contains("\r\nx-wasm-resp: seen"), "{head}");
    let (st, _, body) = exchange(port, "GET", "/ret", "X-Block: 1\r\n", "");
    assert_eq!(st, 403);
    assert!(body.contains("blocked"), "{body}");
    // body over body_limit: 413
    let (st, _, _) = exchange(port, "POST", "/small/", "", "too long");
    assert_eq!(st, 413);
    let (st, head, body) = exchange(port, "POST", "/small/", "", "ok");
    assert_eq!((st, body.as_str()), (200, "got:changed-req;x-wasm=1"), "{head}");
    // no filter: untouched
    let (st, head, body) = exchange(port, "POST", "/plain/", "", "same");
    assert_eq!((st, body.as_str()), (200, "got:same;x-wasm="), "{head}");
    assert!(!head.contains("x-wasm-resp"), "{head}");
}
