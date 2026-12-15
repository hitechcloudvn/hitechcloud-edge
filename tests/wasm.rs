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
