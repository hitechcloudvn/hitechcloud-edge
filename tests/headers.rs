//! The first-party module `http.middleware.headers` end to end: `header`, `request_header` (seen by the upstream),
//! `cors` (preflight and simple requests), `security_headers`, and the core `alt_svc`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// (status, lowercase head, body)
fn request(port: u16, raw: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_ascii_lowercase(), body.to_string())
}

fn header_count(head: &str, name: &str) -> usize {
    head.lines().filter(|l| l.starts_with(&format!("{name}:"))).count()
}

#[test]
fn headers_cors_security_alt_svc() {
    let (port, backend) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("edge-headers-{}", std::process::id()));
    for d in ["rules", "cdn", "www"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    std::fs::write(dir.join("www/index.html"), "static\n").unwrap();
    let conf = format!(
        "http {{
    access_log off;
    server {{
        listen 127.0.0.1:{backend};
        location / {{ return 200 \"x-a=$http_x_a ua=$http_user_agent drop=$http_x_drop\"; }}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name h.example.com;
        security_headers strict;
        alt_svc 'h3=\":8443\"; ma=60';
        location / {{
            root {root};
            header X-Static \"yes $host\";
            header +Link \"</a.css>; rel=preload\";
            header +Link \"</b.js>; rel=preload\";
            header -Server;
            header ?X-Frame-Options SAMEORIGIN;
        }}
        location /api/ {{
            cors https://app.example.com https://*.example.org credentials max_age=600 expose=X-Total;
            request_header X-A \"from-edge $remote_addr\";
            request_header -X-Drop;
            proxy_pass http://127.0.0.1:{backend};
        }}
        location /open/ {{
            cors *;
            alt_svc off;
            proxy_pass http://127.0.0.1:{backend};
        }}
    }}
}}
",
        root = dir.join("www").display()
    );
    let path = dir.join("edge.conf");
    std::fs::write(&path, &conf).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .arg("-t")
        .arg("-c")
        .arg(&path)
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&check.stderr);
    assert!(check.status.success() && !err.contains("[warn]"), "{err}");
    // module directives are checked when loading
    let bad = conf.replace("cors *;", "cors example.org;");
    std::fs::write(dir.join("bad.conf"), bad).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).arg("-t").arg("-c").arg(dir.join("bad.conf")).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid origin \"example.org\" in \"cors\""), "{}", String::from_utf8_lossy(&out.stderr));

    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--pid"])
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _edge = Edge { child, dir };
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    let get = |path: &str, extra: &str| request(port, &format!("GET {path} HTTP/1.1\r\nHost: h.example.com\r\n{extra}Connection: close\r\n\r\n"));

    // header: set with variables, append twice, remove, default only when missing; security headers; Alt-Svc
    let (st, head, body) = get("/", "");
    assert_eq!((st, body.as_str()), (200, "static\n"));
    assert!(head.contains("\r\nx-static: yes h.example.com"), "{head}");
    assert_eq!(header_count(&head, "link"), 2, "{head}");
    assert_eq!(header_count(&head, "server"), 0, "{head}");
    assert!(head.contains("\r\nx-frame-options: sameorigin"), "{head}");
    assert!(head.contains("\r\nx-content-type-options: nosniff") && head.contains("\r\ncross-origin-opener-policy: same-origin"), "{head}");
    assert!(!head.contains("strict-transport-security"), "no HSTS over plain HTTP: {head}");
    assert!(head.contains("\r\nalt-svc: h3=\":8443\"; ma=60"), "{head}");

    // request_header: the upstream sees the new value, the removed field is gone, others are untouched
    let (st, head, body) = get("/api/x", "X-A: client\r\nX-Drop: 1\r\nUser-Agent: t/1\r\nOrigin: https://app.example.com\r\n");
    assert_eq!(st, 200);
    assert_eq!(body, "x-a=from-edge 127.0.0.1 ua=t/1 drop=");
    assert!(head.contains("\r\naccess-control-allow-origin: https://app.example.com"), "{head}");
    assert!(head.contains("\r\naccess-control-allow-credentials: true") && head.contains("\r\naccess-control-expose-headers: x-total"), "{head}");
    assert!(head.contains("\r\nvary: origin"), "{head}");

    // CORS preflight: answered by the edge (204), requested headers echoed
    let pre = "OPTIONS /api/x HTTP/1.1\r\nHost: h.example.com\r\nOrigin: https://a.b.example.org\r\nAccess-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: x-token\r\nConnection: close\r\n\r\n";
    let (st, head, _) = request(port, pre);
    assert_eq!(st, 204, "{head}");
    assert!(head.contains("\r\naccess-control-allow-origin: https://a.b.example.org") && head.contains("\r\naccess-control-allow-headers: x-token"), "{head}");
    assert!(head.contains("\r\naccess-control-max-age: 600") && head.contains("access-control-allow-methods: get, post, put"), "{head}");
    // origin not allowed: preflight without CORS headers, simple request without Allow-Origin
    let (st, head, _) = request(port, &pre.replace("https://a.b.example.org", "https://evil.example.net"));
    assert_eq!(st, 204);
    assert!(!head.contains("access-control-allow-origin"), "{head}");
    let (_, head, _) = get("/api/x", "Origin: https://example.org\r\n");
    assert!(!head.contains("access-control-allow-origin"), "{head}");
    // cors * without credentials: "*"; alt_svc off
    let (_, head, _) = get("/open/x", "Origin: https://any.example\r\n");
    assert!(head.contains("\r\naccess-control-allow-origin: *") && !head.contains("alt-svc"), "{head}");
}
