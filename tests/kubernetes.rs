//! 1.4.0 end to end, container features: `run` (supervisor: hot reload on configuration change, invalid
//! configuration kept out, graceful SIGTERM), `/healthz` + `/readyz` on the admin listener, PROXY protocol
//! listeners with `real_ip_header proxy_protocol`, upstream `server ... resolve`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Sup {
    child: Child,
    dir: PathBuf,
}

impl Drop for Sup {
    fn drop(&mut self) {
        // SIGTERM stops the servers too; they also get SIGTERM if the supervisor dies (PR_SET_PDEATHSIG).
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let t0 = Instant::now();
        while self.child.try_wait().ok().flatten().is_none() && t0.elapsed() < Duration::from_secs(15) {
            std::thread::sleep(Duration::from_millis(100));
        }
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGKILL);
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// HTTP/1.1 origin answering "origin" to everything, on 127.0.0.1 and (when available) [::1], since
/// "localhost" resolves to either or both depending on the host.
fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    if let Ok(l6) = TcpListener::bind(("::1", port)) {
        serve(l6);
    }
    serve(l);
    port
}

fn serve(l: TcpListener) {
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin");
            });
        }
    });
}

/// Raw HTTP/1.1 exchange; Some((status, body)) or None when the connection is closed without a response.
fn raw(port: u16, prefix: &[u8], path: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut req = prefix.to_vec();
    req.extend_from_slice(format!("GET {path} HTTP/1.1\r\nHost: k8s.example.com\r\nConnection: close\r\n\r\n").as_bytes());
    s.write_all(&req).ok()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text.split(' ').nth(1)?.parse().ok()?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Some((status, body))
}

fn conf(port: u16, pp: u16, version: &str, up: u16) -> String {
    format!(
        r#"
events {{ }}
http {{
    access_log off;
    resolver_interval 1s;
    upstream dns {{
        server localhost:{up} resolve;
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name k8s.example.com;
        location = /v {{ return 200 "{version}"; }}
        location /up {{ proxy_pass http://dns; }}
    }}
    server {{
        listen 127.0.0.1:{pp} proxy_protocol;
        server_name k8s.example.com;
        set_real_ip_from 127.0.0.1;
        real_ip_header proxy_protocol;
        location / {{ return 200 "$proxy_protocol_addr:$proxy_protocol_port $remote_addr $realip_remote_addr"; }}
    }}
}}
"#
    )
}

fn get(admin: u16, path: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", admin)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).ok()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    Some((text.split(' ').nth(1)?.parse().ok()?, text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default()))
}

fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < limit, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Number of child processes of `pid` (every thread's `children` list).
fn children(pid: u32) -> usize {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { return 0 };
    tasks.flatten().map(|t| std::fs::read_to_string(t.path().join("children")).unwrap_or_default().split_whitespace().count()).sum()
}

#[test]
fn supervisor_reload_probes_proxy_protocol_resolve() {
    let (port, pp, admin) = (free_port(), free_port(), free_port());
    let up = origin();
    let dir = std::env::temp_dir().join(format!("edge-k8s-test-{}-{port}", std::process::id()));
    let cfg = dir.join("conf");
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::create_dir_all(dir.join("cdn")).unwrap();
    std::fs::create_dir_all(&cfg).unwrap();
    let conf_path = cfg.join("edge.conf");
    std::fs::write(&conf_path, conf(port, pp, "v1", up)).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .arg("run")
        .arg("-c")
        .arg(&conf_path)
        .args(["--threads", "2", "--grace", "2", "--shutdown-timeout", "2", "--watch-interval", "0.3", "--log-format", "json"])
        .arg("--metrics")
        .arg(format!("127.0.0.1:{admin}"))
        .arg("--pid")
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start hitechcloud-edge run");
    let mut sup = Sup { child, dir };

    // Probes.
    wait_for("readiness", Duration::from_secs(20), || get(admin, "/readyz").is_some_and(|(s, _)| s == 200));
    assert_eq!(get(admin, "/healthz").unwrap().0, 200);
    // readiness comes from the admin listener: wait for the traffic listener on its own
    wait_for("v1 served", Duration::from_secs(20), || raw(port, b"", "/v").is_some_and(|r| r == (200, "v1".into())));

    // PROXY protocol v1 and v2: the announced client becomes $remote_addr (peer 127.0.0.1 is trusted).
    let (s, body) = raw(pp, b"PROXY TCP4 192.0.2.10 198.51.100.1 40000 443\r\n", "/").unwrap();
    assert_eq!((s, body.as_str()), (200, "192.0.2.10:40000 192.0.2.10 127.0.0.1"));
    let mut v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x21\x00\x24".to_vec();
    v2.extend_from_slice(&"2001:db8::5".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v2.extend_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v2.extend_from_slice(&[0x1f, 0x90, 0x01, 0xbb]);
    let (s, body) = raw(pp, &v2, "/").unwrap();
    assert_eq!((s, body.as_str()), (200, "2001:db8::5:8080 2001:db8::5 127.0.0.1"));
    // Without the header the connection is closed.
    assert!(raw(pp, b"", "/").is_none());

    // Upstream by DNS name with `resolve`.
    assert_eq!(raw(port, b"", "/up").unwrap(), (200, "origin".into()));
    let (_, m) = get(admin, "/metrics").unwrap();
    assert!(m.contains("hitechcloud_edge_upstream_peers{upstream=\"dns\"}"), "{m}");
    assert!(m.contains("hitechcloud_edge_ready 1"));

    // Hot reload on change; no failed request meanwhile; the supervisor stays the same process.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failures = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let load = {
        let (stop, failures) = (stop.clone(), failures.clone());
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if raw(port, b"", "/v").is_none_or(|(s, _)| s != 200) {
                    failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    std::fs::write(&conf_path, conf(port, pp, "v2", up)).unwrap();
    // The old process may still accept on the shared socket while it hands over and drains: wait until
    // only v2 answers.
    // (on a loaded runner the hand-over and the drain of the old process take longer: wait on the condition)
    wait_for("reload to v2", Duration::from_secs(90), || (0..10).all(|_| raw(port, b"", "/v").is_some_and(|(_, b)| b == "v2")));
    // The old process keeps accepting during its grace period (`--grace 2`): wait until it has exited, i.e. the
    // supervisor has a single child left.
    if std::path::Path::new(&format!("/proc/{0}/task/{0}/children", sup.child.id())).exists() {
        wait_for("old process exited", Duration::from_secs(60), || children(sup.child.id()) == 1);
    } else {
        std::thread::sleep(Duration::from_secs(5)); // kernel without /proc/…/children: grace + drain
    }
    // An invalid configuration is refused; v2 keeps being served — every answer during several watch intervals
    // (the supervisor polls every 0.3 s) is v2.
    std::fs::write(&conf_path, "http { server { listen 127.0.0.1:1; location / { bogus_directive_without_semicolon } } }").unwrap();
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(3) {
        assert_eq!(raw(port, b"", "/v"), Some((200, "v2".into())), "after an invalid configuration");
        std::thread::sleep(Duration::from_millis(100));
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    load.join().unwrap();
    assert_eq!(failures.load(std::sync::atomic::Ordering::Relaxed), 0, "requests failed during the reload");
    assert!(sup.child.try_wait().unwrap().is_none(), "supervisor exited");
    wait_for("readiness after reload", Duration::from_secs(10), || get(admin, "/readyz").is_some_and(|(s, _)| s == 200));

    // SIGTERM: not ready any more (503, or the admin listener already closed), then a clean exit.
    unsafe {
        libc::kill(sup.child.id() as i32, libc::SIGTERM);
    }
    wait_for("not ready after SIGTERM", Duration::from_secs(5), || get(admin, "/readyz").is_none_or(|(s, _)| s == 503));
    let t0 = Instant::now();
    let status = loop {
        if let Some(s) = sup.child.try_wait().unwrap() {
            break s;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "supervisor did not exit");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success(), "{status:?}");
}
