//! 1.4.0 end to end, load balancing: proxy_next_upstream (errors and statuses, tries), sticky cookie,
//! consistent hash, active HTTP health checks, max_conns, keepalive_requests on upstream connections and the
//! per-peer metrics.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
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

/// Keep-alive HTTP/1.1 origin: answers `<name> <connection number>`; `/healthz` follows `healthy`; every
/// request gets `status` (shared, may change). Counts connections.
struct Origin {
    port: u16,
    status: Arc<AtomicU64>,
    healthy: Arc<AtomicBool>,
    conns: Arc<AtomicU64>,
}

fn origin(name: &'static str, status: u16) -> Origin {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let o = Origin { port, status: Arc::new(AtomicU64::new(status as u64)), healthy: Arc::new(AtomicBool::new(true)), conns: Arc::new(AtomicU64::new(0)) };
    let (st, hl, cn) = (o.status.clone(), o.healthy.clone(), o.conns.clone());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let n = cn.fetch_add(1, Ordering::Relaxed) + 1;
            let (st, hl) = (st.clone(), hl.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let mut req = Vec::new();
                loop {
                    let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(k) => req.extend_from_slice(&buf[..k]),
                        }
                        continue;
                    };
                    let head = String::from_utf8_lossy(&req[..end]).to_string();
                    req.drain(..end + 4);
                    let close = head.to_ascii_lowercase().contains("\r\nconnection: close");
                    let (code, body) = if head.starts_with("GET /healthz ") {
                        if hl.load(Ordering::Relaxed) {
                            (200, "ok".to_string())
                        } else {
                            (503, "down".to_string())
                        }
                    } else {
                        (st.load(Ordering::Relaxed) as u16, format!("{name} {n}"))
                    };
                    let conn = if close { "close" } else { "keep-alive" };
                    let r = format!("HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{body}", body.len());
                    if s.write_all(r.as_bytes()).is_err() || close {
                        return;
                    }
                }
            });
        }
    });
    o
}

/// One request on a new client connection: (status, headers, body).
fn get(port: u16, path: &str, cookie: Option<&str>) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let c = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: lb.example.com\r\n{c}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_string(), body.to_string())
}

fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < limit, "timeout waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn load_balancing() {
    let (port, admin) = (free_port(), free_port());
    let a = origin("a", 200);
    let b = origin("b", 503);
    let c = origin("c", 200);
    let d = origin("d", 200);
    let dead = free_port();
    let deads: Vec<u16> = (0..5).map(|_| free_port()).collect();
    let fanout = deads.iter().map(|p| format!("server 127.0.0.1:{p};")).collect::<Vec<_>>().join(" ");
    let conf = format!(
        r#"
events {{ }}
http {{
    access_log off;
    upstream retry {{
        server 127.0.0.1:{dead};
        server 127.0.0.1:{ap};
    }}
    upstream fanout {{ {fanout} }}
    upstream fanout_all {{ {fanout} }}
    upstream status {{
        server 127.0.0.1:{bp};
        server 127.0.0.1:{ap};
    }}
    upstream sticky {{
        sticky cookie srv path=/ httponly;
        server 127.0.0.1:{ap};
        server 127.0.0.1:{cp};
    }}
    upstream hashed {{
        hash $arg_k consistent;
        server 127.0.0.1:{ap};
        server 127.0.0.1:{cp};
        server 127.0.0.1:{dp};
    }}
    upstream checked {{
        server 127.0.0.1:{ap};
        server 127.0.0.1:{dp};
        health_check interval=200ms fails=1 passes=1 uri=/healthz body=ok;
    }}
    upstream capped {{
        server 127.0.0.1:{cp} max_conns=1;
    }}
    upstream reuse {{
        server 127.0.0.1:{cp};
        keepalive 4;
        keepalive_requests 2;
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name lb.example.com;
        location /retry {{ proxy_pass http://retry; }}
        location /fanout {{ proxy_pass http://fanout; }}
        location /fanout-all {{
            proxy_next_upstream_tries 0;
            proxy_pass http://fanout_all;
        }}
        location /status {{
            proxy_next_upstream error timeout http_503;
            proxy_pass http://status;
        }}
        location /status-off {{
            proxy_next_upstream off;
            proxy_pass http://status;
        }}
        location /status-once {{
            proxy_next_upstream http_503;
            proxy_next_upstream_tries 1;
            proxy_pass http://status;
        }}
        location /sticky {{ proxy_pass http://sticky; }}
        location /hashed {{ proxy_pass http://hashed; }}
        location /checked {{ proxy_pass http://checked; }}
        location /capped {{ proxy_pass http://capped; }}
        location /reuse {{ proxy_pass http://reuse; }}
    }}
}}
"#,
        ap = a.port,
        bp = b.port,
        cp = c.port,
        dp = d.port,
    );
    let dir = std::env::temp_dir().join(format!("edge-lb-test-{}-{port}", std::process::id()));
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::create_dir_all(dir.join("cdn")).unwrap();
    let conf_path = dir.join("edge.conf");
    std::fs::write(&conf_path, conf).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).arg("-t").arg("-c").arg(&conf_path).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["serve", "-c"])
        .arg(&conf_path)
        .args(["--threads", "2", "--metrics"])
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
        .unwrap();
    let _edge = Edge { child, dir };
    wait_for("edge", Duration::from_secs(20), || TcpStream::connect(("127.0.0.1", port)).is_ok());

    // proxy_next_upstream error (default): the dead peer is skipped, every request succeeds.
    for _ in 0..6 {
        let (s, _, body) = get(port, "/retry", None);
        assert_eq!((s, body.starts_with("a ")), (200, true));
    }
    // proxy_next_upstream_tries not set: at most min(peers, 3) attempts — five dead peers, three tried, then 502;
    // an explicit 0 tries every peer once.
    assert_eq!(get(port, "/fanout", None).0, 502);
    assert_eq!(get(port, "/fanout-all", None).0, 502);
    let m = get(admin, "/metrics", None).2;
    for want in [
        "hitechcloud_edge_upstream_retries_total{upstream=\"fanout\",reason=\"error\"} 2",
        "hitechcloud_edge_upstream_retries_limited_total{upstream=\"fanout\",limit=\"tries\"} 1",
        "hitechcloud_edge_upstream_retries_total{upstream=\"fanout_all\",reason=\"error\"} 4",
        "hitechcloud_edge_upstream_retries_limited_total{upstream=\"fanout_all\",limit=\"peers\"} 1",
    ] {
        assert!(m.contains(want), "missing {want}");
    }

    // http_503: with "off" the 503 comes through; listed, the 503 peer is passed over; tries=1 stops after one
    // attempt.
    let off: Vec<u16> = (0..6).map(|_| get(port, "/status-off", None).0).collect();
    assert!(off.contains(&503), "{off:?}");
    for _ in 0..6 {
        let (s, _, body) = get(port, "/status", None);
        assert_eq!((s, body.starts_with("a ")), (200, true), "{body}");
    }
    // (the 503 peer is out for fail_timeout after /status: it counted as a failure; wait it out)
    std::thread::sleep(Duration::from_secs(11));
    let once: Vec<u16> = (0..6).map(|_| get(port, "/status-once", None).0).collect();
    assert!(once.contains(&503) && once.contains(&200), "{once:?}");

    // sticky cookie: the first response pins the client, later ones stay.
    let (s, head, body) = get(port, "/sticky", None);
    assert_eq!(s, 200);
    let cookie = head.lines().find_map(|l| l.strip_prefix("Set-Cookie: ")).expect("Set-Cookie").to_string();
    assert!(cookie.starts_with("srv=") && cookie.contains("; Path=/; HttpOnly"), "{cookie}");
    let pair = cookie.split(';').next().unwrap().to_string();
    let first = body.split(' ').next().unwrap().to_string();
    for _ in 0..6 {
        let (_, head, body) = get(port, "/sticky", Some(&pair));
        assert!(body.starts_with(&format!("{first} ")), "{body}");
        assert!(!head.contains("Set-Cookie"), "no new cookie while pinned");
    }

    // consistent hash on $arg_k: one key, one peer; keys spread.
    let mut by_key = std::collections::HashMap::new();
    for i in 0..30 {
        let k = format!("/hashed?k=key{i}");
        let p1 = get(port, &k, None).2.split(' ').next().unwrap().to_string();
        let p2 = get(port, &k, None).2.split(' ').next().unwrap().to_string();
        assert_eq!(p1, p2);
        by_key.insert(i, p1);
    }
    let distinct: std::collections::HashSet<_> = by_key.values().collect();
    assert!(distinct.len() >= 2, "{by_key:?}");

    // active HTTP health check: d's /healthz fails → d gets nothing; back → d is used again.
    d.healthy.store(false, Ordering::Relaxed);
    wait_for("d unhealthy", Duration::from_secs(10), || {
        get(admin, "/metrics", None).2.contains(&format!("hitechcloud_edge_upstream_peer_healthy{{upstream=\"checked\",peer=\"127.0.0.1:{}\"}} 0", d.port))
    });
    for _ in 0..6 {
        assert!(get(port, "/checked", None).2.starts_with("a "));
    }
    d.healthy.store(true, Ordering::Relaxed);
    wait_for("d healthy", Duration::from_secs(10), || (0..4).any(|_| get(port, "/checked", None).2.starts_with("d ")));

    // keepalive_requests 2: at most two requests per upstream connection.
    let before = c.conns.load(Ordering::Relaxed);
    for _ in 0..6 {
        assert_eq!(get(port, "/reuse", None).0, 200);
    }
    let opened = c.conns.load(Ordering::Relaxed) - before;
    assert!(opened >= 3, "6 requests over connections of 2: {opened} opened");

    // max_conns=1: sequential requests stay below the cap
    assert_eq!(get(port, "/capped", None).0, 200);

    // per-peer metrics
    let m = get(admin, "/metrics", None).2;
    for want in [
        "hitechcloud_edge_upstream_info{upstream=\"hashed\",method=\"hash_consistent\"} 1".to_string(),
        format!("hitechcloud_edge_upstream_peer_up{{upstream=\"retry\",peer=\"127.0.0.1:{dead}\"}} 0"),
        format!("hitechcloud_edge_upstream_peer_max_conns{{upstream=\"capped\",peer=\"127.0.0.1:{}\"}} 1", c.port),
        "hitechcloud_edge_upstream_peer_header_seconds_count{upstream=\"retry\"".to_string(),
        "hitechcloud_edge_upstream_peer_health_checks_total{upstream=\"checked\"".to_string(),
    ] {
        assert!(m.contains(&want), "missing {want}");
    }
}
