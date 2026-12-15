//! v1.6 load balancing end to end: `outlier_detection`, `circuit_breaker`, `split_clients` (canary by percent,
//! header and cookie with `proxy_pass http://$var`) and `mirror` / `mirror_request_body`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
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

type Log = Arc<Mutex<Vec<String>>>;

/// HTTP/1.1 origin (one request per connection) answering `status` with body `name` after `delay`; it records
/// "METHOD URI BODY" of every request.
fn origin(name: &'static str, status: u16, delay: Duration) -> (u16, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let end = loop {
                    if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(k) => req.extend_from_slice(&buf[..k]),
                    }
                };
                let head = String::from_utf8_lossy(&req[..end]).to_string();
                let len = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                    .unwrap_or(0);
                while req.len() < end + len {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => req.extend_from_slice(&buf[..k]),
                    }
                }
                let line = head.lines().next().unwrap_or("").rsplit_once(' ').map(|(a, _)| a.to_string()).unwrap_or_default();
                seen.lock().unwrap().push(format!("{line} {}", String::from_utf8_lossy(&req[end..])));
                std::thread::sleep(delay);
                let r = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{name}", name.len());
                let _ = s.write_all(r.as_bytes());
            });
        }
    });
    (port, log)
}

fn request(port: u16, method: &str, path: &str, extra: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let len = if method == "POST" { format!("Content-Length: {}\r\n", body.len()) } else { String::new() };
    s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: lb.example.com\r\n{extra}{len}Connection: close\r\n\r\n{body}").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), body.to_string())
}

fn get(port: u16, path: &str) -> (u16, String) {
    request(port, "GET", path, "", "")
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn metrics(port: u16) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Value of the first metrics line starting with `prefix`.
fn metric(text: &str, prefix: &str) -> Option<u64> {
    text.lines().find(|l| l.starts_with(prefix)).and_then(|l| l.rsplit(' ').next()).and_then(|v| v.parse().ok())
}

#[test]
fn outlier_breaker_split_mirror() {
    let dir = std::env::temp_dir().join(format!("edge-lb16-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["rules", "cdn", "cache"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let (good, _) = origin("good", 200, Duration::ZERO);
    let (bad, _) = origin("bad", 503, Duration::ZERO);
    let (bad2, _) = origin("bad2", 500, Duration::ZERO);
    let (slow, _) = origin("slow", 200, Duration::from_millis(800));
    let (stable, _) = origin("stable", 200, Duration::ZERO);
    let (canary, _) = origin("canary", 200, Duration::ZERO);
    let (main, main_log) = origin("main", 200, Duration::ZERO);
    let (shadow, shadow_log) = origin("shadow", 200, Duration::from_millis(1500));
    let dead = free_port();
    let (port, mport) = (free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
http {{
    access_log off;
    upstream od {{
        server 127.0.0.1:{good};
        server 127.0.0.1:{bad};
        outlier_detection consecutive_errors=0 consecutive_gateway_errors=2 base_ejection=2s max_ejection=10s;
    }}
    upstream allbad {{
        server 127.0.0.1:{bad};
        server 127.0.0.1:{bad2};
        outlier_detection consecutive_errors=1 max_ejected=100%;
    }}
    upstream cb {{ server 127.0.0.1:{slow}; circuit_breaker max_requests=1; }}
    upstream stable {{ server 127.0.0.1:{stable}; }}
    upstream canary {{ server 127.0.0.1:{canary}; }}
    upstream main {{ server 127.0.0.1:{main}; }}
    upstream shadow {{ server 127.0.0.1:{shadow}; }}
    upstream gone {{ server 127.0.0.1:{dead}; }}

    split_clients "${{arg_id}}" $bucket {{ 10% canary; * stable; }}
    split_clients "${{arg_id}}x" $three {{ 33.3% a; 33.3% b; 33.4% c; }}
    map $http_x_canary $by_header {{ default ""; 1 canary; }}
    map $cookie_canary $by_cookie {{ default $by_header; 1 canary; }}
    map $by_cookie $pool {{ "" $bucket; default $by_cookie; }}

    server {{
        listen 127.0.0.1:{port};
        location /od {{ proxy_pass http://od; }}
        location /allbad {{ proxy_pass http://allbad; }}
        location /cb {{ proxy_pass http://cb; }}
        location /split {{ return 200 "$bucket"; }}
        location /three {{ return 200 "$three"; }}
        location /app {{ proxy_pass http://$pool; }}
        location /api {{ mirror /shadow; mirror_request_body on; proxy_pass http://main; }}
        location /nobody {{ mirror /shadow; mirror_request_body off; proxy_pass http://main; }}
        location /lost {{ mirror /gone; proxy_pass http://main; }}
        location /quiet {{ mirror /shadow; location /quiet/inner {{ mirror off; proxy_pass http://main; }} }}
        location = /shadow {{ internal; proxy_pass http://shadow$request_uri; }}
        location = /gone {{ internal; proxy_pass http://gone$request_uri; proxy_connect_timeout 1s; }}
    }}
}}
"#
    );
    let conf_path = dir.join("edge.conf");
    std::fs::write(&conf_path, conf).unwrap();
    let bin = env!("CARGO_BIN_EXE_hitechcloud-edge");
    let env = |c: &mut Command| {
        c.env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
            .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
            .env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache"));
    };
    let mut t = Command::new(bin);
    t.arg("-t").arg("-c").arg(&conf_path);
    env(&mut t);
    let out = t.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !err.contains("[warn]"), "{err}");
    // bad parameters are configuration errors, not silently ignored
    for bad_conf in [
        "upstream u { server 127.0.0.1:1; outlier_detection error_rate=0%; }",
        "upstream u { server 127.0.0.1:1; circuit_breaker; }",
        "split_clients $remote_addr $v { 60% a; 50% b; }",
    ] {
        let p = dir.join("bad.conf");
        std::fs::write(&p, format!("events {{ }} http {{ {bad_conf} }}")).unwrap();
        let mut t = Command::new(bin);
        t.arg("-t").arg("-c").arg(&p);
        env(&mut t);
        assert!(!t.output().unwrap().status.success(), "accepted: {bad_conf}");
    }
    let mut serve = Command::new(bin);
    serve
        .args(["serve", "-c"])
        .arg(&conf_path)
        .args(["--threads", "4", "--metrics"])
        .arg(format!("127.0.0.1:{mport}"))
        .arg("--pid")
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    env(&mut serve);
    let _edge = Edge { child: serve.spawn().unwrap(), dir: dir.clone() };
    wait_for("edge", || TcpStream::connect(("127.0.0.1", port)).is_ok() && TcpStream::connect(("127.0.0.1", mport)).is_ok());

    // ── outlier detection: two 503 in a row eject the bad peer; the good one serves everything meanwhile
    let mut bad_seen = 0;
    for _ in 0..8 {
        if get(port, "/od").0 == 503 {
            bad_seen += 1;
        }
    }
    assert_eq!(bad_seen, 2, "ejected after two gateway errors");
    for _ in 0..10 {
        assert_eq!(get(port, "/od"), (200, "good".to_string()));
    }
    let m = metrics(mport);
    let lbl = format!("{{upstream=\"od\",peer=\"127.0.0.1:{bad}\"}}");
    assert_eq!(metric(&m, &format!("hitechcloud_edge_upstream_peer_ejections_total{lbl}")), Some(1), "{m}");
    assert_eq!(metric(&m, &format!("hitechcloud_edge_upstream_peer_ejected{lbl}")), Some(1));
    // back after base_ejection (2s); two more errors eject it again, now for twice as long
    std::thread::sleep(Duration::from_millis(2300));
    let codes: Vec<u16> = (0..8).map(|_| get(port, "/od").0).collect();
    assert_eq!(codes.iter().filter(|c| **c == 503).count(), 2, "{codes:?}");
    let m = metrics(mport);
    assert_eq!(metric(&m, &format!("hitechcloud_edge_upstream_peer_ejections_total{lbl}")), Some(2));
    // max_ejected=100%: still never the last peer in service
    for _ in 0..6 {
        get(port, "/allbad");
    }
    let m = metrics(mport);
    let ejected: u64 =
        [bad, bad2].iter().filter_map(|p| metric(&m, &format!("hitechcloud_edge_upstream_peer_ejected{{upstream=\"allbad\",peer=\"127.0.0.1:{p}\"}}"))).sum();
    assert_eq!(ejected, 1, "{m}");

    // ── circuit breaker: one request in progress at most, the others get 503 at once
    let t0 = Instant::now();
    let hs: Vec<_> = (0..3)
        .map(|i| {
            std::thread::sleep(Duration::from_millis(if i == 0 { 0 } else { 100 }));
            std::thread::spawn(move || get(port, "/cb").0)
        })
        .collect();
    let mut codes: Vec<u16> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    codes.sort();
    assert_eq!(codes, [200, 503, 503]);
    assert!(t0.elapsed() < Duration::from_millis(1500));
    assert_eq!(metric(&metrics(mport), "hitechcloud_edge_upstream_circuit_breaker_rejected_total{upstream=\"cb\"}"), Some(2));
    // closed again once the request is done
    assert_eq!(get(port, "/cb").0, 200);

    // ── split_clients: ~10% canary, stable per key, three-way split
    let n = 3000;
    let canaries = (0..n).filter(|i| get(port, &format!("/split?id=user{i}")).1 == "canary").count();
    assert!((240..=360).contains(&canaries), "canary share {canaries}/{n}");
    for i in 0..20 {
        let a = get(port, &format!("/split?id=k{i}")).1;
        assert_eq!(get(port, &format!("/split?id=k{i}")).1, a, "same key, same bucket");
    }
    let mut counts = std::collections::HashMap::new();
    for i in 0..1500 {
        *counts.entry(get(port, &format!("/three?id={i}")).1).or_insert(0) += 1;
    }
    assert!(counts.len() == 3 && counts.values().all(|c| (400..=600).contains(c)), "{counts:?}");
    // canary by header or cookie, otherwise by percent through proxy_pass http://$pool
    assert_eq!(request(port, "GET", "/app?id=user1", "X-Canary: 1\r\n", "").1, "canary");
    assert_eq!(request(port, "GET", "/app?id=user1", "Cookie: canary=1\r\n", "").1, "canary");
    let id = (0..n).find(|i| get(port, &format!("/split?id=user{i}")).1 == "stable").unwrap();
    assert_eq!(get(port, &format!("/app?id=user{id}")).1, "stable");
    let id = (0..n).find(|i| get(port, &format!("/split?id=user{i}")).1 == "canary").unwrap();
    assert_eq!(get(port, &format!("/app?id=user{id}")).1, "canary");

    // ── mirror: the copy (with its body) reaches the shadow group; the slow shadow does not delay the client
    let t0 = Instant::now();
    assert_eq!(request(port, "POST", "/api/orders?x=1", "", "hello-body"), (200, "main".to_string()));
    assert!(t0.elapsed() < Duration::from_millis(1000), "mirror delayed the request: {:?}", t0.elapsed());
    assert_eq!(main_log.lock().unwrap().last().unwrap(), "POST /api/orders?x=1 hello-body");
    wait_for("mirror copy", || shadow_log.lock().unwrap().iter().any(|l| l == "POST /api/orders?x=1 hello-body"));
    // mirror_request_body off: the copy has no body
    assert_eq!(request(port, "POST", "/nobody", "", "secret-body").0, 200);
    wait_for("bodyless copy", || shadow_log.lock().unwrap().iter().any(|l| l == "POST /nobody "));
    assert_eq!(main_log.lock().unwrap().last().unwrap(), "POST /nobody secret-body");
    // mirror off in a nested location
    let before = shadow_log.lock().unwrap().len();
    assert_eq!(get(port, "/quiet/inner").0, 200);
    // an unreachable mirror target changes nothing for the client
    assert_eq!(get(port, "/lost").1, "main");
    wait_for("mirror results", || {
        let m = metrics(mport);
        metric(&m, "hitechcloud_edge_mirror_requests_total{result=\"ok\"}") == Some(2)
            && metric(&m, "hitechcloud_edge_mirror_requests_total{result=\"error\"}") == Some(1)
    });
    assert_eq!(shadow_log.lock().unwrap().len(), before, "mirror off");
}
