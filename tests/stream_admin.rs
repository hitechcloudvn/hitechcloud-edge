//! M4 end to end: `stream { }` (TCP proxy with load balancing, `ssl_preread` + `map` routing, PROXY protocol v2 to
//! the upstream, UDP sessions, `return`, failures and the stream access log), the admin API over a unix socket
//! (token, configuration as JSON, validation, refused reload, peer drain and weight, cache purge, events, metrics,
//! audit log), the event bus with an `exec` sink, and `adapt` (classic ⇄ JSON round trip through `-t`).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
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

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// TCP backend that answers `<id>:` then echoes; returns its port.
fn echo_backend(id: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let _ = s.write_all(format!("{id}:").as_bytes());
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Backend that expects a PROXY v2 header followed by a TLS ClientHello; answers what it saw.
fn proxy_protocol_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut s = s;
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = vec![0u8; 16];
            if s.read_exact(&mut buf).is_err() {
                continue;
            }
            let sig = &buf[..12] == b"\r\n\r\n\0\r\nQUIT\n";
            let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
            let mut addr = vec![0u8; len];
            let _ = s.read_exact(&mut addr);
            let mut first = [0u8; 1];
            let _ = s.read_exact(&mut first);
            let src = if buf[13] == 0x11 { format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3]) } else { "?".into() };
            let _ = s.write_all(format!("PP sig={sig} src={src} tls={}", first[0] == 0x16).as_bytes());
        }
    });
    port
}

/// UDP echo; returns its port.
fn udp_echo() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let mut reply = b"udp:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = s.send_to(&reply, from);
        }
    });
    port
}

/// A TLS 1.3 ClientHello with SNI and ALPN (enough for ssl_preread).
fn client_hello(sni: &str) -> Vec<u8> {
    let mut ext = Vec::new();
    let mut sn = vec![0u8];
    sn.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sn.extend_from_slice(sni.as_bytes());
    let mut list = (sn.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&sn);
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
    ext.extend_from_slice(&list);
    ext.extend_from_slice(&[0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
    let mut body = vec![3, 3];
    body.extend_from_slice(&[9u8; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 3, 1, (hs.len() >> 8) as u8, hs.len() as u8];
    rec.extend_from_slice(&hs);
    rec
}

/// Sends `data`, half-closes, reads everything.
fn exchange(port: u16, data: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(data).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// One admin API request over the unix socket: (status, body).
fn admin(sock: &Path, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let mut s = UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: admin\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0), body.to_string())
}

fn check(conf: &Path, dir: &Path) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .arg("-t")
        .arg("-c")
        .arg(conf)
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache"))
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn stream_admin_events_adapt() {
    let dir = std::env::temp_dir().join(format!("edge-m4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["rules", "cdn", "cache"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let token = "m4-test-token-0123456789";
    std::fs::write(dir.join("token"), format!("{token}\n")).unwrap();
    let hook = dir.join("hook.sh");
    std::fs::write(&hook, format!("#!/bin/sh\necho \"$EDGE_EVENT_TYPE\" >> {}\n", dir.join("events.txt").display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();

    let (e1, e2, ppb, ue) = (echo_backend("E1"), echo_backend("E2"), proxy_protocol_backend(), udp_echo());
    let (p1, p2, p3, p4, pu, hp, dead) = (free_port(), free_port(), free_port(), free_port(), free_udp_port(), free_port(), free_port());
    let sock = dir.join("admin.sock");
    let conf = format!(
        "admin_api unix:{sock} token=file:{tok};
admin_audit_log {audit};
event_sink exec {hook} events=upstream.*,config.*;
event_sink log;
stream {{
    log_format l4 '$remote_addr $protocol $status $bytes_sent $bytes_received \"$upstream_addr\" \"$ssl_preread_server_name\"';
    access_log {slog} l4;
    limit_conn_zone $remote_addr zone=ip:1m;
    upstream echo {{ server 127.0.0.1:{e1}; server 127.0.0.1:{e2}; }}
    upstream pp {{ server 127.0.0.1:{ppb}; }}
    map $ssl_preread_server_name $route {{ hostnames; pp.example.com pp; default echo; }}
    server {{ listen 127.0.0.1:{p1}; proxy_pass echo; limit_conn ip 50; proxy_timeout 5s; }}
    server {{ listen 127.0.0.1:{p2}; ssl_preread on; proxy_pass $route; proxy_protocol on; proxy_protocol_version 2; }}
    server {{ listen 127.0.0.1:{p3}; return \"hello $remote_addr\"; }}
    server {{ listen 127.0.0.1:{p4}; proxy_pass 127.0.0.1:{dead}; proxy_connect_timeout 1s; }}
    server {{ listen 127.0.0.1:{pu} udp; proxy_pass 127.0.0.1:{ue}; proxy_responses 1; proxy_timeout 2s; }}
}}
http {{
    access_log off;
    proxy_cache_path {cache} keys_zone=z:1m;
    server {{ listen 127.0.0.1:{hp}; location / {{ return 200 ok; }} }}
}}
",
        sock = sock.display(),
        tok = dir.join("token").display(),
        audit = dir.join("audit.log").display(),
        hook = hook.display(),
        slog = dir.join("stream.log").display(),
        cache = dir.join("cache").display(),
    );
    let path = dir.join("edge.conf");
    std::fs::write(&path, &conf).unwrap();
    let (ok, err) = check(&path, &dir);
    assert!(ok && !err.contains("[warn]"), "{err}");

    // adapt: classic → JSON → classic, each form passes -t and gives the same JSON
    let bin = env!("CARGO_BIN_EXE_hitechcloud-edge");
    let json_path = dir.join("edge.json");
    let st = Command::new(bin).args(["adapt", "--from", "conf", "--to", "json", "-c"]).arg(&path).arg("-o").arg(&json_path).status().unwrap();
    assert!(st.success());
    let (ok, err) = check(&json_path, &dir);
    assert!(ok, "JSON configuration: {err}");
    let back = Command::new(bin).args(["adapt", "--from", "json", "--to", "conf", "-i"]).arg(&json_path).output().unwrap();
    assert!(back.status.success());
    std::fs::write(dir.join("back.conf"), &back.stdout).unwrap();
    let (ok, err) = check(&dir.join("back.conf"), &dir);
    assert!(ok, "re-converted configuration: {err}");
    let again = Command::new(bin).args(["adapt", "--to", "json", "-c"]).arg(dir.join("back.conf")).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&again.stdout), std::fs::read_to_string(&json_path).unwrap());

    let child = Command::new(bin)
        .args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--pid"])
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _edge = Edge { child, dir: dir.clone() };
    wait_for("stream listener", || TcpStream::connect(("127.0.0.1", p3)).is_ok());
    wait_for("admin socket", || UnixStream::connect(&sock).is_ok());

    // TCP proxy with round robin over two peers
    let a = exchange(p1, b"abc");
    let b = exchange(p1, b"abc");
    let mut seen = [a, b];
    seen.sort();
    assert_eq!(seen, ["E1:abc".to_string(), "E2:abc".to_string()]);

    // ssl_preread + map routing + PROXY protocol v2 to the upstream (the ClientHello follows the header)
    assert_eq!(exchange(p2, &client_hello("pp.example.com")), "PP sig=true src=127.0.0.1 tls=true");
    let other = exchange(p2, &client_hello("other.example.net"));
    assert!(other.starts_with("E1:") || other.starts_with("E2:"), "{other}");

    // return, unreachable upstream (502 in the log), UDP session
    assert_eq!(exchange(p3, b""), "hello 127.0.0.1");
    assert_eq!(exchange(p4, b"x"), "");
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    u.send_to(b"ping", ("127.0.0.1", pu)).unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = u.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"udp:ping");

    // admin API: token required
    assert_eq!(admin(&sock, "GET", "/config", None, "").0, 401);
    assert_eq!(admin(&sock, "GET", "/config", Some("wrong-token-wrong-token"), "").0, 401);
    let (st, body) = admin(&sock, "GET", "/config", Some(token), "");
    assert_eq!(st, 200);
    let cfg: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cfg["format"], "hitechcloud-edge-config");
    assert!(cfg["config"].as_array().unwrap().iter().any(|d| d["directive"] == "stream"));

    // validation of a posted configuration (classic and JSON) and a refused reload
    let (st, body) = admin(&sock, "POST", "/config/validate", Some(token), "stream { server { listen 127.0.0.1:1; } }");
    assert_eq!(st, 422, "{body}");
    let (st, body) = admin(&sock, "POST", "/config/validate", Some(token), r#"{"config":[{"directive":"http","block":[]}]}"#);
    assert_eq!(st, 200, "{body}");
    std::fs::write(&path, "stream { server { listen 1; } }").unwrap();
    let (st, body) = admin(&sock, "POST", "/reload", Some(token), "");
    assert_eq!(st, 422, "{body}");
    std::fs::write(&path, &conf).unwrap();

    // upstream peers: drain one, every new session goes to the other; weight; back up
    let (st, body) = admin(&sock, "GET", "/upstreams/echo/peers?context=stream", Some(token), "");
    assert_eq!(st, 200, "{body}");
    assert!(body.contains(&format!("127.0.0.1:{e1}")), "{body}");
    let (st, body) = admin(&sock, "PATCH", "/upstreams/echo/peers", Some(token), &format!(r#"{{"peer":"127.0.0.1:{e1}","state":"drain"}}"#));
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("\"state\": \"drain\""), "{body}");
    for _ in 0..4 {
        assert_eq!(exchange(p1, b"d"), "E2:d");
    }
    let (st, _) = admin(&sock, "PATCH", "/upstreams/echo/peers", Some(token), &format!(r#"{{"peer":"127.0.0.1:{e1}","state":"up","weight":3}}"#));
    assert_eq!(st, 200);
    let (st, _) = admin(&sock, "PATCH", "/upstreams/echo/peers", Some(token), r#"{"peer":"127.0.0.1:1","state":"down"}"#);
    assert_eq!(st, 404);
    assert_eq!(admin(&sock, "PATCH", "/upstreams/echo/peers", Some(token), r#"{"peer":"x","state":"sideways"}"#).0, 400);

    // cache purge
    assert_eq!(admin(&sock, "POST", "/cache/purge", Some(token), r#"{"all":true}"#).0, 202);
    assert_eq!(admin(&sock, "POST", "/cache/purge", Some(token), r#"{"zone":"z","key":"httpGEThost/x"}"#).0, 200);
    assert_eq!(admin(&sock, "POST", "/cache/purge", Some(token), r#"{"zone":"nope","all":true}"#).0, 404);

    // events: bus (GET /events) and the exec sink; metrics; ACME off
    let (_, body) = admin(&sock, "GET", "/events", Some(token), "");
    assert!(body.contains("upstream.peer_down") && body.contains("upstream.peer_up") && body.contains("config.failed"), "{body}");
    wait_for("exec sink", || std::fs::read_to_string(dir.join("events.txt")).is_ok_and(|t| t.contains("upstream.peer_up") && t.contains("config.failed")));
    let (st, body) = admin(&sock, "GET", "/metrics", Some(token), "");
    assert_eq!(st, 200);
    assert!(
        body.contains("hitechcloud_edge_stream_connections_total{server=\"127.0.0.1:")
            && !body.contains("hitechcloud_edge_events_total{type=\"upstream.peer_down\"} 0"),
        "{body}"
    );
    assert!(admin(&sock, "GET", "/acme", Some(token), "").1.contains("\"enabled\": false"));
    assert_eq!(admin(&sock, "DELETE", "/reload", Some(token), "").0, 405);

    // audit log: one line per change and per refused token; stream access log
    wait_for("audit log", || std::fs::read_to_string(dir.join("audit.log")).is_ok_and(|t| t.lines().count() >= 8));
    let audit = std::fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(audit.lines().all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok()), "{audit}");
    assert!(audit.contains("\"method\":\"PATCH\"") && audit.contains("\"status\":401") && !audit.contains(token), "{audit}");
    wait_for("stream log", || std::fs::read_to_string(dir.join("stream.log")).is_ok_and(|t| t.contains(" UDP 200 ") && t.contains(" TCP 502 ")));
    let slog = std::fs::read_to_string(dir.join("stream.log")).unwrap();
    assert!(slog.contains("\"pp.example.com\"") && slog.contains(&format!("\"127.0.0.1:{ppb}\"")), "{slog}");
}
