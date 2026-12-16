//! 1.7.0 end to end, Envoy-compatible external services over gRPC: `ext_authz` (allow with header changes,
//! denial with status / header / body, request body, context extensions, timeout with and without
//! `failure_mode_allow`) and `ext_proc` (request and response header mutations, immediate responses in both
//! phases, buffered request body replaced, timeout with and without `failure_mode_allow`), against fake gRPC
//! servers written with the h2 crate (cleartext HTTP/2, prior knowledge).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bytes::Bytes;

mod support;
use support::free_port;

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

// ---- a tiny protobuf codec (independent of the edge's) ----

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Length-delimited field.
fn ld(out: &mut Vec<u8>, field: u64, b: &[u8]) {
    varint(out, field << 3 | 2);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn vf(out: &mut Vec<u8>, field: u64, v: u64) {
    varint(out, field << 3);
    varint(out, v);
}

fn read_varint(b: &mut &[u8]) -> u64 {
    let (mut v, mut shift) = (0u64, 0);
    loop {
        let x = b[0];
        *b = &b[1..];
        v |= u64::from(x & 0x7f) << shift;
        if x < 0x80 {
            return v;
        }
        shift += 7;
    }
}

/// (field, varint value or bytes) of one message.
fn fields(mut b: &[u8]) -> Vec<(u64, u64, Vec<u8>)> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let tag = read_varint(&mut b);
        match tag & 7 {
            0 => {
                let v = read_varint(&mut b);
                out.push((tag >> 3, v, Vec::new()));
            }
            2 => {
                let n = read_varint(&mut b) as usize;
                out.push((tag >> 3, 0, b[..n].to_vec()));
                b = &b[n..];
            }
            w => panic!("wire type {w}"),
        }
    }
    out
}

fn sub(b: &[u8], f: u64) -> Vec<Vec<u8>> {
    fields(b).into_iter().filter(|x| x.0 == f).map(|x| x.2).collect()
}

fn first(b: &[u8], f: u64) -> Vec<u8> {
    sub(b, f).into_iter().next().unwrap_or_default()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// `map<string,string>` entries.
fn map(b: &[u8], f: u64) -> Vec<(String, String)> {
    sub(b, f).iter().map(|e| (text(&first(e, 1)), text(&first(e, 2)))).collect()
}

/// HeaderValueOption {header {key 1, value 2}, append 2 (BoolValue)}.
fn hvo(k: &str, v: &str, append: bool) -> Vec<u8> {
    let mut hv = Vec::new();
    ld(&mut hv, 1, k.as_bytes());
    ld(&mut hv, 2, v.as_bytes());
    let mut o = Vec::new();
    ld(&mut o, 1, &hv);
    if append {
        let mut b = Vec::new();
        vf(&mut b, 1, 1);
        ld(&mut o, 2, &b);
    }
    o
}

fn frame(msg: &[u8]) -> Bytes {
    let mut f = vec![0u8];
    f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    f.extend_from_slice(msg);
    Bytes::from(f)
}

/// Pops complete gRPC messages from `buf`.
fn deframe(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buf.len() < 5 {
        return None;
    }
    let n = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if buf.len() < 5 + n {
        return None;
    }
    let m = buf[5..5 + n].to_vec();
    buf.drain(..5 + n);
    Some(m)
}

// ---- fake gRPC servers ----

/// Runs an h2 (prior knowledge) server; `handle` serves each stream.
fn grpc_server<F, Fut>(handle: F) -> u16
where
    F: Fn(h2::RecvStream, h2::server::SendResponse<Bytes>) -> Fut + Send + Sync + Clone + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            loop {
                let Ok((s, _)) = l.accept().await else { continue };
                let handle = handle.clone();
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(s).await else { return };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        tokio::spawn(handle.clone()(req.into_body(), respond));
                    }
                });
            }
        });
    });
    port
}

fn ok_trailers() -> http::HeaderMap {
    let mut t = http::HeaderMap::new();
    t.insert("grpc-status", "0".parse().unwrap());
    t
}

/// Authorization/Check: the decision depends on the path of the checked request.
async fn authz(mut body: h2::RecvStream, mut respond: h2::server::SendResponse<Bytes>) {
    let mut data = Vec::new();
    while let Some(Ok(c)) = body.data().await {
        let _ = body.flow_control().release_capacity(c.len());
        data.extend_from_slice(&c);
    }
    let msg = deframe(&mut data).expect("CheckRequest");
    // CheckRequest.attributes 1 → request 4 → http 2
    let attrs = first(&msg, 1);
    let http_req = first(&first(&attrs, 4), 2);
    let path = text(&first(&http_req, 4));
    let headers = map(&http_req, 3);
    let h = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap_or_default();
    let context = map(&attrs, 10);
    let source_port = fields(&first(&first(&first(&attrs, 1), 1), 1)).iter().find(|f| f.0 == 3).map(|f| f.1).unwrap_or(0);
    let size = fields(&http_req).iter().find(|f| f.0 == 9).map(|f| f.1 as i64).unwrap_or(0);
    let raw_body = text(&first(&http_req, 12));
    let mut resp = Vec::new();
    if path.contains("slow") {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    if path.contains("deny") {
        let mut st = Vec::new();
        vf(&mut st, 1, 7);
        let mut code = Vec::new();
        vf(&mut code, 1, 401);
        let mut dr = Vec::new();
        ld(&mut dr, 1, &code);
        ld(&mut dr, 2, &hvo("www-authenticate", "Bearer realm=\"test\"", false));
        ld(&mut dr, 3, b"denied by test");
        ld(&mut resp, 1, &st);
        ld(&mut resp, 2, &dr);
    } else {
        let mut ok = Vec::new();
        ld(&mut ok, 2, &hvo("x-user", "alice", false));
        let seen = format!(
            "method={} authority={} proto={} ctx={} port_ok={} size={size} body={raw_body} partial={}",
            h(":method"),
            h(":authority"),
            text(&first(&http_req, 10)),
            context.iter().map(|(k, v)| format!("{k}:{v}")).collect::<Vec<_>>().join(","),
            source_port > 0,
            h("x-envoy-auth-partial-body"),
        );
        ld(&mut ok, 2, &hvo("x-authz-seen", &seen, false));
        ld(&mut ok, 5, b"x-secret");
        ld(&mut ok, 6, &hvo("x-authz", "yes", false));
        ld(&mut resp, 3, &ok);
    }
    let r = http::Response::builder().status(200).header("content-type", "application/grpc").body(()).unwrap();
    let Ok(mut send) = respond.send_response(r, false) else { return };
    let _ = send.send_data(frame(&resp), false);
    let _ = send.send_trailers(ok_trailers());
}

/// CommonResponse with a header mutation wrapped in HeadersResponse/BodyResponse field `f` of ProcessingResponse.
fn continue_with(f: u64, set: &[(&str, &str)], remove: &[&str], body: Option<&[u8]>) -> Vec<u8> {
    let mut hm = Vec::new();
    for (k, v) in set {
        ld(&mut hm, 1, &hvo(k, v, false));
    }
    for r in remove {
        ld(&mut hm, 2, r.as_bytes());
    }
    let mut common = Vec::new();
    ld(&mut common, 2, &hm);
    if let Some(b) = body {
        let mut bm = Vec::new();
        ld(&mut bm, 1, b);
        ld(&mut common, 3, &bm);
    }
    let mut hr = Vec::new();
    ld(&mut hr, 1, &common);
    let mut out = Vec::new();
    ld(&mut out, f, &hr);
    out
}

fn immediate(status: u64, header: (&str, &str), body: &str) -> Vec<u8> {
    let mut st = Vec::new();
    vf(&mut st, 1, status);
    let mut hm = Vec::new();
    ld(&mut hm, 1, &hvo(header.0, header.1, false));
    let mut im = Vec::new();
    ld(&mut im, 1, &st);
    ld(&mut im, 2, &hm);
    ld(&mut im, 3, body.as_bytes());
    ld(&mut im, 5, b"test");
    let mut out = Vec::new();
    ld(&mut out, 7, &im);
    out
}

/// HeaderMap {headers 1: HeaderValue {key 1, raw_value 3}}.
fn header_map(b: &[u8]) -> Vec<(String, String)> {
    sub(b, 1).iter().map(|hv| (text(&first(hv, 1)), text(&first(hv, 3)))).collect()
}

/// ExternalProcessor/Process: answers by the path seen in request_headers. The response header is sent with the
/// first answer (like common gRPC servers).
async fn processor(mut body: h2::RecvStream, mut respond: h2::server::SendResponse<Bytes>) {
    let mut buf = Vec::new();
    let mut path = String::new();
    let mut send: Option<h2::SendStream<Bytes>> = None;
    while let Some(Ok(c)) = body.data().await {
        let _ = body.flow_control().release_capacity(c.len());
        buf.extend_from_slice(&c);
        while let Some(msg) = deframe(&mut buf) {
            let fs = fields(&msg);
            let kind = fs.iter().map(|f| f.0).find(|f| (2..=7).contains(f)).unwrap_or(0);
            let answer = match kind {
                2 => {
                    let hs = header_map(&first(&first(&msg, 2), 1));
                    path = hs.iter().find(|(k, _)| k == ":path").map(|(_, v)| v.clone()).unwrap_or_default();
                    let eos = fields(&first(&msg, 2)).iter().any(|f| f.0 == 3 && f.1 == 1);
                    let has_cfg = fs.iter().any(|f| f.0 == 11);
                    if path.contains("slow") {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    if path.contains("immediate-req") {
                        immediate(418, ("x-imm", "1"), "teapot")
                    } else {
                        let saw = format!("eos={eos} cfg={has_cfg} method={}", hs.iter().any(|(k, v)| k == ":method" && !v.is_empty()));
                        continue_with(1, &[("x-proc-added", "1"), ("x-proc-saw", &saw)], &["x-drop-me"], None)
                    }
                }
                3 => {
                    let hs = header_map(&first(&first(&msg, 3), 1));
                    let status = hs.iter().find(|(k, _)| k == ":status").map(|(_, v)| v.clone()).unwrap_or_default();
                    if path.contains("immediate-resp") {
                        immediate(451, ("x-imm", "2"), "blocked")
                    } else {
                        continue_with(2, &[("x-proc-resp", &format!("status-{status}"))], &["x-origin-secret"], None)
                    }
                }
                4 => {
                    let old = text(&first(&first(&msg, 4), 1));
                    continue_with(3, &[("x-body-was", &old)], &[], Some(b"REPLACED"))
                }
                k => panic!("unexpected ProcessingRequest {k}"),
            };
            if send.is_none() {
                let r = http::Response::builder().status(200).header("content-type", "application/grpc").body(()).unwrap();
                let Ok(s) = respond.send_response(r, false) else { return };
                send = Some(s);
            }
            if let Some(s) = send.as_mut() {
                let _ = s.send_data(frame(&answer), false);
            }
        }
    }
    if let Some(mut s) = send {
        let _ = s.send_trailers(ok_trailers());
    }
}

/// Origin: echoes the request header and body; sends `X-Origin-Secret`.
fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let head_end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                while buf.len() < head_end + len {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = format!("{head}body={}", String::from_utf8_lossy(&buf[head_end..head_end + len]));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Origin-Secret: s\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    port
}

// ---- client side ----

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

fn get(port: u16, path: &str, extra: &str) -> (u16, String, String) {
    request(port, &format!("GET {path} HTTP/1.1\r\nHost: a.example.com\r\n{extra}Connection: close\r\n\r\n"))
}

fn post(port: u16, path: &str, body: &str) -> (u16, String, String) {
    request(port, &format!("POST {path} HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()))
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(|v| v.trim().to_string()))
}

fn edge_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
}

/// `-t` of a configuration: (success, stderr).
fn check(dir: &std::path::Path, name: &str, conf: &str) -> (bool, String) {
    let path = dir.join(name);
    std::fs::write(&path, conf).unwrap();
    let out = edge_bin()
        .args(["-t", "-c"])
        .arg(&path)
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn start(dir: &std::path::Path, conf: &str, port: u16, metrics: u16) -> Child {
    let (ok, err) = check(dir, "edge.conf", conf);
    assert!(ok && !err.contains("[warn]"), "{err}");
    let child = edge_bin()
        .args(["serve", "-c"])
        .arg(dir.join("edge.conf"))
        .args(["--threads", "2", "--metrics"])
        .arg(format!("127.0.0.1:{metrics}"))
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
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() || TcpStream::connect(("127.0.0.1", metrics)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    child
}

#[test]
fn external_services() {
    let dir = std::env::temp_dir().join(format!("edge-extsvc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (port, metrics) = (free_port(), free_port());
    let (o, a, p, h) = (origin(), grpc_server(authz), grpc_server(processor), http_authz());

    // refused configurations: file:line, never accepted and ignored
    for (bad, why) in [
        (format!("ext_proc grpc://127.0.0.1:{p} response_body_mode=buffered;"), "not supported yet"),
        (format!("ext_authz grpc://127.0.0.1:{a} include_peer_certificate=on;"), "not supported"),
        ("ext_authz ftp://127.0.0.1:1;".to_string(), "invalid address"),
        ("ext_authz http://127.0.0.1:1/x?y=1;".to_string(), "no query"),
        ("ext_authz http://127.0.0.1:1; ext_authz_context k v;".to_string(), "needs a gRPC service"),
        (format!("ext_authz grpc://127.0.0.1:{a} allowed_upstream_headers=x-user;"), "invalid parameter"),
        ("ext_authz_context k v;".to_string(), "without \"ext_authz\""),
    ] {
        let conf = format!("events {{}}\nhttp {{\n  server {{\n    listen 127.0.0.1:{port};\n    location / {{ {bad} return 200; }}\n  }}\n}}\n");
        let (ok, err) = check(&dir, "bad.conf", &conf);
        assert!(!ok && err.contains(why) && err.contains("bad.conf:5"), "{bad}: {err}");
    }

    let conf = format!(
        r#"events {{ }}
http {{
  server {{
    listen 127.0.0.1:{port};
    location /authz/ {{
      ext_authz grpc://127.0.0.1:{a};
      ext_authz_context tenant "t-$host";
      proxy_pass http://127.0.0.1:{o};
    }}
    location /authz-fma/ {{
      ext_authz grpc://127.0.0.1:{a} failure_mode_allow=on timeout=300ms;
      proxy_pass http://127.0.0.1:{o};
    }}
    location /authz-body/ {{
      ext_authz grpc://127.0.0.1:{a} with_request_body=1k;
      proxy_pass http://127.0.0.1:{o};
    }}
    location /proc/ {{
      ext_proc grpc://127.0.0.1:{p};
      proxy_pass http://127.0.0.1:{o};
    }}
    location /proc-body/ {{
      ext_proc grpc://127.0.0.1:{p} request_body_mode=buffered response_header_mode=skip timeout=1s;
      proxy_pass http://127.0.0.1:{o};
    }}
    location /proc-fma/ {{
      ext_proc grpc://127.0.0.1:{p} failure_mode_allow=on;
      proxy_pass http://127.0.0.1:{o};
    }}
    location /plain/ {{
      proxy_pass http://127.0.0.1:{o};
    }}
    location /hauthz/ {{
      ext_authz http://127.0.0.1:{h}/check/ allowed_upstream_headers=x-user;
      proxy_pass http://127.0.0.1:{o};
    }}
    location /hauthz-body/ {{
      ext_authz http://127.0.0.1:{h}/check with_request_body=1k;
      proxy_pass http://127.0.0.1:{o};
    }}
    location /hauthz-down/ {{
      ext_authz http://127.0.0.1:1 failure_mode_allow=on;
      proxy_pass http://127.0.0.1:{o};
    }}
  }}
}}
"#
    );
    let child = start(&dir, &conf, port, metrics);
    let _edge = Edge { child, dir: dir.clone() };

    // ---- ext_authz ----
    let (s, head, body) = get(port, "/authz/allow?x=1", "X-Secret: hunter2\r\nX-User: mallory\r\n");
    assert_eq!(s, 200, "{head}\n{body}");
    assert!(body.contains("x-user: alice") && !body.contains("mallory"), "header set by the service: {body}");
    assert!(!body.contains("x-secret"), "header removed by the service: {body}");
    // (the origin echoes the request head lowercased)
    assert!(body.contains("method=get authority=a.example.com proto=http/1.1 ctx=tenant:t-a.example.com port_ok=true size=0 body= partial="), "{body}");
    assert_eq!(header(&head, "x-authz").as_deref(), Some("yes"), "response_headers_to_add: {head}");
    let (s, head, body) = get(port, "/authz/deny", "");
    assert_eq!((s, body.as_str()), (401, "denied by test"), "{head}");
    assert_eq!(header(&head, "www-authenticate").as_deref(), Some("bearer realm=\"test\""), "{head}");
    let (s, _, body) = post(port, "/authz-body/allow", "hello");
    assert_eq!(s, 200);
    assert!(body.contains("size=5 body=hello partial=false") && body.ends_with("body=hello"), "{body}");
    let (s, _, _) = get(port, "/authz/slow", "");
    assert_eq!(s, 403, "timeout without failure_mode_allow");
    let (s, _, body) = get(port, "/authz-fma/slow", "");
    assert_eq!(s, 200);
    assert!(body.contains("x-envoy-auth-failure-mode-allowed: true") && !body.contains("x-user: alice"), "{body}");

    // ---- ext_proc ----
    let (s, head, body) = get(port, "/proc/mutate", "X-Drop-Me: 1\r\n");
    assert_eq!(s, 200, "{head}\n{body}");
    assert!(body.contains("x-proc-added: 1") && !body.contains("x-drop-me"), "request mutation: {body}");
    assert!(body.contains("x-proc-saw: eos=true cfg=true method=true"), "{body}");
    assert_eq!(header(&head, "x-proc-resp").as_deref(), Some("status-200"), "response mutation: {head}");
    assert!(header(&head, "x-origin-secret").is_none(), "response field removed: {head}");
    let (s, head, body) = get(port, "/proc/immediate-req", "");
    assert_eq!((s, body.as_str(), header(&head, "x-imm").as_deref()), (418, "teapot", Some("1")), "{head}");
    let (s, head, body) = get(port, "/proc/immediate-resp", "");
    assert_eq!((s, body.as_str(), header(&head, "x-imm").as_deref()), (451, "blocked", Some("2")), "{head}");
    let (s, head, body) = post(port, "/proc-body/x", "original");
    assert_eq!(s, 200, "{head}\n{body}");
    assert!(body.contains("x-body-was: original") && body.contains("content-length: 8") && body.ends_with("body=REPLACED"), "{body}");
    assert!(header(&head, "x-proc-resp").is_none(), "response_header_mode=skip: {head}");
    let (s, _, _) = get(port, "/proc/slow", "");
    assert_eq!(s, 500, "timeout without failure_mode_allow");
    let (s, head, body) = get(port, "/proc-fma/slow", "X-Drop-Me: 1\r\n");
    assert_eq!(s, 200);
    assert!(body.contains("x-drop-me: 1") && header(&head, "x-proc-resp").is_none(), "unchanged: {body}");

    // locations without the modules are untouched
    let (s, head, body) = get(port, "/plain/", "X-Drop-Me: 1\r\n");
    assert!(s == 200 && body.contains("x-drop-me: 1") && header(&head, "x-origin-secret").is_some());

    let m = request(metrics, "GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n").2;
    for line in [
        "hitechcloud_edge_ext_authz_total{result=\"ok\"} 2",
        "hitechcloud_edge_ext_authz_total{result=\"denied\"} 1",
        "hitechcloud_edge_ext_authz_total{result=\"error\"} 2",
        "hitechcloud_edge_ext_authz_total{result=\"failure_mode_allowed\"} 1",
        "hitechcloud_edge_ext_authz_duration_seconds_count 5",
        "hitechcloud_edge_ext_proc_streams_total 6",
        "hitechcloud_edge_ext_proc_immediate_responses_total 2",
        "hitechcloud_edge_ext_proc_errors_total 2",
        "hitechcloud_edge_ext_proc_failure_mode_allowed_total 1",
    ] {
        assert!(m.contains(line), "{line}\n{m}");
    }

    // ---- ext_authz, HTTP service ----
    let (s, head, body) = get(port, "/hauthz/allow?q=1", "X-User: mallory\r\nAuthorization: Bearer t\r\n");
    assert_eq!(s, 200, "{head}\n{body}");
    assert!(body.contains("x-user: bob") && !body.contains("mallory") && !body.contains("x-other"), "allowed_upstream_headers only: {body}");
    let (s, head, body) = get(port, "/hauthz/deny", "");
    assert_eq!((s, body.as_str(), header(&head, "www-authenticate").as_deref()), (403, "nope", Some("basic")), "{head}");
    let (s, _, body) = post(port, "/hauthz-body/allow", "hello");
    assert!(s == 200 && body.ends_with("body=hello"), "{body}");
    let (s, _, body) = get(port, "/hauthz-down/x", "");
    assert!(s == 200 && body.contains("x-envoy-auth-failure-mode-allowed: true"), "{body}");
}

/// Envoy-style HTTP authorization service: `<prefix>/allow…` (with `Authorization` or a body) is allowed and
/// answers `X-User` / `X-Other`; anything else is denied with 403.
fn http_authz() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let head_end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                while buf.len() < head_end + len {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let target = head.split(' ').nth(1).unwrap_or("").to_string();
                let credentials = head.contains("\r\nauthorization: bearer t\r\n") || &buf[head_end..] == b"hello";
                let resp = if (target == "/check/hauthz/allow?q=1" || target == "/check/hauthz-body/allow") && credentials {
                    "HTTP/1.1 200 OK\r\nX-User: bob\r\nX-Other: z\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 403 Forbidden\r\nWWW-Authenticate: basic\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope".to_string()
                };
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    port
}
