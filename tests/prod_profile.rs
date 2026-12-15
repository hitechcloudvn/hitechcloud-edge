//! v1.6 end to end: a production-shaped configuration (HTML micro-cache with lock / use_stale / background_update,
//! `proxy_cache_revalidate on` at http level, `proxy_buffering on` with large `proxy_buffers`, gzip, a FastCGI
//! micro-cache) behaves the same as before 1.6, or better:
//! - cache statuses, bodies and origin fetches are unchanged; the only difference allowed is an expired entry with a
//!   validator being revalidated (`REVALIDATED`, same body, the origin answers 304 instead of a full body);
//! - `proxy_buffering on` never delays the first byte, bodies arrive intact;
//! - the read-ahead is taken from the process-wide `proxy_read_ahead_limit` budget, shown by metrics, and given back.
//!
//! Set `EDGE_BASELINE_BIN=/path/to/older/hitechcloud-edge` to run the same scenario against an older binary and
//! compare step by step (the comparison is skipped when it is not set).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::free_port;

const BIN: &str = env!("CARGO_BIN_EXE_hitechcloud-edge");
const BIG: usize = 3 << 20;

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

struct Resp {
    status: u16,
    head: String,
    body: Vec<u8>,
    /// time to the first body byte after `marker` was seen (streaming check)
    first_body: Option<Duration>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(|v| v.trim().to_string()))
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

/// One request (`Connection: close`); `slow` reads the body in 16 KiB steps with a pause.
fn request(port: u16, path: &str, extra: &str, slow: Option<Duration>) -> Resp {
    let t0 = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: www.example.test\r\n{extra}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 << 10];
    let mut first_body = None;
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if first_body.is_none() {
                    if let Some(i) = out.windows(4).position(|w| w == b"\r\n\r\n") {
                        if out.len() > i + 4 {
                            first_body = Some(t0.elapsed());
                        }
                    }
                }
                if let Some(d) = slow {
                    std::thread::sleep(d);
                }
            }
        }
    }
    let i = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(out.len());
    let head = String::from_utf8_lossy(&out[..i]).to_ascii_lowercase();
    let body = if head.contains("transfer-encoding: chunked") { dechunk(&out[i..]) } else { out[i..].to_vec() };
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Resp { status, head, body, first_body }
}

fn get(port: u16, path: &str) -> Resp {
    request(port, path, "", None)
}

/// Requests the origin saw: (path, lowercase head).
type Seen = Arc<Mutex<Vec<(String, String)>>>;

fn big_body() -> Vec<u8> {
    (0..BIG).map(|i| b"abcdefghijklmnopqrstuvwxyz0123456789"[i % 36]).collect()
}

/// HTML origin shaped like the production app: every page is `private, no-store`, no validators (except `/mc/etag`).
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
    let route = path.split('?').next().unwrap_or("").to_string();
    let cc = "Cache-Control: private, no-cache, no-store, max-age=0, must-revalidate\r\n";
    let page = format!("<!doctype html><html><body>{}</body></html>", format!("page {route} ").repeat(200));
    let ok = |headers: &str, body: &str| {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{cc}{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    };
    let inm = head.lines().find_map(|l| l.strip_prefix("if-none-match:").map(|v| v.trim().to_string()));
    let resp = match route.as_str() {
        "/mc/etag" if inm.as_deref() == Some("\"e1\"") => "HTTP/1.1 304 Not Modified\r\nETag: \"e1\"\r\nConnection: close\r\n\r\n".to_string(),
        "/mc/etag" => ok("ETag: \"e1\"\r\n", &page),
        "/mc/setcookie" => ok("Set-Cookie: sid=1; Path=/; HttpOnly\r\n", &page),
        "/mc/missing" => format!("HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n{cc}Content-Length: 9\r\nConnection: close\r\n\r\nnot found"),
        "/mc/slow" => {
            std::thread::sleep(Duration::from_millis(400));
            ok("", &page)
        }
        "/buf/big" | "/tight/big" => {
            // half, a pause (the response is in flight), the rest
            let body = big_body();
            let _ = s.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {BIG}\r\nConnection: close\r\n\r\n").as_bytes(),
            );
            let _ = s.write_all(&body[..BIG / 2]);
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(1200));
            let _ = s.write_all(&body[BIG / 2..]);
            return;
        }
        "/buf/trickle" => {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
            let first = "<!doctype html><html><head><title>streamed</title></head><body>";
            let _ = s.write_all(format!("{:x}\r\n{first}\r\n", first.len()).as_bytes());
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(1500));
            let rest = "<p>rest</p></body></html>";
            let _ = s.write_all(format!("{:x}\r\n{rest}\r\n0\r\n\r\n", rest.len()).as_bytes());
            return;
        }
        _ => ok("", &page),
    };
    let _ = s.write_all(resp.as_bytes());
}

/// Minimal FastCGI responder (one request per connection): `fcgi <REQUEST_URI>`.
fn fastcgi(hits: Arc<AtomicUsize>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let hits = hits.clone();
            std::thread::spawn(move || fcgi_serve(s, hits));
        }
    });
    port
}

fn fcgi_len(b: &[u8], i: &mut usize) -> usize {
    if b[*i] & 0x80 == 0 {
        *i += 1;
        b[*i - 1] as usize
    } else {
        let n = u32::from_be_bytes([b[*i] & 0x7f, b[*i + 1], b[*i + 2], b[*i + 3]]) as usize;
        *i += 4;
        n
    }
}

fn fcgi_serve(mut s: TcpStream, hits: Arc<AtomicUsize>) {
    let mut params = Vec::new();
    let mut id;
    loop {
        let mut h = [0u8; 8];
        if s.read_exact(&mut h).is_err() {
            return;
        }
        let (kind, len, pad) = (h[1], u16::from_be_bytes([h[4], h[5]]) as usize, h[6] as usize);
        id = u16::from_be_bytes([h[2], h[3]]);
        let mut c = vec![0u8; len + pad];
        if s.read_exact(&mut c).is_err() {
            return;
        }
        match kind {
            4 => params.extend_from_slice(&c[..len]),
            5 if len == 0 => break,
            _ => {}
        }
    }
    let mut uri = String::new();
    let mut i = 0;
    while i < params.len() {
        let n = fcgi_len(&params, &mut i);
        let v = fcgi_len(&params, &mut i);
        if &params[i..i + n] == b"REQUEST_URI" {
            uri = String::from_utf8_lossy(&params[i + n..i + n + v]).into_owned();
        }
        i += n + v;
    }
    hits.fetch_add(1, Ordering::SeqCst);
    let out = format!("Status: 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nSet-Cookie: HBSESS=x; path=/\r\n\r\nfcgi {uri}");
    let rec = |kind: u8, body: &[u8]| {
        let mut r = vec![1, kind, (id >> 8) as u8, id as u8, (body.len() >> 8) as u8, body.len() as u8, 0, 0];
        r.extend_from_slice(body);
        r
    };
    let mut w = rec(6, out.as_bytes());
    w.extend(rec(6, b""));
    w.extend(rec(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
    let _ = s.write_all(&w);
}

fn conf(port: u16, backend: u16, fcgi: u16, cache: &Path, v16: bool) -> String {
    let tight = if v16 { "proxy_read_ahead_limit 1m;" } else { "" };
    format!(
        r#"
events {{ }}
http {{
    proxy_cache_path {mc} levels=1:2 keys_zone=DYNAMIC:8m inactive=30m use_temp_path=off;
    fastcgi_cache_path {fc} levels=1:2 keys_zone=PROBE:1m inactive=10m use_temp_path=off;
    proxy_cache_use_stale updating error timeout http_500 http_502 http_503 http_504;
    proxy_cache_background_update on;
    proxy_cache_lock on;
    proxy_cache_lock_timeout 5s;
    proxy_cache_revalidate on;
    proxy_busy_buffers_size 294k;
    proxy_buffer_size 147k;
    proxy_buffers 147 32k;
    fastcgi_buffer_size 147k;
    fastcgi_buffers 147 32k;
    fastcgi_cache_use_stale updating error timeout invalid_header http_500 http_503;
    fastcgi_cache_background_update on;
    fastcgi_cache_lock on;
    fastcgi_cache_lock_timeout 5s;
    gzip on;
    gzip_types text/html;
    gzip_min_length 256;
    map $http_cookie $mc_skip {{ default 0; "~*(^|;\s*)sess=" 1; }}
    map $http_accept_encoding $mc_ae {{ default ""; "~*gzip" gzip; }}
    map $http_cookie $probe_skip {{ default 0; "~." 1; }}
    server {{
        listen 127.0.0.1:{port};
        location /mc/ {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_buffering on;
            proxy_buffers 128 32k;
            proxy_cache DYNAMIC;
            proxy_cache_key "$scheme|$host|$request_uri|ae=$mc_ae|lang=$cookie_lang";
            proxy_cache_bypass $mc_skip;
            proxy_no_cache $mc_skip;
            proxy_cache_valid 200 2s;
            proxy_ignore_headers Cache-Control Expires X-Accel-Expires;
            proxy_cache_lock on;
            proxy_cache_lock_timeout 3s;
            proxy_set_header Accept-Encoding $mc_ae;
        }}
        location /buf/ {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_buffering on;
            proxy_buffers 128 32k;
        }}
        location /tight/ {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_buffering on;
            {tight}
        }}
        location /probe/ {{
            fastcgi_pass 127.0.0.1:{fcgi};
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_cache PROBE;
            fastcgi_cache_key "probe|$request_method|$request_uri";
            fastcgi_cache_valid 200 2s;
            fastcgi_cache_bypass $probe_skip;
            fastcgi_no_cache $probe_skip;
            fastcgi_ignore_headers Set-Cookie Cache-Control Expires Vary;
            fastcgi_cache_use_stale off;
            fastcgi_cache_background_update off;
            add_header X-Fcgi-Cache $upstream_cache_status always;
        }}
    }}
}}
"#,
        mc = cache.join("mc").display(),
        fc = cache.join("fc").display(),
    )
}

fn start(bin: &str, conf: &str, dir: &Path, port: u16, metrics: Option<u16>, strict: bool) -> Child {
    let path = dir.join("edge.conf");
    std::fs::write(&path, conf).unwrap();
    let out = Command::new(bin).args(["-t", "-c"]).arg(&path).env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache")).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{bin}: {err}");
    assert!(!strict || !err.contains("[warn]"), "{err}");
    let mut cmd = Command::new(bin);
    cmd.args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "4", "--pid"])
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(m) = metrics {
        cmd.arg("--metrics").arg(format!("127.0.0.1:{m}"));
    }
    let child = cmd.spawn().unwrap();
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    if let Some(m) = metrics {
        while TcpStream::connect(("127.0.0.1", m)).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(20), "metrics did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    child
}

fn metric(port: u16, name: &str) -> u64 {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.lines().find_map(|l| l.strip_prefix(&format!("{name} ")).and_then(|v| v.trim().parse().ok())).unwrap_or_else(|| panic!("no {name}"))
}

/// One observed step: name, status, X-Cache, body digest (decoded length + first/last bytes).
#[derive(Debug, Clone, PartialEq)]
struct Step {
    name: &'static str,
    status: u16,
    cache: String,
    body: (usize, Vec<u8>),
}

struct Run {
    steps: Vec<Step>,
    /// full (non-304) origin answers per scenario path
    origin_full: Vec<(&'static str, usize)>,
    /// time to the first body byte of a streamed page (proxy_buffering on)
    trickle_first_body: Duration,
    fcgi_hits: usize,
}

fn digest(b: &[u8]) -> (usize, Vec<u8>) {
    (b.len(), b.iter().take(16).chain(b.iter().rev().take(16)).copied().collect())
}

fn gunzip(r: &Resp) -> Vec<u8> {
    if r.header("content-encoding").as_deref() == Some("gzip") {
        let mut v = Vec::new();
        flate2::read::GzDecoder::new(&r.body[..]).read_to_end(&mut v).unwrap();
        v
    } else {
        r.body.clone()
    }
}

fn scenario(bin: &str, tag: &str, v16: bool) -> Run {
    let seen: Seen = Arc::default();
    let fhits = Arc::new(AtomicUsize::new(0));
    let (port, backend, fcgi) = (free_port(), origin(seen.clone()), fastcgi(fhits.clone()));
    let mport = v16.then(free_port);
    let dir = std::env::temp_dir().join(format!("hitechcloud-edge-prod-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cache")).unwrap();
    let _e = Edge { child: start(bin, &conf(port, backend, fcgi, &dir.join("cache"), v16), &dir, port, mport, v16), dir: dir.clone() };
    let mut steps = Vec::new();
    let mut step = |name: &'static str, r: &Resp| {
        let body = gunzip(r);
        steps.push(Step { name, status: r.status, cache: r.header("x-cache").or_else(|| r.header("x-fcgi-cache")).unwrap_or_default(), body: digest(&body) });
    };
    let gz = "Accept-Encoding: gzip, deflate, br\r\n";

    // micro-cache: MISS → HIT, per-encoding and per-language variants, bypass on a session cookie
    step("page miss", &request(port, "/mc/page", gz, None));
    step("page hit", &request(port, "/mc/page", gz, None));
    step("page identity miss", &get(port, "/mc/page"));
    step("page identity hit", &get(port, "/mc/page"));
    step("page lang miss", &request(port, "/mc/page", &format!("{gz}Cookie: lang=en\r\n"), None));
    step("page lang hit", &request(port, "/mc/page", &format!("{gz}Cookie: lang=en\r\n"), None));
    step("page session bypass 1", &request(port, "/mc/page", &format!("{gz}Cookie: sess=abc\r\n"), None));
    step("page session bypass 2", &request(port, "/mc/page", &format!("{gz}Cookie: lang=en; sess=abc\r\n"), None));
    // never stored: Set-Cookie, 404
    step("setcookie 1", &get(port, "/mc/setcookie"));
    step("setcookie 2", &get(port, "/mc/setcookie"));
    step("missing 1", &get(port, "/mc/missing"));
    step("missing 2", &get(port, "/mc/missing"));
    // expiry without validators (what the production app sends): a full fetch, then HIT
    step("etag miss", &request(port, "/mc/etag", gz, None));
    step("etag hit", &request(port, "/mc/etag", gz, None));
    // cache times have a resolution of one second (an entry stored at x.9 s with `valid 1s` could expire 0.1 s
    // later): entries live 2 s, so a HIT right after a store is certain and 2.3 s later every entry has expired
    std::thread::sleep(Duration::from_millis(2300));
    step("page expired", &request(port, "/mc/page", gz, None));
    step("page hit again", &request(port, "/mc/page", gz, None));
    // expiry with a validator: 1.6 revalidates (304 from the origin), same body
    step("etag expired", &request(port, "/mc/etag", gz, None));
    step("etag hit again", &request(port, "/mc/etag", gz, None));
    // cache lock: 12 concurrent requests for a cold, slow page → one origin fetch
    let hs: Vec<_> = (0..12).map(|_| std::thread::spawn(move || request(port, "/mc/slow", "Accept-Encoding: gzip\r\n", None))).collect();
    for h in hs {
        let r = h.join().unwrap();
        assert_eq!(r.status, 200);
        assert!(String::from_utf8_lossy(&gunzip(&r)).contains("page /mc/slow"));
    }

    // proxy_buffering on: streamed page, first bytes are not held back; a big body arrives intact
    let r = request(port, "/buf/trickle", gz, None);
    assert_eq!(r.status, 200);
    let text = String::from_utf8_lossy(&gunzip(&r)).into_owned();
    assert!(text.starts_with("<!doctype html>") && text.ends_with("</html>"), "{text}");
    let trickle_first_body = r.first_body.unwrap();
    step("trickle", &r);
    let r = request(port, "/buf/big", "", None);
    assert_eq!(r.body, big_body(), "big body intact");
    step("big", &r);
    if let Some(m) = mport {
        // slow client: the read-ahead is reserved while the response is in flight and given back after
        assert_eq!(metric(m, "hitechcloud_edge_proxy_read_ahead_bytes"), 0);
        let h = std::thread::spawn(move || request(port, "/buf/big", "", Some(Duration::from_millis(2))));
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(metric(m, "hitechcloud_edge_proxy_read_ahead_bytes"), (128 - 4) * 32 * 1024, "proxy_buffers 128 32k granted");
        let r = h.join().unwrap();
        assert_eq!(r.body, big_body(), "slow client: big body intact");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(metric(m, "hitechcloud_edge_proxy_read_ahead_bytes"), 0, "given back at the end");
        // over the location's budget: default depth, counted, still served
        let before = metric(m, "hitechcloud_edge_proxy_read_ahead_limited_total");
        let r = request(port, "/tight/big", "", None);
        assert_eq!(r.body, big_body());
        assert_eq!(metric(m, "hitechcloud_edge_proxy_read_ahead_limited_total"), before + 1);
        assert_eq!(metric(m, "hitechcloud_edge_proxy_read_ahead_bytes"), 0);
    }

    // FastCGI micro-cache (cookie-less probe only)
    step("fcgi miss", &get(port, "/probe/x"));
    step("fcgi hit", &get(port, "/probe/x"));
    step("fcgi cookie bypass", &request(port, "/probe/x", "Cookie: a=1\r\n", None));
    std::thread::sleep(Duration::from_millis(2300));
    step("fcgi expired", &get(port, "/probe/x"));
    step("fcgi hit again", &get(port, "/probe/x"));

    let full = |p: &str| seen.lock().unwrap().iter().filter(|(q, h)| q == p && !(p == "/mc/etag" && h.contains("if-none-match"))).count();
    let origin_full = ["/mc/page", "/mc/setcookie", "/mc/missing", "/mc/etag", "/mc/slow"].iter().map(|p| (*p, full(p))).collect();
    Run { steps, origin_full, trickle_first_body, fcgi_hits: fhits.load(Ordering::SeqCst) }
}

#[test]
fn production_profile_cache_and_buffering() {
    let now = scenario(BIN, "current", true);
    let expect = [
        ("page miss", "miss"),
        ("page hit", "hit"),
        ("page identity miss", "miss"),
        ("page identity hit", "hit"),
        ("page lang miss", "miss"),
        ("page lang hit", "hit"),
        ("page session bypass 1", "bypass"),
        ("page session bypass 2", "bypass"),
        ("setcookie 1", "miss"),
        ("setcookie 2", "miss"),
        ("missing 1", "miss"),
        ("missing 2", "miss"),
        ("etag miss", "miss"),
        ("etag hit", "hit"),
        ("page expired", "expired"),
        ("page hit again", "hit"),
        ("etag expired", "revalidated"),
        ("etag hit again", "hit"),
        ("trickle", ""),
        ("big", ""),
        ("fcgi miss", "miss"),
        ("fcgi hit", "hit"),
        ("fcgi cookie bypass", "bypass"),
        ("fcgi expired", "expired"),
        ("fcgi hit again", "hit"),
    ];
    let got: Vec<(&str, &str)> = now.steps.iter().map(|s| (s.name, s.cache.as_str())).collect();
    assert_eq!(got, expect.to_vec());
    for s in &now.steps {
        assert_eq!(s.status, if s.name.starts_with("missing") { 404 } else { 200 }, "{s:?}");
    }
    // the gzip and identity variants decode to the same page
    assert_eq!(now.steps[0].body, now.steps[2].body);
    // the revalidated entry serves the same body as the full fetch
    assert_eq!(now.steps[16].body, now.steps[12].body);
    assert_eq!(
        now.origin_full,
        vec![("/mc/page", 6), ("/mc/setcookie", 2), ("/mc/missing", 2), ("/mc/etag", 1), ("/mc/slow", 1)],
        "origin full fetches (page: gzip, identity, lang, 2 bypass, 1 expired)"
    );
    assert_eq!(now.fcgi_hits, 3, "fcgi: miss, bypass, expired");
    assert!(now.trickle_first_body < Duration::from_millis(1000), "first byte held back: {:?}", now.trickle_first_body);

    // the same scenario on an older binary: equal, or better where 1.6 revalidates
    let Ok(base) = std::env::var("EDGE_BASELINE_BIN") else { return };
    let old = scenario(&base, "baseline", false);
    assert_eq!(old.steps.len(), now.steps.len());
    for (o, n) in old.steps.iter().zip(&now.steps) {
        assert_eq!((o.name, o.status, &o.body), (n.name, n.status, &n.body), "status / body differ");
        let better = o.cache == "expired" && n.cache == "revalidated";
        assert!(o.cache == n.cache || better, "{}: X-Cache {} → {}", o.name, o.cache, n.cache);
    }
    for ((p, o), (_, n)) in old.origin_full.iter().zip(&now.origin_full) {
        assert!(n <= o, "{p}: origin full fetches {o} → {n}");
    }
    assert_eq!(old.fcgi_hits, now.fcgi_hits);
    assert!(
        now.trickle_first_body <= old.trickle_first_body + Duration::from_millis(150),
        "first byte slower: {:?} → {:?}",
        old.trickle_first_body,
        now.trickle_first_body
    );
    eprintln!(
        "baseline {base}: steps equal; etag expired {} → {}; trickle first body {:?} → {:?}; origin {:?} → {:?}",
        old.steps[16].cache, now.steps[16].cache, old.trickle_first_body, now.trickle_first_body, old.origin_full, now.origin_full
    );
}
