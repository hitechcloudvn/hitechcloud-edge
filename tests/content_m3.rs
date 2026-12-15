//! 1.5 M3 end to end, content features: dynamic compression (gzip, brotli, zstd: negotiation, Vary, no-transform,
//! already encoded bodies, HTTP/1.0, min length), precompressed files, autoindex (HTML / JSON, escaping), If-Range /
//! If-Match, unix socket upstreams, proxy_cookie_flags / _path / _domain, and the cache serving only encodings the
//! client accepts.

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

/// Response: status, lowercase head, decoded (de-chunked) body bytes.
struct Resp {
    status: u16,
    head: String,
    /// head as sent (dates are case-sensitive)
    raw_head: String,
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
        let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap().split(';').next().unwrap().trim(), 16).unwrap();
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&b[i + 2..i + 2 + n]);
        b = &b[i + 2 + n + 2..];
    }
}

fn request(port: u16, raw: &str) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let i = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(out.len());
    let raw_head = String::from_utf8_lossy(&out[..i]).into_owned();
    let head = raw_head.to_ascii_lowercase();
    let raw_body = &out[i..];
    let body = if head.contains("transfer-encoding: chunked") { dechunk(raw_body) } else { raw_body.to_vec() };
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Resp { status, head, raw_head, body }
}

fn get(port: u16, path: &str, extra: &str) -> Resp {
    request(port, &format!("GET {path} HTTP/1.1\r\nHost: m3.example.com\r\n{extra}Connection: close\r\n\r\n"))
}

fn decode(coding: &str, b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match coding {
        "gzip" => {
            flate2::read::GzDecoder::new(b).read_to_end(&mut out).unwrap();
        }
        "br" => {
            brotli::Decompressor::new(b, 4096).read_to_end(&mut out).unwrap();
        }
        "zstd" => out = zstd::decode_all(b).unwrap(),
        c => panic!("coding {c}"),
    }
    out
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

/// Minimal HTTP/1.1 origin (TCP or unix socket): routes by path, `Connection: close`.
fn origin_answer(req: &str) -> Vec<u8> {
    let path = req.split(' ').nth(1).unwrap_or("/").to_string();
    let ae = req.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("accept-encoding:").map(|v| v.trim().to_string())).unwrap_or_default();
    let text = "plain text body line for the compression tests\n".repeat(60);
    let (headers, body): (String, Vec<u8>) = match path.as_str() {
        "/cookie" => (
            "Content-Type: text/plain\r\nSet-Cookie: sid=1; Path=/app; Domain=.Backend.local\r\nSet-Cookie: pref=2; Secure\r\nSet-Cookie: other=3; Path=/x\r\n"
                .into(),
            b"cookies".to_vec(),
        ),
        "/notransform" => ("Content-Type: text/plain\r\nCache-Control: public, no-transform\r\n".into(), text.into_bytes()),
        "/gz" if ae.contains("gzip") => ("Content-Type: text/plain\r\nContent-Encoding: gzip\r\nVary: Accept-Encoding\r\n".into(), gzip(text.as_bytes())),
        "/gz" => ("Content-Type: text/plain\r\nVary: Accept-Encoding\r\n".into(), text.into_bytes()),
        p => ("Content-Type: text/plain\r\n".into(), format!("origin {p} ").into_bytes()),
    };
    let mut r = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(&body);
    r
}

fn serve_stream<S: Read + Write>(mut s: S) {
    let mut req = Vec::new();
    let mut buf = [0u8; 4096];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let _ = s.write_all(&origin_answer(&String::from_utf8_lossy(&req)));
}

fn tcp_origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || serve_stream(s));
        }
    });
    port
}

fn unix_origin(path: &std::path::Path) {
    let l = std::os::unix::net::UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || serve_stream(s));
        }
    });
}

fn start(conf: &str, dir: &std::path::Path, port: u16) -> Child {
    let path = dir.join("edge.conf");
    std::fs::write(&path, conf).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["-t", "-c"])
        .arg(&path)
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .env("HITECHCLOUD_EDGE_CACHE_DIR", dir.join("cache"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&check.stderr);
    assert!(check.status.success() && !err.contains("[warn]"), "{err}");
    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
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
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    child
}

#[test]
fn compression_static_files_unix_cookies() {
    let (port, backend) = (free_port(), tcp_origin());
    let dir = std::env::temp_dir().join(format!("edge-m3-content-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["rules", "cdn", "www/c", "www/p", "www/list/sub", "www/r", "cache"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let text = "static text that compresses well, repeated many times. ".repeat(80);
    std::fs::write(dir.join("www/c/big.txt"), &text).unwrap();
    std::fs::write(dir.join("www/c/small.txt"), "tiny").unwrap();
    std::fs::write(dir.join("www/p/app.js"), "console.log('original');\n").unwrap();
    std::fs::write(dir.join("www/p/app.js.br"), "BROTLI-BYTES").unwrap();
    std::fs::write(dir.join("www/p/app.js.gz"), "GZIP-BYTES").unwrap();
    std::fs::write(dir.join("www/list/<b>&'x\".txt"), "x").unwrap();
    std::fs::write(dir.join("www/list/.secret"), "s").unwrap();
    std::fs::write(dir.join("www/r/file.bin"), "0123456789").unwrap();
    let sock = dir.join("origin.sock");
    unix_origin(&sock);
    let conf = format!(
        "http {{
    access_log off;
    types {{ text/plain txt; application/javascript js; }}
    proxy_cache_path {cache} keys_zone=C:1m;
    upstream over_unix {{ server unix:{sock}; }}
    server {{
        listen 127.0.0.1:{port};
        server_name m3.example.com;
        root {www};
        gzip on; gzip_types text/plain; gzip_min_length 100;
        brotli on; brotli_types text/plain; brotli_min_length 100;
        zstd on; zstd_types text/plain; zstd_min_length 100;
        location /p/ {{ precompressed br gzip; }}
        location /list/ {{ autoindex on; }}
        location /json/ {{ alias {www}/list/; autoindex on; autoindex_format json; }}
        location /r/ {{ gzip off; brotli off; zstd off; }}
        location /proxied/ {{ proxy_pass http://127.0.0.1:{backend}/; }}
        location /unix/ {{ proxy_pass http://over_unix/; add_header X-Up $upstream_addr; }}
        location /unix-direct/ {{ proxy_pass http://unix:{sock}:/direct/; }}
        location /cookie {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_cookie_domain backend.local example.com;
            proxy_cookie_path /app /;
            proxy_cookie_flags sid httponly samesite=lax;
            proxy_cookie_flags ~ secure;
        }}
        location /cached/ {{
            gzip off; brotli off; zstd off;
            proxy_pass http://127.0.0.1:{backend}/;
            proxy_cache C;
            proxy_cache_key $uri;
            proxy_cache_valid 200 1m;
        }}
    }}
}}
",
        cache = dir.join("cache").display(),
        sock = sock.display(),
        www = dir.join("www").display(),
    );
    let child = start(&conf, &dir, port);
    let _edge = Edge { child, dir: dir.clone() };

    // negotiation: ties prefer br, then zstd; q-values decide; Vary on every eligible response
    for (ae, want) in [("gzip, deflate, br, zstd", "br"), ("gzip;q=1.0, br;q=0.5", "gzip"), ("zstd", "zstd"), ("x-gzip", "gzip"), ("*", "br")] {
        let r = get(port, "/c/big.txt", &format!("Accept-Encoding: {ae}\r\n"));
        assert_eq!(r.status, 200);
        assert_eq!(r.header("content-encoding").as_deref(), Some(want), "{ae}: {}", r.head);
        assert_eq!(decode(want, &r.body), text.as_bytes(), "{ae}");
        assert!(r.header("vary").is_some_and(|v| v.contains("accept-encoding")), "{}", r.head);
        assert!(r.header("etag").is_some_and(|e| e.starts_with("w/")), "weak ETag: {}", r.head);
        assert!(r.header("accept-ranges").is_none());
    }
    // the cached variant is served the second time
    let again = get(port, "/c/big.txt", "Accept-Encoding: br\r\n");
    assert_eq!(decode("br", &again.body), text.as_bytes());
    // identity: not compressed but Vary still says the response depends on Accept-Encoding
    let plain = get(port, "/c/big.txt", "Accept-Encoding: identity\r\n");
    assert!(plain.header("content-encoding").is_none() && plain.body == text.as_bytes());
    assert!(plain.header("vary").is_some_and(|v| v.contains("accept-encoding")), "{}", plain.head);
    assert!(get(port, "/c/big.txt", "Accept-Encoding: br;q=0, gzip;q=0\r\n").header("content-encoding").is_none());
    // below the minimum length, HTTP/1.0, no-transform, already encoded upstream bodies: never (re)compressed
    assert!(get(port, "/c/small.txt", "Accept-Encoding: br\r\n").header("content-encoding").is_none());
    let h10 = request(port, "GET /c/big.txt HTTP/1.0\r\nHost: m3.example.com\r\nAccept-Encoding: gzip\r\n\r\n");
    assert!(h10.status == 200 && h10.header("content-encoding").is_none(), "{}", h10.head);
    assert!(get(port, "/proxied/notransform", "Accept-Encoding: br\r\n").header("content-encoding").is_none());
    let pre = get(port, "/proxied/gz", "Accept-Encoding: gzip, br\r\n");
    assert_eq!(pre.header("content-encoding").as_deref(), Some("gzip"), "{}", pre.head);
    assert_eq!(decode("gzip", &pre.body).len(), "plain text body line for the compression tests\n".len() * 60);

    // precompressed files: best accepted coding whose file exists; type of the original; no ranges
    let br = get(port, "/p/app.js", "Accept-Encoding: gzip, br\r\n");
    assert_eq!((br.text().as_str(), br.header("content-encoding").as_deref()), ("BROTLI-BYTES", Some("br")), "{}", br.head);
    assert!(br.header("content-type").is_some_and(|t| t.starts_with("application/javascript")), "{}", br.head);
    assert!(br.header("vary").is_some_and(|v| v.contains("accept-encoding")));
    let gz = get(port, "/p/app.js", "Accept-Encoding: gzip\r\n");
    assert_eq!(gz.text(), "GZIP-BYTES");
    let id = get(port, "/p/app.js", "");
    assert_eq!((id.text().as_str(), id.header("content-encoding")), ("console.log('original');\n", None));
    let ranged = get(port, "/p/app.js", "Accept-Encoding: br\r\nRange: bytes=0-6\r\n");
    assert_eq!((ranged.status, ranged.text().as_str()), (206, "console"));

    // autoindex: escaped names, dot files hidden, JSON
    let l = get(port, "/list/", "");
    assert_eq!(l.status, 200);
    let html = l.text();
    assert!(html.contains("<a href=\"sub/\">sub/</a>"), "{html}");
    assert!(html.contains("<a href=\"%3Cb%3E%26%27x%22.txt\">&lt;b&gt;&amp;&#39;x&quot;.txt</a>"), "{html}");
    assert!(!html.contains(".secret") && !html.contains("<b>"), "{html}");
    let j = get(port, "/json/", "");
    assert!(j.header("content-type").is_some_and(|t| t.starts_with("application/json")));
    let v: serde_json::Value = serde_json::from_slice(&j.body).unwrap();
    assert_eq!(v[0]["name"], "sub");
    assert_eq!(v[1]["name"], "<b>&'x\".txt");
    assert_eq!(v[1]["size"], 1);

    // If-Range / If-Match
    let full = get(port, "/r/file.bin", "");
    let etag = full.head.lines().find_map(|l| l.strip_prefix("etag: ")).unwrap().trim().to_string();
    let lm = full.raw_head.lines().find_map(|l| l.strip_prefix("Last-Modified: ").or_else(|| l.strip_prefix("last-modified: "))).unwrap().trim().to_string();
    let etag_raw = etag.clone(); // lowercase hex is what the edge sends
    let r = get(port, "/r/file.bin", &format!("Range: bytes=2-4\r\nIf-Range: {etag_raw}\r\n"));
    assert_eq!((r.status, r.text().as_str()), (206, "234"));
    let r = get(port, "/r/file.bin", "Range: bytes=2-4\r\nIf-Range: \"other\"\r\n");
    assert_eq!((r.status, r.text().as_str()), (200, "0123456789"));
    let r = get(port, "/r/file.bin", &format!("Range: bytes=2-4\r\nIf-Range: {lm}\r\n"));
    assert_eq!(r.status, 206, "date If-Range ({lm})");
    assert_eq!(get(port, "/r/file.bin", "If-Match: \"nope\"\r\n").status, 412);
    assert_eq!(get(port, "/r/file.bin", &format!("If-Match: {etag_raw}\r\n")).status, 200);
    assert_eq!(get(port, "/r/file.bin", &format!("If-None-Match: W/{etag_raw}\r\n")).status, 304);

    // unix socket upstreams (upstream block and proxy_pass http://unix:…:)
    let u = get(port, "/unix/hello", "");
    assert_eq!(u.text(), "origin /hello ");
    assert_eq!(u.header("x-up"), Some(format!("unix:{}", sock.display()).to_ascii_lowercase()));
    assert_eq!(get(port, "/unix-direct/x", "").text(), "origin /direct/x ");

    // Set-Cookie rewriting
    let c = get(port, "/cookie", "");
    let cookies: Vec<&str> = c.head.lines().filter_map(|l| l.strip_prefix("set-cookie: ")).collect();
    assert_eq!(cookies, ["sid=1; path=/; domain=example.com; httponly; samesite=lax", "pref=2; secure", "other=3; path=/x; secure"], "{}", c.head);

    // the cache never serves an encoded body to a client that does not accept it (key without Accept-Encoding)
    let first = get(port, "/cached/gz", "Accept-Encoding: gzip\r\n");
    assert_eq!(first.header("content-encoding").as_deref(), Some("gzip"));
    // the entry is stored once the first response is complete: ask until it is a hit
    let t0 = Instant::now();
    let hit = loop {
        let r = get(port, "/cached/gz", "Accept-Encoding: gzip\r\n");
        if r.header("x-cache").as_deref() == Some("hit") || t0.elapsed() > Duration::from_secs(10) {
            break r;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!((hit.header("x-cache").as_deref(), hit.header("content-encoding").as_deref()), (Some("hit"), Some("gzip")));
    let other = get(port, "/cached/gz", "");
    assert!(other.header("content-encoding").is_none(), "{}", other.head);
    assert!(other.text().starts_with("plain text body"), "{}", other.text());
}

#[test]
fn config_errors_are_reported() {
    let dir = std::env::temp_dir().join(format!("edge-m3-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (conf, msg) in [
        ("proxy_cookie_flags sid sticky;", "invalid flag \"sticky\""),
        ("autoindex_format xml;", "invalid value in \"autoindex_format\""),
        ("precompressed deflate;", "invalid value in \"precompressed\""),
        ("gzip_static maybe;", "invalid value in \"gzip_static\""),
    ] {
        let p = dir.join("bad.conf");
        std::fs::write(&p, format!("http {{ server {{ listen 127.0.0.1:1; location / {{ {conf} }} }} }}")).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).args(["-t", "-c"]).arg(&p).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(msg), "{conf}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
