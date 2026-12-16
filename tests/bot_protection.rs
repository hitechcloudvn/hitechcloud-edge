//! 1.7.0 end to end, bot protection: the CrowdSec bouncer (`crowdsec_lapi`, `crowdsec`, `crowdsec_status`) against a
//! fake Local API — bans by IP and range, deletion, expiry, `captcha` without and with the challenge, fail open,
//! full resync after an outage — and the bot challenge (`bot_challenge js|pow`): page, proof of work solved here,
//! clearance cookie, tampered / expired cookies, exemptions, verified ranges, `if` blocks, open redirects.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod support;
use support::free_port;

const KEY: &str = "bouncer-key-for-tests";
const UA: &str = "Mozilla/5.0 (test)";
const HTML: &str = "Accept: text/html,application/xhtml+xml\r\n";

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

fn wait_port(port: u16) {
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20), "port {port} did not open");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Polls `f` until it returns true (at most 15 s).
fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(15), "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// (status, head, body)
fn get(port: u16, path: &str, extra: &str) -> (u16, String, String) {
    request(port, &format!("GET {path} HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: {UA}\r\n{extra}Connection: close\r\n\r\n"))
}

fn request(port: u16, raw: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_string(), body.to_string())
}

/// A header field of a response head (name case-insensitive).
fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
}

fn start(conf: &str, files: &[(&str, &str)], metrics: u16) -> Edge {
    let dir = std::env::temp_dir().join(format!("edge-bot-{}-{}", std::process::id(), free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, content) in files {
        std::fs::write(dir.join(name), content).unwrap();
    }
    let path = dir.join("edge.conf");
    std::fs::write(&path, conf).unwrap();
    let check = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).args(["-t", "-c"]).arg(&path).output().unwrap();
    let err = String::from_utf8_lossy(&check.stderr);
    assert!(check.status.success() && !err.contains("[warn]") && !err.contains("WARN"), "{err}");
    let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--pid"])
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .arg("--metrics")
        .arg(format!("127.0.0.1:{metrics}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Edge { child, dir }
}

fn metric(port: u16, name: &str) -> u64 {
    let (_, _, body) = request(port, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    body.lines().find_map(|l| l.strip_prefix(name).and_then(|v| v.trim().parse().ok())).unwrap_or(0)
}

// --- fake CrowdSec Local API ------------------------------------------------------------------------------------

#[derive(Default)]
struct Lapi {
    /// Answer to `startup=true`.
    full: String,
    /// Answers to `startup=false`, in order (then: nothing new).
    deltas: VecDeque<String>,
    /// Answer 500 to everything.
    down: bool,
    /// `startup` value of every request with the right key and User-Agent.
    seen: Vec<bool>,
    /// Requests refused (bad key / User-Agent / path).
    refused: usize,
}

fn fake_lapi(state: Arc<Mutex<Lapi>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = Vec::new();
            let mut b = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&b[..n]),
                }
            }
            let head = String::from_utf8_lossy(&buf).to_string();
            let hv = |n: &str| head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.trim().to_string()));
            let target = head.split(' ').nth(1).unwrap_or("").to_string();
            let mut st = state.lock().unwrap();
            let startup = match target.as_str() {
                "/v1/decisions/stream?startup=true" => Some(true),
                "/v1/decisions/stream?startup=false" => Some(false),
                _ => None,
            };
            let ua_ok = hv("user-agent").is_some_and(|u| u.starts_with("hitechcloud-edge/"));
            let (status, body) = match startup {
                _ if st.down => (500, String::from("{}")),
                Some(up) if hv("x-api-key").as_deref() == Some(KEY) && ua_ok => {
                    st.seen.push(up);
                    if up {
                        (200, st.full.clone())
                    } else {
                        (200, st.deltas.pop_front().unwrap_or_else(|| r#"{"new":null,"deleted":null}"#.into()))
                    }
                }
                _ => {
                    st.refused += 1;
                    (403, String::from(r#"{"message":"access forbidden"}"#))
                }
            };
            drop(st);
            let _ = s.write_all(
                format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    .as_bytes(),
            );
        }
    });
    port
}

fn dec(id: u32, scope: &str, value: &str, kind: &str, duration: &str) -> String {
    format!(r#"{{"id":{id},"origin":"crowdsec","scenario":"test","scope":"{scope}","value":"{value}","type":"{kind}","duration":"{duration}"}}"#)
}

// --- bot challenge helpers --------------------------------------------------------------------------------------

/// Token and difficulty of a challenge page.
fn page_token(body: &str) -> (String, u8) {
    let t = body.split("var T=\"").nth(1).and_then(|s| s.split('"').next()).expect("token in the page").to_string();
    let b = body.split("B=").nth(1).and_then(|s| s.split(',').next()).and_then(|s| s.parse().ok()).expect("difficulty in the page");
    (t, b)
}

/// Leading zero bits of SHA-256(token ‖ nonce).
fn zeros(token: &str, nonce: u64) -> u32 {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    c.update(token.as_bytes());
    c.update(nonce.to_string().as_bytes());
    let mut z = 0;
    for b in c.finish().as_ref() {
        if *b != 0 {
            return z + b.leading_zeros();
        }
        z += 8;
    }
    z
}

fn solve(token: &str, bits: u8) -> u64 {
    (0u64..).find(|n| zeros(token, *n) >= u32::from(bits)).unwrap()
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Gets the challenge page of `path`, solves it and returns (verify status, head of the verify answer).
fn pass(port: u16, path: &str, extra: &str) -> (u16, String) {
    let (s, head, body) = get(port, path, &format!("{HTML}{extra}"));
    assert_eq!(s, 403, "{head}\n{body}");
    assert!(
        header(&head, "content-type").is_some_and(|c| c.starts_with("text/html")) && header(&head, "cache-control").as_deref() == Some("no-store"),
        "{head}"
    );
    let (t, bits) = page_token(&body);
    let n = solve(&t, bits);
    let (s, head, _) = get(port, &format!("/.well-known/hitechcloud-edge/challenge?t={}&n={n}&r={}", enc(&t), enc(path)), extra);
    (s, head)
}

/// The `name=value` part of the clearance cookie set by a verify answer.
fn clearance(head: &str) -> String {
    let c = header(head, "set-cookie").expect("set-cookie");
    c.split(';').next().unwrap().to_string()
}

#[test]
fn crowdsec_bouncer() {
    let state = Arc::new(Mutex::new(Lapi {
        full: format!(
            r#"{{"new":[{},{},{},{},{}],"deleted":null}}"#,
            dec(1, "Ip", "192.0.2.1", "ban", "4h"),
            dec(2, "Range", "198.51.100.0/24", "ban", "4h"),
            dec(3, "ip", "203.0.113.7", "captcha", "4h"),
            dec(4, "Ip", "192.0.2.9", "ban", "3s"),
            dec(5, "Country", "XX", "ban", "4h"),
        ),
        ..Default::default()
    }));
    let lapi = fake_lapi(state.clone());
    let (port, metrics) = (free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
http {{
    crowdsec_lapi http://127.0.0.1:{lapi}/ api_key_file=lapi.key interval=200ms timeout=2s;
    bot_challenge_secret_file secret;
    server {{
        listen 127.0.0.1:{port};
        set_real_ip_from 127.0.0.1;
        real_ip_header X-Forwarded-For;
        crowdsec on;
        add_header X-Decision "$crowdsec_decision" always;
        location / {{ return 200 "ok\n"; }}
        location /c/ {{ bot_challenge pow difficulty=6; return 200 "ok\n"; }}
        location /s/ {{ crowdsec_status 429; return 200 "ok\n"; }}
        location /off/ {{ crowdsec off; return 200 "ok\n"; }}
        location = /.well-known/hitechcloud-edge/challenge {{ bot_challenge js; }}
    }}
}}
"#
    );
    let _edge = start(&conf, &[("lapi.key", &format!("{KEY}\n")), ("secret", "0123456789abcdef0123456789abcdef-test")], metrics);
    wait_port(port);
    let xff = |ip: &str| format!("X-Forwarded-For: {ip}\r\n");
    eventually("the first decisions", || get(port, "/", &xff("192.0.2.1")).0 == 403);
    let synced = Instant::now();
    {
        let st = state.lock().unwrap();
        assert_eq!((st.seen.first(), st.refused), (Some(&true), 0), "startup=true first, key and User-Agent sent");
    }
    // by IP (also IPv4-mapped), by range, other clients pass, the status is per scope, `off` skips the check
    assert_eq!(get(port, "/", &xff("::ffff:192.0.2.1")).0, 403);
    let (s, head, _) = get(port, "/x", &xff("198.51.100.77"));
    assert_eq!((s, header(&head, "x-decision").as_deref()), (403, Some("ban")));
    assert_eq!(get(port, "/", &xff("192.0.2.2")).0, 200);
    assert_eq!(get(port, "/s/", &xff("192.0.2.1")).0, 429);
    assert_eq!(get(port, "/off/", &xff("192.0.2.1")).0, 200);
    // a decision ends at its duration (3 s)
    if synced.elapsed() < Duration::from_secs(2) {
        assert_eq!(get(port, "/", &xff("192.0.2.9")).0, 403);
    }
    eventually("the expiry of a short decision", || get(port, "/", &xff("192.0.2.9")).0 == 200);
    // captcha: a ban without bot_challenge, the challenge with it
    let (s, head, _) = get(port, "/", &format!("{HTML}{}", xff("203.0.113.7")));
    assert_eq!((s, header(&head, "x-decision").as_deref()), (403, Some("captcha")));
    let (s, head) = pass(port, "/c/page", &xff("203.0.113.7"));
    assert_eq!((s, header(&head, "location").as_deref()), (303, Some("/c/page")), "{head}");
    let cookie = clearance(&head);
    assert_eq!(get(port, "/c/page", &format!("{}Cookie: {cookie}\r\n", xff("203.0.113.7"))).0, 200);
    assert_eq!(get(port, "/c/page", &format!("{HTML}{}", xff("192.0.2.200"))).0, 403, "a challenge for everyone without a cookie there");
    // deletion and new decisions through the stream
    state.lock().unwrap().deltas.push_back(format!(
        r#"{{"new":[{}],"deleted":[{}]}}"#,
        dec(6, "Ip", "192.0.2.3", "ban", "1h"),
        dec(1, "Ip", "192.0.2.1", "ban", "0")
    ));
    eventually("the deletion", || get(port, "/", &xff("192.0.2.1")).0 == 200);
    assert_eq!(get(port, "/", &xff("192.0.2.3")).0, 403);
    // LAPI down: the last decisions stay (fail open for new ones), then a full resync replaces them
    let errors = metric(metrics, "hitechcloud_edge_crowdsec_pull_errors_total");
    state.lock().unwrap().down = true;
    eventually("pull errors", || metric(metrics, "hitechcloud_edge_crowdsec_pull_errors_total") > errors);
    assert_eq!(get(port, "/", &xff("198.51.100.77")).0, 403, "decisions kept while the LAPI is down");
    let seen = {
        let mut st = state.lock().unwrap();
        st.full = format!(r#"{{"new":[{}]}}"#, dec(7, "Range", "2001:db8::/32", "ban", "1h"));
        st.down = false;
        st.seen.len()
    };
    eventually("the resync", || get(port, "/", &xff("198.51.100.77")).0 == 200);
    assert_eq!(state.lock().unwrap().seen.get(seen), Some(&true), "the first request after a failure is startup=true");
    assert_eq!(get(port, "/", &xff("2001:db8:1::5")).0, 403);
    assert_eq!(get(port, "/", &xff("192.0.2.3")).0, 200, "replaced by the full set");
    assert!(metric(metrics, "hitechcloud_edge_crowdsec_blocked_total") >= 6);
    assert!(metric(metrics, "hitechcloud_edge_crowdsec_challenged_total") >= 2);
    assert_eq!(metric(metrics, "hitechcloud_edge_crowdsec_decisions{type=\"ban\"}"), 1);
    assert!(metric(metrics, "hitechcloud_edge_crowdsec_last_sync_timestamp_seconds") > 1_700_000_000);
    assert!(metric(metrics, "hitechcloud_edge_crowdsec_ignored_decisions_total{reason=\"scope\"}") >= 1);
}

#[test]
fn crowdsec_lapi_unreachable_fails_open() {
    let (port, metrics, closed) = (free_port(), free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
http {{
    crowdsec_lapi http://127.0.0.1:{closed} api_key_file=lapi.key interval=200ms timeout=1s;
    server {{ listen 127.0.0.1:{port}; crowdsec on; location / {{ return 200 "ok\n"; }} }}
}}
"#
    );
    let _edge = start(&conf, &[("lapi.key", KEY)], metrics);
    wait_port(port);
    eventually("a failed pull", || metric(metrics, "hitechcloud_edge_crowdsec_pull_errors_total") > 0);
    assert_eq!(get(port, "/", "").0, 200);
}

#[test]
fn crowdsec_failure_mode_closed() {
    let state = Arc::new(Mutex::new(Lapi { full: format!(r#"{{"new":[{}]}}"#, dec(1, "Ip", "192.0.2.1", "ban", "4h")), down: true, ..Default::default() }));
    let lapi = fake_lapi(state.clone());
    let (port, metrics) = (free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
http {{
    crowdsec_lapi http://127.0.0.1:{lapi} api_key_file=lapi.key interval=200ms timeout=1s failure_mode=closed max_stale=1s;
    server {{
        listen 127.0.0.1:{port};
        set_real_ip_from 127.0.0.1;
        real_ip_header X-Forwarded-For;
        crowdsec on;
        location / {{ return 200 "ok\n"; }}
        location /open/ {{ crowdsec off; return 200 "ok\n"; }}
    }}
}}
"#
    );
    let _edge = start(&conf, &[("lapi.key", KEY)], metrics);
    wait_port(port);
    let xff = |ip: &str| format!("X-Forwarded-For: {ip}\r\n");
    // never synced: every checked request is refused, unchecked scopes are served
    let (s, head, _) = get(port, "/", &xff("192.0.2.2"));
    assert_eq!((s, header(&head, "retry-after").is_some()), (503, true), "{head}");
    assert_eq!(get(port, "/open/", &xff("192.0.2.2")).0, 200);
    // the LAPI answers: decisions apply, other clients pass
    state.lock().unwrap().down = false;
    eventually("the first sync", || get(port, "/", &xff("192.0.2.2")).0 == 200);
    assert_eq!(get(port, "/", &xff("192.0.2.1")).0, 403);
    // the LAPI fails for longer than max_stale: refused again, then served after it comes back
    state.lock().unwrap().down = true;
    eventually("stale decisions refused", || get(port, "/", &xff("192.0.2.2")).0 == 503);
    assert!(metric(metrics, "hitechcloud_edge_crowdsec_stale_refused_total") >= 2);
    state.lock().unwrap().down = false;
    eventually("the resync", || get(port, "/", &xff("192.0.2.2")).0 == 200);
}

#[test]
fn bot_challenge() {
    let (port, metrics) = (free_port(), free_port());
    let conf = format!(
        r#"
events {{ }}
http {{
    bot_challenge_secret_file secret;
    server {{
        listen 127.0.0.1:{port};
        set_real_ip_from 127.0.0.1;
        real_ip_header X-Forwarded-For;
        bot_challenge pow difficulty=8;
        bot_challenge_exempt $http_x_exempt;
        bot_challenge_verified_ranges crawlers.json crawlers.txt;
        add_header X-Bot "$bot_challenge/$bot_verified" always;
        location / {{ return 200 "ok\n"; }}
        location /short/ {{ bot_challenge_ttl 1s; return 200 "ok\n"; }}
        location /js/ {{ bot_challenge js; return 200 "ok\n"; }}
        location /if/ {{
            bot_challenge off;
            if ($arg_check) {{ bot_challenge js; }}
            return 200 "ok\n";
        }}
    }}
}}
"#
    );
    let files = [
        ("secret", "another-secret-of-at-least-32-bytes!"),
        ("crawlers.json", r#"{"creationTime":"2026-01-01","prefixes":[{"ipv4Prefix":"192.0.2.32/27"},{"ipv6Prefix":"2001:db8:4801::/48"}]}"#),
        ("crawlers.txt", "# more\n198.51.100.0/24\n"),
    ];
    let _edge = start(&conf, &files, metrics);
    wait_port(port);

    // no HTML wanted / other methods: the status and a short text
    let (s, head, body) = get(port, "/", "");
    assert!(s == 403 && header(&head, "content-type").is_some_and(|c| c.starts_with("text/plain")) && body.contains("browser"), "{head}");
    let (s, head, _) =
        request(port, &format!("POST /form HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: {UA}\r\n{HTML}Content-Length: 0\r\nConnection: close\r\n\r\n"));
    assert!(s == 403 && header(&head, "content-type").is_some_and(|c| c.starts_with("text/plain")), "{head}");

    // solve, get the cookie, pass
    let (s, head) = pass(port, "/hello?a=1", "");
    assert_eq!((s, header(&head, "location").as_deref()), (303, Some("/hello?a=1")), "{head}");
    let set = header(&head, "set-cookie").unwrap();
    assert!(set.starts_with("hitechcloud_edge_clearance=") && set.contains("HttpOnly") && set.contains("SameSite=Lax") && set.contains("Path=/"), "{set}");
    assert!(!set.contains("Secure"), "plain http: no Secure flag");
    let cookie = clearance(&head);
    let (s, head, body) = get(port, "/hello?a=1", &format!("Cookie: {cookie}\r\n"));
    assert_eq!((s, body.as_str(), header(&head, "x-bot").as_deref()), (200, "ok\n", Some("passed/")));
    // bound to the User-Agent and the client network; tampering is detected
    let other_ua = format!("GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: curl/8\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n");
    assert_eq!(request(port, &other_ua).0, 403);
    assert_eq!(get(port, "/", &format!("Cookie: {cookie}\r\nX-Forwarded-For: 203.0.113.9\r\n")).0, 403);
    let failed = metric(metrics, "hitechcloud_edge_bot_challenge_total{result=\"failed\"}");
    let mut tampered = cookie.clone().into_bytes();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let (s, head, body) = get(port, "/", &format!("{HTML}Cookie: {}\r\n", String::from_utf8(tampered).unwrap()));
    assert!(s == 403 && body.contains("var T=") && header(&head, "x-bot").as_deref() == Some("challenged/"), "{head}");
    assert_eq!(metric(metrics, "hitechcloud_edge_bot_challenge_total{result=\"failed\"}"), failed + 1);

    // bad proofs and open redirects are refused
    let (_, _, body) = get(port, "/", HTML);
    let (t, _) = page_token(&body);
    let verify = |n: &str, r: &str| get(port, &format!("/.well-known/hitechcloud-edge/challenge?t={}&n={n}&r={}", enc(&t), enc(r)), "").0;
    let wrong = (0u64..).find(|n| zeros(&t, *n) < 8).unwrap();
    assert_eq!(verify(&wrong.to_string(), "/"), 403);
    for evil in ["//evil.example/", "https://evil.example/", "/\\evil.example", "evil"] {
        assert_eq!(verify(&solve(&t, 8).to_string(), evil), 400, "{evil}");
    }

    // expiry of the clearance
    let (s, head) = pass(port, "/short/", "");
    assert_eq!(s, 303);
    let short = clearance(&head);
    assert!(header(&head, "set-cookie").unwrap().contains("Max-Age=1"));
    assert_eq!(get(port, "/short/", &format!("Cookie: {short}\r\n")).0, 200);
    eventually("the clearance expiry", || get(port, "/short/", &format!("Cookie: {short}\r\n")).0 == 403);

    // js level: a js clearance does not pass a pow scope
    let (s, head, body) = get(port, "/js/", HTML);
    assert_eq!((s, page_token(&body).1), (403, 0), "{head}");
    let (s, head) = pass(port, "/js/", "");
    assert_eq!(s, 303);
    let js = clearance(&head);
    assert_eq!(get(port, "/js/", &format!("Cookie: {js}\r\n")).0, 200);
    assert_eq!(get(port, "/", &format!("Cookie: {js}\r\n")).0, 403);

    // exemptions: template, verified ranges (JSON and text), never the User-Agent
    assert_eq!(get(port, "/", "X-Exempt: 1\r\n").0, 200);
    assert_eq!(get(port, "/", "X-Exempt: 0\r\n").0, 403);
    let (s, head, _) = get(port, "/", "X-Forwarded-For: 192.0.2.40\r\n");
    assert_eq!((s, header(&head, "x-bot").as_deref()), (200, Some("exempt/1")));
    assert_eq!(get(port, "/", "X-Forwarded-For: 2001:db8:4801::7\r\n").0, 200);
    assert_eq!(get(port, "/", "X-Forwarded-For: 198.51.100.4\r\n").0, 200);
    assert_eq!(get(port, "/", "X-Forwarded-For: 192.0.2.64\r\n").0, 403);
    let bot = "GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (compatible; Googlebot/2.1)\r\nConnection: close\r\n\r\n";
    assert_eq!(request(port, bot).0, 403);

    // `bot_challenge` inside an `if` block
    assert_eq!(get(port, "/if/", HTML).0, 200);
    let (s, _, body) = get(port, "/if/?check=1", HTML);
    assert_eq!((s, page_token(&body).1), (403, 0));

    assert!(metric(metrics, "hitechcloud_edge_bot_challenge_total{result=\"solved\"}") >= 3);
    assert!(metric(metrics, "hitechcloud_edge_bot_challenge_total{result=\"exempt\"}") >= 4);
    assert!(metric(metrics, "hitechcloud_edge_bot_challenge_total{result=\"issued\"}") >= 8);
}

#[test]
fn configuration_checks() {
    let dir = std::env::temp_dir().join(format!("edge-bot-check-{}-{}", std::process::id(), free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("short"), "too short").unwrap();
    let check = |http: &str| {
        let path = dir.join("edge.conf");
        std::fs::write(&path, format!("events {{ }}\nhttp {{\n{http}\nserver {{ listen 127.0.0.1:{}; location / {{ return 200; }} }}\n}}\n", free_port()))
            .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).args(["-t", "-c"]).arg(&path).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
    };
    let (ok, err) = check("bot_challenge pow;");
    assert!(ok && err.contains("random key") && err.contains("edge.conf:3"), "{err}");
    let (ok, err) = check("bot_challenge pow difficulty=30;");
    assert!(!ok && err.contains("difficulty=1 to 24") && err.contains("edge.conf:3"), "{err}");
    let (ok, err) = check("bot_challenge_secret_file short;");
    assert!(!ok && err.contains("at least 32 bytes"), "{err}");
    let (ok, err) = check("crowdsec on;");
    assert!(!ok && err.contains("needs \"crowdsec_lapi\""), "{err}");
    let (ok, err) = check("crowdsec_lapi http://127.0.0.1:1;");
    assert!(!ok && err.contains("invalid number of arguments"), "{err}");
    let (ok, err) = check("server { listen 127.0.0.1:1; if ($arg_x) { bot_challenge js; } }");
    assert!(ok && err.contains("server level have no effect"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
