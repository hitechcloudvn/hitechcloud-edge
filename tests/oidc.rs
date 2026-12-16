//! 1.7.0 end to end, OpenID Connect relying party (`oidc_provider`, `auth_oidc`): a fake provider (discovery, token
//! endpoint checking the PKCE verifier and the client credentials, ID tokens signed with the client secret) — login
//! redirect, callback, session cookie, claim headers, required claims, tampered cookies, state and nonce mismatches,
//! open redirects, logout, metrics and configuration checks.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;

mod support;
use support::free_port;

const SECRET: &str = "client-secret-for-the-tests";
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

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Percent-decoding of a query value.
fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

fn param(url: &str, name: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| unpct(v)))
}

/// (status, head, body)
fn request(port: u16, raw: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_string(), body.to_string())
}

fn get(port: u16, path: &str, extra: &str) -> (u16, String, String) {
    request(port, &format!("GET {path} HTTP/1.1\r\nHost: app.test\r\n{extra}Connection: close\r\n\r\n"))
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
}

/// `name=value` of the `Set-Cookie` field.
fn set_cookie(head: &str) -> String {
    header(head, "set-cookie").expect("set-cookie").split(';').next().unwrap().to_string()
}

fn metric(port: u16, name: &str) -> u64 {
    let (_, _, body) = request(port, "GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n");
    body.lines().find_map(|l| l.strip_prefix(name).and_then(|v| v.trim().parse().ok())).unwrap_or(0)
}

// --- fake provider ------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Idp {
    port: u16,
    /// Nonce put in the next ID token.
    nonce: String,
    /// Groups of the next ID token.
    groups: Vec<String>,
    /// Form of the last token request, and its Authorization field.
    token_form: String,
    token_auth: String,
}

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()
}

fn id_token(idp: &Idp) -> String {
    let header = b64(br#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = serde_json::json!({
        "iss": format!("http://127.0.0.1:{}", idp.port),
        "aud": "edge-app",
        "sub": "user-1",
        "email": "alice@example.com",
        "groups": idp.groups,
        "nonce": idp.nonce,
        "iat": now(),
        "exp": now() + 300,
    });
    let msg = format!("{header}.{}", b64(claims.to_string().as_bytes()));
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, SECRET.as_bytes());
    format!("{msg}.{}", b64(aws_lc_rs::hmac::sign(&key, msg.as_bytes()).as_ref()))
}

fn fake_idp(state: Arc<Mutex<Idp>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    state.lock().unwrap().port = port;
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let state = state.clone();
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
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let len: usize = header(&head, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                while buf.len() < head_end + len {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let target = head.split(' ').nth(1).unwrap_or("").to_string();
                let base = format!("http://127.0.0.1:{port}");
                let (status, body) = match target.as_str() {
                    "/.well-known/openid-configuration" => (
                        200,
                        serde_json::json!({
                            "issuer": base,
                            "authorization_endpoint": format!("{base}/authorize"),
                            "token_endpoint": format!("{base}/token"),
                            "jwks_uri": format!("{base}/jwks"),
                            "end_session_endpoint": format!("{base}/logout"),
                        })
                        .to_string(),
                    ),
                    "/jwks" => (200, r#"{"keys":[]}"#.to_string()),
                    "/token" => {
                        let mut st = state.lock().unwrap();
                        st.token_form = String::from_utf8_lossy(&buf[head_end..head_end + len]).to_string();
                        st.token_auth = header(&head, "authorization").unwrap_or_default();
                        (200, serde_json::json!({"access_token": "at", "token_type": "Bearer", "id_token": id_token(&st)}).to_string())
                    }
                    _ => (404, "{}".to_string()),
                };
                let _ = s.write_all(
                    format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                        .as_bytes(),
                );
            });
        }
    });
    port
}

/// Origin echoing the request head.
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
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            });
        }
    });
    port
}

fn edge_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
}

fn check(dir: &std::path::Path, conf: &str) -> (bool, String) {
    let path = dir.join("check.conf");
    std::fs::write(&path, conf).unwrap();
    let out = edge_bin().args(["-t", "-c"]).arg(&path).env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules")).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// Login: the redirect to the provider, then the callback. Returns (callback status, head).
fn login(port: u16, idp: &Arc<Mutex<Idp>>, path: &str, groups: &[&str]) -> (u16, String) {
    let (s, head, _) = get(port, path, HTML);
    assert_eq!(s, 302, "{head}");
    let location = header(&head, "location").unwrap();
    let tx = set_cookie(&head);
    let state = param(&location, "state").unwrap();
    {
        let mut st = idp.lock().unwrap();
        st.nonce = param(&location, "nonce").unwrap();
        st.groups = groups.iter().map(|g| g.to_string()).collect();
    }
    let (s, head, _) = get(port, &format!("/.well-known/hitechcloud-edge/oidc/callback?code=the-code&state={state}"), &format!("Cookie: {tx}\r\n"));
    (s, head)
}

#[test]
fn oidc_relying_party() {
    let dir = std::env::temp_dir().join(format!("edge-oidc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::write(dir.join("client.secret"), format!("{SECRET}\n")).unwrap();
    std::fs::write(dir.join("cookie.key"), "0123456789abcdef0123456789abcdef").unwrap();
    let idp = Arc::new(Mutex::new(Idp::default()));
    let (i, o) = (fake_idp(idp.clone()), origin());
    let (port, metrics) = (free_port(), free_port());
    let d = dir.display();

    // configuration checks
    for (bad, why) in [
        (format!("oidc_provider p issuer=http://idp.example client_id=c client_secret_file={d}/client.secret;"), "loopback hosts only"),
        (format!("oidc_provider p issuer=http://127.0.0.1:{i} client_id=c client_secret_file={d}/client.secret scopes=email;"), "openid"),
        (format!("oidc_provider p issuer=http://127.0.0.1:{i} client_id=c client_secret_file={d}/missing;"), "cannot read"),
        (
            format!("oidc_provider p issuer=http://127.0.0.1:{i} client_id=c client_secret_file={d}/client.secret extra_auth_params=state=x;"),
            "extra_auth_params",
        ),
        ("server { listen 127.0.0.1:1; location / { auth_oidc nobody; } }".to_string(), "unknown OpenID provider"),
    ] {
        let (ok, err) = check(&dir, &format!("events {{ }}\nhttp {{\n{bad}\n}}\n"));
        assert!(!ok && err.contains(why), "{bad}: {err}");
    }

    let conf = format!(
        r#"
events {{ }}
http {{
    oidc_provider idp issuer=http://127.0.0.1:{i} client_id=edge-app client_secret_file={d}/client.secret session_ttl=1h post_logout_redirect=/bye;
    oidc_cookie_key_file {d}/cookie.key;
    server {{
        listen 127.0.0.1:{port};
        server_name app.test;
        location / {{
            auth_oidc idp;
            auth_oidc_claim_header X-User-Email email;
            proxy_pass http://127.0.0.1:{o};
        }}
        location /admin/ {{
            auth_oidc idp;
            auth_oidc_require groups admins;
            proxy_pass http://127.0.0.1:{o};
        }}
        location /public/ {{
            auth_oidc off;
            proxy_pass http://127.0.0.1:{o};
        }}
    }}
}}
"#
    );
    let (ok, err) = check(&dir, &conf);
    assert!(ok && !err.contains("[warn]") && !err.contains("WARN"), "{err}");
    let path = dir.join("edge.conf");
    std::fs::write(&path, &conf).unwrap();
    let child = edge_bin()
        .args(["serve", "-c"])
        .arg(&path)
        .args(["--threads", "2", "--pid"])
        .arg(dir.join("edge.pid"))
        .arg("--upgrade-sock")
        .arg(dir.join("upgrade.sock"))
        .arg("--metrics")
        .arg(format!("127.0.0.1:{metrics}"))
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _edge = Edge { child, dir: dir.clone() };
    wait_port(port);

    // without a session: browsers are sent to the provider, other clients get 401, other scopes are open
    let (s, head, _) = get(port, "/page?x=1", HTML);
    assert_eq!(s, 302, "{head}");
    let location = header(&head, "location").unwrap();
    assert!(location.starts_with(&format!("http://127.0.0.1:{i}/authorize?response_type=code&client_id=edge-app&")), "{location}");
    assert_eq!(param(&location, "redirect_uri").as_deref(), Some("http://app.test/.well-known/hitechcloud-edge/oidc/callback"));
    assert_eq!(param(&location, "scope").as_deref(), Some("openid email profile"));
    assert_eq!(param(&location, "code_challenge_method").as_deref(), Some("S256"));
    assert!(header(&head, "cache-control").as_deref() == Some("no-store"), "{head}");
    let tx = header(&head, "set-cookie").unwrap();
    assert!(tx.starts_with("edge_oidc_idp=") && tx.contains("HttpOnly") && tx.contains("SameSite=Lax") && !tx.contains("Secure"), "{tx}");
    assert_eq!(get(port, "/page", "Accept: application/json\r\n").0, 401);
    assert_eq!(get(port, "/public/x", "").0, 200);

    // login: PKCE verifier and client credentials reach the token endpoint, the session cookie is set
    let (s, head) = login(port, &idp, "/page?x=1", &["staff"]);
    assert_eq!((s, header(&head, "location").as_deref()), (302, Some("/page?x=1")), "{head}");
    let session = set_cookie(&head);
    {
        let st = idp.lock().unwrap();
        let verifier = param(&format!("?{}", st.token_form), "code_verifier").unwrap();
        assert!(verifier.len() >= 43, "{}", st.token_form);
        assert!(st.token_form.contains("grant_type=authorization_code") && st.token_form.contains("code=the-code"), "{}", st.token_form);
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("edge-app:{SECRET}"));
        assert_eq!(st.token_auth, format!("Basic {basic}"));
    }
    assert!(!session.contains(SECRET) && !session.contains("alice"), "the session cookie is encrypted: {session}");

    // with the session: the claim header (a forged one is replaced), the session cookie is not passed upstream
    let (s, _, body) = get(port, "/page?x=1", &format!("Cookie: other=1; {session}\r\nX-User-Email: mallory@example.com\r\n"));
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("x-user-email: alice@example.com") && !body.contains("mallory"), "{body}");
    assert!(body.contains("cookie: other=1") && !body.contains("edge_oidc_idp"), "{body}");
    // required claim missing → 403; tampered cookie → a new login
    assert_eq!(get(port, "/admin/", &format!("Cookie: {session}\r\n")).0, 403);
    let mut bad = session.clone().into_bytes();
    let n = bad.len() - 3;
    bad[n] = if bad[n] == b'A' { b'B' } else { b'A' };
    let bad = String::from_utf8(bad).unwrap();
    assert_eq!(get(port, "/page", &format!("Cookie: {bad}\r\n")).0, 401);
    assert_eq!(get(port, "/page", &format!("{HTML}Cookie: {bad}\r\n")).0, 302);

    // a member of the group passes /admin/
    let (s, head) = login(port, &idp, "/admin/", &["staff", "admins"]);
    assert_eq!(s, 302, "{head}");
    let admin = set_cookie(&head);
    assert_eq!(get(port, "/admin/", &format!("Cookie: {admin}\r\n")).0, 200);

    // state mismatch, nonce mismatch, missing transaction
    let (_, head, _) = get(port, "/page", HTML);
    let tx = set_cookie(&head);
    assert_eq!(get(port, "/.well-known/hitechcloud-edge/oidc/callback?code=c&state=forged", &format!("Cookie: {tx}\r\n")).0, 400);
    let state = param(&header(&head, "location").unwrap(), "state").unwrap();
    idp.lock().unwrap().nonce = "another-nonce".into();
    assert_eq!(get(port, &format!("/.well-known/hitechcloud-edge/oidc/callback?code=c&state={state}"), &format!("Cookie: {tx}\r\n")).0, 401);
    assert_eq!(get(port, &format!("/.well-known/hitechcloud-edge/oidc/callback?code=c&state={state}"), "").0, 400);

    // no open redirect after the login
    let (s, head) = login(port, &idp, "//evil.example/x", &[]);
    let back = header(&head, "location").unwrap_or_default();
    assert!(s == 302 && back.starts_with('/') && !back.starts_with("//"), "{head}");

    // logout: the cookie is cleared and the browser goes to the provider's end_session_endpoint
    let (s, head, _) = get(port, "/.well-known/hitechcloud-edge/oidc/logout", &format!("Cookie: {session}\r\n"));
    let location = header(&head, "location").unwrap();
    assert!(s == 302 && location.starts_with(&format!("http://127.0.0.1:{i}/logout?client_id=edge-app")), "{head}");
    assert_eq!(param(&location, "post_logout_redirect_uri").as_deref(), Some("http://app.test/bye"));
    assert!(header(&head, "set-cookie").is_some_and(|c| c.starts_with("edge_oidc_idp=;") && c.contains("Max-Age=0")), "{head}");

    assert!(metric(metrics, "hitechcloud_edge_oidc_logins_succeeded_total") >= 3);
    assert!(metric(metrics, "hitechcloud_edge_oidc_logins_failed_total{reason=\"state\"}") >= 2);
    assert!(metric(metrics, "hitechcloud_edge_oidc_logins_failed_total{reason=\"nonce\"}") >= 1);
    assert!(metric(metrics, "hitechcloud_edge_oidc_sessions_total{result=\"forbidden\"}") >= 1);
    assert!(metric(metrics, "hitechcloud_edge_oidc_logouts_total") >= 1);
}
