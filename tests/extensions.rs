//! 1.5 module system end to end: the directive registry of `-t` (unknown and unimplemented directives, the
//! `--unknown-directives` policy) and, with `--features example-module`, the hooks of the example module
//! (`examples/modules/hello`): response header, direct response, a caught panic, `list-modules` and the metrics.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("edge-ext-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::create_dir_all(dir.join("cdn")).unwrap();
    dir
}

fn check(dir: &Path, conf: &str, extra: &[&str]) -> Output {
    let path = dir.join("edge.conf");
    std::fs::write(&path, conf).unwrap();
    Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
        .arg("-t")
        .arg("-c")
        .arg(&path)
        .args(extra)
        .env("HITECHCLOUD_EDGE_RULES_DIR", dir.join("rules"))
        .env("HITECHCLOUD_EDGE_CDN_DIR", dir.join("cdn"))
        .output()
        .unwrap()
}

#[test]
fn unknown_directive_policy() {
    let dir = temp_dir("check");
    let conf = "http {\n  sendfile on;\n  server {\n    listen 127.0.0.1:1;\n    location / { proxy_read_timout 5s; return 204; }\n  }\n}\n";
    // 1.5 default: a warning naming the closest directive; the configuration is accepted
    let out = check(&dir, conf, &["--stats"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("[warn] unknown directive \"proxy_read_timout\" in ") && err.contains(":5 (did you mean \"proxy_read_timeout\"?); ignored"), "{err}");
    assert!(err.contains("[info] accepted without effect: sendfile(1)"), "{err}");
    // error: refused
    let out = check(&dir, conf, &["--unknown-directives", "error"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[emerg] unknown directive \"proxy_read_timout\""));
    // ignore, from the main-level directive
    let out = check(&dir, &format!("unknown_directives ignore;\n{conf}"), &[]);
    assert!(out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("[warn]"));
    let out = check(&dir, &format!("unknown_directives maybe;\n{conf}"), &[]);
    assert!(!out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "example-module")]
mod example_module {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Stdio};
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

    fn get(port: u16, path: &str) -> (u16, String, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: m.example.com\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        (head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0), head.to_string(), body.to_string())
    }

    #[test]
    fn hooks_of_the_example_module() {
        let list = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge")).arg("list-modules").output().unwrap();
        let list = String::from_utf8_lossy(&list.stdout).to_string();
        assert!(list.contains("http.middleware.hello\t0.1.1\tapi 0.1\tcrate edge-mod-hello\t"), "{list}");

        let (port, admin, s_set, s_rej) = (free_port(), free_port(), free_port(), free_port());
        // backend of the stream server whose destination the module chooses
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for c in echo.incoming().flatten() {
                let mut c = c;
                let _ = c.write_all(b"echo");
            }
        });
        let dir = temp_dir("hooks");
        // module directives are checked strictly: wrong level or number of arguments is an error
        let bad = check(&dir, "http { hello_respond 200; server { listen 127.0.0.1:1; } }", &[]);
        assert!(String::from_utf8_lossy(&bad.stderr).contains("\"hello_respond\" directive is not allowed in http context"));
        let bad = check(&dir, "http { server { listen 127.0.0.1:1; location / { hello_header X; } } }", &[]);
        assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid number of arguments in \"hello_header\" directive"));
        let bad = check(&dir, "http { server { listen 127.0.0.1:1; location / { hello_respond 99; } } }", &[]);
        assert!(String::from_utf8_lossy(&bad.stderr).contains("http.middleware.hello: invalid status in \"hello_respond\""));

        let conf = format!(
            "stream {{
    server {{ listen 127.0.0.1:{s_set}; hello_stream_set target 127.0.0.1:{echo_port}; proxy_pass $target; }}
    server {{ listen 127.0.0.1:{s_rej}; hello_stream_reject 127.0.0.1; return never; }}
}}
http {{
    access_log off;
    hello_header X-Hello \"hi $host\";
    server {{
        listen 127.0.0.1:{port};
        server_name m.example.com;
        location / {{ root {root}; }}
        location /mod {{ hello_respond 202 \"module $uri\"; }}
        location /panic {{ hello_panic; }}
        location /deny {{ deny all; hello_respond 200 never; }}
    }}
}}
",
            root = dir.display()
        );
        std::fs::write(dir.join("index.html"), "static\n").unwrap();
        let ok = check(&dir, &conf, &[]);
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
        let child = Command::new(env!("CARGO_BIN_EXE_hitechcloud-edge"))
            .args(["serve", "-c"])
            .arg(dir.join("edge.conf"))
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
        let t0 = Instant::now();
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(20), "edge did not start");
            std::thread::sleep(Duration::from_millis(100));
        }

        // inherited response header (variables evaluated) on a static file
        let (s, head, body) = get(port, "/");
        assert_eq!((s, body.as_str()), (200, "static\n"));
        assert!(head.contains("\r\nX-Hello: hi m.example.com"), "{head}");
        // the access hook answers
        let (s, head, body) = get(port, "/mod/x");
        assert_eq!((s, body.as_str()), (202, "module /mod/x"));
        assert!(head.contains("\r\nContent-Type: text/plain") && head.contains("\r\nX-Hello: "), "{head}");
        // a panic only fails its own request
        assert_eq!(get(port, "/panic").0, 500);
        assert_eq!(get(port, "/").0, 200);
        // built-in access checks run first
        assert_eq!(get(port, "/deny").0, 403);
        // stream hooks: a variable set by the module picks the destination; a rejected session is closed
        let read_all = |p: u16| {
            let mut c = TcpStream::connect(("127.0.0.1", p)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut o = String::new();
            let _ = c.read_to_string(&mut o);
            o
        };
        assert_eq!(read_all(s_set), "echo");
        assert_eq!(read_all(s_rej), "");

        let (_, _, m) = get(admin, "/metrics");
        for want in [
            "hitechcloud_edge_module_info{module=\"http.middleware.hello\",version=\"0.1.1\",crate=\"edge-mod-hello\",api=\"0.1\"} 1",
            "hitechcloud_edge_module_responses_total{module=\"http.middleware.hello\"} 1",
            "hitechcloud_edge_module_panics_total{module=\"http.middleware.hello\"} 1",
            "hitechcloud_edge_module_calls_total{module=\"http.middleware.hello\",phase=\"stream_connect\"} 2",
            "hitechcloud_edge_module_stream_rejects_total{module=\"http.middleware.hello\"} 1",
        ] {
            assert!(m.contains(want), "missing {want}\n{m}");
        }
    }
}
