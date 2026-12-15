//! Admin API: run-time control of the edge over HTTP/1.1 with JSON bodies. Off unless the main level has
//!
//! ```text
//! admin_api unix:/run/hitechcloud-edge/admin.sock token=file:/etc/hitechcloud-edge/admin.token;
//! # or a loopback address only:
//! admin_api 127.0.0.1:2019 token=env:EDGE_ADMIN_TOKEN;
//! admin_audit_log /var/log/hitechcloud-edge/admin-audit.log;   # default
//! admin_reload_command /usr/bin/systemctl reload hitechcloud-edge;   # optional, see POST /reload
//! ```
//!
//! Every request needs `Authorization: Bearer <token>` (compared in constant time). Every change and every refused
//! token is written to the audit log (one JSON object per line). Endpoints:
//!
//! | Method and path | Effect |
//! |---|---|
//! | `GET /config` (`?source=disk`) | running configuration (or the file on disk) as JSON |
//! | `POST /config/validate` | checks a configuration (JSON body, or the classic syntax) like `-t` |
//! | `POST /reload` | checks the file on disk, then reloads without downtime |
//! | `GET /upstreams`, `GET /upstreams/{name}/peers` | groups and peers with their state (`?context=stream`) |
//! | `PATCH /upstreams/{name}/peers` | `{"peer":"10.0.0.1:8080","state":"drain|down|up|config","weight":5}` |
//! | `POST /cache/purge` | `{"zone":"z","key":"…"}`, `{"prefix":"…"}` or `{"all":true}` (zone optional) |
//! | `GET /acme` | managed certificates |
//! | `GET /events` | the last 256 events of the bus |
//! | `GET /metrics` | Prometheus text |

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::conf::parse::Directive;
use crate::proxy::upstream::{Peer, Upstream, ADMIN_DOWN, ADMIN_DRAIN, ADMIN_NONE, ADMIN_UP};

/// Where the admin API listens.
#[derive(Debug, Clone, PartialEq)]
pub enum Listen {
    Unix(String),
    Tcp(SocketAddr),
}

/// The `admin_*` directives.
#[derive(Clone)]
pub struct Conf {
    pub listen: Listen,
    token: String,
    pub audit_log: String,
    pub reload_command: Option<Vec<String>>,
}

impl std::fmt::Debug for Conf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConf").field("listen", &self.listen).field("audit_log", &self.audit_log).finish_non_exhaustive()
    }
}

fn err(d: &Directive, msg: impl std::fmt::Display) -> String {
    format!("{msg} in {}", d.at())
}

impl Conf {
    /// Ok(None) without `admin_api` (the default: no admin API).
    pub fn build(main: &[Directive]) -> Result<Option<Conf>, String> {
        let audit_log = match main.iter().rfind(|d| d.name == "admin_audit_log") {
            Some(d) => crate::util::conf_path(d.arg(0).filter(|_| d.args.len() == 1).ok_or_else(|| err(d, "invalid \"admin_audit_log\""))?),
            None => "/var/log/hitechcloud-edge/admin-audit.log".into(),
        };
        let reload_command = match main.iter().rfind(|d| d.name == "admin_reload_command") {
            Some(d) if d.args.is_empty() => return Err(err(d, "invalid \"admin_reload_command\"")),
            Some(d) => Some(d.args.clone()),
            None => None,
        };
        let Some(d) = main.iter().rfind(|d| d.name == "admin_api") else { return Ok(None) };
        let a = d.arg(0).ok_or_else(|| err(d, "invalid \"admin_api\""))?;
        let listen = if let Some(p) = a.strip_prefix("unix:") {
            if !p.starts_with('/') {
                return Err(err(d, "the admin API socket path must be absolute"));
            }
            Listen::Unix(p.to_string())
        } else {
            let addr: SocketAddr = a.parse().map_err(|_| err(d, format!("invalid admin API address \"{a}\" (unix:/path or 127.0.0.1:port)")))?;
            if !addr.ip().is_loopback() {
                return Err(err(d, "the admin API listens only on a unix socket or a loopback address"));
            }
            Listen::Tcp(addr)
        };
        let mut token = None;
        for o in &d.args[1..] {
            match o.split_once('=') {
                Some(("token", v)) => token = Some(crate::util::secret(v).map_err(|e| err(d, format!("admin API token: {e}")))?),
                _ => return Err(err(d, format!("invalid parameter \"{o}\""))),
            }
        }
        let token = token.ok_or_else(|| err(d, "the admin API needs token=file:/path or token=env:NAME"))?;
        if token.len() < 16 {
            return Err(err(d, "the admin API token must be at least 16 characters"));
        }
        Ok(Some(Conf { listen, token, audit_log, reload_command }))
    }
}

/// The admin API application.
pub struct Api {
    pub rt: Arc<crate::engine::Runtime>,
    pub conf: Conf,
    /// Configuration file of this process (reload, `?source=disk`).
    pub conf_path: PathBuf,
    /// Arguments of this process (`serve …`), for the in-process reload.
    pub args: Vec<String>,
    /// The running configuration tree.
    pub tree: Arc<Vec<Directive>>,
}

type Reply = (u16, Value);

fn reply(code: u16, v: Value) -> Reply {
    (code, v)
}

fn error(code: u16, msg: impl std::fmt::Display) -> Reply {
    (code, json!({"error": msg.to_string()}))
}

const MAX_BODY: usize = 4 << 20;

#[async_trait::async_trait]
impl pingora::apps::http_app::ServeHttp for Api {
    async fn response(&self, s: &mut pingora::protocols::http::ServerSession) -> http::Response<Vec<u8>> {
        let method = s.req_header().method.as_str().to_string();
        let uri = s.req_header().uri.clone();
        let path = uri.path().to_string();
        let query = uri.query().unwrap_or("").to_string();
        let peer = s.client_addr().and_then(|a| a.as_inet().map(|i| i.ip().to_string())).unwrap_or_else(|| "unix".into());
        let auth = s.req_header().headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let ok = auth
            .strip_prefix("Bearer ")
            .is_some_and(|t| aws_lc_rs::constant_time::verify_slices_are_equal(t.trim().as_bytes(), self.conf.token.as_bytes()).is_ok());
        let (code, body) = if !ok {
            self.audit(&peer, &method, &path, 401, json!({"reason": "invalid or missing token"}));
            error(401, "unauthorized")
        } else {
            let mut body = Vec::new();
            let mut too_big = false;
            if matches!(method.as_str(), "POST" | "PATCH" | "PUT") {
                loop {
                    match s.read_request_body().await {
                        Ok(Some(b)) => {
                            if body.len() + b.len() > MAX_BODY {
                                too_big = true;
                                break;
                            }
                            body.extend_from_slice(&b);
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
            }
            if too_big {
                error(413, "request body too large")
            } else {
                let ct = s.req_header().headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let r = self.route(&method, &path, &query, &body, &ct).await;
                if method != "GET" && method != "HEAD" {
                    let detail = if r.0 < 300 { r.1.clone() } else { json!({"error": r.1.get("error").cloned().unwrap_or(Value::Null)}) };
                    self.audit(&peer, &method, &path, r.0, json!({"request": summary(&body), "result": detail}));
                }
                r
            }
        };
        let (ct, bytes) = match body {
            Value::String(text) if code == 200 && path == "/metrics" => ("text/plain; version=0.0.4", text.into_bytes()),
            v => ("application/json", {
                let mut b = serde_json::to_vec_pretty(&v).unwrap_or_default();
                b.push(b'\n');
                b
            }),
        };
        http::Response::builder()
            .status(code)
            .header("Content-Type", ct)
            .header("Content-Length", bytes.len())
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .body(bytes)
            .unwrap_or_default()
    }
}

/// Request body for the audit log: JSON as is (bounded), other text as its size.
fn summary(body: &[u8]) -> Value {
    if body.is_empty() {
        return Value::Null;
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) if body.len() <= 4096 => v,
        _ => json!({"bytes": body.len()}),
    }
}

impl Api {
    fn audit(&self, peer: &str, method: &str, path: &str, status: u16, detail: Value) {
        let line = json!({
            "time": crate::util::log_timestamp(std::time::SystemTime::now()),
            "peer": peer,
            "method": method,
            "path": path,
            "status": status,
            "pid": std::process::id(),
            "detail": detail,
        });
        log::warn!(target: "admin", "{method} {path} {status} from {peer}");
        crate::log::write_line(&self.conf.audit_log, line.to_string());
    }

    async fn route(&self, method: &str, path: &str, query: &str, body: &[u8], ct: &str) -> Reply {
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("GET", ["config"]) => self.config(query),
            ("POST", ["config", "validate"]) => self.validate_body(body, ct).await,
            ("POST", ["reload"]) => self.reload().await,
            ("GET", ["upstreams"]) => reply(200, json!({"upstreams": self.groups(None).iter().map(|(c, u)| group_json(c, u)).collect::<Vec<_>>()})),
            ("GET", ["upstreams", name] | ["upstreams", name, "peers"]) => match self.group(name, query) {
                Some((c, u)) => reply(200, group_json(c, &u)),
                None => error(404, format!("no upstream \"{name}\"")),
            },
            ("PATCH", ["upstreams", name, "peers"]) => self.patch_peer(name, query, body),
            ("POST", ["cache", "purge"]) => self.purge(body),
            ("GET", ["acme"]) => reply(200, self.acme()),
            ("GET", ["events"]) => reply(200, json!({"events": crate::events::recent().iter().map(|e| e.json()).collect::<Vec<_>>()})),
            ("GET", ["metrics"]) => reply(200, Value::String(crate::metrics::prometheus(&self.rt))),
            (_, ["config"] | ["config", "validate"] | ["reload"] | ["upstreams", ..] | ["cache", "purge"] | ["acme"] | ["events"] | ["metrics"]) => {
                error(405, "method not allowed")
            }
            _ => error(404, "not found"),
        }
    }

    fn config(&self, query: &str) -> Reply {
        if query.split('&').any(|p| p == "source=disk") {
            let prefix = self.conf_path.parent().map(PathBuf::from).unwrap_or_default();
            return match crate::conf::json::load_any(&self.conf_path, &prefix) {
                Ok(t) => reply(200, crate::conf::json::to_json(&t)),
                Err(e) => error(422, e),
            };
        }
        reply(200, crate::conf::json::to_json(&self.tree))
    }

    async fn validate_body(&self, body: &[u8], ct: &str) -> Reply {
        let Ok(text) = std::str::from_utf8(body) else { return error(400, "the body is not UTF-8") };
        let prefix = self.conf_path.parent().map(PathBuf::from).unwrap_or_default();
        let json = ct.starts_with("application/json") || text.trim_start().starts_with(['{', '[']);
        let text = text.to_string();
        let r = tokio::task::spawn_blocking(move || {
            let tree =
                if json { crate::conf::json::parse_json_str(&text, "<admin>", &prefix) } else { crate::conf::parse::parse_text(&text, "<admin>", &prefix) }
                    .map_err(|e| e.to_string())?;
            crate::check::validate(&tree)
        })
        .await;
        match r {
            Ok(Ok(warnings)) => reply(200, json!({"valid": true, "warnings": warnings})),
            Ok(Err(e)) => reply(422, json!({"valid": false, "error": e})),
            Err(e) => error(500, e),
        }
    }

    async fn reload(&self) -> Reply {
        let (path, prefix) = (self.conf_path.clone(), self.conf_path.parent().map(PathBuf::from).unwrap_or_default());
        let checked = tokio::task::spawn_blocking(move || {
            let tree = crate::conf::json::load_any(&path, &prefix).map_err(|e| e.to_string())?;
            crate::check::validate(&tree)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        let warnings = match checked {
            Ok(w) => w,
            Err(e) => {
                crate::events::emit(crate::events::Kind::ConfigFailed, json!({"error": e, "source": "admin"}));
                return reply(422, json!({"reloading": false, "error": e}));
            }
        };
        let method = match self.start_reload() {
            Ok(m) => m,
            Err(e) => return error(500, e),
        };
        reply(202, json!({"reloading": true, "method": method, "warnings": warnings}))
    }

    /// Starts the hand-over: through the `run` supervisor (SIGHUP), `admin_reload_command`, or in process (a new
    /// `serve -u` that takes the sockets, then SIGQUIT to this process — the same steps as the packaged reload
    /// script).
    fn start_reload(&self) -> Result<&'static str, String> {
        if let Some(pid) = std::env::var("HITECHCLOUD_EDGE_SUPERVISOR").ok().and_then(|p| p.parse::<i32>().ok()) {
            // SAFETY: kill(2) with a pid and a signal number has no memory-safety requirements.
            if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
                return Err(format!("cannot signal the supervisor ({pid}): {}", std::io::Error::last_os_error()));
            }
            return Ok("supervisor");
        }
        if let Some(cmd) = &self.conf.reload_command {
            // detached: the command may stop this very process
            std::process::Command::new(&cmd[0])
                .args(&cmd[1..])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|e| format!("admin_reload_command {}: {e}", cmd[0]))?;
            return Ok("command");
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut args: Vec<String> = self.args.iter().skip(1).filter(|a| *a != "-u" && *a != "--upgrade").cloned().collect();
        args.push("-u".into());
        std::process::Command::new(exe).args(&args).stdin(std::process::Stdio::null()).spawn().map_err(|e| format!("cannot start the new process: {e}"))?;
        std::thread::spawn(|| {
            // the new process connects to the upgrade socket first
            std::thread::sleep(std::time::Duration::from_secs(1));
            // SAFETY: as above.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGQUIT);
            }
        });
        Ok("upgrade")
    }

    /// HTTP groups then stream groups; `only`: "http" or "stream".
    fn groups(&self, only: Option<&str>) -> Vec<(&'static str, Arc<Upstream>)> {
        let mut v: Vec<(&'static str, Arc<Upstream>)> = Vec::new();
        if only != Some("stream") {
            let mut h: Vec<_> = self.rt.upstreams.named.values().cloned().collect();
            h.sort_by(|a, b| a.name.cmp(&b.name));
            v.extend(h.into_iter().map(|u| ("http", u)));
        }
        if only != Some("http") {
            if let Some(st) = &self.rt.stream {
                let mut s: Vec<_> = st.upstreams.named.values().cloned().collect();
                s.sort_by(|a, b| a.name.cmp(&b.name));
                v.extend(s.into_iter().map(|u| ("stream", u)));
            }
        }
        v
    }

    fn group(&self, name: &str, query: &str) -> Option<(&'static str, Arc<Upstream>)> {
        let only = query.split('&').find_map(|p| p.strip_prefix("context="));
        self.groups(only).into_iter().find(|(_, u)| u.name == name)
    }

    fn patch_peer(&self, name: &str, query: &str, body: &[u8]) -> Reply {
        let Some((context, up)) = self.group(name, query) else { return error(404, format!("no upstream \"{name}\"")) };
        let Ok(v) = serde_json::from_slice::<Value>(body) else { return error(400, "the body must be a JSON object") };
        let Some(addr) = v.get("peer").and_then(Value::as_str) else { return error(400, "\"peer\" (ip:port or unix:/path) is required") };
        let state = match v.get("state").map(|s| s.as_str()) {
            None => None,
            Some(Some("drain")) => Some(ADMIN_DRAIN),
            Some(Some("down")) => Some(ADMIN_DOWN),
            Some(Some("up")) => Some(ADMIN_UP),
            Some(Some("config")) => Some(ADMIN_NONE),
            Some(_) => return error(400, "\"state\" must be drain, down, up or config"),
        };
        let weight = match v.get("weight") {
            None => None,
            Some(w) => match w.as_i64().filter(|w| (0..=10_000).contains(w)) {
                Some(w) => Some(w),
                None => return error(400, "\"weight\" must be 1-10000 (0 = the configured weight)"),
            },
        };
        if state.is_none() && weight.is_none() {
            return error(400, "nothing to change (\"state\" and/or \"weight\")");
        }
        let peers = up.peers();
        let matching: Vec<&Arc<Peer>> = peers.iter().filter(|p| p.label() == addr).collect();
        if matching.is_empty() {
            return error(404, format!("upstream \"{name}\" has no peer {addr}"));
        }
        for p in &matching {
            let before = p.usable();
            if let Some(s) = state {
                p.admin_state.store(s, Ordering::Relaxed);
            }
            if let Some(w) = weight {
                p.weight_override.store(w, Ordering::Relaxed);
            }
            let after = p.usable();
            if before != after {
                let kind = if after { crate::events::Kind::PeerUp } else { crate::events::Kind::PeerDown };
                crate::events::emit(kind, json!({"upstream": name, "context": context, "peer": addr, "reason": "admin", "state": p.state_name()}));
            }
        }
        reply(200, json!({"upstream": name, "context": context, "peers": matching.iter().map(|p| peer_json(p)).collect::<Vec<_>>()}))
    }

    fn purge(&self, body: &[u8]) -> Reply {
        let Ok(v) = serde_json::from_slice::<Value>(body) else { return error(400, "the body must be a JSON object") };
        let zones: Vec<_> = match v.get("zone").and_then(Value::as_str) {
            Some(z) => match self.rt.cache_zones.0.get(z) {
                Some(zone) => vec![zone.clone()],
                None => return error(404, format!("no cache zone \"{z}\"")),
            },
            None => {
                let mut all: Vec<_> = self.rt.cache_zones.0.values().cloned().collect();
                all.sort_by(|a, b| a.name.cmp(&b.name));
                all
            }
        };
        let names: Vec<&str> = zones.iter().map(|z| z.name.as_str()).collect();
        if let Some(key) = v.get("key").and_then(Value::as_str) {
            let found: usize = zones.iter().map(|z| usize::from(z.purge_key(key))).sum();
            return reply(200, json!({"zones": names, "key": key, "purged": found}));
        }
        if let Some(prefix) = v.get("prefix").and_then(Value::as_str).filter(|p| !p.is_empty()) {
            for z in &zones {
                z.purge_prefix(Some(prefix.to_string()));
            }
            return reply(202, json!({"zones": names, "prefix": prefix}));
        }
        if v.get("all").and_then(Value::as_bool) == Some(true) {
            for z in &zones {
                z.purge_prefix(None);
            }
            return reply(202, json!({"zones": names, "all": true}));
        }
        error(400, "give \"key\", \"prefix\" or \"all\": true")
    }

    fn acme(&self) -> Value {
        let Some(a) = &self.rt.acme else { return json!({"enabled": false, "certificates": []}) };
        let certs: Vec<Value> = a
            .managed
            .iter()
            .map(|m| {
                let info = m.slot.info();
                json!({
                    "id": m.id,
                    "names": m.names,
                    "challenges": m.challenges.iter().map(|c| c.name()).collect::<Vec<_>>(),
                    "not_before": info.as_ref().map(|i| i.not_before),
                    "not_after": info.as_ref().map(|i| i.not_after),
                    "orders_ok": m.orders_ok.load(Ordering::Relaxed),
                    "orders_failed": m.orders_failed.load(Ordering::Relaxed),
                })
            })
            .collect();
        json!({"enabled": true, "issuer": a.issuer.load(Ordering::Relaxed) == 1, "renew_before_s": a.renew_before.as_secs(), "certificates": certs})
    }
}

fn peer_json(p: &Peer) -> Value {
    json!({
        "peer": p.label(),
        "state": p.state_name(),
        "weight": p.weight_now(),
        "configured_weight": p.weight,
        "effective_weight": p.effective_weight(),
        "backup": p.backup,
        "max_conns": p.max_conns,
        "active": p.active.load(Ordering::Relaxed),
        "requests": p.requests.load(Ordering::Relaxed),
        "errors": p.errors.load(Ordering::Relaxed),
        "healthy": p.healthy.load(Ordering::Relaxed),
    })
}

fn group_json(context: &str, u: &Upstream) -> Value {
    json!({"name": u.name, "context": context, "method": u.method.name(), "peers": u.peers().iter().map(|p| peer_json(p)).collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str, args: &[&str]) -> Directive {
        Directive { name: name.into(), args: args.iter().map(|s| s.to_string()).collect(), file: "t".into(), line: 1, ..Default::default() }
    }

    #[test]
    fn listen_and_token_rules() {
        assert!(Conf::build(&[]).unwrap().is_none());
        std::env::set_var("EDGE_ADMIN_TEST_TOKEN", "0123456789abcdef0123");
        let c = Conf::build(&[d("admin_api", &["127.0.0.1:2019", "token=env:EDGE_ADMIN_TEST_TOKEN"])]).unwrap().unwrap();
        assert_eq!(c.listen, Listen::Tcp("127.0.0.1:2019".parse().unwrap()));
        let c = Conf::build(&[d("admin_api", &["unix:/run/x.sock", "token=env:EDGE_ADMIN_TEST_TOKEN"])]).unwrap().unwrap();
        assert_eq!(c.listen, Listen::Unix("/run/x.sock".into()));
        // public addresses, literal or short tokens, missing token: refused
        assert!(Conf::build(&[d("admin_api", &["0.0.0.0:2019", "token=env:EDGE_ADMIN_TEST_TOKEN"])]).is_err());
        assert!(Conf::build(&[d("admin_api", &["[::]:2019", "token=env:EDGE_ADMIN_TEST_TOKEN"])]).is_err());
        assert!(Conf::build(&[d("admin_api", &["127.0.0.1:2019", "token=literal-token-1234567"])]).is_err());
        assert!(Conf::build(&[d("admin_api", &["127.0.0.1:2019"])]).is_err());
        std::env::set_var("EDGE_ADMIN_TEST_SHORT", "short");
        assert!(Conf::build(&[d("admin_api", &["127.0.0.1:2019", "token=env:EDGE_ADMIN_TEST_SHORT"])]).is_err());
        assert!(Conf::build(&[d("admin_api", &["unix:rel.sock", "token=env:EDGE_ADMIN_TEST_TOKEN"])]).is_err());
    }
}
