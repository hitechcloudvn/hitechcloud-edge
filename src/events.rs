//! Internal event bus: what happened to certificates, upstream peers and the configuration, delivered to sinks
//! (`event_sink log | exec | webhook`), to the modules (`edge_api::Instance::on_event`) and to the admin API
//! (`GET /events`, the last 256 events).
//!
//! Events are cheap to emit from any thread (a broadcast send and a ring buffer push); sinks run in background
//! tasks of the serving process and never block the request path. Delivery is at most once per sink for `log`
//! and `exec`; `webhook` retries with an exponential back-off.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http_body_util::Full;

use crate::conf::parse::Directive;

/// Types of events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An ACME certificate was obtained for the first time.
    CertIssued,
    /// An ACME certificate was renewed.
    CertRenewed,
    /// An ACME order failed (it is retried with a back-off).
    CertFailed,
    /// An upstream peer is selectable again (health check passed, fail_timeout over, admin API).
    PeerUp,
    /// An upstream peer was taken out (health checks, max_fails, admin API).
    PeerDown,
    /// A new process took over with a new configuration (reload / upgrade).
    ConfigReloaded,
    /// A reload was refused because the configuration is invalid.
    ConfigFailed,
}

impl Kind {
    pub const ALL: [Kind; 7] = [Kind::CertIssued, Kind::CertRenewed, Kind::CertFailed, Kind::PeerUp, Kind::PeerDown, Kind::ConfigReloaded, Kind::ConfigFailed];

    pub fn name(self) -> &'static str {
        match self {
            Kind::CertIssued => "cert.issued",
            Kind::CertRenewed => "cert.renewed",
            Kind::CertFailed => "cert.failed",
            Kind::PeerUp => "upstream.peer_up",
            Kind::PeerDown => "upstream.peer_down",
            Kind::ConfigReloaded => "config.reloaded",
            Kind::ConfigFailed => "config.failed",
        }
    }
}

/// One event.
#[derive(Debug)]
pub struct Event {
    pub id: u64,
    pub kind: Kind,
    pub time: SystemTime,
    pub data: serde_json::Value,
}

impl Event {
    /// `{"id":…,"type":"cert.renewed","time":"…+07:00","pid":…,"data":{…}}`
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "type": self.kind.name(),
            "time": crate::util::log_timestamp(self.time),
            "pid": std::process::id(),
            "data": self.data,
        })
    }
}

const RECENT: usize = 256;

struct Bus {
    tx: tokio::sync::broadcast::Sender<Arc<Event>>,
    recent: Mutex<VecDeque<Arc<Event>>>,
    seq: AtomicU64,
    counts: [AtomicU64; 7],
}

static BUS: LazyLock<Bus> = LazyLock::new(|| Bus {
    tx: tokio::sync::broadcast::channel(1024).0,
    recent: Mutex::new(VecDeque::with_capacity(RECENT)),
    seq: AtomicU64::new(1),
    counts: [const { AtomicU64::new(0) }; 7],
});

/// Publishes an event (any thread; never blocks).
pub fn emit(kind: Kind, data: serde_json::Value) {
    let ev = Arc::new(Event { id: BUS.seq.fetch_add(1, Ordering::Relaxed), kind, time: SystemTime::now(), data });
    BUS.counts[kind as usize].fetch_add(1, Ordering::Relaxed);
    {
        let mut r = BUS.recent.lock().unwrap_or_else(|e| e.into_inner());
        if r.len() == RECENT {
            r.pop_front();
        }
        r.push_back(ev.clone());
    }
    // no subscriber (sinks not started, `-t`): only the ring buffer keeps it
    let _ = BUS.tx.send(ev);
}

/// The last events, oldest first.
pub fn recent() -> Vec<Arc<Event>> {
    BUS.recent.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
}

/// Prometheus lines: events emitted by type, sink deliveries by result.
pub fn metrics(o: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(o, "# TYPE hitechcloud_edge_events_total counter");
    for k in Kind::ALL {
        let _ = writeln!(o, "hitechcloud_edge_events_total{{type=\"{}\"}} {}", k.name(), BUS.counts[k as usize].load(Ordering::Relaxed));
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_event_deliveries_total counter");
    for (i, r) in ["ok", "failed", "dropped"].iter().enumerate() {
        let _ = writeln!(o, "hitechcloud_edge_event_deliveries_total{{result=\"{r}\"}} {}", DELIVERIES[i].load(Ordering::Relaxed));
    }
}

static DELIVERIES: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

fn delivered(ok: bool) {
    DELIVERIES[usize::from(!ok)].fetch_add(1, Ordering::Relaxed);
}

/// Where events go.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    /// The daemon log (`target event`, info level printed as warn so the default filter keeps it).
    Log,
    /// A program run with the event as JSON on stdin and EDGE_EVENT_* variables; waited for up to `timeout`.
    Exec { program: String },
    /// HTTP POST of the event JSON; retried on errors and 5xx/429 answers.
    Webhook { url: String, headers: Vec<(String, String)>, secret: Option<String>, retries: u32 },
}

/// One `event_sink` line.
#[derive(Debug, Clone, PartialEq)]
pub struct Sink {
    pub target: Target,
    /// `events=` patterns (`cert.*`, `upstream.peer_down`, `*`); empty = every event.
    pub patterns: Vec<String>,
    pub timeout: Duration,
}

impl Sink {
    pub fn wants(&self, kind: Kind) -> bool {
        self.patterns.is_empty() || self.patterns.iter().any(|p| matches(p, kind.name()))
    }
}

fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    }
}

fn err(d: &Directive, msg: impl std::fmt::Display) -> String {
    format!("{msg} in {}", d.at())
}

/// `event_sink log|exec PROGRAM|webhook URL [events=a,b] [timeout=T] [retries=N] [header=Name:Value] [secret=file:…]`
/// (main level, repeatable).
pub fn sinks(main: &[Directive]) -> Result<Vec<Sink>, String> {
    let mut out = Vec::new();
    for d in main.iter().filter(|d| d.name == "event_sink") {
        let (target, rest) = match (d.arg(0), d.arg(1)) {
            (Some("log"), _) => (Target::Log, 1),
            (Some("exec"), Some(p)) if !p.contains('=') => {
                let program = crate::util::conf_path(p);
                (Target::Exec { program }, 2)
            }
            (Some("webhook"), Some(u)) if u.starts_with("http://") || u.starts_with("https://") => {
                u.parse::<http::Uri>().map_err(|e| err(d, format!("invalid webhook URL: {e}")))?;
                (Target::Webhook { url: u.to_string(), headers: Vec::new(), secret: None, retries: 5 }, 2)
            }
            _ => return Err(err(d, "invalid \"event_sink\" (expected log, exec PROGRAM or webhook URL)")),
        };
        let mut sink = Sink { target, patterns: Vec::new(), timeout: Duration::from_secs(10) };
        for a in &d.args[rest..] {
            let (k, v) = a.split_once('=').ok_or_else(|| err(d, format!("invalid parameter \"{a}\"")))?;
            match k {
                "events" => {
                    for p in v.split(',').filter(|p| !p.is_empty()) {
                        let known = p == "*" || Kind::ALL.iter().any(|k| matches(p, k.name()));
                        if !known {
                            return Err(err(d, format!("unknown event type \"{p}\"")));
                        }
                        sink.patterns.push(p.to_string());
                    }
                }
                "timeout" => {
                    sink.timeout = crate::proxy::upstream::parse_time(v).filter(|t| !t.is_zero()).ok_or_else(|| err(d, "invalid timeout"))?;
                }
                "retries" => match &mut sink.target {
                    Target::Webhook { retries, .. } => *retries = v.parse().ok().filter(|n| *n <= 20).ok_or_else(|| err(d, "invalid retries (0-20)"))?,
                    _ => return Err(err(d, "\"retries\" is only for webhook sinks")),
                },
                "header" => match &mut sink.target {
                    Target::Webhook { headers, .. } => {
                        let (n, val) = v.split_once(':').ok_or_else(|| err(d, "invalid header (expected Name:Value)"))?;
                        let val = if val.starts_with("file:") || val.starts_with("env:") {
                            crate::util::secret(val).map_err(|e| err(d, e))?
                        } else {
                            val.to_string()
                        };
                        http::HeaderName::from_bytes(n.as_bytes()).map_err(|_| err(d, format!("invalid header name \"{n}\"")))?;
                        http::HeaderValue::from_str(&val).map_err(|_| err(d, format!("invalid value of header \"{n}\"")))?;
                        headers.push((n.to_string(), val));
                    }
                    _ => return Err(err(d, "\"header\" is only for webhook sinks")),
                },
                "secret" => match &mut sink.target {
                    Target::Webhook { secret, .. } => *secret = Some(crate::util::secret(v).map_err(|e| err(d, e))?),
                    _ => return Err(err(d, "\"secret\" is only for webhook sinks")),
                },
                _ => return Err(err(d, format!("invalid parameter \"{a}\""))),
            }
        }
        out.push(sink);
    }
    Ok(out)
}

/// Delivers events to the sinks and to the modules until shutdown.
pub async fn run(sinks: Vec<Sink>, rt: Arc<crate::engine::Runtime>, mut shutdown: pingora::server::ShutdownWatch) {
    let mut rx = BUS.tx.subscribe();
    let sinks = Arc::new(sinks);
    // at most 32 programs / webhook deliveries at once; more events wait (bounded by the channel)
    let slots = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let ev = tokio::select! {
            r = rx.recv() => match r {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    log::warn!("events: {n} events dropped (sinks too slow)");
                    DELIVERIES[2].fetch_add(n, Ordering::Relaxed);
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            },
            _ = shutdown.changed() => return,
        };
        rt.ext.dispatch_event(&ev);
        for sink in sinks.iter().filter(|s| s.wants(ev.kind)) {
            match &sink.target {
                Target::Log => {
                    log::warn!(target: "event", "{}", ev.json());
                    delivered(true);
                }
                _ => {
                    let Ok(permit) = slots.clone().acquire_owned().await else { return };
                    let (sink, ev) = (sink.clone(), ev.clone());
                    tokio::spawn(async move {
                        let ok = deliver(&sink, &ev).await;
                        delivered(ok);
                        drop(permit);
                    });
                }
            }
        }
    }
}

async fn deliver(sink: &Sink, ev: &Event) -> bool {
    let body = ev.json().to_string();
    match &sink.target {
        Target::Log => true,
        Target::Exec { program } => exec(program, ev, &body, sink.timeout).await,
        Target::Webhook { url, headers, secret, retries } => {
            let mut delay = Duration::from_secs(1);
            for attempt in 0..=*retries {
                match post(url, headers, secret.as_deref(), &body, ev, sink.timeout).await {
                    Ok(()) => return true,
                    Err((e, retry)) => {
                        if !retry || attempt == *retries {
                            log::error!("events: webhook {}: {e} ({} {}; giving up)", crate::httpc::redact(url), ev.kind.name(), ev.id);
                            return false;
                        }
                        log::warn!("events: webhook {}: {e}; retry in {}s", crate::httpc::redact(url), delay.as_secs());
                    }
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(300));
            }
            false
        }
    }
}

async fn exec(program: &str, ev: &Event, body: &str, timeout: Duration) -> bool {
    use tokio::io::AsyncWriteExt;
    let mut cmd = tokio::process::Command::new(program);
    cmd.arg(ev.kind.name())
        .env("EDGE_EVENT_TYPE", ev.kind.name())
        .env("EDGE_EVENT_ID", ev.id.to_string())
        .env("EDGE_EVENT_JSON", body)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true);
    let run = async {
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(body.as_bytes()).await;
        }
        child.wait().await.map_err(|e| e.to_string())
    };
    match tokio::time::timeout(timeout, run).await {
        Ok(Ok(s)) if s.success() => true,
        Ok(Ok(s)) => {
            log::error!("events: {program} {}: {s}", ev.kind.name());
            false
        }
        Ok(Err(e)) => {
            log::error!("events: {program}: {e}");
            false
        }
        Err(_) => {
            log::error!("events: {program} {}: timed out", ev.kind.name());
            false
        }
    }
}

/// Signature header of webhook deliveries: `sha256=<hex of HMAC-SHA256(secret, body)>`.
pub fn signature(secret: &str, body: &[u8]) -> String {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = aws_lc_rs::hmac::sign(&key, body);
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256={hex}")
}

/// Err((message, retry?)).
async fn post(url: &str, headers: &[(String, String)], secret: Option<&str>, body: &str, ev: &Event, timeout: Duration) -> Result<(), (String, bool)> {
    let client = crate::httpc::client().map_err(|e| (e, false))?;
    let mut b = http::Request::post(url)
        .header("Content-Type", "application/json")
        .header("User-Agent", concat!("hitechcloud-edge/", env!("CARGO_PKG_VERSION")))
        .header("X-Edge-Event", ev.kind.name())
        .header("X-Edge-Event-Id", ev.id.to_string());
    for (n, v) in headers {
        b = b.header(n.as_str(), v.as_str());
    }
    if let Some(s) = secret {
        b = b.header("X-Edge-Signature", signature(s, body.as_bytes()));
    }
    let req = b.body(Full::new(Bytes::from(body.to_string()))).map_err(|e| (e.to_string(), false))?;
    let resp = crate::httpc::send(client, req, timeout, 64 * 1024).await.map_err(|e| (e, true))?;
    match resp.status {
        200..=299 => Ok(()),
        s @ (408 | 425 | 429 | 500..=599) => Err((format!("status {s}"), true)),
        s => Err((format!("status {s}"), false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(args: &[&str]) -> Directive {
        Directive { name: "event_sink".into(), args: args.iter().map(|s| s.to_string()).collect(), file: "t".into(), line: 1, ..Default::default() }
    }

    #[test]
    fn sink_parsing_and_filters() {
        let s = sinks(&[d(&["log"]), d(&["webhook", "https://hooks.example.com/x", "events=cert.*,upstream.peer_down", "retries=2", "header=X-A:b"])]).unwrap();
        assert_eq!(s.len(), 2);
        assert!(s[0].wants(Kind::ConfigReloaded));
        assert!(s[1].wants(Kind::CertFailed) && s[1].wants(Kind::PeerDown) && !s[1].wants(Kind::PeerUp));
        assert!(matches!(&s[1].target, Target::Webhook { retries: 2, headers, .. } if headers.len() == 1));
        assert!(sinks(&[d(&["webhook", "ftp://x"])]).is_err());
        assert!(sinks(&[d(&["log", "events=nope.*"])]).is_err());
        assert!(sinks(&[d(&["log", "retries=3"])]).is_err());
        assert!(sinks(&[d(&["exec"])]).is_err());
        // secrets only from a file or the environment
        assert!(sinks(&[d(&["webhook", "https://h.example/x", "secret=plain"])]).is_err());
    }

    #[test]
    fn emit_and_recent() {
        emit(Kind::ConfigFailed, serde_json::json!({"error": "test"}));
        let r = recent();
        let last = r.iter().rev().find(|e| e.kind == Kind::ConfigFailed).unwrap();
        let j = last.json();
        assert_eq!(j["type"], "config.failed");
        assert_eq!(j["data"]["error"], "test");
    }

    #[test]
    fn webhook_signature() {
        // RFC 4231 test case 2
        let s = signature("Jefe", b"what do ya want for nothing?");
        assert_eq!(s, "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[tokio::test]
    async fn exec_sink_receives_the_event() {
        let dir = std::env::temp_dir().join(format!("edge-ev-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.json");
        let script = dir.join("hook.sh");
        std::fs::write(&script, format!("#!/bin/sh\ncat > {}\necho \"$EDGE_EVENT_TYPE\" >> {}\n", out.display(), out.display())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ev = Event { id: 7, kind: Kind::PeerDown, time: SystemTime::now(), data: serde_json::json!({"peer": "127.0.0.1:1"}) };
        let sink = Sink { target: Target::Exec { program: script.display().to_string() }, patterns: vec![], timeout: Duration::from_secs(5) };
        assert!(deliver(&sink, &ev).await);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("\"type\":\"upstream.peer_down\"") && text.trim_end().ends_with("upstream.peer_down"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
