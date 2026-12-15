//! OpenTelemetry: request traces (W3C Trace Context) and optional metrics, exported with OTLP over HTTP
//! (`application/x-protobuf`) or gRPC. No SDK dependency: the few OTLP messages are encoded here.
//!
//! http level:
//! - `otel_exporter <endpoint> [protocol=http|grpc] [interval=<time>] [batch_size=<n>] [queue=<n>]
//!   [timeout=<time>] [header=<Name>:<value>]… [metrics=on|off] [metrics_interval=<time>];`
//!   `<endpoint>`: `http(s)://host:port[/prefix]`; HTTP posts to `<prefix>/v1/traces` and `/v1/metrics`. Default
//!   protocol: grpc for port 4317, else http.
//! - `otel_service_name <name>;` (default `hitechcloud-edge`), `otel_resource_attr <name> <value>;`
//!
//! http, server, location:
//! - `otel_trace on | off | <template>;` — trace the requests of the scope (a template is true unless "" or "0");
//! - `otel_trace_context ignore | extract | inject | propagate;` — use the client's `traceparent` as parent
//!   (extract), send the edge's context to the upstream (inject), or both (default ignore);
//! - `otel_sample_ratio <0..1>;` — share of new traces recorded (default 1). A trace continued from a client
//!   follows the client's sampled flag.
//! - `otel_span_name <template>;` (default `<method> <location>`), `otel_span_attr <name> <template>;`
//!
//! Each traced request gives a SERVER span, plus a CLIENT span per proxied request. Variables: `$otel_trace_id`,
//! `$otel_span_id`, `$otel_parent_id`, `$otel_parent_sampled`. Spans are queued (bounded: extra spans are dropped
//! and counted) and sent by a background thread every `interval` or `batch_size` spans.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::engine::vars::Template;

pub static SPANS_EXPORTED: AtomicU64 = AtomicU64::new(0);
pub static SPANS_DROPPED: AtomicU64 = AtomicU64::new(0);
pub static EXPORT_FAILURES: AtomicU64 = AtomicU64::new(0);

// --- protobuf encoding --------------------------------------------------------------------------------------------

/// Minimal protobuf writer (the OTLP messages need varint, fixed64, length-delimited fields).
#[derive(Default)]
pub struct Pb(pub Vec<u8>);

impl Pb {
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }
    fn tag(&mut self, field: u32, wire: u8) {
        self.varint(((field as u64) << 3) | wire as u64);
    }
    pub fn uint(&mut self, field: u32, v: u64) {
        if v != 0 {
            self.tag(field, 0);
            self.varint(v);
        }
    }
    pub fn bool(&mut self, field: u32, v: bool) {
        if v {
            self.tag(field, 0);
            self.varint(1);
        }
    }
    pub fn fixed64(&mut self, field: u32, v: u64) {
        self.tag(field, 1);
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn fixed32(&mut self, field: u32, v: u32) {
        self.tag(field, 5);
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn bytes(&mut self, field: u32, v: &[u8]) {
        self.tag(field, 2);
        self.varint(v.len() as u64);
        self.0.extend_from_slice(v);
    }
    pub fn str(&mut self, field: u32, v: &str) {
        self.bytes(field, v.as_bytes());
    }
    pub fn msg(&mut self, field: u32, f: impl FnOnce(&mut Pb)) {
        let mut inner = Pb::default();
        f(&mut inner);
        self.bytes(field, &inner.0);
    }
}

/// Attribute value.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    Int(i64),
}

fn key_value(pb: &mut Pb, field: u32, k: &str, v: &Val) {
    pb.msg(field, |kv| {
        kv.str(1, k);
        kv.msg(2, |any| match v {
            Val::Str(s) => any.str(1, s),
            Val::Int(i) => {
                any.tag(3, 0);
                any.varint(*i as u64);
            }
        });
    });
}

// --- spans --------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SpanData {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: Option<[u8; 8]>,
    pub trace_state: String,
    pub name: String,
    /// 2 = SERVER, 3 = CLIENT
    pub kind: u64,
    pub start: SystemTime,
    pub end: SystemTime,
    pub attrs: Vec<(String, Val)>,
    pub error: bool,
}

fn nanos(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

/// ExportTraceServiceRequest with one resource and one scope.
pub fn encode_traces(resource: &[(String, Val)], spans: &[SpanData]) -> Vec<u8> {
    let mut pb = Pb::default();
    pb.msg(1, |rs| {
        rs.msg(1, |r| {
            for (k, v) in resource {
                key_value(r, 1, k, v);
            }
        });
        rs.msg(2, |ss| {
            ss.msg(1, |scope| {
                scope.str(1, "hitechcloud-edge");
                scope.str(2, env!("CARGO_PKG_VERSION"));
            });
            for s in spans {
                ss.msg(2, |sp| {
                    sp.bytes(1, &s.trace_id);
                    sp.bytes(2, &s.span_id);
                    if !s.trace_state.is_empty() {
                        sp.str(3, &s.trace_state);
                    }
                    if let Some(p) = &s.parent {
                        sp.bytes(4, p);
                    }
                    sp.str(5, &s.name);
                    sp.uint(6, s.kind);
                    sp.fixed64(7, nanos(s.start));
                    sp.fixed64(8, nanos(s.end));
                    for (k, v) in &s.attrs {
                        key_value(sp, 9, k, v);
                    }
                    sp.msg(15, |st| st.uint(3, if s.error { 2 } else { 0 }));
                    // flags: sampled (the parent's remote flag is not tracked)
                    sp.fixed32(16, 0x100 | 1);
                });
            }
        });
    });
    pb.0
}

/// ExportMetricsServiceRequest: request counters by status class, in-flight requests, latency histogram.
pub fn encode_metrics(resource: &[(String, Val)], start: SystemTime) -> Vec<u8> {
    use crate::metrics::{ACTIVE, BUCKETS, LATENCY, REQUESTS, STATUS};
    let (t0, now) = (nanos(start), nanos(SystemTime::now()));
    let mut pb = Pb::default();
    pb.msg(1, |rm| {
        rm.msg(1, |r| {
            for (k, v) in resource {
                key_value(r, 1, k, v);
            }
        });
        rm.msg(2, |sm| {
            sm.msg(1, |scope| {
                scope.str(1, "hitechcloud-edge");
                scope.str(2, env!("CARGO_PKG_VERSION"));
            });
            sm.msg(2, |m| {
                m.str(1, "hitechcloud_edge.requests");
                m.str(2, "Requests served, by status class");
                m.str(3, "{request}");
                m.msg(7, |sum| {
                    for (i, c) in STATUS.iter().enumerate().skip(1) {
                        sum.msg(1, |dp| {
                            dp.fixed64(2, t0);
                            dp.fixed64(3, now);
                            dp.tag(6, 1);
                            dp.0.extend_from_slice(&(c.load(Ordering::Relaxed) as i64).to_le_bytes());
                            key_value(dp, 7, "http.response.status_class", &Val::Str(format!("{i}xx")));
                        });
                    }
                    sum.uint(2, 2); // cumulative
                    sum.bool(3, true);
                });
            });
            sm.msg(2, |m| {
                m.str(1, "hitechcloud_edge.active_requests");
                m.str(3, "{request}");
                m.msg(5, |g| {
                    g.msg(1, |dp| {
                        dp.fixed64(3, now);
                        dp.tag(6, 1);
                        dp.0.extend_from_slice(&(ACTIVE.load(Ordering::Relaxed) as i64).to_le_bytes());
                    });
                });
            });
            sm.msg(2, |m| {
                m.str(1, "hitechcloud_edge.request.duration");
                m.str(3, "ms");
                m.msg(9, |h| {
                    h.msg(1, |dp| {
                        dp.fixed64(2, t0);
                        dp.fixed64(3, now);
                        dp.fixed64(4, REQUESTS.load(Ordering::Relaxed));
                        let mut counts = Pb::default();
                        for c in &LATENCY {
                            counts.0.extend_from_slice(&c.load(Ordering::Relaxed).to_le_bytes());
                        }
                        dp.bytes(6, &counts.0);
                        let mut bounds = Pb::default();
                        for b in &BUCKETS[..BUCKETS.len() - 1] {
                            bounds.0.extend_from_slice(&(*b as f64).to_le_bytes());
                        }
                        dp.bytes(7, &bounds.0);
                    });
                    h.uint(2, 2);
                });
            });
        });
    });
    pb.0
}

// --- exporter -----------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http,
    Grpc,
}

#[derive(Debug, Clone)]
pub struct ExporterConf {
    pub endpoint: String,
    pub protocol: Protocol,
    pub interval: Duration,
    pub batch_size: usize,
    pub queue: usize,
    pub timeout: Duration,
    pub headers: Vec<(String, String)>,
    pub metrics: bool,
    pub metrics_interval: Duration,
    pub resource: Vec<(String, Val)>,
}

impl ExporterConf {
    /// From the http-level directives; None without `otel_exporter`.
    pub fn parse(http: &[crate::conf::parse::Directive]) -> Result<Option<ExporterConf>, String> {
        let Some(d) = http.iter().rev().find(|d| d.name == "otel_exporter") else { return Ok(None) };
        let at = d.at();
        let endpoint = d.arg(0).ok_or_else(|| format!("otel_exporter without endpoint in {at}"))?.trim_end_matches('/').to_string();
        let uri: http::Uri = endpoint.parse().map_err(|_| format!("invalid endpoint \"{endpoint}\" in {at}"))?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none() {
            return Err(format!("invalid endpoint \"{endpoint}\" in {at} (http:// or https:// with a host)"));
        }
        let time = |v: &str| crate::proxy::upstream::parse_time(v).filter(|t| !t.is_zero()).ok_or_else(|| format!("invalid time \"{v}\" in {at}"));
        let num = |v: &str| v.parse::<usize>().ok().filter(|n| *n > 0).ok_or_else(|| format!("invalid number \"{v}\" in {at}"));
        let mut c = ExporterConf {
            protocol: if uri.port_u16() == Some(4317) { Protocol::Grpc } else { Protocol::Http },
            endpoint,
            interval: Duration::from_secs(5),
            batch_size: 512,
            queue: 8192,
            timeout: Duration::from_secs(10),
            headers: Vec::new(),
            metrics: false,
            metrics_interval: Duration::from_secs(30),
            resource: Vec::new(),
        };
        for a in &d.args[1..] {
            let (k, v) = a.split_once('=').ok_or_else(|| format!("invalid parameter \"{a}\" in {at}"))?;
            match k {
                "protocol" => {
                    c.protocol = match v {
                        "http" | "http/protobuf" => Protocol::Http,
                        "grpc" => Protocol::Grpc,
                        _ => return Err(format!("invalid protocol \"{v}\" in {at} (http or grpc)")),
                    }
                }
                "interval" => c.interval = time(v)?,
                "batch_size" => c.batch_size = num(v)?,
                "queue" => c.queue = num(v)?,
                "timeout" => c.timeout = time(v)?,
                "metrics" => c.metrics = v == "on",
                "metrics_interval" => c.metrics_interval = time(v)?,
                "header" => {
                    let (n, val) = v.split_once(':').ok_or_else(|| format!("invalid header \"{v}\" in {at} (Name:value)"))?;
                    http::HeaderName::from_bytes(n.trim().as_bytes()).map_err(|_| format!("invalid header name \"{n}\" in {at}"))?;
                    c.headers.push((n.trim().to_string(), val.trim().to_string()));
                }
                _ => return Err(format!("invalid parameter \"{a}\" in {at}")),
            }
        }
        let service = http.iter().rev().find(|d| d.name == "otel_service_name").and_then(|d| d.arg(0)).unwrap_or("hitechcloud-edge");
        c.resource.push(("service.name".into(), Val::Str(service.into())));
        c.resource.push(("service.version".into(), Val::Str(env!("CARGO_PKG_VERSION").into())));
        c.resource.push(("telemetry.sdk.name".into(), Val::Str("hitechcloud-edge".into())));
        c.resource.push(("telemetry.sdk.language".into(), Val::Str("rust".into())));
        if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
            c.resource.push(("host.name".into(), Val::Str(h.trim().into())));
        }
        for r in http.iter().filter(|d| d.name == "otel_resource_attr") {
            let (Some(k), Some(v)) = (r.arg(0), r.arg(1)) else { return Err(format!("invalid number of arguments in \"otel_resource_attr\" in {}", r.at())) };
            c.resource.retain(|(n, _)| n != k);
            c.resource.push((k.into(), Val::Str(v.into())));
        }
        Ok(Some(c))
    }

    fn url(&self, signal: &str) -> String {
        match self.protocol {
            Protocol::Http => format!("{}/v1/{signal}", self.endpoint),
            Protocol::Grpc => {
                let svc = if signal == "traces" { "trace.v1.TraceService" } else { "metrics.v1.MetricsService" };
                format!("{}/opentelemetry.proto.collector.{svc}/Export", self.endpoint)
            }
        }
    }
}

/// Export failures are logged at most once a minute (the counter has them all).
fn warn_limited(last: &mut Option<std::time::Instant>, msg: std::fmt::Arguments) {
    if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
        *last = Some(std::time::Instant::now());
        log::warn!("{msg}");
    }
}

/// Queue of finished spans and the background export thread.
#[derive(Debug)]
pub struct Exporter {
    tx: mpsc::SyncSender<SpanData>,
}

impl Exporter {
    pub fn start(c: ExporterConf) -> Arc<Exporter> {
        let (tx, rx) = mpsc::sync_channel::<SpanData>(c.queue);
        let spawned = std::thread::Builder::new().name("otel-export".into()).spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    log::error!("otel exporter: {e}");
                    return;
                }
            };
            rt.block_on(run(c, rx));
        });
        if let Err(e) = spawned {
            log::error!("otel exporter thread: {e}");
        }
        Arc::new(Exporter { tx })
    }

    pub fn push(&self, s: SpanData) {
        if self.tx.try_send(s).is_err() {
            SPANS_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn run(c: ExporterConf, rx: mpsc::Receiver<SpanData>) {
    let started = SystemTime::now();
    let mut batch: Vec<SpanData> = Vec::new();
    let mut last_flush = std::time::Instant::now();
    let mut last_metrics = std::time::Instant::now();
    let mut last_warn: Option<std::time::Instant> = None;
    loop {
        // drain without blocking the runtime for long
        let mut closed = false;
        loop {
            match rx.try_recv() {
                Ok(s) => {
                    batch.push(s);
                    if batch.len() >= c.batch_size {
                        break;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    closed = true;
                    break;
                }
            }
        }
        if !batch.is_empty() && (batch.len() >= c.batch_size || last_flush.elapsed() >= c.interval || closed) {
            let spans = std::mem::take(&mut batch);
            let n = spans.len() as u64;
            match post(&c, "traces", encode_traces(&c.resource, &spans)).await {
                Ok(()) => {
                    SPANS_EXPORTED.fetch_add(n, Ordering::Relaxed);
                }
                Err(e) => {
                    EXPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
                    SPANS_DROPPED.fetch_add(n, Ordering::Relaxed);
                    warn_limited(&mut last_warn, format_args!("otel export: {e}"));
                }
            }
            last_flush = std::time::Instant::now();
        } else if batch.is_empty() {
            last_flush = std::time::Instant::now();
        }
        if c.metrics && last_metrics.elapsed() >= c.metrics_interval {
            last_metrics = std::time::Instant::now();
            if let Err(e) = post(&c, "metrics", encode_metrics(&c.resource, started)).await {
                EXPORT_FAILURES.fetch_add(1, Ordering::Relaxed);
                warn_limited(&mut last_warn, format_args!("otel metrics export: {e}"));
            }
        }
        if closed {
            return;
        }
        if batch.len() < c.batch_size {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

async fn post(c: &ExporterConf, signal: &str, msg: Vec<u8>) -> Result<(), String> {
    let (client, body, ct) = match c.protocol {
        Protocol::Http => (crate::httpc::client()?, msg, "application/x-protobuf"),
        Protocol::Grpc => {
            let mut framed = Vec::with_capacity(msg.len() + 5);
            framed.push(0);
            framed.extend_from_slice(&(msg.len() as u32).to_be_bytes());
            framed.extend_from_slice(&msg);
            (crate::httpc::h2_client()?, framed, "application/grpc")
        }
    };
    let mut b = http::Request::post(c.url(signal)).header("content-type", ct).header("user-agent", concat!("hitechcloud-edge/", env!("CARGO_PKG_VERSION")));
    if c.protocol == Protocol::Grpc {
        b = b.header("te", "trailers");
    }
    for (n, v) in &c.headers {
        b = b.header(n.as_str(), v.as_str());
    }
    let req = b.body(http_body_util::Full::new(bytes::Bytes::from(body))).map_err(|e| e.to_string())?;
    let r = crate::httpc::send(client, req, c.timeout, 1 << 20).await?;
    if r.status != 200 {
        return Err(format!("{} answered {}", crate::httpc::redact(&c.url(signal)), r.status));
    }
    if c.protocol == Protocol::Grpc {
        let status =
            r.trailers.as_ref().and_then(|t| t.get("grpc-status")).or_else(|| r.headers.get("grpc-status")).and_then(|v| v.to_str().ok()).unwrap_or("0");
        if status != "0" {
            let m =
                r.trailers.as_ref().and_then(|t| t.get("grpc-message")).or_else(|| r.headers.get("grpc-message")).and_then(|v| v.to_str().ok()).unwrap_or("");
            return Err(format!("gRPC status {status} {m}"));
        }
    }
    Ok(())
}

// --- per-request trace context ------------------------------------------------------------------------------------

fn random_bytes<const N: usize>() -> [u8; N] {
    use std::cell::Cell;
    use std::hash::{BuildHasher, Hasher};
    thread_local! {
        static S: Cell<u64> = Cell::new(std::collections::hash_map::RandomState::new().build_hasher().finish() | 1);
    }
    let mut out = [0u8; N];
    for chunk in out.chunks_mut(8) {
        let v = S.with(|s| {
            // xorshift64*
            let mut x = s.get();
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            s.set(x);
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        });
        chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
    }
    if out.iter().all(|b| *b == 0) {
        out[N - 1] = 1;
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut o = [0u8; N];
    for (i, x) in o.iter_mut().enumerate() {
        *x = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(o)
}

/// `traceparent` (version 00 rules; higher versions read the same leading fields): trace id, parent id, sampled.
pub fn parse_traceparent(v: &str) -> Option<([u8; 16], [u8; 8], bool)> {
    let p: Vec<&str> = v.trim().split('-').collect();
    if p.len() < 4 || p[0].len() != 2 || p[0] == "ff" || (p[0] == "00" && p.len() != 4) {
        return None;
    }
    let trace: [u8; 16] = unhex(p[1])?;
    let parent: [u8; 8] = unhex(p[2])?;
    let flags = u8::from_str_radix(p[3].get(..2)?, 16).ok()?;
    if trace == [0; 16] || parent == [0; 8] {
        return None;
    }
    Some((trace, parent, flags & 1 == 1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Context {
    Ignore,
    Extract,
    Inject,
    Propagate,
}

/// Trace state of one request.
#[derive(Debug, Clone)]
pub struct Trace {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: Option<[u8; 8]>,
    pub parent_sampled: bool,
    pub sampled: bool,
    pub trace_state: String,
    inject: bool,
    start: SystemTime,
    name: String,
    attrs: Vec<(String, Val)>,
    /// CLIENT spans: (span id, start)
    upstream: Vec<([u8; 8], SystemTime)>,
}

fn context_of(ctx: &mut Ctx, scope: &Scope) -> Context {
    match scope.first(ctx, "otel_trace_context").and_then(|d| d.arg(0)) {
        Some("extract") => Context::Extract,
        Some("inject") => Context::Inject,
        Some("propagate") => Context::Propagate,
        _ => Context::Ignore,
    }
}

/// Starts the trace of the request once, when the scope traces it (`otel_trace`).
pub fn start(ctx: &mut Ctx, scope: &Scope) {
    if ctx.otel.is_some() || ctx.rt.otel.is_none() {
        return;
    }
    let Some(v) = scope.first(ctx, "otel_trace").and_then(|d| d.arg(0)).map(str::to_string) else { return };
    let on = match v.as_str() {
        "on" => true,
        "off" => false,
        t => {
            let e = Template::new(t).eval(ctx);
            !(e.is_empty() || e == "0")
        }
    };
    if !on {
        return;
    }
    let cx = context_of(ctx, scope);
    let incoming = if matches!(cx, Context::Extract | Context::Propagate) { ctx.req.header("traceparent").and_then(parse_traceparent) } else { None };
    let ratio: f64 = scope.first(ctx, "otel_sample_ratio").and_then(|d| d.arg(0)).and_then(|v| v.parse().ok()).unwrap_or(1.0);
    let (trace_id, parent, parent_sampled, sampled) = match incoming {
        Some((t, p, s)) => (t, Some(p), s, s),
        None => {
            let t = random_bytes::<16>();
            let draw = u64::from_le_bytes(t[8..].try_into().unwrap_or([0; 8])) as f64 / u64::MAX as f64;
            (t, None, false, ratio >= 1.0 || draw < ratio)
        }
    };
    let trace_state = if incoming.is_some() { ctx.req.header("tracestate").unwrap_or("").chars().take(512).collect() } else { String::new() };
    let route = scope.location().map(|l| l.pattern.clone()).unwrap_or_default();
    let name = match scope.first(ctx, "otel_span_name").and_then(|d| d.arg(0)).map(str::to_string) {
        Some(t) => Template::new(&t).eval(ctx),
        None if route.is_empty() => ctx.method.clone(),
        None => format!("{} {route}", ctx.method),
    };
    let mut attrs = Vec::new();
    for d in scope.get(ctx, "otel_span_attr").into_iter().cloned().collect::<Vec<_>>() {
        if let (Some(k), Some(v)) = (d.arg(0), d.arg(1)) {
            attrs.push((k.to_string(), Val::Str(Template::new(v).eval(ctx))));
        }
    }
    if !route.is_empty() {
        attrs.push(("http.route".into(), Val::Str(route)));
    }
    ctx.otel = Some(Box::new(Trace {
        trace_id,
        span_id: random_bytes::<8>(),
        parent,
        parent_sampled,
        sampled,
        trace_state,
        inject: matches!(cx, Context::Inject | Context::Propagate),
        start: ctx.req.started_wall,
        name,
        attrs,
        upstream: Vec::new(),
    }));
}

/// The `traceparent` to send upstream (a new CLIENT span), when the scope injects the context.
pub fn upstream_traceparent(ctx: &mut Ctx) -> Option<(String, String)> {
    let t = ctx.otel.as_mut()?;
    if !t.inject {
        return None;
    }
    let id = random_bytes::<8>();
    t.upstream.push((id, SystemTime::now()));
    Some((format!("00-{}-{}-{:02x}", hex(&t.trace_id), hex(&id), t.sampled as u8), t.trace_state.clone()))
}

/// Request variables of the trace.
pub fn var(ctx: &Ctx, name: &str) -> Option<String> {
    let t = ctx.otel.as_ref();
    Some(match name {
        "otel_trace_id" => t.map(|t| hex(&t.trace_id)).unwrap_or_default(),
        "otel_span_id" => t.map(|t| hex(&t.span_id)).unwrap_or_default(),
        "otel_parent_id" => t.and_then(|t| t.parent).map(|p| hex(&p)).unwrap_or_default(),
        "otel_parent_sampled" => t.map(|t| if t.parent.is_some() && t.parent_sampled { "1" } else { "0" }).unwrap_or("0").to_string(),
        _ => return None,
    })
}

/// Ends the request's spans and queues them (sampled traces only).
pub fn finish(ctx: &mut Ctx) {
    let Some(t) = ctx.otel.take() else { return };
    let Some(exp) = ctx.rt.otel.clone() else { return };
    if !t.sampled {
        return;
    }
    let end = SystemTime::now();
    let status = ctx.resp.status;
    let mut attrs = t.attrs;
    attrs.push(("http.request.method".into(), Val::Str(ctx.method.clone())));
    attrs.push(("url.path".into(), Val::Str(ctx.req.request_uri.split('?').next().unwrap_or("").to_string())));
    attrs.push(("url.scheme".into(), Val::Str(ctx.scheme().to_string())));
    attrs.push(("server.address".into(), Val::Str(ctx.host.clone())));
    attrs.push(("client.address".into(), Val::Str(ctx.remote.ip().to_string())));
    attrs.push(("network.protocol.version".into(), Val::Str(ctx.req.protocol.trim_start_matches("HTTP/").trim_end_matches(".0").to_string())));
    attrs.push(("http.response.status_code".into(), Val::Int(status as i64)));
    if let Some(ua) = ctx.req.header("user-agent") {
        attrs.push(("user_agent.original".into(), Val::Str(ua.chars().take(256).collect())));
    }
    let upstream_addr = ctx.resp.upstream_addr.clone().unwrap_or_default();
    let upstream_status = ctx.resp.upstream_status.clone().unwrap_or_default();
    for (i, (id, start)) in t.upstream.iter().enumerate() {
        let addr = upstream_addr.split(", ").nth(i).unwrap_or("").to_string();
        let st = upstream_status.split(", ").nth(i).and_then(|s| s.parse::<i64>().ok());
        let mut a = vec![("server.address".to_string(), Val::Str(addr)), ("http.request.method".to_string(), Val::Str(ctx.method.clone()))];
        if let Some(s) = st {
            a.push(("http.response.status_code".into(), Val::Int(s)));
        }
        exp.push(SpanData {
            trace_id: t.trace_id,
            span_id: *id,
            parent: Some(t.span_id),
            trace_state: t.trace_state.clone(),
            name: format!("{} upstream", ctx.method),
            kind: 3,
            start: *start,
            end,
            attrs: a,
            error: st.is_none_or(|s| s >= 500),
        });
    }
    exp.push(SpanData {
        trace_id: t.trace_id,
        span_id: t.span_id,
        parent: t.parent,
        trace_state: t.trace_state,
        name: t.name,
        kind: 2,
        start: t.start,
        end,
        attrs,
        error: status >= 500,
    });
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Minimal protobuf reader for the tests: (field, wire type, value bytes or varint).
    pub fn fields(mut b: &[u8]) -> Vec<(u32, u8, Vec<u8>, u64)> {
        fn varint(b: &mut &[u8]) -> u64 {
            let mut v = 0u64;
            let mut shift = 0;
            loop {
                let x = b[0];
                *b = &b[1..];
                v |= ((x & 0x7f) as u64) << shift;
                if x < 0x80 {
                    return v;
                }
                shift += 7;
            }
        }
        let mut out = Vec::new();
        while !b.is_empty() {
            let tag = varint(&mut b);
            let (field, wire) = ((tag >> 3) as u32, (tag & 7) as u8);
            match wire {
                0 => {
                    let v = varint(&mut b);
                    out.push((field, wire, Vec::new(), v));
                }
                1 => {
                    out.push((field, wire, b[..8].to_vec(), u64::from_le_bytes(b[..8].try_into().unwrap())));
                    b = &b[8..];
                }
                5 => {
                    out.push((field, wire, b[..4].to_vec(), u32::from_le_bytes(b[..4].try_into().unwrap()) as u64));
                    b = &b[4..];
                }
                2 => {
                    let n = varint(&mut b) as usize;
                    out.push((field, wire, b[..n].to_vec(), 0));
                    b = &b[n..];
                }
                w => panic!("wire type {w}"),
            }
        }
        out
    }

    fn get(b: &[u8], path: &[u32]) -> Vec<Vec<u8>> {
        let mut cur = vec![b.to_vec()];
        for f in path {
            cur = cur.iter().flat_map(|m| fields(m).into_iter().filter(|x| x.0 == *f).map(|x| x.2)).collect();
        }
        cur
    }

    #[test]
    fn traceparent_parsing() {
        let (t, p, s) = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
        assert_eq!(hex(&t), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(hex(&p), "00f067aa0ba902b7");
        assert!(s);
        assert!(parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none());
        assert!(parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none());
        assert!(parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_none(), "uppercase");
        assert!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-x").is_none());
        let (_, _, s) = parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-future").unwrap();
        assert!(!s);
    }

    #[test]
    fn otlp_trace_encoding() {
        let span = SpanData {
            trace_id: [1; 16],
            span_id: [2; 8],
            parent: Some([3; 8]),
            trace_state: String::new(),
            name: "GET /api/".into(),
            kind: 2,
            start: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
            end: SystemTime::UNIX_EPOCH + Duration::from_secs(2),
            attrs: vec![("http.response.status_code".into(), Val::Int(200))],
            error: false,
        };
        let b = encode_traces(&[("service.name".into(), Val::Str("edge".into()))], &[span]);
        let spans = get(&b, &[1, 2, 2]);
        assert_eq!(spans.len(), 1);
        let f = fields(&spans[0]);
        assert_eq!(f.iter().find(|x| x.0 == 1).unwrap().2, vec![1u8; 16]);
        assert_eq!(f.iter().find(|x| x.0 == 4).unwrap().2, vec![3u8; 8]);
        assert_eq!(f.iter().find(|x| x.0 == 5).unwrap().2, b"GET /api/".to_vec());
        assert_eq!(f.iter().find(|x| x.0 == 6).unwrap().3, 2);
        assert_eq!(f.iter().find(|x| x.0 == 7).unwrap().3, 1_000_000_000);
        let res_attr = get(&b, &[1, 1, 1, 1]);
        assert_eq!(res_attr[0], b"service.name".to_vec());
        let attr_val = get(&spans[0], &[9, 2]);
        assert_eq!(fields(&attr_val[0])[0].3, 200);
    }

    #[test]
    fn exporter_directive() {
        let ds = crate::conf::parse::parse_text(
            "otel_exporter http://collector:4317 batch_size=10 header=X-Token:abc metrics=on; otel_service_name api; otel_resource_attr deployment.environment prod;",
            "t",
            std::path::Path::new("/tmp"),
        )
        .unwrap();
        let c = ExporterConf::parse(&ds).unwrap().unwrap();
        assert_eq!(c.protocol, Protocol::Grpc);
        assert_eq!(c.url("traces"), "http://collector:4317/opentelemetry.proto.collector.trace.v1.TraceService/Export");
        assert_eq!(c.batch_size, 10);
        assert!(c.metrics);
        assert!(c.resource.contains(&("service.name".into(), Val::Str("api".into()))));
        assert!(c.resource.contains(&("deployment.environment".into(), Val::Str("prod".into()))));
        let h = crate::conf::parse::parse_text("otel_exporter https://otlp.example.com/otlp/;", "t", std::path::Path::new("/tmp")).unwrap();
        assert_eq!(ExporterConf::parse(&h).unwrap().unwrap().url("metrics"), "https://otlp.example.com/otlp/v1/metrics");
        let bad = crate::conf::parse::parse_text("otel_exporter collector:4317;", "t", std::path::Path::new("/tmp")).unwrap();
        assert!(ExporterConf::parse(&bad).is_err());
    }
}
