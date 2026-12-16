//! Counters for stub_status and the Prometheus endpoint (RPS, latency histogram, status classes, upstream state).

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use pingora::proxy::Session;

use crate::content::Outcome;
use crate::engine::phase::Scope;
use crate::engine::request::Ctx;
use crate::proxy::pass::finish_headers;

pub static ACCEPTS: AtomicU64 = AtomicU64::new(0);
pub static ACTIVE: AtomicU64 = AtomicU64::new(0);
pub static REQUESTS: AtomicU64 = AtomicU64::new(0);
pub static WRITING: AtomicU64 = AtomicU64::new(0);
/// Latency buckets (ms upper bounds) for P50/P99.
pub const BUCKETS: [u64; 16] = [1, 2, 5, 10, 20, 50, 100, 200, 300, 500, 1000, 2000, 5000, 10000, 30000, u64::MAX];
pub static LATENCY: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
pub static STATUS: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// Readiness (`/readyz`): set once the server runs (cache index loaded), cleared when a graceful shutdown or a
/// hand-over to a new process starts (after SIGTERM the listeners stop accepting at once: use a preStop delay so
/// endpoints are removed first).
pub static READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn observe(status: u16, ms: u64) {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    let i = BUCKETS.iter().position(|b| ms <= *b).unwrap_or(15);
    LATENCY[i].fetch_add(1, Ordering::Relaxed);
    STATUS[(status / 100).min(5) as usize].fetch_add(1, Ordering::Relaxed);
}

/// Quantile estimate (upper bucket bound, ms) from the histogram.
pub fn quantile(q: f64) -> u64 {
    let counts: Vec<u64> = LATENCY.iter().map(|a| a.load(Ordering::Relaxed)).collect();
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return 0;
    }
    let want = (total as f64 * q).ceil() as u64;
    let mut acc = 0;
    for (i, c) in counts.iter().enumerate() {
        acc += c;
        if acc >= want {
            return BUCKETS[i];
        }
    }
    BUCKETS[15]
}

/// classic stub_status output.
pub async fn stub_status(ctx: &mut Ctx, scope: &Scope, session: &mut Session) -> Result<Outcome> {
    let active = ACTIVE.load(Ordering::Relaxed);
    let writing = WRITING.load(Ordering::Relaxed).max(1);
    let body = format!(
        "Active connections: {active} \nserver accepts handled requests\n {a} {a} {r} \nReading: 0 Writing: {writing} Waiting: {w} \n",
        a = ACCEPTS.load(Ordering::Relaxed),
        r = REQUESTS.load(Ordering::Relaxed),
        w = active.saturating_sub(writing),
    );
    let mut resp = ResponseHeader::build(200, None)?;
    resp.insert_header("Content-Type", "text/plain")?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    finish_headers(ctx, scope, &mut resp);
    resp.insert_header("Cache-Control", "no-cache")?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from(body)), true).await?;
    Ok(Outcome::Done)
}

// ---------------------------------------------------------------------------------------------------------------
// Prometheus exposition (text format 0.0.4) on the admin listener (`--metrics 127.0.0.1:9180`).

pub static TLS_PQ: AtomicU64 = AtomicU64::new(0);
pub static TLS_CLASSIC: AtomicU64 = AtomicU64::new(0);
pub static TLS13: AtomicU64 = AtomicU64::new(0);
pub static TLS12: AtomicU64 = AtomicU64::new(0);
pub static BYTES_SENT: AtomicU64 = AtomicU64::new(0);
pub static UPSTREAM_ERRORS: AtomicU64 = AtomicU64::new(0);
/// `auth_request` subrequest results: allowed (2xx), denied (401/403), error (anything else).
pub static AUTH_REQUESTS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

pub fn auth_request(status: u16) {
    let i = match status {
        200..=299 => 0,
        401 | 403 => 1,
        _ => 2,
    };
    AUTH_REQUESTS[i].fetch_add(1, Ordering::Relaxed);
}

/// `grpc_pass` calls by `grpc-status` (0..=16, then "unknown": no status seen, e.g. the client cancelled).
pub static GRPC: [AtomicU64; 18] = [const { AtomicU64::new(0) }; 18];

pub fn grpc_request(status: Option<u8>) {
    let i = status.map(usize::from).filter(|s| *s <= 16).unwrap_or(17);
    GRPC[i].fetch_add(1, Ordering::Relaxed);
}

/// Per-request TLS accounting (first request of a connection is enough for ratios).
pub fn observe_tls(protocol: &str, group: Option<&str>) {
    match protocol {
        "TLSv1.3" => TLS13.fetch_add(1, Ordering::Relaxed),
        "TLSv1.2" => TLS12.fetch_add(1, Ordering::Relaxed),
        _ => 0,
    };
    match group {
        Some(g) if g.contains("MLKEM") => TLS_PQ.fetch_add(1, Ordering::Relaxed),
        Some(_) => TLS_CLASSIC.fetch_add(1, Ordering::Relaxed),
        None => 0,
    };
}

fn proc_self() -> (f64, u64, u64) {
    // utime+stime (s), RSS bytes, open fds.
    let tick = 100.0;
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit_once(')').map(|x| x.1).unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    let cpu = f.get(11).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) + f.get(12).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    let rss_pages = f.get(21).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let fds = std::fs::read_dir("/proc/self/fd").map(|d| d.count() as u64).unwrap_or(0);
    (cpu / tick, rss_pages * 4096, fds)
}

pub fn prometheus(rt: &crate::engine::Runtime) -> String {
    use std::fmt::Write;
    let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let mut o = String::with_capacity(8192);
    let _ = writeln!(
        o,
        "# HELP hitechcloud_edge_requests_total Requests completed.\n# TYPE hitechcloud_edge_requests_total counter\nhitechcloud_edge_requests_total {}",
        l(&REQUESTS)
    );
    let _ = writeln!(o, "# HELP hitechcloud_edge_responses_total Responses by status class.\n# TYPE hitechcloud_edge_responses_total counter");
    for (i, c) in ["1xx", "1xx", "2xx", "3xx", "4xx", "5xx"].iter().enumerate().skip(1) {
        let _ = writeln!(o, "hitechcloud_edge_responses_total{{class=\"{c}\"}} {}", l(&STATUS[i]));
    }
    let _ = writeln!(o, "# HELP hitechcloud_edge_request_duration_seconds Request duration.\n# TYPE hitechcloud_edge_request_duration_seconds histogram");
    let mut acc = 0;
    for (i, b) in BUCKETS.iter().enumerate() {
        acc += l(&LATENCY[i]);
        let le = if *b == u64::MAX { "+Inf".to_string() } else { format!("{}", *b as f64 / 1000.0) };
        let _ = writeln!(o, "hitechcloud_edge_request_duration_seconds_bucket{{le=\"{le}\"}} {acc}");
    }
    let _ = writeln!(o, "hitechcloud_edge_request_duration_seconds_count {acc}");
    let _ = writeln!(o, "# HELP hitechcloud_edge_request_duration_p99_seconds P99 estimate (bucket bound).\n# TYPE hitechcloud_edge_request_duration_p99_seconds gauge\nhitechcloud_edge_request_duration_p99_seconds {}", quantile(0.99) as f64 / 1000.0);
    let _ = writeln!(o, "# HELP hitechcloud_edge_requests_in_flight Requests being processed.\n# TYPE hitechcloud_edge_requests_in_flight gauge\nhitechcloud_edge_requests_in_flight {}", l(&ACTIVE));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_bytes_sent_total counter\nhitechcloud_edge_bytes_sent_total {}", l(&BYTES_SENT));
    let _ = writeln!(
        o,
        "# HELP hitechcloud_edge_tls_requests_total Requests over TLS by version / key exchange.\n# TYPE hitechcloud_edge_tls_requests_total counter"
    );
    let _ = writeln!(
        o,
        "hitechcloud_edge_tls_requests_total{{version=\"TLSv1.3\"}} {}\nhitechcloud_edge_tls_requests_total{{version=\"TLSv1.2\"}} {}",
        l(&TLS13),
        l(&TLS12)
    );
    let _ = writeln!(
        o,
        "hitechcloud_edge_tls_requests_total{{kx=\"post-quantum\"}} {}\nhitechcloud_edge_tls_requests_total{{kx=\"classical\"}} {}",
        l(&TLS_PQ),
        l(&TLS_CLASSIC)
    );
    let _ = writeln!(
        o,
        "# HELP hitechcloud_edge_proxy_read_ahead_bytes Read-ahead granted to responses in flight (proxy_buffers beyond the default depth).\n# TYPE hitechcloud_edge_proxy_read_ahead_bytes gauge\nhitechcloud_edge_proxy_read_ahead_bytes {}\n# HELP hitechcloud_edge_proxy_read_ahead_limited_total Responses kept at the default depth because proxy_read_ahead_limit was reached.\n# TYPE hitechcloud_edge_proxy_read_ahead_limited_total counter\nhitechcloud_edge_proxy_read_ahead_limited_total {}",
        l(&crate::proxy::pass::READ_AHEAD_RESERVED),
        l(&crate::proxy::pass::READ_AHEAD_LIMITED)
    );
    let _ = writeln!(o, "# TYPE hitechcloud_edge_upstream_errors_total counter\nhitechcloud_edge_upstream_errors_total {}", l(&UPSTREAM_ERRORS));
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_otel_spans_total counter\nhitechcloud_edge_otel_spans_total{{result=\"exported\"}} {}\nhitechcloud_edge_otel_spans_total{{result=\"dropped\"}} {}\n# TYPE hitechcloud_edge_otel_export_failures_total counter\nhitechcloud_edge_otel_export_failures_total {}",
        l(&crate::otel::SPANS_EXPORTED),
        l(&crate::otel::SPANS_DROPPED),
        l(&crate::otel::EXPORT_FAILURES)
    );
    let _ = writeln!(o, "# TYPE hitechcloud_edge_jwt_total counter");
    for (i, r) in ["valid", "missing", "invalid"].iter().enumerate() {
        let _ = writeln!(o, "hitechcloud_edge_jwt_total{{result=\"{r}\"}} {}", l(&crate::mods::jwt::RESULTS[i]));
    }
    let _ = writeln!(
        o,
        "# TYPE hitechcloud_edge_jwks_fetches_total counter\nhitechcloud_edge_jwks_fetches_total{{result=\"ok\"}} {}\nhitechcloud_edge_jwks_fetches_total{{result=\"error\"}} {}",
        l(&crate::mods::jwt::JWKS_FETCHES[0]),
        l(&crate::mods::jwt::JWKS_FETCHES[1])
    );
    crate::mods::crowdsec::prometheus(&mut o);
    crate::mods::challenge::prometheus(&mut o);
    crate::mods::oidc::prometheus(&mut o);
    crate::mods::envoy::prometheus(&mut o);
    let _ = writeln!(o, "# TYPE hitechcloud_edge_auth_requests_total counter");
    for (i, r) in ["allowed", "denied", "error"].iter().enumerate() {
        let _ = writeln!(o, "hitechcloud_edge_auth_requests_total{{result=\"{r}\"}} {}", l(&AUTH_REQUESTS[i]));
    }
    let _ = writeln!(o, "# HELP hitechcloud_edge_grpc_requests_total grpc_pass calls by grpc-status.\n# TYPE hitechcloud_edge_grpc_requests_total counter");
    for (i, a) in GRPC.iter().enumerate() {
        let n = l(a);
        if n > 0 {
            let s = if i == 17 { "unknown".to_string() } else { i.to_string() };
            let _ = writeln!(o, "hitechcloud_edge_grpc_requests_total{{status=\"{s}\"}} {n}");
        }
    }
    let _ = writeln!(o, "# HELP hitechcloud_edge_upstream_peer Upstream peers: requests, errors, active, healthy.\n# TYPE hitechcloud_edge_upstream_peer_requests_total counter");
    let mut ups: Vec<_> = rt.upstreams.named.values().collect();
    ups.sort_by(|a, b| a.name.cmp(&b.name));
    for u in ups {
        let peers = u.peers();
        let _ = writeln!(o, "hitechcloud_edge_upstream_peers{{upstream=\"{}\"}} {}", u.name, peers.len());
        let _ = writeln!(o, "hitechcloud_edge_upstream_info{{upstream=\"{}\",method=\"{}\"}} 1", u.name, u.method.name());
        for p in peers.iter() {
            let lbl = format!("upstream=\"{}\",peer=\"{}\"", u.name, p.label());
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_requests_total{{{lbl}}} {}", l(&p.requests));
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_errors_total{{{lbl}}} {}", l(&p.errors));
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_active{{{lbl}}} {}", l(&p.active));
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_healthy{{{lbl}}} {}", p.healthy.load(Ordering::Relaxed) as u8);
            // selectable now: not down, healthy, outside a passive fail_timeout, below max_conns
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_up{{{lbl}}} {}", p.usable() as u8);
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_backup{{{lbl}}} {}", p.backup as u8);
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_weight{{{lbl}}} {}", p.effective_weight());
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_max_conns{{{lbl}}} {}", p.max_conns);
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_health_checks_total{{{lbl},result=\"ok\"}} {}", l(&p.checks_ok));
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_health_checks_total{{{lbl},result=\"failed\"}} {}", l(&p.checks_failed));
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_header_seconds_sum{{{lbl}}} {:.6}", l(&p.header_us_total) as f64 / 1e6);
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_header_seconds_count{{{lbl}}} {}", l(&p.header_count));
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_header_seconds_avg{{{lbl}}} {:.6}", l(&p.ewma_header_us) as f64 / 1e6);
            let _ = writeln!(o, "hitechcloud_edge_upstream_peer_response_seconds_avg{{{lbl}}} {:.6}", l(&p.ewma_last_us) as f64 / 1e6);
        }
        // proxy_next_upstream: attempts passed to another peer (or a fresh connection) by reason, and retries that a
        // limit (tries / timeout / no peer left) stopped
        for r in crate::proxy::upstream::RetryReason::ALL {
            let _ = writeln!(o, "hitechcloud_edge_upstream_retries_total{{upstream=\"{}\",reason=\"{}\"}} {}", u.name, r.name(), u.retries.retries(r));
        }
        for lim in crate::proxy::pass::Limit::ALL {
            let _ = writeln!(
                o,
                "hitechcloud_edge_upstream_retries_limited_total{{upstream=\"{}\",limit=\"{}\"}} {}",
                u.name,
                lim.name(),
                u.retries.limited_count(lim)
            );
        }
        // `queue`: requests waiting for a peer below max_conns, and those refused (queue full / wait timed out)
        if let Some(q) = &u.queue {
            let n = &u.name;
            let _ = writeln!(o, "hitechcloud_edge_upstream_queue_waiting{{upstream=\"{n}\"}} {}", l(&q.waiting));
            let _ = writeln!(o, "hitechcloud_edge_upstream_queue_rejected_total{{upstream=\"{n}\",reason=\"full\"}} {}", l(&q.overflows));
            let _ = writeln!(o, "hitechcloud_edge_upstream_queue_rejected_total{{upstream=\"{n}\",reason=\"timeout\"}} {}", l(&q.timeouts));
        }
        outlier(&mut o, "upstream", u);
        if let Some(lr) = &u.learn {
            let _ = writeln!(o, "hitechcloud_edge_upstream_sticky_sessions{{upstream=\"{}\",zone=\"{}\"}} {}", u.name, lr.zone, lr.sessions());
        }
    }
    // modules (edge-api): identity, hook calls, direct responses of access hooks, caught panics
    for (i, (id, version, krate, api)) in rt.ext.info.iter().enumerate() {
        let st = &rt.ext.stats[i];
        let m = format!("module=\"{id}\"");
        let _ = writeln!(o, "hitechcloud_edge_module_info{{{m},version=\"{version}\",crate=\"{krate}\",api=\"{api}\"}} 1");
        let _ = writeln!(o, "hitechcloud_edge_module_calls_total{{{m},phase=\"access\"}} {}", l(&st.access_calls));
        let _ = writeln!(o, "hitechcloud_edge_module_calls_total{{{m},phase=\"response_headers\"}} {}", l(&st.header_calls));
        let _ = writeln!(o, "hitechcloud_edge_module_calls_total{{{m},phase=\"request_body\"}} {}", l(&st.body_calls));
        let _ = writeln!(o, "hitechcloud_edge_module_responses_total{{{m}}} {}", l(&st.access_responses));
        let _ = writeln!(o, "hitechcloud_edge_module_panics_total{{{m}}} {}", l(&st.panics));
        let _ = writeln!(o, "hitechcloud_edge_module_calls_total{{{m},phase=\"stream_connect\"}} {}", l(&st.stream_calls));
        let _ = writeln!(o, "hitechcloud_edge_module_stream_rejects_total{{{m}}} {}", l(&st.stream_rejects));
    }
    if let Some(a) = &rt.acme {
        a.metrics(&mut o);
    }
    crate::ocsp::metrics(&mut o);
    let _ = writeln!(o, "# TYPE hitechcloud_edge_cache_requests_total counter");
    let mut zs: Vec<_> = rt.cache_zones.0.values().collect();
    zs.sort_by(|a, b| a.name.cmp(&b.name));
    for z in zs {
        let _ = writeln!(o, "hitechcloud_edge_cache_requests_total{{zone=\"{}\",result=\"hit\"}} {}", z.name, l(&z.hits));
        let _ = writeln!(o, "hitechcloud_edge_cache_requests_total{{zone=\"{}\",result=\"miss\"}} {}", z.name, l(&z.misses));
        let _ = writeln!(o, "hitechcloud_edge_cache_stores_total{{zone=\"{}\"}} {}", z.name, l(&z.stores));
        let _ = writeln!(o, "hitechcloud_edge_cache_bytes{{zone=\"{}\"}} {}", z.name, l(&z.bytes));
        let _ = writeln!(o, "hitechcloud_edge_cache_purged_total{{zone=\"{}\"}} {}", z.name, l(&z.purged));
        let _ = writeln!(o, "hitechcloud_edge_cache_revalidated_total{{zone=\"{}\"}} {}", z.name, l(&z.revalidated));
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_limit_req_total counter");
    let mut lz: Vec<_> = rt.limits.req.values().collect();
    lz.sort_by(|a, b| a.name.cmp(&b.name));
    for z in lz {
        let _ = writeln!(o, "hitechcloud_edge_limit_req_total{{zone=\"{}\",result=\"passed\"}} {}", z.name, l(&z.passed));
        let _ = writeln!(o, "hitechcloud_edge_limit_req_total{{zone=\"{}\",result=\"delayed\"}} {}", z.name, l(&z.delayed));
        let _ = writeln!(o, "hitechcloud_edge_limit_req_total{{zone=\"{}\",result=\"rejected\"}} {}", z.name, l(&z.rejected));
    }
    let shared: Vec<&crate::limit::ReqZone> = rt.limits.req.values().map(|z| z.as_ref()).collect();
    crate::limit_shared::prometheus(&mut o, &shared);
    for z in rt.limits.conn.values() {
        let _ = writeln!(o, "hitechcloud_edge_limit_conn_rejected_total{{zone=\"{}\"}} {}", z.name, l(&z.rejected));
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_waf_transactions_total counter");
    let _ = writeln!(o, "hitechcloud_edge_waf_transactions_total{{result=\"inspected\"}} {}", l(&crate::waf::INSPECTED));
    let _ = writeln!(o, "hitechcloud_edge_waf_transactions_total{{result=\"blocked\"}} {}", l(&crate::waf::BLOCKED));
    let xdp = crate::xdp::counters();
    if !xdp.is_empty() {
        let _ = writeln!(o, "# HELP hitechcloud_edge_xdp_packets_total Packets seen by the XDP layer (count-only, never dropped).");
        let _ = writeln!(o, "# TYPE hitechcloud_edge_xdp_packets_total counter");
        for (k, p, _) in &xdp {
            let _ = writeln!(o, "hitechcloud_edge_xdp_packets_total{{class=\"{k}\"}} {p}");
        }
        let _ = writeln!(o, "# TYPE hitechcloud_edge_xdp_bytes_total counter");
        for (k, _, b) in &xdp {
            let _ = writeln!(o, "hitechcloud_edge_xdp_bytes_total{{class=\"{k}\"}} {b}");
        }
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_firewall_evaluated_total counter");
    let _ = writeln!(o, "hitechcloud_edge_firewall_evaluated_total {}", l(&crate::firewall::EVALUATED));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_firewall_reload_errors_total counter");
    let _ = writeln!(o, "hitechcloud_edge_firewall_reload_errors_total {}", l(&crate::firewall::ERRORS));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_firewall_rule_hits_total counter");
    for r in crate::firewall::rules() {
        let action = match r.action {
            crate::firewall::Action::Block(c) => format!("block={c}"),
            crate::firewall::Action::Log => "log".into(),
            crate::firewall::Action::Allow => "allow".into(),
        };
        let _ = writeln!(o, "hitechcloud_edge_firewall_rule_hits_total{{rule=\"{}\",action=\"{action}\"}} {}", r.id.replace('"', ""), l(&r.hits));
    }
    // name kept from 1.4 (dashboards): the variant cache now holds every coding
    let _ = writeln!(o, "# TYPE hitechcloud_edge_gzip_variant_total counter\nhitechcloud_edge_gzip_variant_total{{result=\"hit\"}} {}\nhitechcloud_edge_gzip_variant_total{{result=\"miss\"}} {}", l(&crate::compress::VARIANT_HITS), l(&crate::compress::VARIANT_MISSES));
    let _ = writeln!(o, "# TYPE hitechcloud_edge_compressed_responses_total counter");
    for c in crate::compress::Coding::ALL {
        let _ = writeln!(o, "hitechcloud_edge_compressed_responses_total{{coding=\"{}\"}} {}", c.token(), l(&crate::compress::COMPRESSED[c as usize]));
    }
    crate::h3::prometheus(&mut o);
    if let Some(st) = &rt.stream {
        crate::stream::metrics(st, &mut o);
        let mut groups: Vec<_> = st.upstreams.named.values().collect();
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        for u in groups {
            for p in u.peers().iter() {
                let lbl = format!("upstream=\"{}\",peer=\"{}\"", u.name, p.label());
                let _ = writeln!(o, "hitechcloud_edge_stream_upstream_peer_sessions_total{{{lbl}}} {}", l(&p.requests));
                let _ = writeln!(o, "hitechcloud_edge_stream_upstream_peer_errors_total{{{lbl}}} {}", l(&p.errors));
                let _ = writeln!(o, "hitechcloud_edge_stream_upstream_peer_active{{{lbl}}} {}", l(&p.active));
                let _ = writeln!(o, "hitechcloud_edge_stream_upstream_peer_up{{{lbl}}} {}", p.usable() as u8);
            }
            outlier(&mut o, "stream_upstream", u);
        }
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_mirror_requests_total counter");
    for r in crate::proxy::mirror::Result::ALL {
        let _ = writeln!(o, "hitechcloud_edge_mirror_requests_total{{result=\"{}\"}} {}", r.name(), crate::proxy::mirror::counted(r));
    }
    crate::events::metrics(&mut o);
    #[cfg(feature = "wasm")]
    crate::mods::wasm::metrics(&mut o);
    let (cpu, rss, fds) = proc_self();
    let _ = writeln!(o, "# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total {cpu}");
    let _ = writeln!(o, "# TYPE process_resident_memory_bytes gauge\nprocess_resident_memory_bytes {rss}");
    let _ = writeln!(o, "# TYPE process_open_fds gauge\nprocess_open_fds {fds}");
    let _ = writeln!(o, "# HELP hitechcloud_edge_ready 1 while the server accepts new traffic (see /readyz).");
    let _ = writeln!(o, "# TYPE hitechcloud_edge_ready gauge\nhitechcloud_edge_ready {}", READY.load(Ordering::Relaxed) as u8);
    let _ = writeln!(o, "# TYPE hitechcloud_edge_build_info gauge\nhitechcloud_edge_build_info{{version=\"{}\"}} 1", env!("CARGO_PKG_VERSION"));
    o
}

/// Admin listener app: /metrics (Prometheus), /healthz (liveness), /readyz (readiness), /status, /xdp/top.
pub struct Admin(pub std::sync::Arc<crate::engine::Runtime>);

#[async_trait::async_trait]
impl pingora::apps::http_app::ServeHttp for Admin {
    async fn response(&self, s: &mut pingora::protocols::http::ServerSession) -> http::Response<Vec<u8>> {
        let path = s.req_header().uri.path().to_string();
        let (code, ct, body) = match path.as_str() {
            "/metrics" => (200, "text/plain; version=0.0.4", prometheus(&self.0)),
            "/healthz" | "/livez" => (200, "text/plain", "ok\n".into()),
            "/readyz" => {
                if READY.load(Ordering::Relaxed) {
                    (200, "text/plain", "ready\n".into())
                } else {
                    (503, "text/plain", "not ready\n".into())
                }
            }
            "/xdp/top" => (200, "application/json", crate::xdp::top_json(50)),
            "/status" => {
                let active = ACTIVE.load(Ordering::Relaxed);
                (
                    200,
                    "text/plain",
                    format!("Active requests: {active}\nrequests {}\np50_ms {}\np99_ms {}\n", REQUESTS.load(Ordering::Relaxed), quantile(0.5), quantile(0.99)),
                )
            }
            _ => (404, "text/plain", "not found\n".into()),
        };
        http::Response::builder()
            .status(code)
            .header("Content-Type", ct)
            .header("Content-Length", body.len())
            .header("Cache-Control", "no-store")
            .header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            .header("X-Content-Type-Options", "nosniff")
            .header("Referrer-Policy", "no-referrer")
            .header("X-Robots-Tag", "noindex, nofollow, noarchive")
            .body(body.into_bytes())
            .unwrap()
    }
}

/// `outlier_detection` / `circuit_breaker` series of a group (`prefix`: "upstream" or "stream_upstream").
fn outlier(o: &mut String, prefix: &str, u: &crate::proxy::upstream::Upstream) {
    use std::fmt::Write;
    if u.outlier.is_some() {
        for p in u.peers().iter() {
            let lbl = format!("upstream=\"{}\",peer=\"{}\"", u.name, p.label());
            let _ = writeln!(o, "hitechcloud_edge_{prefix}_peer_ejections_total{{{lbl}}} {}", p.outlier.ejections.load(Ordering::Relaxed));
            let _ = writeln!(o, "hitechcloud_edge_{prefix}_peer_ejected{{{lbl}}} {}", p.ejected() as u8);
        }
    }
    if let Some(b) = &u.breaker {
        let n = &u.name;
        let _ = writeln!(o, "hitechcloud_edge_{prefix}_circuit_breaker_rejected_total{{upstream=\"{n}\"}} {}", b.rejected.load(Ordering::Relaxed));
        let _ =
            writeln!(o, "hitechcloud_edge_{prefix}_circuit_breaker_pending_rejected_total{{upstream=\"{n}\"}} {}", b.pending_rejected.load(Ordering::Relaxed));
        let _ =
            writeln!(o, "hitechcloud_edge_{prefix}_circuit_breaker_retries_rejected_total{{upstream=\"{n}\"}} {}", b.retries_rejected.load(Ordering::Relaxed));
        let _ = writeln!(o, "hitechcloud_edge_{prefix}_circuit_breaker_retries_active{{upstream=\"{n}\"}} {}", b.retries_active.load(Ordering::Relaxed));
    }
}
