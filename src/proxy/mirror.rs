//! `mirror <uri>` / `mirror_request_body`: a copy of the request is sent in the background to the location `<uri>`
//! (normally an `internal` one with `proxy_pass` to a shadow group); its response is read and thrown away.
//!
//! The copy never delays the main request: it is spawned as its own task, takes one of [`MAX_IN_FLIGHT`] slots
//! (no slot = dropped), makes a single attempt and gives up after the location's connect + read timeouts.
//! `mirror_request_body on` (default) duplicates the body; then the body is read before the request is passed on,
//! like the classic module, and copies of bodies above [`MAX_BODY`] are skipped.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use pingora::connectors::http::Connector;
use pingora::http::RequestHeader;
use pingora::upstreams::peer::HttpPeer;

use super::upstream::Peer;

/// Mirror requests in flight at once, over all locations.
pub const MAX_IN_FLIGHT: usize = 512;
/// Largest request body that is copied.
pub const MAX_BODY: usize = 8 << 20;
/// At most this much of a mirror response is read (then the connection is closed).
const MAX_DRAIN: usize = 1 << 20;

static SLOTS: LazyLock<Arc<tokio::sync::Semaphore>> = LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)));

/// Outcomes counted in `hitechcloud_edge_mirror_requests_total{result}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Result {
    /// The mirror upstream answered (any status).
    Ok,
    /// Connection or protocol error, or no usable peer.
    Error,
    Timeout,
    /// All slots busy.
    Dropped,
    /// Not sent: the body was too large, or the location answers by itself / has no `proxy_pass`.
    Skipped,
}

impl Result {
    pub const ALL: [Result; 5] = [Result::Ok, Result::Error, Result::Timeout, Result::Dropped, Result::Skipped];

    pub fn name(self) -> &'static str {
        match self {
            Result::Ok => "ok",
            Result::Error => "error",
            Result::Timeout => "timeout",
            Result::Dropped => "dropped",
            Result::Skipped => "skipped",
        }
    }
}

static COUNTS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

pub fn count(r: Result) {
    COUNTS[r as usize].fetch_add(1, Ordering::Relaxed);
}

pub fn counted(r: Result) -> u64 {
    COUNTS[r as usize].load(Ordering::Relaxed)
}

/// A prepared copy, ready to be sent.
pub struct Job {
    pub connector: Arc<Connector>,
    pub peer: HttpPeer,
    pub upstream_peer: Arc<Peer>,
    pub req: RequestHeader,
    pub body: Bytes,
    pub timeout: Duration,
    pub keepalive: Option<Duration>,
}

/// Spawns the copy (or counts it as dropped when every slot is busy).
pub fn spawn(job: Job) {
    let Ok(slot) = SLOTS.clone().try_acquire_owned() else {
        count(Result::Dropped);
        return;
    };
    tokio::spawn(async move {
        let r = send(job).await;
        count(r);
        drop(slot);
    });
}

async fn send(job: Job) -> Result {
    let Job { connector, peer, upstream_peer: p, req, body, timeout, keepalive } = job;
    p.acquire();
    p.requests.fetch_add(1, Ordering::Relaxed);
    let attempt = async {
        let (mut s, _) = connector.get_http_session(&peer).await?;
        s.write_request_header(Box::new(req)).await?;
        if !body.is_empty() {
            s.write_request_body(body, true).await?;
        }
        s.finish_request_body().await?;
        s.read_response_header().await?;
        while s.response_header().is_some_and(|h| h.status.is_informational()) {
            s.read_response_header().await?;
        }
        let status = s.response_header().map(|h| h.status.as_u16()).unwrap_or(0);
        let mut drained = 0usize;
        let mut reusable = true;
        while !s.response_done() {
            match s.read_response_body().await? {
                Some(b) => {
                    drained += b.len();
                    if drained > MAX_DRAIN {
                        reusable = false;
                        break;
                    }
                }
                None => break,
            }
        }
        Ok::<_, Box<pingora::Error>>((s, status, reusable))
    };
    let r = match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok((s, status, reusable))) => {
            p.report_success();
            p.outcome(super::outlier::Outcome::Status(status));
            if reusable {
                connector.release_http_session(s, &peer, keepalive).await;
            }
            Result::Ok
        }
        Ok(Err(e)) => {
            log::warn!("mirror to {} failed: {e}", p.label());
            p.report_failure();
            p.outcome(super::outlier::Outcome::Failure);
            Result::Error
        }
        Err(_) => {
            log::warn!("mirror to {} timed out", p.label());
            p.report_failure();
            p.outcome(super::outlier::Outcome::Failure);
            Result::Timeout
        }
    };
    p.release();
    r
}
