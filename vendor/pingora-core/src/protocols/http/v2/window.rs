// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! hitechcloud-edge: adaptive HTTP/2 receive windows for downstream connections (issue #1174).
//!
//! A fixed receive window caps an upload at `window / RTT`. Like the bandwidth-delay-product
//! estimator of hyper, the accept loop sends a PING when request body data starts flowing and
//! counts the bytes received until the PONG: when that is close to the current window the client
//! was flow-control bound, so the stream and connection windows are doubled (up to a maximum).
//! The windows only grow, and only while bodies are actually being uploaded.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

/// Shared between the accept loop of one HTTP/2 connection and its sessions.
#[derive(Debug)]
pub struct AdaptiveWindow {
    stream_window: AtomicU32,
    conn_window: AtomicU32,
    max: u32,
    bytes: AtomicUsize,
    ping_in_flight: AtomicBool,
    pub(crate) wake: Notify,
}

impl AdaptiveWindow {
    /// `stream_window`/`conn_window`: the windows advertised at handshake; `max`: the largest
    /// stream window to grow to (the connection window may grow to `4 * max`).
    pub fn new(stream_window: u32, conn_window: u32, max: u32) -> Self {
        AdaptiveWindow {
            stream_window: AtomicU32::new(stream_window),
            conn_window: AtomicU32::new(conn_window.max(stream_window)),
            max: max.max(stream_window),
            bytes: AtomicUsize::new(0),
            ping_in_flight: AtomicBool::new(false),
            wake: Notify::new(),
        }
    }

    /// Request body bytes received on any stream of the connection.
    pub fn record(&self, n: usize) {
        if n == 0 {
            return;
        }
        self.bytes.fetch_add(n, Ordering::Relaxed);
        if self.stream_window.load(Ordering::Relaxed) < self.max
            && !self.ping_in_flight.swap(true, Ordering::AcqRel)
        {
            // first data since the last sample: ask the accept loop to send a PING
            self.bytes.store(n, Ordering::Relaxed);
            self.wake.notify_one();
        }
    }

    /// Current stream window.
    pub fn stream_window(&self) -> u32 {
        self.stream_window.load(Ordering::Relaxed)
    }

    /// Current connection window.
    pub fn conn_window(&self) -> u32 {
        self.conn_window.load(Ordering::Relaxed)
    }

    /// A PONG arrived `rtt` after the PING: returns the new (stream, connection) windows to
    /// advertise if they should grow.
    pub(crate) fn on_pong(&self, rtt: Duration) -> Option<(u32, u32)> {
        let bytes = self.bytes.swap(0, Ordering::Relaxed);
        self.ping_in_flight.store(false, Ordering::Release);
        let current = self.stream_window();
        let next = next_window(current, bytes, rtt, self.max)?;
        let conn = self
            .conn_window()
            .max(next.saturating_mul(4).min(self.max.saturating_mul(4)));
        self.stream_window.store(next, Ordering::Relaxed);
        self.conn_window.store(conn, Ordering::Relaxed);
        Some((next, conn))
    }

    /// The PING could not be sent or answered: allow a new sample later.
    pub(crate) fn reset_sample(&self) {
        self.bytes.store(0, Ordering::Relaxed);
        self.ping_in_flight.store(false, Ordering::Release);
    }
}

/// The bandwidth-delay-product rule: `bytes` arrived within one round trip. When that used more
/// than 2/3 of the current window, the window limited the transfer: grow it to twice the sample
/// (at least double the window), capped at `max`. `None` = keep the current window.
pub fn next_window(current: u32, bytes: usize, rtt: Duration, max: u32) -> Option<u32> {
    if current >= max || rtt.is_zero() {
        return None;
    }
    let bytes = bytes.min(u32::MAX as usize) as u64;
    if bytes * 3 < current as u64 * 2 {
        return None;
    }
    let grown = (bytes * 2).max(current as u64 * 2).min(max as u64) as u32;
    (grown > current).then_some(grown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_only_when_window_bound() {
        let rtt = Duration::from_millis(50);
        // 1 MiB window, 1 MiB per RTT: bound, doubles
        assert_eq!(next_window(1 << 20, 1 << 20, rtt, 16 << 20), Some(2 << 20));
        // half the window used: not bound
        assert_eq!(next_window(1 << 20, 1 << 19, rtt, 16 << 20), None);
        // capped at max
        assert_eq!(next_window(12 << 20, 12 << 20, rtt, 16 << 20), Some(16 << 20));
        assert_eq!(next_window(16 << 20, 16 << 20, rtt, 16 << 20), None);
    }

    #[test]
    fn record_requests_one_ping_at_a_time() {
        let w = AdaptiveWindow::new(1 << 20, 4 << 20, 16 << 20);
        w.record(1000);
        assert!(w.ping_in_flight.load(Ordering::Relaxed));
        w.record(1 << 20);
        assert_eq!(w.on_pong(Duration::from_millis(10)), Some((2 << 20, 8 << 20)));
        assert!(!w.ping_in_flight.load(Ordering::Relaxed));
        assert_eq!(w.stream_window(), 2 << 20);
    }
}
