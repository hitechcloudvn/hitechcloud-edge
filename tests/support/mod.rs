//! Shared helpers of the integration tests.

use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};

/// Ports handed out: 20000..32000, below the default ephemeral range (32768..60999), so that no outgoing
/// connection — of a test or of an edge under test — can hold one.
const FIRST: u32 = 20000;
const COUNT: u32 = 12000;

/// A port for a test server, free for TCP and UDP on 127.0.0.1.
///
/// `bind("127.0.0.1:0")` + drop (the former helper) can return the same port to two tests running at the same
/// time, or one that an outgoing connection takes before the server binds it; the test then talks to another
/// test's server. Here a port is never handed out twice by one test binary, and binaries start at different
/// offsets (process id) so that two running at the same time do not walk the same ports.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(u32::MAX);
    let _ = NEXT.compare_exchange(u32::MAX, std::process::id().wrapping_mul(613) % COUNT, Ordering::SeqCst, Ordering::SeqCst);
    for _ in 0..COUNT {
        let port = (FIRST + NEXT.fetch_add(1, Ordering::SeqCst) % COUNT) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() && UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free port in {FIRST}..{}", FIRST + COUNT);
}
