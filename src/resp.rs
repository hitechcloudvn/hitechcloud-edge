//! Minimal asynchronous Valkey/Redis client for the edge's own shared state (distributed `limit_req` zones).
//!
//! - `redis://[user@]host[:port][/db]` over TCP (TLS is not supported; the URL refuses a password: it comes from a
//!   file so that it never appears in the configuration);
//! - `AUTH` (password, or user + password) and `SELECT` when a connection is opened;
//! - commands are sent in RESP2 (no `HELLO`), replies are parsed by a bounded parser that also understands the
//!   RESP3 types, never panics and refuses oversized or deeply nested replies;
//! - a bounded pool: at most [`MAX_CONNECTIONS`] connections per endpoint, idle ones reused;
//! - every call has a deadline; a connection that timed out or failed is dropped, never reused;
//! - after a failed connect, new connects wait an exponential backoff (100 ms … 5 s) during which calls fail at
//!   once, so a dead server costs callers nothing but a quick error.
//!
//! A connect that outlives the caller's deadline goes on in the background and its connection joins the idle pool,
//! so a slow first connect does not make every following call time out.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// Largest bulk string accepted in a reply.
pub const MAX_BULK: usize = 1 << 20;
/// Largest number of elements of one aggregate reply (array, map, set, push).
pub const MAX_ELEMENTS: usize = 4096;
/// Deepest nesting of aggregate replies.
pub const MAX_DEPTH: usize = 8;
/// Longest simple string / error / number line.
const MAX_LINE: usize = 64 * 1024;
/// Largest reply buffered before it is complete.
const MAX_REPLY: usize = MAX_BULK + MAX_LINE;
/// Open connections per endpoint (idle + busy).
pub const MAX_CONNECTIONS: usize = 32;
/// Time a connect (TCP + AUTH + SELECT) may take, whatever the caller's deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const BACKOFF_MIN: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(5);

/// A reply. RESP3 types are mapped onto the RESP2 ones: null → `Nil`, boolean → `Int` (0/1), double and big
/// number → `Simple`, verbatim string → `Bulk` (without its format prefix), blob error → `Error`, map → flat
/// `Array` of keys and values, set and push → `Array`; attributes are skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Nil,
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Vec<u8>),
    Array(Vec<Value>),
}

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The deadline passed.
    Timeout,
    /// The endpoint is in its reconnect backoff after a failed connect.
    Down,
    /// Connect / read / write error.
    Io(String),
    /// The reply could not be parsed (the connection is dropped).
    Protocol(&'static str),
    /// The server refused `AUTH` / `SELECT` while connecting.
    Handshake(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Timeout => f.write_str("timed out"),
            Error::Down => f.write_str("unreachable (reconnect backoff)"),
            Error::Io(e) => write!(f, "{e}"),
            Error::Protocol(e) => write!(f, "protocol error: {e}"),
            Error::Handshake(e) => write!(f, "{e}"),
        }
    }
}

/// Parses one reply at the start of `buf`: `Ok(None)` while incomplete, else the value and its length in bytes.
pub fn parse(buf: &[u8]) -> Result<Option<(Value, usize)>, &'static str> {
    parse_at(buf, 0, 0)
}

/// The line starting at `pos` (without CRLF) and the position after its CRLF.
fn line(buf: &[u8], pos: usize) -> Result<Option<(&[u8], usize)>, &'static str> {
    let rest = buf.get(pos..).unwrap_or_default();
    match rest.iter().take(MAX_LINE + 2).position(|&b| b == b'\n') {
        Some(i) => {
            if i == 0 || rest[i - 1] != b'\r' {
                return Err("line not terminated by CRLF");
            }
            Ok(Some((&rest[..i - 1], pos + i + 1)))
        }
        None if rest.len() > MAX_LINE + 1 => Err("line too long"),
        None => Ok(None),
    }
}

fn int(l: &[u8]) -> Result<i64, &'static str> {
    let (neg, digits) = match l.split_first() {
        Some((b'-', d)) => (true, d),
        Some((b'+', d)) => (false, d),
        _ => (false, l),
    };
    if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return Err("invalid integer");
    }
    let mut v: i64 = 0;
    for d in digits {
        v = v.checked_mul(10).and_then(|v| v.checked_add((d - b'0') as i64)).ok_or("integer overflow")?;
    }
    Ok(if neg { -v } else { v })
}

fn text(l: &[u8]) -> String {
    String::from_utf8_lossy(l).into_owned()
}

fn parse_at(buf: &[u8], pos: usize, depth: usize) -> Result<Option<(Value, usize)>, &'static str> {
    if depth > MAX_DEPTH {
        return Err("reply nested too deeply");
    }
    let Some(&kind) = buf.get(pos) else { return Ok(None) };
    let Some((l, next)) = line(buf, pos + 1)? else { return Ok(None) };
    let v = match kind {
        b'+' | b',' | b'(' => Value::Simple(text(l)),
        b'-' => Value::Error(text(l)),
        b':' => Value::Int(int(l)?),
        b'#' => match l {
            b"t" => Value::Int(1),
            b"f" => Value::Int(0),
            _ => return Err("invalid boolean"),
        },
        b'_' => {
            if !l.is_empty() {
                return Err("invalid null");
            }
            Value::Nil
        }
        b'$' | b'=' | b'!' => {
            let n = int(l)?;
            if n == -1 && kind == b'$' {
                return Ok(Some((Value::Nil, next)));
            }
            let n = usize::try_from(n).map_err(|_| "invalid length")?;
            if n > MAX_BULK {
                return Err("bulk string too large");
            }
            let end = next + n;
            if buf.len() < end + 2 {
                return Ok(None);
            }
            if &buf[end..end + 2] != b"\r\n" {
                return Err("bulk string not terminated by CRLF");
            }
            let data = &buf[next..end];
            let v = match kind {
                b'!' => Value::Error(text(data)),
                // verbatim string: "txt:" / "mkd:" format prefix
                b'=' => Value::Bulk(data.get(4..).ok_or("verbatim string without format")?.to_vec()),
                _ => Value::Bulk(data.to_vec()),
            };
            return Ok(Some((v, end + 2)));
        }
        b'*' | b'~' | b'>' | b'%' | b'|' => {
            let n = int(l)?;
            if n == -1 && kind == b'*' {
                return Ok(Some((Value::Nil, next)));
            }
            let n = usize::try_from(n).map_err(|_| "invalid length")?;
            let count = if matches!(kind, b'%' | b'|') { n.checked_mul(2).ok_or("invalid length")? } else { n };
            if count > MAX_ELEMENTS {
                return Err("aggregate reply too large");
            }
            let mut items = Vec::with_capacity(count.min(64));
            let mut at = next;
            for _ in 0..count {
                let Some((v, n)) = parse_at(buf, at, depth + 1)? else { return Ok(None) };
                items.push(v);
                at = n;
            }
            if kind == b'|' {
                // attribute: metadata about the reply that follows it
                return parse_at(buf, at, depth + 1);
            }
            return Ok(Some((Value::Array(items), at)));
        }
        _ => return Err("unknown reply type"),
    };
    Ok(Some((v, next)))
}

/// Encodes a command as a RESP array of bulk strings.
pub fn encode(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + args.iter().map(|a| a.len() + 16).sum::<usize>());
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Where to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
    pub db: u32,
}

impl Endpoint {
    /// Parses `redis://[user@]host[:port][/db]` (also `valkey://`). IPv6 hosts in brackets.
    pub fn parse(url: &str) -> Result<Endpoint, String> {
        let rest = url.strip_prefix("redis://").or_else(|| url.strip_prefix("valkey://")).ok_or_else(|| {
            if url.starts_with("rediss://") || url.starts_with("valkeys://") {
                format!("TLS backends are not supported: \"{url}\" (use a local TCP endpoint or a TLS tunnel)")
            } else {
                format!("invalid backend \"{url}\" (expected redis://[user@]host[:port][/db])")
            }
        })?;
        let (auth, rest) = match rest.rsplit_once('@') {
            Some((a, r)) => (Some(a), r),
            None => (None, rest),
        };
        if auth.is_some_and(|a| a.contains(':')) {
            return Err(format!("the password of \"{}\" must be given with backend_password_file, not in the URL", url.split('@').next_back().unwrap_or("")));
        }
        let user = auth.filter(|a| !a.is_empty()).map(str::to_string);
        let (hostport, db) = match rest.split_once('/') {
            Some((h, "")) => (h, 0),
            Some((h, d)) => (h, d.parse::<u32>().map_err(|_| format!("invalid database number \"{d}\" in \"{url}\""))?),
            None => (rest, 0),
        };
        let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
            let (h, p) = h.split_once(']').ok_or_else(|| format!("invalid host in \"{url}\""))?;
            (h, p.strip_prefix(':'))
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (hostport, None),
            }
        };
        if host.is_empty() || host.contains(['/', '?', '#', ' ']) {
            return Err(format!("invalid host in \"{url}\""));
        }
        let port = match port {
            Some(p) => p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("invalid port in \"{url}\""))?,
            None => 6379,
        };
        Ok(Endpoint { host: host.to_string(), port, user, password: None, db })
    }
}

impl std::fmt::Display for Endpoint {
    /// The endpoint without credentials (logs, metrics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "redis://[{}]:{}/{}", self.host, self.port, self.db)
        } else {
            write!(f, "redis://{}:{}/{}", self.host, self.port, self.db)
        }
    }
}

/// One open connection; holds its slot of the pool.
struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    _slot: OwnedSemaphorePermit,
}

fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

impl Conn {
    async fn open(ep: &Endpoint, slot: OwnedSemaphorePermit) -> Result<Conn, Error> {
        let stream = TcpStream::connect((ep.host.as_str(), ep.port)).await.map_err(io)?;
        let _ = stream.set_nodelay(true);
        let mut c = Conn { stream, buf: Vec::with_capacity(512), _slot: slot };
        if let Some(pw) = &ep.password {
            let mut args: Vec<&[u8]> = vec![b"AUTH"];
            if let Some(u) = &ep.user {
                args.push(u.as_bytes());
            }
            args.push(pw.as_bytes());
            if let Value::Error(e) = c.call(&args).await? {
                return Err(Error::Handshake(format!("AUTH: {e}")));
            }
        }
        if ep.db != 0 {
            let db = ep.db.to_string();
            if let Value::Error(e) = c.call(&[b"SELECT", db.as_bytes()]).await? {
                return Err(Error::Handshake(format!("SELECT {db}: {e}")));
            }
        }
        Ok(c)
    }

    async fn call(&mut self, args: &[&[u8]]) -> Result<Value, Error> {
        self.stream.write_all(&encode(args)).await.map_err(io)?;
        loop {
            if let Some((v, n)) = parse(&self.buf).map_err(Error::Protocol)? {
                self.buf.drain(..n);
                return Ok(v);
            }
            if self.buf.len() > MAX_REPLY {
                return Err(Error::Protocol("reply too large"));
            }
            if self.stream.read_buf(&mut self.buf).await.map_err(io)? == 0 {
                return Err(Error::Io("connection closed by the server".into()));
            }
        }
    }
}

/// Reconnect backoff state.
#[derive(Default)]
struct Health {
    failures: u32,
    retry_at: Option<Instant>,
}

/// Bounded connection pool of one endpoint.
pub struct Pool {
    ep: Endpoint,
    timeout: Duration,
    idle: Mutex<Vec<Conn>>,
    slots: Arc<Semaphore>,
    returned: Notify,
    health: Mutex<Health>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool").field("endpoint", &self.ep.to_string()).field("timeout", &self.timeout).finish()
    }
}

impl Pool {
    /// A pool for `ep`; each call must complete within `timeout`. No connection is opened before the first call.
    pub fn new(ep: Endpoint, timeout: Duration) -> Arc<Pool> {
        Arc::new(Pool {
            ep,
            timeout,
            idle: Mutex::new(Vec::new()),
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            returned: Notify::new(),
            health: Mutex::new(Health::default()),
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    /// Sends one command and waits for its reply, within the pool's deadline. A server error reply is a
    /// successful call returning [`Value::Error`].
    pub async fn call(self: &Arc<Self>, args: &[&[u8]]) -> Result<Value, Error> {
        match tokio::time::timeout(self.timeout, self.call_inner(args)).await {
            Ok(r) => r,
            Err(_) => Err(Error::Timeout),
        }
    }

    async fn call_inner(self: &Arc<Self>, args: &[&[u8]]) -> Result<Value, Error> {
        let mut conn = self.checkout().await?;
        match conn.call(args).await {
            Ok(v) => {
                self.checkin(conn);
                Ok(v)
            }
            Err(e) => {
                // the server is probably gone: the other idle connections are as dead as this one
                if matches!(e, Error::Io(_)) {
                    self.idle.lock().unwrap_or_else(|e| e.into_inner()).clear();
                }
                Err(e)
            }
        }
    }

    fn checkin(&self, conn: Conn) {
        self.idle.lock().unwrap_or_else(|e| e.into_inner()).push(conn);
        self.returned.notify_one();
    }

    /// An idle connection, a new one (when a slot is free), or the next one returned to the pool.
    async fn checkout(self: &Arc<Self>) -> Result<Conn, Error> {
        loop {
            let returned = self.returned.notified();
            tokio::pin!(returned);
            returned.as_mut().enable();
            if let Some(c) = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop() {
                return Ok(c);
            }
            if let Ok(slot) = self.slots.clone().try_acquire_owned() {
                return self.connect(slot).await;
            }
            returned.await;
        }
    }

    /// Opens a connection in a background task (see the module documentation).
    async fn connect(self: &Arc<Self>, slot: OwnedSemaphorePermit) -> Result<Conn, Error> {
        {
            let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            if h.retry_at.is_some_and(|t| Instant::now() < t) {
                return Err(Error::Down);
            }
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let me = self.clone();
        tokio::spawn(async move {
            let r = match tokio::time::timeout(CONNECT_TIMEOUT, Conn::open(&me.ep, slot)).await {
                Ok(r) => r,
                Err(_) => Err(Error::Timeout),
            };
            {
                let mut h = me.health.lock().unwrap_or_else(|e| e.into_inner());
                if r.is_ok() {
                    *h = Health::default();
                } else {
                    h.failures = h.failures.saturating_add(1);
                    let backoff = BACKOFF_MIN.saturating_mul(1u32 << (h.failures - 1).min(6)).min(BACKOFF_MAX);
                    h.retry_at = Some(Instant::now() + backoff);
                }
            }
            // the caller gave up meanwhile: keep the connection for the next one
            if let Err(Ok(c)) = tx.send(r) {
                me.checkin(c);
            }
        });
        rx.await.unwrap_or_else(|_| Err(Error::Io("connect task ended".into())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &[u8]) -> Result<Option<(Value, usize)>, &'static str> {
        parse(s)
    }

    #[test]
    fn resp2_types() {
        assert_eq!(p(b"+OK\r\n"), Ok(Some((Value::Simple("OK".into()), 5))));
        assert_eq!(p(b"-ERR x\r\n"), Ok(Some((Value::Error("ERR x".into()), 8))));
        assert_eq!(p(b":-42\r\n"), Ok(Some((Value::Int(-42), 6))));
        assert_eq!(p(b"$3\r\nabc\r\n"), Ok(Some((Value::Bulk(b"abc".to_vec()), 9))));
        assert_eq!(p(b"$0\r\n\r\n"), Ok(Some((Value::Bulk(vec![]), 6))));
        assert_eq!(p(b"$-1\r\n"), Ok(Some((Value::Nil, 5))));
        assert_eq!(p(b"*-1\r\n"), Ok(Some((Value::Nil, 5))));
        assert_eq!(p(b"*2\r\n:1\r\n$1\r\nx\r\n+tail"), Ok(Some((Value::Array(vec![Value::Int(1), Value::Bulk(b"x".to_vec())]), 15))));
        assert_eq!(p(b"*0\r\n"), Ok(Some((Value::Array(vec![]), 4))));
    }

    #[test]
    fn resp3_types() {
        assert_eq!(p(b"_\r\n"), Ok(Some((Value::Nil, 3))));
        assert_eq!(p(b"#t\r\n"), Ok(Some((Value::Int(1), 4))));
        assert_eq!(p(b",1.5\r\n"), Ok(Some((Value::Simple("1.5".into()), 6))));
        assert_eq!(p(b"(123456789012345678901234\r\n").unwrap().unwrap().0, Value::Simple("123456789012345678901234".into()));
        assert_eq!(p(b"=7\r\ntxt:abc\r\n"), Ok(Some((Value::Bulk(b"abc".to_vec()), 13))));
        assert_eq!(p(b"!3\r\nERR\r\n"), Ok(Some((Value::Error("ERR".into()), 9))));
        assert_eq!(p(b"%1\r\n+k\r\n:1\r\n").unwrap().unwrap().0, Value::Array(vec![Value::Simple("k".into()), Value::Int(1)]));
        assert_eq!(p(b"~1\r\n:1\r\n").unwrap().unwrap().0, Value::Array(vec![Value::Int(1)]));
        assert_eq!(p(b">1\r\n:1\r\n").unwrap().unwrap().0, Value::Array(vec![Value::Int(1)]));
        // attribute then the real reply
        assert_eq!(p(b"|1\r\n+a\r\n+b\r\n:7\r\n"), Ok(Some((Value::Int(7), 16))));
    }

    #[test]
    fn incomplete() {
        let full = b"*2\r\n$3\r\nabc\r\n:12\r\n";
        for n in 0..full.len() {
            assert_eq!(p(&full[..n]), Ok(None), "{n}");
        }
        assert!(p(full).unwrap().is_some());
    }

    #[test]
    fn hostile_input() {
        assert!(p(b"?x\r\n").is_err());
        assert!(p(b"+no-cr\n").is_err());
        assert!(p(b":12a\r\n").is_err());
        assert!(p(b":99999999999999999999\r\n").is_err());
        assert!(p(b":\r\n").is_err());
        assert!(p(b"$-2\r\n").is_err());
        assert!(p(b"$3\r\nabcde\r\n").is_err());
        assert!(p(format!("${}\r\n", MAX_BULK + 1).as_bytes()).is_err());
        assert!(p(format!("*{}\r\n", MAX_ELEMENTS + 1).as_bytes()).is_err());
        assert!(p(b"%9223372036854775807\r\n").is_err());
        assert!(p(b"#x\r\n").is_err());
        assert!(p(b"=2\r\nab\r\n").is_err());
        let deep = "*1\r\n".repeat(MAX_DEPTH + 2);
        assert!(p(deep.as_bytes()).is_err());
        let long = vec![b'+'; MAX_LINE + 10];
        assert!(p(&long).is_err());
        // arbitrary bytes never panic
        let mut seed = 0x1234_5678u32;
        for _ in 0..20_000 {
            let len = (seed % 24) as usize;
            let v: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    b"*$:+-_#,=!%~>|\r\n0123-x"[(seed % 22) as usize]
                })
                .collect();
            let _ = p(&v);
        }
    }

    #[test]
    fn encoding() {
        assert_eq!(encode(&[b"GET", b"k"]), b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n");
    }

    #[test]
    fn urls() {
        let e = Endpoint::parse("redis://127.0.0.1:6380/2").unwrap();
        assert_eq!((e.host.as_str(), e.port, e.db, e.user.as_deref()), ("127.0.0.1", 6380, 2, None));
        let e = Endpoint::parse("valkey://edge@[::1]").unwrap();
        assert_eq!((e.host.as_str(), e.port, e.db, e.user.as_deref()), ("::1", 6379, 0, Some("edge")));
        assert_eq!(e.to_string(), "redis://[::1]:6379/0");
        assert!(Endpoint::parse("rediss://cache.example.com").unwrap_err().contains("TLS"));
        assert!(Endpoint::parse("redis://u:secret@cache.example.com").unwrap_err().contains("backend_password_file"));
        assert!(!Endpoint::parse("redis://u:secret@cache.example.com").unwrap_err().contains("secret"));
        assert!(Endpoint::parse("redis://cache.example.com:0").is_err());
        assert!(Endpoint::parse("redis://cache.example.com/x").is_err());
        assert!(Endpoint::parse("http://cache.example.com").is_err());
        assert!(Endpoint::parse("redis://").is_err());
    }

    #[tokio::test]
    async fn closed_port_backs_off() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let pool = Pool::new(Endpoint::parse(&format!("redis://127.0.0.1:{port}")).unwrap(), Duration::from_millis(500));
        assert!(matches!(pool.call(&[b"PING"]).await, Err(Error::Io(_))));
        assert_eq!(pool.call(&[b"PING"]).await, Err(Error::Down));
    }

    #[tokio::test]
    async fn fake_server_auth_select_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1024];
                    loop {
                        let Ok(n) = s.read(&mut b).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&b[..n]);
                        // replies per complete command: AUTH → OK, SELECT → OK, PING → PONG, SLOW → nothing
                        while let Some((Value::Array(cmd), used)) = parse(&buf).unwrap() {
                            buf.drain(..used);
                            let name = match cmd.first() {
                                Some(Value::Bulk(n)) => n.clone(),
                                _ => return,
                            };
                            let reply: &[u8] = match name.as_slice() {
                                b"AUTH" if cmd.len() == 3 && cmd[2] == Value::Bulk(b"pw".to_vec()) => b"+OK\r\n",
                                b"AUTH" => b"-WRONGPASS invalid\r\n",
                                b"SELECT" => b"+OK\r\n",
                                b"PING" => b"+PONG\r\n",
                                _ => continue,
                            };
                            let _ = s.write_all(reply).await;
                        }
                    }
                });
            }
        });
        let mut ep = Endpoint::parse(&format!("redis://edge@127.0.0.1:{port}/3")).unwrap();
        ep.password = Some("pw".into());
        let pool = Pool::new(ep.clone(), Duration::from_millis(300));
        assert_eq!(pool.call(&[b"PING"]).await, Ok(Value::Simple("PONG".into())));
        assert_eq!(pool.call(&[b"PING"]).await, Ok(Value::Simple("PONG".into())));
        assert_eq!(pool.idle.lock().unwrap().len(), 1, "connection reused");
        let t0 = Instant::now();
        assert_eq!(pool.call(&[b"SLOW"]).await, Err(Error::Timeout));
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(pool.call(&[b"PING"]).await, Ok(Value::Simple("PONG".into())), "timed-out connection not reused");
        ep.password = Some("bad".into());
        let bad = Pool::new(ep, Duration::from_millis(300));
        assert!(matches!(bad.call(&[b"PING"]).await, Err(Error::Handshake(e)) if e.contains("WRONGPASS")));
    }
}
