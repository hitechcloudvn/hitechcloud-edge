//! Minimal DNS SRV client for `server <name> service=<svc> resolve` (RFC 2782).
//!
//! The query goes over UDP to the `nameserver` lines of `/etc/resolv.conf` (in order; TCP when the answer is
//! truncated). Only SRV records are read from the answer; their targets are resolved to addresses through the system
//! resolver (A/AAAA, `/etc/hosts`), like the other `resolve` lines. `HITECHCLOUD_EDGE_RESOLV_CONF` points to another
//! resolv.conf (tests, containers).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Per-nameserver timeout of one query.
const TIMEOUT: Duration = Duration::from_secs(2);
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;

/// One SRV record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    /// Target host name, without the final dot.
    pub target: String,
}

/// The SRV owner name of `server <name> service=<svc>`: `service=http` → `_http._tcp.<name>`, a service given as
/// `_svc._proto` is used as it is.
pub fn query_name(service: &str, name: &str) -> Result<String, String> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.contains(':') || name.parse::<IpAddr>().is_ok() {
        return Err(format!("\"service=\" needs a host name without port, not \"{name}\""));
    }
    let svc = if service.starts_with('_') {
        let mut parts = service.split('.');
        let ok =
            parts.clone().count() == 2 && parts.all(|p| p.len() > 1 && p.starts_with('_') && p[1..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        if !ok {
            return Err(format!("invalid service \"{service}\" (expected a name like \"http\" or \"_http._tcp\")"));
        }
        service.to_string()
    } else {
        if service.is_empty() || !service.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(format!("invalid service \"{service}\""));
        }
        format!("_{service}._tcp")
    };
    Ok(format!("{svc}.{name}"))
}

/// Nameservers of resolv.conf (port 53).
pub fn nameservers() -> Vec<SocketAddr> {
    let path = std::env::var("HITECHCLOUD_EDGE_RESOLV_CONF").unwrap_or_else(|_| "/etc/resolv.conf".into());
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    parse_resolv_conf(&text)
}

fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver")).then(|| w.next()).flatten()
        })
        .filter_map(|a| {
            // "ip", "ip%zone" (zone dropped) or, for tests, "ip:port" / "[ip]:port"
            a.parse::<SocketAddr>().ok().or_else(|| a.split('%').next().and_then(|ip| ip.parse::<IpAddr>().ok()).map(|ip| SocketAddr::new(ip, 53)))
        })
        .collect()
}

fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u16
}

/// A recursive SRV query for `name`.
fn build_query(id: u16, name: &str) -> Result<Vec<u8>, String> {
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD; 1 question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS name \"{name}\""));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    if q.len() > 12 + 255 + 1 {
        return Err(format!("DNS name too long \"{name}\""));
    }
    q.extend_from_slice(&TYPE_SRV.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(q)
}

fn u16_at(b: &[u8], i: usize) -> Result<u16, String> {
    b.get(i..i + 2).map(|x| u16::from_be_bytes([x[0], x[1]])).ok_or_else(|| "truncated DNS message".to_string())
}

/// Reads a (possibly compressed) name at `i`: (name, offset after it).
fn read_name(b: &[u8], mut i: usize) -> Result<(String, usize), String> {
    let mut name = String::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *b.get(i).ok_or("truncated DNS name")? as usize;
        match len {
            0 => {
                return Ok((name, end.unwrap_or(i + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let ptr = (u16_at(b, i)? & 0x3fff) as usize;
                end.get_or_insert(i + 2);
                i = ptr;
            }
            l if l < 64 => {
                let label = b.get(i + 1..i + 1 + l).ok_or("truncated DNS label")?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label));
                i += 1 + l;
            }
            _ => return Err("invalid DNS label".into()),
        }
    }
    Err("DNS name compression loop".into())
}

/// What a response says: Ok(None) = truncated (retry over TCP).
fn parse_response(b: &[u8], id: u16) -> Result<Option<Vec<Srv>>, String> {
    if b.len() < 12 || u16_at(b, 0)? != id || b[2] & 0x80 == 0 {
        return Err("unexpected DNS response".into());
    }
    if b[2] & 0x02 != 0 {
        return Ok(None);
    }
    match b[3] & 0x0f {
        0 => {}
        3 => return Err("no such name (NXDOMAIN)".into()),
        r => return Err(format!("DNS error (rcode {r})")),
    }
    let (qd, an) = (u16_at(b, 4)?, u16_at(b, 6)?);
    let mut i = 12;
    for _ in 0..qd {
        i = read_name(b, i)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = read_name(b, i)?.1;
        let (ty, class, rdlen) = (u16_at(b, i)?, u16_at(b, i + 2)?, u16_at(b, i + 8)? as usize);
        let rd = i + 10;
        if b.len() < rd + rdlen {
            return Err("truncated DNS record".into());
        }
        if ty == TYPE_SRV && class == CLASS_IN && rdlen >= 7 {
            let target = read_name(b, rd + 6)?.0;
            out.push(Srv { priority: u16_at(b, rd)?, weight: u16_at(b, rd + 2)?, port: u16_at(b, rd + 4)?, target });
        }
        i = rd + rdlen;
    }
    Ok(Some(out))
}

/// SRV records of `name` (async: the resolve loop). An empty answer is an empty list; errors keep the old peers.
pub async fn lookup(name: &str, servers: &[SocketAddr]) -> Result<Vec<Srv>, String> {
    let mut last = format!("no nameserver to ask for {name}");
    for ns in servers {
        let id = random_id();
        let q = build_query(id, name)?;
        let r = tokio::time::timeout(TIMEOUT, async {
            let sock = tokio::net::UdpSocket::bind(if ns.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await.map_err(|e| e.to_string())?;
            sock.connect(ns).await.map_err(|e| e.to_string())?;
            sock.send(&q).await.map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 4096];
            loop {
                let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
                // a stray datagram with another id is ignored
                if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id {
                    return parse_response(&buf[..n], id);
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err(format!("timeout asking {ns}")));
        let r = match r {
            Ok(None) => tokio::time::timeout(TIMEOUT, async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut s = tokio::net::TcpStream::connect(ns).await.map_err(|e| e.to_string())?;
                let mut m = (q.len() as u16).to_be_bytes().to_vec();
                m.extend_from_slice(&q);
                s.write_all(&m).await.map_err(|e| e.to_string())?;
                let mut len = [0u8; 2];
                s.read_exact(&mut len).await.map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
                parse_response(&buf, id)?.ok_or_else(|| "truncated answer over TCP".to_string())
            })
            .await
            .unwrap_or_else(|_| Err(format!("timeout asking {ns} over TCP"))),
            Ok(Some(v)) => Ok(v),
            Err(e) => Err(e),
        };
        match r {
            Ok(v) => return Ok(v),
            Err(e) => last = format!("{e} ({ns})"),
        }
    }
    Err(last)
}

/// Blocking variant for the first lookup when the configuration is loaded (UDP only; a truncated answer waits for
/// the resolve loop, which also tries TCP).
pub fn lookup_blocking(name: &str, servers: &[SocketAddr]) -> Result<Vec<Srv>, String> {
    let mut last = format!("no nameserver to ask for {name}");
    for ns in servers {
        let id = random_id();
        let q = build_query(id, name)?;
        let r = (|| {
            let sock = std::net::UdpSocket::bind(if ns.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| e.to_string())?;
            sock.set_read_timeout(Some(TIMEOUT)).map_err(|e| e.to_string())?;
            sock.connect(ns).map_err(|e| e.to_string())?;
            sock.send(&q).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 4096];
            loop {
                let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
                if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id {
                    return parse_response(&buf[..n], id)?.ok_or_else(|| "truncated answer".to_string());
                }
            }
        })();
        match r {
            Ok(v) => return Ok(v),
            Err(e) => last = format!("{e} ({ns})"),
        }
    }
    Err(last)
}

/// Largest weight taken from a SRV record (peer weights also size the consistent-hash ring).
pub const MAX_WEIGHT: i64 = 100;

/// Peers of a SRV answer: (address, weight, backup). Weight = SRV weight (1..=[MAX_WEIGHT]); the lowest priority
/// present is primary, higher priorities are backups; a "." target (service not available) is skipped.
pub fn peers<F>(records: &[Srv], mut resolve: F) -> Vec<(SocketAddr, i64, bool)>
where
    F: FnMut(&str, u16) -> Vec<SocketAddr>,
{
    let Some(primary) = records.iter().filter(|r| !r.target.is_empty()).map(|r| r.priority).min() else { return Vec::new() };
    let mut out = Vec::new();
    for r in records.iter().filter(|r| !r.target.is_empty()) {
        for a in resolve(&r.target, r.port) {
            out.push((a, (r.weight as i64).clamp(1, MAX_WEIGHT), r.priority > primary));
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A DNS answer with SRV records (name compression on the owner names) for a fake server.
    pub fn answer(query: &[u8], records: &[(u16, u16, u16, &str)], tc: bool) -> Vec<u8> {
        let qend = read_name(query, 12).unwrap().1 + 4;
        let mut r = query[..qend].to_vec();
        r[2] = 0x81 | if tc { 0x02 } else { 0 };
        r[3] = 0x80;
        r[6..8].copy_from_slice(&(if tc { 0 } else { records.len() as u16 }).to_be_bytes());
        if tc {
            return r;
        }
        for (prio, weight, port, target) in records {
            r.extend_from_slice(&[0xc0, 12]);
            r.extend_from_slice(&TYPE_SRV.to_be_bytes());
            r.extend_from_slice(&CLASS_IN.to_be_bytes());
            r.extend_from_slice(&30u32.to_be_bytes());
            let mut rd = Vec::new();
            rd.extend_from_slice(&prio.to_be_bytes());
            rd.extend_from_slice(&weight.to_be_bytes());
            rd.extend_from_slice(&port.to_be_bytes());
            if !target.is_empty() {
                for l in target.split('.') {
                    rd.push(l.len() as u8);
                    rd.extend_from_slice(l.as_bytes());
                }
            }
            rd.push(0);
            r.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            r.extend_from_slice(&rd);
        }
        r
    }

    /// A fake DNS server on 127.0.0.1 (UDP) answering every SRV query with `records`.
    pub fn fake_dns(records: Vec<(u16, u16, u16, &'static str)>) -> SocketAddr {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&answer(&buf[..n], &records, false), from);
            }
        });
        addr
    }

    #[test]
    fn names_and_config() {
        assert_eq!(query_name("http", "svc.example.test").unwrap(), "_http._tcp.svc.example.test");
        assert_eq!(query_name("_sip._udp", "example.test.").unwrap(), "_sip._udp.example.test");
        assert!(query_name("http", "example.test:80").is_err());
        assert!(query_name("_http", "example.test").is_err());
        assert!(query_name("ht tp", "example.test").is_err());
        let ns = parse_resolv_conf("# x\nsearch a\nnameserver 192.0.2.1\nnameserver fe80::1%eth0\nnameserver 127.0.0.1:5353\n");
        assert_eq!(ns, vec!["192.0.2.1:53".parse().unwrap(), "[fe80::1]:53".parse().unwrap(), "127.0.0.1:5353".parse().unwrap()]);
    }

    #[test]
    fn message_round_trip() {
        let q = build_query(0x1234, "_http._tcp.example.test").unwrap();
        let r = answer(&q, &[(10, 5, 8080, "a.example.test"), (20, 0, 8081, "b.example.test"), (10, 1, 1, "")], false);
        let v = parse_response(&r, 0x1234).unwrap().unwrap();
        assert_eq!(v[0], Srv { priority: 10, weight: 5, port: 8080, target: "a.example.test".into() });
        assert_eq!(v[2].target, "");
        assert!(parse_response(&r, 0x9999).is_err());
        assert_eq!(parse_response(&answer(&q, &[], true), 0x1234).unwrap(), None);
        let mut nx = answer(&q, &[], false);
        nx[3] |= 3;
        assert!(parse_response(&nx, 0x1234).unwrap_err().contains("NXDOMAIN"));
        // compression loop
        let mut bad = r.clone();
        let at = q.len();
        bad[at] = 0xc0;
        bad[at + 1] = at as u8;
        assert!(parse_response(&bad, 0x1234).is_err());
        let p = peers(
            &v,
            |t, port| if t == "a.example.test" { vec![SocketAddr::from(([127, 0, 0, 1], port))] } else { vec![SocketAddr::from(([127, 0, 0, 2], port))] },
        );
        assert_eq!(p, vec![("127.0.0.1:8080".parse().unwrap(), 5, false), ("127.0.0.2:8081".parse().unwrap(), 1, true)]);
    }

    #[test]
    fn lookups_against_fake_server() {
        let ns = fake_dns(vec![(1, 3, 9001, "localhost")]);
        let v = lookup_blocking("_http._tcp.example.test", &[ns]).unwrap();
        assert_eq!(v, vec![Srv { priority: 1, weight: 3, port: 9001, target: "localhost".into() }]);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        // the first nameserver does not answer: the next one is asked
        let v = rt.block_on(lookup("_http._tcp.example.test", &[dead, ns])).unwrap();
        assert_eq!(v.len(), 1);
    }
}
