//! PROXY protocol v1/v2 on listeners (`listen ... proxy_protocol`), for load balancers that pass the client
//! address in front of the TCP stream (cloud LoadBalancer Services, TCP proxies).
//!
//! The header is read before TLS (Pingora pre-TLS callback, also run on cleartext listeners) and attached to
//! the connection as [`ProxyAddr`]; `$proxy_protocol_addr` / `$proxy_protocol_port` expose it and
//! `real_ip_header proxy_protocol` makes it the client address when the TCP peer is trusted
//! (`set_real_ip_from`). A listener with `proxy_protocol` requires the header: a connection that does not
//! start with a valid one is closed. `PROXY UNKNOWN` (v1) and `LOCAL` / non-IP families (v2) are accepted
//! without an address (health checks of the load balancer).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use pingora::protocols::l4::stream::Stream as L4Stream;
use pingora::protocols::GetSocketDigest;
use pingora::{Error, ErrorType, Result};
use tokio::io::AsyncReadExt;

/// Client (source) and destination addresses announced by the PROXY header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyAddr {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

const V2_SIG: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// v1: "PROXY " … CRLF, 107 bytes at most (spec).
const V1_MAX: usize = 107;
/// v2: 16-byte fixed part + address/TLV block; larger blocks are refused.
const V2_MAX_LEN: usize = 4096;
/// The header must arrive within this time after accept.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Result of parsing the beginning of a stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// More bytes are needed.
    Incomplete,
    /// A complete header of `len` bytes; `addr` is None for UNKNOWN / LOCAL / non-IP families.
    Header { len: usize, addr: Option<ProxyAddr> },
}

fn bad(msg: &'static str) -> Box<Error> {
    Error::explain(ErrorType::InvalidHTTPHeader, msg)
}

/// Parses a PROXY header (v1 or v2) at the start of `buf`.
pub fn parse(buf: &[u8]) -> Result<Parsed> {
    // Not enough bytes to tell the version yet.
    let prefix = buf.len().min(V2_SIG.len());
    let v2 = buf[..prefix] == V2_SIG[..prefix];
    let v1 = buf[..buf.len().min(6)] == b"PROXY "[..buf.len().min(6)];
    if !v1 && !v2 {
        return Err(bad("broken header: no PROXY protocol header"));
    }
    if v2 && buf.len() >= V2_SIG.len() {
        return parse_v2(buf);
    }
    if v1 && buf.len() >= 6 {
        return parse_v1(buf);
    }
    Ok(Parsed::Incomplete)
}

fn parse_v1(buf: &[u8]) -> Result<Parsed> {
    let Some(end) = buf.windows(2).position(|w| w == b"\r\n") else {
        return if buf.len() >= V1_MAX { Err(bad("broken header: PROXY v1 line too long")) } else { Ok(Parsed::Incomplete) };
    };
    if end + 2 > V1_MAX {
        return Err(bad("broken header: PROXY v1 line too long"));
    }
    let line = std::str::from_utf8(&buf[..end]).map_err(|_| bad("broken header: PROXY v1 not ASCII"))?;
    let parts: Vec<&str> = line.split(' ').collect();
    let len = end + 2;
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(Parsed::Header { len, addr: None }),
        ["PROXY", fam @ ("TCP4" | "TCP6"), src, dst, sport, dport] => {
            let ip = |s: &str| -> Result<IpAddr> {
                let ip: IpAddr = s.parse().map_err(|_| bad("broken header: PROXY v1 address"))?;
                if (*fam == "TCP4") != ip.is_ipv4() {
                    return Err(bad("broken header: PROXY v1 address family"));
                }
                Ok(ip)
            };
            let port = |s: &str| -> Result<u16> {
                if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
                    return Err(bad("broken header: PROXY v1 port"));
                }
                s.parse().map_err(|_| bad("broken header: PROXY v1 port"))
            };
            Ok(Parsed::Header { len, addr: Some(ProxyAddr { src: SocketAddr::new(ip(src)?, port(sport)?), dst: SocketAddr::new(ip(dst)?, port(dport)?) }) })
        }
        _ => Err(bad("broken header: PROXY v1 syntax")),
    }
}

fn parse_v2(buf: &[u8]) -> Result<Parsed> {
    if buf.len() < 16 {
        return Ok(Parsed::Incomplete);
    }
    let ver_cmd = buf[12];
    if ver_cmd >> 4 != 2 {
        return Err(bad("broken header: PROXY v2 version"));
    }
    let cmd = ver_cmd & 0x0f;
    if cmd > 1 {
        return Err(bad("broken header: PROXY v2 command"));
    }
    let fam = buf[13];
    let body = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if body > V2_MAX_LEN {
        return Err(bad("broken header: PROXY v2 block too large"));
    }
    let len = 16 + body;
    if buf.len() < len {
        return Ok(Parsed::Incomplete);
    }
    let a = &buf[16..len];
    // LOCAL (health check of the balancer itself): keep the TCP addresses.
    if cmd == 0 {
        return Ok(Parsed::Header { len, addr: None });
    }
    let addr = match fam {
        // TCP over IPv4 / UDP over IPv4
        0x11 | 0x12 => {
            if a.len() < 12 {
                return Err(bad("broken header: PROXY v2 IPv4 block"));
            }
            let src = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
            let dst = Ipv4Addr::new(a[4], a[5], a[6], a[7]);
            Some(ProxyAddr {
                src: SocketAddr::new(src.into(), u16::from_be_bytes([a[8], a[9]])),
                dst: SocketAddr::new(dst.into(), u16::from_be_bytes([a[10], a[11]])),
            })
        }
        // TCP over IPv6 / UDP over IPv6
        0x21 | 0x22 => {
            if a.len() < 36 {
                return Err(bad("broken header: PROXY v2 IPv6 block"));
            }
            let ip6 = |s: &[u8]| Ipv6Addr::from(<[u8; 16]>::try_from(s).expect("16 bytes"));
            Some(ProxyAddr {
                src: SocketAddr::new(ip6(&a[0..16]).into(), u16::from_be_bytes([a[32], a[33]])),
                dst: SocketAddr::new(ip6(&a[16..32]).into(), u16::from_be_bytes([a[34], a[35]])),
            })
        }
        // UNSPEC / unix sockets: no IP address to report.
        _ => None,
    };
    Ok(Parsed::Header { len, addr })
}

/// PROXY protocol header announcing `src` → `dst` to an upstream (`proxy_protocol on` in a stream server):
/// version 1 (text) or 2 (binary); `udp` selects the datagram family of v2. Mixed IPv4/IPv6 pairs are sent as IPv6
/// (IPv4-mapped).
pub fn header(version: u8, src: SocketAddr, dst: SocketAddr, udp: bool) -> Vec<u8> {
    let (src, dst) = match (src, dst) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_)) => (src, dst),
        _ => (v6(src), v6(dst)),
    };
    if version == 1 {
        let fam = if src.is_ipv4() { "TCP4" } else { "TCP6" };
        return format!("PROXY {fam} {} {} {} {}\r\n", src.ip(), dst.ip(), src.port(), dst.port()).into_bytes();
    }
    let mut h = V2_SIG.to_vec();
    h.push(0x21); // version 2, PROXY command
    let mut addr = Vec::with_capacity(36);
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            h.push(if udp { 0x12 } else { 0x11 });
            addr.extend_from_slice(&a.octets());
            addr.extend_from_slice(&b.octets());
        }
        (a, b) => {
            h.push(if udp { 0x22 } else { 0x21 });
            addr.extend_from_slice(&to6(a).octets());
            addr.extend_from_slice(&to6(b).octets());
        }
    }
    addr.extend_from_slice(&src.port().to_be_bytes());
    addr.extend_from_slice(&dst.port().to_be_bytes());
    h.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    h.extend_from_slice(&addr);
    h
}

fn to6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    }
}

fn v6(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(to6(a.ip())), a.port())
}

/// Pre-TLS callback of a `proxy_protocol` listener.
pub struct ProxyProtocol;

impl ProxyProtocol {
    async fn read(stream: &mut L4Stream) -> Result<Option<ProxyAddr>> {
        let mut buf: Vec<u8> = Vec::with_capacity(256);
        let mut chunk = [0u8; 512];
        loop {
            let n = stream.read(&mut chunk).await.map_err(|e| Error::because(ErrorType::ReadError, "PROXY protocol header", e))?;
            if n == 0 {
                return Err(Error::explain(ErrorType::ConnectionClosed, "closed before the PROXY protocol header"));
            }
            buf.extend_from_slice(&chunk[..n]);
            match parse(&buf)? {
                Parsed::Incomplete => {
                    if buf.len() > 16 + V2_MAX_LEN {
                        return Err(bad("broken header: PROXY header too long"));
                    }
                }
                Parsed::Header { len, addr } => {
                    // Bytes after the header belong to TLS / HTTP: give them back to the stream.
                    stream.rewind(&buf[len..]);
                    return Ok(addr);
                }
            }
        }
    }
}

#[async_trait]
impl pingora::listeners::PreTlsProcess for ProxyProtocol {
    async fn process(&self, stream: &mut L4Stream) -> Result<()> {
        let addr = match tokio::time::timeout(READ_TIMEOUT, Self::read(stream)).await {
            Ok(r) => r?,
            Err(_) => return Err(Error::explain(ErrorType::ReadTimedout, "PROXY protocol header timeout")),
        };
        if let (Some(addr), Some(d)) = (addr, stream.get_socket_digest()) {
            d.extensions.insert(addr);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(cmd: u8, fam: u8, block: &[u8]) -> Vec<u8> {
        let mut v = V2_SIG.to_vec();
        v.push(0x20 | cmd);
        v.push(fam);
        v.extend_from_slice(&(block.len() as u16).to_be_bytes());
        v.extend_from_slice(block);
        v
    }

    #[test]
    fn v1() {
        let h = b"PROXY TCP4 192.0.2.10 198.51.100.1 56324 443\r\nGET / HTTP/1.1\r\n";
        let Parsed::Header { len, addr } = parse(h).unwrap() else { panic!() };
        assert_eq!(&h[len..len + 3], b"GET");
        let a = addr.unwrap();
        assert_eq!(a.src, "192.0.2.10:56324".parse().unwrap());
        assert_eq!(a.dst, "198.51.100.1:443".parse().unwrap());
        let Parsed::Header { addr, .. } = parse(b"PROXY TCP6 2001:db8::1 2001:db8::2 1 2\r\n").unwrap() else { panic!() };
        assert_eq!(addr.unwrap().src, "[2001:db8::1]:1".parse().unwrap());
        assert_eq!(parse(b"PROXY UNKNOWN\r\n").unwrap(), Parsed::Header { len: 15, addr: None });
        assert_eq!(parse(b"PROXY TCP4 192.0.2.10").unwrap(), Parsed::Incomplete);
        assert_eq!(parse(b"PRO").unwrap(), Parsed::Incomplete);
    }

    #[test]
    fn v1_rejects() {
        for bad in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"PROXY TCP4 2001:db8::1 192.0.2.1 1 2\r\n",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 65536 2\r\n",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 01 2\r\n",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 1\r\n",
            b"PROXY TCP4 192.0.2.1  192.0.2.2 1 2\r\n",
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let long = [b"PROXY ".as_slice(), &[b'A'; 120]].concat();
        assert!(parse(&long).is_err());
    }

    #[test]
    fn v2_ipv4_ipv6_local() {
        let mut block = vec![192, 0, 2, 10, 203, 0, 113, 5];
        block.extend_from_slice(&1234u16.to_be_bytes());
        block.extend_from_slice(&443u16.to_be_bytes());
        block.extend_from_slice(&[0x04, 0, 1, 0]); // a TLV
        let mut h = v2(1, 0x11, &block);
        h.extend_from_slice(b"\x16\x03\x01");
        let Parsed::Header { len, addr } = parse(&h).unwrap() else { panic!() };
        assert_eq!(&h[len..], b"\x16\x03\x01");
        assert_eq!(addr.unwrap().src, "192.0.2.10:1234".parse().unwrap());
        assert_eq!(parse(&h[..20]).unwrap(), Parsed::Incomplete);

        let mut b6 = Vec::new();
        b6.extend_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        b6.extend_from_slice(&"2001:db8::8".parse::<Ipv6Addr>().unwrap().octets());
        b6.extend_from_slice(&[0, 80, 1, 187]);
        let Parsed::Header { addr, .. } = parse(&v2(1, 0x21, &b6)).unwrap() else { panic!() };
        assert_eq!(addr.unwrap().dst, "[2001:db8::8]:443".parse().unwrap());

        assert_eq!(parse(&v2(0, 0x00, &[])).unwrap(), Parsed::Header { len: 16, addr: None });
        assert!(parse(&v2(1, 0x11, &[1, 2, 3])).is_err());
        let mut wrong_version = v2(1, 0x11, &block);
        wrong_version[12] = 0x11;
        assert!(parse(&wrong_version).is_err());
    }

    #[test]
    fn sends_v1_and_v2() {
        let src: SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let dst: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let v1 = header(1, src, dst, false);
        assert_eq!(v1, b"PROXY TCP4 192.0.2.1 198.51.100.2 5000 443\r\n");
        assert_eq!(parse(&v1).unwrap(), Parsed::Header { len: v1.len(), addr: Some(ProxyAddr { src, dst }) });
        let v2 = header(2, src, dst, false);
        assert_eq!(parse(&v2).unwrap(), Parsed::Header { len: v2.len(), addr: Some(ProxyAddr { src, dst }) });
        let s6: SocketAddr = "[2001:db8::1]:7000".parse().unwrap();
        let v2 = header(2, s6, dst, false);
        let Parsed::Header { addr: Some(a), .. } = parse(&v2).unwrap() else { panic!() };
        assert_eq!(a.src, s6);
        assert!(String::from_utf8(header(1, s6, dst, false)).unwrap().starts_with("PROXY TCP6 2001:db8::1 ::ffff:198.51.100.2 "));
    }
}
