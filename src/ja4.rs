//! JA4 TLS client fingerprints (`$ja4`, `$ja4_r`).
//!
//! JA4 (FoxIO, BSD 3-Clause — <https://github.com/FoxIO-LLC/ja4>, `technical_details/JA4.md`) describes the TLS
//! ClientHello: `t13d1516h2_8daaf6152771_e5627efa2ab1` =
//! protocol (`t` = TLS over TCP) · TLS version (highest of `supported_versions`, else the hello's version) · SNI
//! present (`d`) or not (`i`) · number of cipher suites · number of extensions (2 digits, at most 99) · first and
//! last character of the first ALPN value (`00` without ALPN) `_` 12 hex digits of the SHA-256 of the sorted cipher
//! suites `_` 12 hex digits of the SHA-256 of the sorted extensions without SNI and ALPN, `_`, the signature
//! algorithms in their original order. GREASE values are ignored everywhere. `$ja4_r` is the same with the lists
//! instead of their hashes.
//!
//! The ClientHello is read before the TLS handshake by a pre-TLS callback of the listener ([`PreTls`]), which gives
//! the bytes back to the stream untouched; the callback is only installed when the configuration references
//! `$ja4` / `$ja4_r` or has `ja4 on;` at the http level ([`Usage::scan`]; for the firewall field `tls.ja4`), so
//! other configurations do not read anything twice. Over HTTP/3 the
//! ClientHello is inside QUIC packets the edge never sees in clear: the variables are empty there.
//!
//! JA4H and the other JA4+ methods are under the FoxIO License 1.1 (not open source, patent pending) and are not
//! implemented; `$ja4h` is reported at load time.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::listeners::PreTlsProcess;
use pingora::protocols::l4::stream::Stream as L4Stream;
use pingora::protocols::GetSocketDigest;
use pingora::Result;
use tokio::io::AsyncReadExt;

use crate::conf::parse::Directive;

/// Largest ClientHello handshake message read (larger ones get no fingerprint).
const MAX_HELLO: usize = 16 * 1024;
/// TLS record header.
const RECORD_HEADER: usize = 5;
/// How long the callback waits for the ClientHello; the handshake goes on without a fingerprint after it.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Fingerprints of one TLS connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub ja4: String,
    pub ja4_r: String,
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// Result of feeding the first bytes of a connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// More bytes are needed.
    Incomplete,
    /// Not a TLS ClientHello this module can read (or too large).
    NotTls,
    /// The ClientHello handshake message body (after its 4-byte header).
    Complete(Vec<u8>),
}

/// Reassembles the ClientHello handshake message from the TLS records at the start of `buf` (it may span records).
pub fn client_hello(buf: &[u8]) -> Hello {
    let mut msg = Vec::new();
    let mut pos = 0;
    loop {
        if buf.len() < pos + RECORD_HEADER {
            return Hello::Incomplete;
        }
        let h = &buf[pos..pos + RECORD_HEADER];
        // handshake record, TLS 1.0+ record version
        if h[0] != 0x16 || h[1] != 0x03 {
            return Hello::NotTls;
        }
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        if len == 0 || len > 16384 + 256 {
            return Hello::NotTls;
        }
        let body = pos + RECORD_HEADER;
        let avail = &buf[body..buf.len().min(body + len)];
        msg.extend_from_slice(avail);
        if msg.len() >= 4 {
            if msg[0] != 1 {
                return Hello::NotTls;
            }
            let need = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
            if need > MAX_HELLO {
                return Hello::NotTls;
            }
            if msg.len() >= 4 + need {
                msg.truncate(4 + need);
                msg.drain(..4);
                return Hello::Complete(msg);
            }
        }
        if avail.len() < len {
            return Hello::Incomplete;
        }
        pos = body + len;
    }
}

/// Bounds-checked reader of the ClientHello fields.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

fn u16s(b: &[u8]) -> impl Iterator<Item = u16> + '_ {
    b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]))
}

fn version(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// First and last characters of the first ALPN value; hex digits when either byte is not alphanumeric.
fn alpn_chars(p: &[u8]) -> String {
    match (p.first(), p.last()) {
        (Some(&f), Some(&l)) if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() => format!("{}{}", f as char, l as char),
        (Some(&f), Some(&l)) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            format!("{}{}", HEX[(f >> 4) as usize] as char, HEX[(l & 0x0f) as usize] as char)
        }
        _ => "00".into(),
    }
}

fn hex_list(v: &[u16]) -> String {
    v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(",")
}

fn hash12(s: &str) -> String {
    if s.is_empty() {
        return "000000000000".into();
    }
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes());
    d.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// JA4 of a ClientHello message body (`quic`: the hello came in QUIC CRYPTO frames). None when malformed.
pub fn fingerprint(body: &[u8], quic: bool) -> Option<Fingerprint> {
    let mut r = Reader(body);
    let legacy = r.u16()?;
    r.take(32)?;
    r.vec8()?;
    let ciphers: Vec<u16> = u16s(r.vec16()?).filter(|c| !is_grease(*c)).collect();
    r.vec8()?;
    let mut exts = Vec::new();
    let (mut sni, mut alpn, mut sigalgs, mut best) = (false, String::from("00"), Vec::new(), None::<u16>);
    if !r.0.is_empty() {
        let mut e = Reader(r.vec16()?);
        while !e.0.is_empty() {
            let ty = e.u16()?;
            let data = e.vec16()?;
            if is_grease(ty) {
                continue;
            }
            exts.push(ty);
            let mut d = Reader(data);
            match ty {
                0x0000 => sni = true,
                0x0010 => {
                    if let Some(first) = d.vec16().and_then(|l| Reader(l).vec8()) {
                        alpn = alpn_chars(first);
                    }
                }
                0x000d => sigalgs = d.vec16().map(|l| u16s(l).filter(|s| !is_grease(*s)).collect()).unwrap_or_default(),
                0x002b => best = d.vec8().and_then(|l| u16s(l).filter(|v| !is_grease(*v)).max()),
                _ => {}
            }
        }
    }
    let a = format!(
        "{}{}{}{:02}{:02}{alpn}",
        if quic { 'q' } else { 't' },
        version(best.unwrap_or(legacy)),
        if sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        exts.len().min(99)
    );
    let mut sorted_ciphers = ciphers;
    sorted_ciphers.sort_unstable();
    let mut sorted_exts: Vec<u16> = exts.into_iter().filter(|e| *e != 0x0000 && *e != 0x0010).collect();
    sorted_exts.sort_unstable();
    let b = hex_list(&sorted_ciphers);
    let c = if sigalgs.is_empty() || sorted_exts.is_empty() { hex_list(&sorted_exts) } else { format!("{}_{}", hex_list(&sorted_exts), hex_list(&sigalgs)) };
    let ja4 = format!("{a}_{}_{}", hash12(&b), hash12(&c));
    let ja4_r =
        if sigalgs.is_empty() { format!("{a}_{b}_{}", hex_list(&sorted_exts)) } else { format!("{a}_{b}_{}_{}", hex_list(&sorted_exts), hex_list(&sigalgs)) };
    Some(Fingerprint { ja4, ja4_r })
}

/// Which fingerprint variables a configuration references.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// `$ja4` / `$ja4_r`: the TCP TLS listeners read the ClientHello.
    pub ja4: bool,
}

/// Whether `arg` references the variable `name` (`$name` or `${name}`).
fn references(arg: &str, name: &str) -> bool {
    let b = arg.as_bytes();
    let mut i = 0;
    while let Some(off) = arg[i..].find('$') {
        let at = i + off + 1;
        let rest = &arg[at..];
        if let Some(r) = rest.strip_prefix('{') {
            if r.strip_prefix(name).is_some_and(|r| r.starts_with('}')) {
                return true;
            }
        } else if rest.starts_with(name) && !b.get(at + name.len()).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
            return true;
        }
        i = at;
    }
    false
}

impl Usage {
    /// Scans every argument of the http block; warns about `$ja4h` (not implemented, see the module documentation).
    pub fn scan(http: &crate::conf::model::Http) -> Usage {
        fn walk(ds: &[Directive], f: &mut dyn FnMut(&Directive)) {
            for d in ds {
                f(d);
                walk(d.children(), f);
            }
        }
        let mut usage = Usage::default();
        let mut warned = false;
        let mut visit = |d: &Directive| {
            for a in d.args.iter().chain(std::iter::once(&d.name)) {
                if references(a, "ja4") || references(a, "ja4_r") || (d.name == "ja4" && a == "on") {
                    usage.ja4 = true;
                }
                if !warned && references(a, "ja4h") {
                    warned = true;
                    log::warn!("\"$ja4h\" is not implemented (JA4H is licensed under the FoxIO License, not open source) and is always empty in {}", d.at());
                }
            }
        };
        fn locations(ls: &[Arc<crate::conf::model::Location>], f: &mut dyn FnMut(&Directive)) {
            for l in ls {
                walk(&l.directives, f);
                locations(&l.children, f);
            }
        }
        walk(&http.directives, &mut visit);
        for s in &http.servers {
            walk(&s.directives, &mut visit);
            locations(&s.locations, &mut visit);
            locations(&s.named.values().cloned().collect::<Vec<_>>(), &mut visit);
        }
        usage
    }
}

/// Reads the ClientHello from `stream` into `buf` (every byte read stays in `buf`). None = no fingerprint.
async fn read_hello(stream: &mut L4Stream, buf: &mut Vec<u8>) -> Option<Fingerprint> {
    let mut chunk = vec![0u8; 4096];
    loop {
        match client_hello(buf) {
            Hello::Complete(body) => return fingerprint(&body, false),
            Hello::NotTls => return None,
            Hello::Incomplete => {}
        }
        // records of a ClientHello of at most MAX_HELLO bytes, with their headers
        if buf.len() > MAX_HELLO + 8 * RECORD_HEADER {
            return None;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Pre-TLS callback of a TLS listener when `$ja4` is used: the PROXY protocol header first (with
/// `listen … proxy_protocol`), then the ClientHello is read, fingerprinted and given back to the stream.
pub struct PreTls {
    pub proxy_protocol: bool,
}

#[async_trait]
impl PreTlsProcess for PreTls {
    async fn process(&self, stream: &mut L4Stream) -> Result<()> {
        if self.proxy_protocol {
            crate::proxyproto::ProxyProtocol.process(stream).await?;
        }
        let mut buf = Vec::new();
        let fp = tokio::time::timeout(READ_TIMEOUT, read_hello(stream, &mut buf)).await.ok().flatten();
        // the TLS handshake reads the same bytes again
        stream.rewind(&buf);
        if let (Some(fp), Some(d)) = (fp, stream.get_socket_digest()) {
            d.extensions.insert(fp);
        }
        Ok(())
    }
}

/// The pre-TLS callback of one listener: PROXY protocol and/or ClientHello fingerprint (None = neither).
pub fn pre_tls(proxy_protocol: bool, fingerprint: bool) -> Option<pingora::listeners::PreTlsCallback> {
    match (proxy_protocol, fingerprint) {
        (_, true) => Some(Arc::new(PreTls { proxy_protocol })),
        (true, false) => Some(Arc::new(crate::proxyproto::ProxyProtocol)),
        (false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ty.to_be_bytes().to_vec();
        v.extend_from_slice(&(data.len() as u16).to_be_bytes());
        v.extend_from_slice(data);
        v
    }

    fn vec16(items: &[u16]) -> Vec<u8> {
        let mut v = ((items.len() * 2) as u16).to_be_bytes().to_vec();
        for i in items {
            v.extend_from_slice(&i.to_be_bytes());
        }
        v
    }

    fn alpn(protos: &[&[u8]]) -> Vec<u8> {
        let mut l = Vec::new();
        for p in protos {
            l.push(p.len() as u8);
            l.extend_from_slice(p);
        }
        let mut v = (l.len() as u16).to_be_bytes().to_vec();
        v.extend(l);
        v
    }

    /// ClientHello body with these ciphers and extensions.
    fn hello(ciphers: &[u16], exts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&[7u8; 32]);
        b.push(32);
        b.extend_from_slice(&[9u8; 32]);
        b.extend(vec16(ciphers));
        b.extend_from_slice(&[1, 0]);
        let e: Vec<u8> = exts.concat();
        b.extend_from_slice(&(e.len() as u16).to_be_bytes());
        b.extend(e);
        b
    }

    /// The example of the JA4 specification, with GREASE values added (ignored).
    fn spec_example(sigalgs: bool) -> Vec<u8> {
        let ciphers = [0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
        let mut sni = Vec::new();
        sni.extend_from_slice(&14u16.to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&11u16.to_be_bytes());
        sni.extend_from_slice(b"example.com");
        let sig = vec16(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]);
        let mut versions = vec![6u8];
        for v in [0x3a3au16, 0x0304, 0x0303] {
            versions.extend_from_slice(&v.to_be_bytes());
        }
        let mut exts = vec![
            ext(0x1a1a, &[]),
            ext(0x001b, &[]),
            ext(0x0000, &sni),
            ext(0x0033, &[]),
            ext(0x0010, &alpn(&[b"h2", b"http/1.1"])),
            ext(0x4469, &[]),
            ext(0x0017, &[]),
            ext(0x002d, &[]),
        ];
        exts.push(if sigalgs { ext(0x000d, &sig) } else { ext(0x000e, &[]) });
        for t in [0x0005u16, 0x0023, 0x0012] {
            exts.push(ext(t, &[]));
        }
        exts.push(ext(0x002b, &versions));
        for t in [0xff01u16, 0x000b, 0x000a, 0x0015] {
            exts.push(ext(t, &[]));
        }
        exts.push(ext(0x2a2a, &[0]));
        hello(&ciphers, &exts)
    }

    #[test]
    fn spec_vector() {
        let fp = fingerprint(&spec_example(true), false).unwrap();
        assert_eq!(fp.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(
            fp.ja4_r,
            "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
        );
        assert!(fingerprint(&spec_example(true), true).unwrap().ja4.starts_with("q13d"));
    }

    #[test]
    fn spec_vector_without_sigalgs() {
        // 000e instead of signature_algorithms (000d): the c part is the hash of the extension list alone
        let fp = fingerprint(&spec_example(false), false).unwrap();
        let c = "0005,000a,000b,000e,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01";
        assert_eq!(fp.ja4.rsplit('_').next().unwrap(), hash12(c));
        assert_eq!(hash12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"), "6d807ffa2a79");
        assert!(!fp.ja4_r.ends_with('_'));
    }

    #[test]
    fn alpn_rules() {
        assert_eq!(alpn_chars(b"h2"), "h2");
        assert_eq!(alpn_chars(b"http/1.1"), "h1");
        assert_eq!(alpn_chars(b"x"), "xx");
        assert_eq!(alpn_chars(b""), "00");
        // examples of the specification
        assert_eq!(alpn_chars(&[0xab]), "ab");
        assert_eq!(alpn_chars(&[0x20]), "20");
        assert_eq!(alpn_chars(&[0xab, 0xcd]), "ad");
        assert_eq!(alpn_chars(&[0x20, 0x61]), "21");
        assert_eq!(alpn_chars(&[0x30, 0xab]), "3b");
        assert_eq!(alpn_chars(&[0x61, 0x20]), "60");
        assert_eq!(alpn_chars(&[0x30, 0x31, 0xab, 0xcd]), "3d");
        assert_eq!(alpn_chars(&[0x30, 0xab, 0xcd, 0x31]), "01");
    }

    #[test]
    fn minimal_hello() {
        // TLS 1.2, no SNI, no ALPN, no extensions at all
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&[0u8; 32]);
        b.push(0);
        b.extend(vec16(&[0xc02f]));
        b.extend_from_slice(&[1, 0]);
        let fp = fingerprint(&b, false).unwrap();
        assert_eq!(fp.ja4, format!("t12i010000_{}_000000000000", hash12("c02f")));
        assert!(is_grease(0xfafa) && !is_grease(0x0a1a) && !is_grease(0x1301));
    }

    fn records(body: &[u8], split: usize) -> Vec<u8> {
        let mut msg = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        msg.extend_from_slice(body);
        let mut out = Vec::new();
        for part in msg.chunks(split) {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn records_reassembly() {
        let body = spec_example(true);
        for split in [3, 50, 100, 10_000] {
            let wire = records(&body, split);
            for n in 0..wire.len() {
                assert_eq!(client_hello(&wire[..n]), Hello::Incomplete, "split {split} len {n}");
            }
            let mut extra = wire.clone();
            extra.extend_from_slice(b"\x14\x03\x03");
            assert_eq!(client_hello(&extra), Hello::Complete(body.clone()));
        }
        assert_eq!(client_hello(b"GET / HTTP/1.1\r\n"), Hello::NotTls);
        assert_eq!(client_hello(&[0x16, 0x03, 0x01, 0x00, 0x04, 2, 0, 0, 0]), Hello::NotTls);
        // a hello announcing more than MAX_HELLO bytes
        assert_eq!(client_hello(&[0x16, 0x03, 0x01, 0x00, 0x04, 1, 0x01, 0x00, 0x00]), Hello::NotTls);
    }

    #[test]
    fn malformed_never_panics() {
        let body = spec_example(true);
        for n in 0..body.len() {
            let _ = fingerprint(&body[..n], false);
        }
        let mut seed = 0x9e37_79b9u32;
        for _ in 0..5000 {
            let mut b = body.clone();
            for _ in 0..4 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let i = seed as usize % b.len();
                b[i] = (seed >> 8) as u8;
            }
            let _ = fingerprint(&b, false);
            let _ = client_hello(&records(&b, 97));
        }
    }

    #[test]
    fn variable_references() {
        assert!(references("$ja4", "ja4"));
        assert!(references("fp=${ja4}!", "ja4"));
        assert!(references("a $ja4 b", "ja4"));
        assert!(!references("$ja4_r", "ja4"));
        assert!(references("$ja4_r", "ja4_r"));
        assert!(!references("$ja4h", "ja4"));
        assert!(references("x$ja4h", "ja4h"));
        assert!(!references("ja4", "ja4"));
        assert!(!references("${ja4", "ja4"));
    }
}
