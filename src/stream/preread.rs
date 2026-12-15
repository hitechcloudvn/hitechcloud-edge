//! `ssl_preread`: reads the TLS ClientHello at the start of a TCP stream without terminating TLS, for routing by
//! server name ($ssl_preread_server_name), ALPN ($ssl_preread_alpn_protocols) and version
//! ($ssl_preread_protocol). The bytes read are forwarded to the upstream unchanged.

/// Largest ClientHello accepted (several records; post-quantum key shares make it larger than 1 KiB).
pub const MAX_HELLO: usize = 16 * 1024;

/// What the first bytes of a stream are.
#[derive(Debug, Default, PartialEq, Eq)]
pub enum Preread {
    /// More bytes are needed.
    #[default]
    Incomplete,
    /// Not a TLS handshake (the variables stay empty).
    NotTls,
    /// A ClientHello.
    Hello(Hello),
}

/// Fields of a ClientHello.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Hello {
    pub server_name: String,
    /// ALPN protocols, comma-separated (`h2,http/1.1`).
    pub alpn: String,
    /// Highest version offered: `TLSv1.3`, `TLSv1.2`… (`supported_versions` when present).
    pub protocol: String,
}

fn version_name(v: u16) -> Option<&'static str> {
    Some(match v {
        0x0304 => "TLSv1.3",
        0x0303 => "TLSv1.2",
        0x0302 => "TLSv1.1",
        0x0301 => "TLSv1",
        0x0300 => "SSLv3",
        _ => return None,
    })
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
}

/// Parses the beginning of a stream.
pub fn parse(buf: &[u8]) -> Preread {
    // TLS records: type 22 (handshake), version 3.x, length; the handshake message may span several records.
    let mut hs = Vec::new();
    let mut p = 0;
    loop {
        if buf.len() < p + 5 {
            return if p == 0 && !buf.is_empty() && buf[0] != 0x16 { Preread::NotTls } else { Preread::Incomplete };
        }
        if buf[p] != 0x16 || buf[p + 1] != 3 {
            return Preread::NotTls;
        }
        let len = u16::from_be_bytes([buf[p + 3], buf[p + 4]]) as usize;
        if len == 0 || len > 16384 + 2048 {
            return Preread::NotTls;
        }
        let Some(frag) = buf.get(p + 5..p + 5 + len) else {
            // what is there already may be enough
            hs.extend_from_slice(&buf[p + 5..]);
            break;
        };
        hs.extend_from_slice(frag);
        p += 5 + len;
        if hs.len() >= 4 {
            let want = 4 + (u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize);
            if hs.len() >= want {
                break;
            }
        }
    }
    if hs.len() < 4 {
        return Preread::Incomplete;
    }
    if hs[0] != 1 {
        return Preread::NotTls;
    }
    let want = 4 + (u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize);
    if want > MAX_HELLO {
        return Preread::NotTls;
    }
    if hs.len() < want {
        return Preread::Incomplete;
    }
    hello(&hs[4..want]).map(Preread::Hello).unwrap_or(Preread::NotTls)
}

fn hello(b: &[u8]) -> Option<Hello> {
    let mut r = Reader { b, p: 0 };
    let legacy = r.u16()?;
    r.take(32)?;
    let sid = r.u8()? as usize;
    r.take(sid)?;
    let cs = r.u16()? as usize;
    r.take(cs)?;
    let comp = r.u8()? as usize;
    r.take(comp)?;
    let mut h = Hello { protocol: version_name(legacy).unwrap_or("").to_string(), ..Default::default() };
    if r.p == b.len() {
        return Some(h);
    }
    let ext_len = r.u16()? as usize;
    let mut e = Reader { b: r.take(ext_len)?, p: 0 };
    while e.p < e.b.len() {
        let ty = e.u16()?;
        let len = e.u16()? as usize;
        let mut x = Reader { b: e.take(len)?, p: 0 };
        match ty {
            0 => {
                // server_name: list of (type, name); host_name = 0
                let list = x.u16()? as usize;
                let mut l = Reader { b: x.take(list)?, p: 0 };
                while l.p < l.b.len() {
                    let t = l.u8()?;
                    let n = l.u16()? as usize;
                    let name = l.take(n)?;
                    if t == 0 && h.server_name.is_empty() {
                        let name = std::str::from_utf8(name).ok()?;
                        if !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_') {
                            return None;
                        }
                        h.server_name = name.to_ascii_lowercase();
                    }
                }
            }
            16 => {
                let list = x.u16()? as usize;
                let mut l = Reader { b: x.take(list)?, p: 0 };
                let mut protos = Vec::new();
                while l.p < l.b.len() {
                    let n = l.u8()? as usize;
                    let p = l.take(n)?;
                    protos.push(String::from_utf8_lossy(p).replace(',', "%2C"));
                }
                h.alpn = protos.join(",");
            }
            43 => {
                let n = x.u8()? as usize;
                let mut l = Reader { b: x.take(n)?, p: 0 };
                let mut best = None;
                while l.p < l.b.len() {
                    let v = l.u16()?;
                    if version_name(v).is_some() && best.is_none_or(|b| v > b) {
                        best = Some(v);
                    }
                }
                if let Some(v) = best.and_then(version_name) {
                    h.protocol = v.to_string();
                }
            }
            _ => {}
        }
    }
    Some(h)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A ClientHello with SNI, ALPN and supported_versions (TLS 1.3), in one record.
    pub fn client_hello(sni: &str, alpn: &[&str]) -> Vec<u8> {
        let mut ext = Vec::new();
        // server_name
        let mut sn = vec![0u8];
        sn.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sn.extend_from_slice(sni.as_bytes());
        let mut list = (sn.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&sn);
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
        // ALPN
        let mut protos = Vec::new();
        for p in alpn {
            protos.push(p.len() as u8);
            protos.extend_from_slice(p.as_bytes());
        }
        let mut al = (protos.len() as u16).to_be_bytes().to_vec();
        al.extend_from_slice(&protos);
        ext.extend_from_slice(&16u16.to_be_bytes());
        ext.extend_from_slice(&(al.len() as u16).to_be_bytes());
        ext.extend_from_slice(&al);
        // supported_versions: 1.3, 1.2
        ext.extend_from_slice(&43u16.to_be_bytes());
        ext.extend_from_slice(&5u16.to_be_bytes());
        ext.extend_from_slice(&[4, 3, 4, 3, 3]);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0, 2, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[1, 0]); // null compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 3, 1, (hs.len() >> 8) as u8, hs.len() as u8];
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_sni_alpn_version() {
        let ch = client_hello("App.Example.COM", &["h2", "http/1.1"]);
        let want = Hello { server_name: "app.example.com".into(), alpn: "h2,http/1.1".into(), protocol: "TLSv1.3".into() };
        assert_eq!(parse(&ch), Preread::Hello(want.clone()));
        // byte by byte: incomplete until the end
        for n in [0, 1, 5, 20, ch.len() - 1] {
            assert_eq!(parse(&ch[..n]), Preread::Incomplete, "{n}");
        }
        // split over two records
        let hs = &ch[5..];
        let (a, b) = hs.split_at(30);
        let mut two = vec![0x16, 3, 1, 0, a.len() as u8];
        two.extend_from_slice(a);
        two.extend_from_slice(&[0x16, 3, 1, (b.len() >> 8) as u8, b.len() as u8]);
        two.extend_from_slice(b);
        assert_eq!(parse(&two), Preread::Hello(want));
    }

    #[test]
    fn not_tls() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), Preread::NotTls);
        assert_eq!(parse(b"SSH-2.0-OpenSSH_9.6\r\n"), Preread::NotTls);
        assert_eq!(parse(&[0x16, 3, 1, 0, 0]), Preread::NotTls);
    }
}
