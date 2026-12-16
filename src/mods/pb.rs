//! A small protocol buffers codec (proto3 wire format) and the gRPC message framing, for the edge's own gRPC clients
//! (`ext_authz`, `ext_proc`).
//!
//! Only what those clients need: varint, 64-bit, length-delimited and 32-bit fields. The encoder writes fields in
//! the order it is given them; the decoder walks the fields of one message and skips unknown ones (proto3 rules:
//! a field may repeat, the last occurrence of a scalar wins, embedded messages are decoded by the caller).
//!
//! gRPC framing (github.com/grpc/grpc doc/PROTOCOL-HTTP2.md): every message is a 1-byte compressed flag, a 4-byte
//! big-endian length and the message bytes.

use bytes::{BufMut, Bytes, BytesMut};

/// Wire types.
const VARINT: u8 = 0;
const I64: u8 = 1;
const LEN: u8 = 2;
const I32: u8 = 5;

/// A message being encoded.
#[derive(Debug, Default, Clone)]
pub struct Enc(Vec<u8>);

impl Enc {
    pub fn new() -> Enc {
        Enc(Vec::new())
    }

    fn raw_varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }

    fn key(&mut self, field: u32, wire: u8) {
        self.raw_varint((u64::from(field) << 3) | u64::from(wire));
    }

    /// A varint field (uint32, uint64, int64, enum, bool); proto3 omits the default value 0.
    pub fn uint(&mut self, field: u32, v: u64) -> &mut Enc {
        if v != 0 {
            self.key(field, VARINT);
            self.raw_varint(v);
        }
        self
    }

    /// An int64 / int32 field (two's complement, 10 bytes for negative values).
    pub fn int(&mut self, field: u32, v: i64) -> &mut Enc {
        self.uint(field, v as u64)
    }

    pub fn bool(&mut self, field: u32, v: bool) -> &mut Enc {
        self.uint(field, u64::from(v))
    }

    /// A bytes field, written even when empty (map entries, `oneof` members).
    pub fn bytes_always(&mut self, field: u32, v: &[u8]) -> &mut Enc {
        self.key(field, LEN);
        self.raw_varint(v.len() as u64);
        self.0.extend_from_slice(v);
        self
    }

    /// A bytes or string field; proto3 omits an empty one.
    pub fn bytes(&mut self, field: u32, v: &[u8]) -> &mut Enc {
        if !v.is_empty() {
            self.bytes_always(field, v);
        }
        self
    }

    pub fn str(&mut self, field: u32, v: &str) -> &mut Enc {
        self.bytes(field, v.as_bytes())
    }

    /// An embedded message, written even when empty (presence matters for messages).
    pub fn msg(&mut self, field: u32, m: &Enc) -> &mut Enc {
        self.bytes_always(field, &m.0)
    }

    /// An entry of a `map<string, string>` field.
    pub fn map_entry(&mut self, field: u32, k: &str, v: &str) -> &mut Enc {
        let mut e = Enc::new();
        e.bytes_always(1, k.as_bytes()).bytes_always(2, v.as_bytes());
        self.msg(field, &e)
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    #[cfg(test)]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// A decoded field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Val<'a> {
    Varint(u64),
    I64(u64),
    Len(&'a [u8]),
    I32(u32),
}

impl<'a> Val<'a> {
    /// The value of a varint field (0 for another wire type).
    pub fn uint(self) -> u64 {
        match self {
            Val::Varint(v) => v,
            _ => 0,
        }
    }

    /// The bytes of a length-delimited field (empty for another wire type).
    pub fn bytes(self) -> &'a [u8] {
        match self {
            Val::Len(b) => b,
            _ => &[],
        }
    }

    /// A string field (invalid UTF-8 replaced).
    pub fn string(self) -> String {
        String::from_utf8_lossy(self.bytes()).into_owned()
    }
}

/// Iterator over the fields of one message: `(field number, value)`; stops at the first malformed field with an
/// error.
pub struct Fields<'a> {
    buf: &'a [u8],
    failed: bool,
}

/// The fields of `buf` (one encoded message).
pub fn fields(buf: &[u8]) -> Fields<'_> {
    Fields { buf, failed: false }
}

fn read_varint(buf: &mut &[u8]) -> Result<u64, String> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&b, rest) = buf.split_first().ok_or("truncated varint")?;
        *buf = rest;
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err("varint longer than 10 bytes".into())
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
    if buf.len() < n {
        return Err("truncated field".into());
    }
    let (a, b) = buf.split_at(n);
    *buf = b;
    Ok(a)
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u32, Val<'a>), String>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() || self.failed {
            return None;
        }
        let r = (|| {
            let key = read_varint(&mut self.buf)?;
            let field = u32::try_from(key >> 3).map_err(|_| "field number out of range".to_string())?;
            if field == 0 {
                return Err("field number 0".into());
            }
            let v = match (key & 7) as u8 {
                VARINT => Val::Varint(read_varint(&mut self.buf)?),
                I64 => Val::I64(u64::from_le_bytes(take(&mut self.buf, 8)?.try_into().map_err(|_| "truncated field")?)),
                LEN => {
                    let n = usize::try_from(read_varint(&mut self.buf)?).map_err(|_| "length out of range".to_string())?;
                    Val::Len(take(&mut self.buf, n)?)
                }
                I32 => Val::I32(u32::from_le_bytes(take(&mut self.buf, 4)?.try_into().map_err(|_| "truncated field")?)),
                w => return Err(format!("unsupported wire type {w}")),
            };
            Ok((field, v))
        })();
        if r.is_err() {
            self.failed = true;
        }
        Some(r)
    }
}

/// Calls `f` for every field of `buf`; the first decoding error is returned.
pub fn each<'a>(buf: &'a [u8], mut f: impl FnMut(u32, Val<'a>) -> Result<(), String>) -> Result<(), String> {
    for r in fields(buf) {
        let (n, v) = r?;
        f(n, v)?;
    }
    Ok(())
}

/// One gRPC message frame (not compressed).
pub fn frame(msg: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(5 + msg.len());
    b.put_u8(0);
    b.put_u32(msg.len() as u32);
    b.put_slice(msg);
    b.freeze()
}

/// Reassembles gRPC messages from DATA chunks.
#[derive(Debug)]
pub struct Deframer {
    buf: BytesMut,
    max: usize,
}

impl Deframer {
    /// A deframer refusing messages larger than `max` bytes.
    pub fn new(max: usize) -> Deframer {
        Deframer { buf: BytesMut::new(), max }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// The next complete message, if any.
    pub fn next_message(&mut self) -> Result<Option<Bytes>, String> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        if self.buf[0] != 0 {
            return Err("compressed gRPC message (no grpc-encoding was offered)".into());
        }
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if len > self.max {
            return Err(format!("gRPC message of {len} bytes (limit {})", self.max));
        }
        if self.buf.len() < 5 + len {
            return Ok(None);
        }
        let mut m = self.buf.split_to(5 + len);
        Ok(Some(m.split_off(5).freeze()))
    }

    /// Bytes received but not yet part of a complete message.
    #[cfg(test)]
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for v in [0u64, 1, 127, 128, 300, 16_384, u32::MAX as u64, u64::MAX] {
            let mut e = Enc::new();
            e.key(1, VARINT);
            e.raw_varint(v);
            let got: Vec<_> = fields(e.as_slice()).collect::<Result<_, _>>().unwrap();
            assert_eq!(got, [(1, Val::Varint(v))]);
        }
        // known encoding: field 1 = 150 (protobuf documentation)
        let mut e = Enc::new();
        e.uint(1, 150);
        assert_eq!(e.as_slice(), [0x08, 0x96, 0x01]);
        let mut e = Enc::new();
        e.int(2, -1);
        assert_eq!(e.as_slice().len(), 11);
        assert_eq!(fields(e.as_slice()).next().unwrap().unwrap().1.uint() as i64, -1);
    }

    #[test]
    fn nested_and_maps() {
        let mut inner = Enc::new();
        inner.str(1, "testing");
        let mut e = Enc::new();
        e.msg(3, &inner).map_entry(4, "k", "").str(5, "").uint(6, 0).bool(7, true);
        // field 3 = {1: "testing"} (protobuf documentation: 1a 09 0a 07 74 65 73 74 69 6e 67)
        assert_eq!(&e.as_slice()[..11], [0x1a, 0x09, 0x0a, 0x07, b't', b'e', b's', b't', b'i', b'n', b'g']);
        let all: Vec<_> = fields(e.as_slice()).collect::<Result<_, _>>().unwrap();
        assert_eq!(all.len(), 3, "empty string and zero are omitted, map entries are not");
        assert_eq!(all[0].0, 3);
        let (k, v): (Vec<_>, Vec<_>) = fields(all[1].1.bytes()).map(|r| r.unwrap()).unzip();
        assert_eq!((k, v[0].string(), v[1].string()), (vec![1, 2], "k".to_string(), String::new()));
        assert_eq!(all[2], (7, Val::Varint(1)));
    }

    #[test]
    fn fixed_fields_and_errors() {
        // field 1 fixed64, field 2 fixed32
        let buf = [0x09, 1, 0, 0, 0, 0, 0, 0, 0, 0x15, 2, 0, 0, 0];
        let all: Vec<_> = fields(&buf).collect::<Result<_, _>>().unwrap();
        assert_eq!(all, [(1, Val::I64(1)), (2, Val::I32(2))]);
        assert!(fields(&[0x0a, 0x05, 1]).next().unwrap().is_err(), "truncated length");
        assert!(fields(&[0x08]).next().unwrap().is_err(), "truncated varint");
        assert!(fields(&[0x0b]).next().unwrap().is_err(), "group wire type");
        assert!(fields(&[0x00, 0x00]).next().unwrap().is_err(), "field 0");
        let mut it = fields(&[0x08, 0x80]);
        assert!(it.next().unwrap().is_err() && it.next().is_none(), "stops after an error");
        assert!(each(&[0x08, 0x01, 0x10], |_, _| Ok(())).is_err());
    }

    #[test]
    fn grpc_framing() {
        let f = frame(b"abc");
        assert_eq!(&f[..], [0, 0, 0, 0, 3, b'a', b'b', b'c']);
        let mut d = Deframer::new(10);
        d.push(&f[..4]);
        assert_eq!(d.next_message().unwrap(), None);
        d.push(&f[4..]);
        d.push(&frame(b"")[..]);
        assert_eq!(d.next_message().unwrap().as_deref(), Some(&b"abc"[..]));
        assert_eq!(d.next_message().unwrap().as_deref(), Some(&b""[..]));
        assert_eq!((d.next_message().unwrap(), d.pending()), (None, 0));
        d.push(&frame(&[0; 11]));
        assert!(d.next_message().is_err(), "over the limit");
        let mut d = Deframer::new(10);
        d.push(&[1, 0, 0, 0, 0]);
        assert!(d.next_message().is_err(), "compressed");
    }
}
