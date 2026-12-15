//! auth_basic / auth_basic_user_file (htpasswd: $apr1$ MD5-crypt, $2y$/$2b$ bcrypt, {SHA}, {PLAIN}).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::SystemTime;

use base64::Engine;
use md5::{Digest, Md5};

const ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn to64(mut v: u32, n: usize, out: &mut String) {
    for _ in 0..n {
        out.push(ITOA64[(v & 0x3f) as usize] as char);
        v >>= 6;
    }
}

/// Apache APR1 MD5-crypt of `pw` with `salt` → "$apr1$salt$hash".
pub fn apr1(pw: &[u8], salt: &[u8]) -> String {
    let magic = b"$apr1$";
    let salt = &salt[..salt.len().min(8)];
    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(magic);
    ctx.update(salt);
    let mut alt = Md5::new();
    alt.update(pw);
    alt.update(salt);
    alt.update(pw);
    let fin = alt.finalize();
    let mut l = pw.len();
    while l > 0 {
        ctx.update(&fin[..l.min(16)]);
        l = l.saturating_sub(16);
    }
    let mut i = pw.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&pw[..1]);
        }
        i >>= 1;
    }
    let mut fin = ctx.finalize();
    for i in 0..1000 {
        let mut c = Md5::new();
        if i & 1 == 1 {
            c.update(pw);
        } else {
            c.update(fin);
        }
        if i % 3 != 0 {
            c.update(salt);
        }
        if i % 7 != 0 {
            c.update(pw);
        }
        if i & 1 == 1 {
            c.update(fin);
        } else {
            c.update(pw);
        }
        fin = c.finalize();
    }
    let f = |a: usize, b: usize, c: usize| ((fin[a] as u32) << 16) | ((fin[b] as u32) << 8) | fin[c] as u32;
    let mut out = format!("$apr1${}$", String::from_utf8_lossy(salt));
    to64(f(0, 6, 12), 4, &mut out);
    to64(f(1, 7, 13), 4, &mut out);
    to64(f(2, 8, 14), 4, &mut out);
    to64(f(3, 9, 15), 4, &mut out);
    to64(f(4, 10, 5), 4, &mut out);
    to64(fin[11] as u32, 2, &mut out);
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn verify(pw: &str, hash: &str) -> bool {
    if let Some(rest) = hash.strip_prefix("$apr1$") {
        // An apr1 hash must carry its own salt; refuse malformed/empty-salt entries.
        let Some(salt) = rest.split('$').next().filter(|s| !s.is_empty()) else {
            return false;
        };
        return ct_eq(apr1(pw.as_bytes(), salt.as_bytes()).as_bytes(), hash.as_bytes());
    }
    if hash.starts_with("$2y$") || hash.starts_with("$2b$") || hash.starts_with("$2a$") {
        return bcrypt::verify(pw, hash).unwrap_or(false);
    }
    if let Some(b64) = hash.strip_prefix("{SHA}") {
        use sha1::Sha1;
        let d = Sha1::digest(pw.as_bytes());
        return ct_eq(base64::engine::general_purpose::STANDARD.encode(d).as_bytes(), b64.as_bytes());
    }
    if let Some(p) = hash.strip_prefix("{PLAIN}") {
        return ct_eq(p.as_bytes(), pw.as_bytes());
    }
    false
}

/// Parsed password file: modification time + (user, hash) pairs.
type UserFile = (SystemTime, Vec<(String, String)>);

static FILES: Mutex<Option<HashMap<String, UserFile>>> = Mutex::new(None);

fn users(path: &str) -> Vec<(String, String)> {
    let mtime = std::fs::metadata(path).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH);
    let mut g = FILES.lock().expect("lock");
    let m = g.get_or_insert_with(HashMap::new);
    if let Some((t, u)) = m.get(path) {
        if *t == mtime {
            return u.clone();
        }
    }
    let list: Vec<(String, String)> = std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once(':').map(|(u, h)| (u.to_string(), h.split(':').next().unwrap_or("").trim().to_string())))
        .collect();
    m.insert(path.to_string(), (mtime, list.clone()));
    list
}

/// Ok(user) or Err(()) for a missing/invalid Authorization header.
pub fn check(authorization: Option<&str>, file: &str) -> Result<String, ()> {
    let b64 = authorization.and_then(|a| a.strip_prefix("Basic ").or_else(|| a.strip_prefix("basic "))).ok_or(())?;
    let raw = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| ())?;
    let s = String::from_utf8(raw).map_err(|_| ())?;
    let (u, p) = s.split_once(':').ok_or(())?;
    users(file).into_iter().find(|(name, _)| name == u).filter(|(_, h)| verify(p, h)).map(|(n, _)| n).ok_or(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apr1_known_vector() {
        // Reference vector from `openssl passwd -apr1 -salt z6lN7GgB password`.
        let reference = "$apr1$z6lN7GgB$pljTXjJ6saxGGy2P3zIZC.";
        assert!(verify("password", reference));
        assert!(!verify("Password", reference));
        // Entries without a salt are rejected instead of hashing with an empty salt.
        assert!(!verify("password", "$apr1$$pljTXjJ6saxGGy2P3zIZC."));
        assert!(!verify("password", "$apr1$"));
        assert!(verify("x", "{PLAIN}x"));
        assert!(verify("password", "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="));
    }
}
