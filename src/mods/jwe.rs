//! JSON Web Encryption (RFC 7516), compact serialization, on aws-lc-rs.
//!
//! Key management (`alg`): `dir`, `A128KW`, `A256KW`, `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW`,
//! `ECDH-ES+A256KW` (curves P-256, P-384, P-521). Content encryption (`enc`): `A128GCM`, `A256GCM`,
//! `A128CBC-HS256`, `A256CBC-HS512`. Other algorithms (`RSA1_5`, `A192*`, `A*GCMKW`, `PBES2-*`, X25519) and
//! compressed content (`zip`) are refused with an explicit error.
//!
//! Decryption is written against oracles: the CBC-HMAC tag is checked in constant time before anything is
//! decrypted (no padding oracle), and a failed RSA-OAEP unwrap continues with a random key so that it fails at the
//! tag check like any other wrong key (RFC 7516 §11.5).
//!
//! Users: `auth_jwt_decrypt_key_file` (nested JWTs, [`super::jwt`]) and the session cookies of [`super::oidc`].

use std::sync::Arc;

use aws_lc_rs::{aead, agreement, cipher, constant_time, digest, hmac, key_wrap, rand, rsa};
use serde_json::{Map, Value};

use super::jwt::b64;

/// Largest compact JWE accepted (a nested JWT plus its encryption overhead).
pub const MAX_TOKEN: usize = 64 * 1024;

/// Key management algorithm (`alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    Dir,
    A128Kw,
    A256Kw,
    RsaOaep,
    RsaOaep256,
    EcdhEs,
    EcdhEsA128Kw,
    EcdhEsA256Kw,
}

impl KeyAlg {
    const ALL: [KeyAlg; 8] =
        [KeyAlg::Dir, KeyAlg::A128Kw, KeyAlg::A256Kw, KeyAlg::RsaOaep, KeyAlg::RsaOaep256, KeyAlg::EcdhEs, KeyAlg::EcdhEsA128Kw, KeyAlg::EcdhEsA256Kw];

    pub fn name(self) -> &'static str {
        match self {
            KeyAlg::Dir => "dir",
            KeyAlg::A128Kw => "A128KW",
            KeyAlg::A256Kw => "A256KW",
            KeyAlg::RsaOaep => "RSA-OAEP",
            KeyAlg::RsaOaep256 => "RSA-OAEP-256",
            KeyAlg::EcdhEs => "ECDH-ES",
            KeyAlg::EcdhEsA128Kw => "ECDH-ES+A128KW",
            KeyAlg::EcdhEsA256Kw => "ECDH-ES+A256KW",
        }
    }

    pub fn of(name: &str) -> Result<KeyAlg, String> {
        KeyAlg::ALL.into_iter().find(|a| a.name() == name).ok_or_else(|| format!("unsupported JWE key management algorithm \"{name}\""))
    }

    /// Length of the AES key-wrapping key (`A*KW`, `ECDH-ES+A*KW`).
    fn kw_len(self) -> Option<usize> {
        match self {
            KeyAlg::A128Kw | KeyAlg::EcdhEsA128Kw => Some(16),
            KeyAlg::A256Kw | KeyAlg::EcdhEsA256Kw => Some(32),
            _ => None,
        }
    }
}

/// Content encryption algorithm (`enc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enc {
    A128Gcm,
    A256Gcm,
    A128CbcHs256,
    A256CbcHs512,
}

impl Enc {
    const ALL: [Enc; 4] = [Enc::A128Gcm, Enc::A256Gcm, Enc::A128CbcHs256, Enc::A256CbcHs512];

    pub fn name(self) -> &'static str {
        match self {
            Enc::A128Gcm => "A128GCM",
            Enc::A256Gcm => "A256GCM",
            Enc::A128CbcHs256 => "A128CBC-HS256",
            Enc::A256CbcHs512 => "A256CBC-HS512",
        }
    }

    pub fn of(name: &str) -> Result<Enc, String> {
        Enc::ALL.into_iter().find(|e| e.name() == name).ok_or_else(|| format!("unsupported JWE content encryption \"{name}\""))
    }

    /// Length of the content encryption key.
    pub fn key_len(self) -> usize {
        match self {
            Enc::A128Gcm => 16,
            Enc::A256Gcm | Enc::A128CbcHs256 => 32,
            Enc::A256CbcHs512 => 64,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Enc::A128Gcm | Enc::A256Gcm => 12,
            Enc::A128CbcHs256 | Enc::A256CbcHs512 => 16,
        }
    }
}

/// An elliptic curve usable with ECDH-ES.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    fn of(crv: &str) -> Option<Curve> {
        match crv {
            "P-256" => Some(Curve::P256),
            "P-384" => Some(Curve::P384),
            "P-521" => Some(Curve::P521),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }

    fn agreement(self) -> &'static agreement::Algorithm {
        match self {
            Curve::P256 => &agreement::ECDH_P256,
            Curve::P384 => &agreement::ECDH_P384,
            Curve::P521 => &agreement::ECDH_P521,
        }
    }

    /// Length of one coordinate / of the private scalar.
    fn len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }
}

/// Private key material of a decryption key.
#[derive(Clone)]
pub enum Secret {
    /// `dir` (the content encryption key itself) and `A*KW`.
    Oct(Vec<u8>),
    /// `RSA-OAEP`, `RSA-OAEP-256`.
    Rsa(rsa::PrivateDecryptingKey),
    /// `ECDH-ES*`.
    Ec(Curve, Arc<agreement::PrivateKey>),
}

/// A decryption key and the JWK parameters that restrict its use.
#[derive(Clone)]
pub struct DecryptKey {
    pub kid: Option<String>,
    /// `alg` of the JWK, when given (the JWE must use it)
    pub alg: Option<String>,
    pub secret: Secret,
}

impl std::fmt::Debug for DecryptKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.secret {
            Secret::Oct(_) => "oct",
            Secret::Rsa(_) => "RSA",
            Secret::Ec(c, _) => c.name(),
        };
        f.debug_struct("DecryptKey").field("kid", &self.kid).field("alg", &self.alg).field("type", &kind).finish()
    }
}

impl DecryptKey {
    /// Whether this key can unwrap a content key of `alg`.
    fn fits(&self, alg: KeyAlg) -> bool {
        // a `dir` key may name the content encryption it is for instead (RFC 7520 §5.6)
        if self.alg.as_deref().is_some_and(|a| a != alg.name() && !(alg == KeyAlg::Dir && Enc::of(a).is_ok())) {
            return false;
        }
        match (&self.secret, alg) {
            (Secret::Oct(k), KeyAlg::A128Kw | KeyAlg::A256Kw) => Some(k.len()) == alg.kw_len(),
            (Secret::Oct(_), KeyAlg::Dir) => true,
            (Secret::Rsa(_), KeyAlg::RsaOaep | KeyAlg::RsaOaep256) => true,
            (Secret::Ec(..), KeyAlg::EcdhEs | KeyAlg::EcdhEsA128Kw | KeyAlg::EcdhEsA256Kw) => true,
            _ => false,
        }
    }
}

// --- key files ---------------------------------------------------------------------------------------------------

fn rsa_from_components(v: &Value) -> Result<rsa::PrivateDecryptingKey, String> {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    let f = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(|| format!("RSA private key without \"{k}\"")).and_then(b64);
    let (n, e, d, p, q, dp, dq, qi) = (f("n")?, f("e")?, f("d")?, f("p")?, f("q")?, f("dp")?, f("dq")?, f("qi")?);
    let components = rsa::KeyPairComponents {
        public_key: rsa::PublicKeyComponents { n: n.as_slice(), e: e.as_slice() },
        d: d.as_slice(),
        p: p.as_slice(),
        q: q.as_slice(),
        dP: dp.as_slice(),
        dQ: dq.as_slice(),
        qInv: qi.as_slice(),
    };
    let kp = rsa::KeyPair::from_components(&components).map_err(|e| format!("RSA private key: {e}"))?;
    let der: Pkcs8V1Der = kp.as_der().map_err(|_| "RSA private key: cannot encode".to_string())?;
    rsa::PrivateDecryptingKey::from_pkcs8(der.as_ref()).map_err(|e| format!("RSA private key: {e}"))
}

/// One private JWK. Public keys, signature keys (`"use": "sig"`) and other key types are skipped (None).
fn parse_private_jwk(v: &Value) -> Result<Option<DecryptKey>, String> {
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    if s("use").is_some_and(|u| u != "enc") {
        return Ok(None);
    }
    let secret = match s("kty") {
        Some("oct") => Secret::Oct(b64(s("k").ok_or("oct key without \"k\"")?)?),
        Some("RSA") if v.get("d").is_some() => Secret::Rsa(rsa_from_components(v)?),
        Some("EC") if v.get("d").is_some() => {
            let Some(curve) = s("crv").and_then(Curve::of) else { return Ok(None) };
            let mut d = b64(s("d").unwrap_or(""))?;
            if d.len() < curve.len() {
                d.splice(0..0, std::iter::repeat_n(0u8, curve.len() - d.len()));
            }
            let k = agreement::PrivateKey::from_private_key(curve.agreement(), &d).map_err(|e| format!("EC private key: {e}"))?;
            Secret::Ec(curve, Arc::new(k))
        }
        _ => return Ok(None),
    };
    Ok(Some(DecryptKey { kid: s("kid").map(str::to_string), alg: s("alg").map(str::to_string), secret }))
}

/// PEM private keys: `PRIVATE KEY` (PKCS#8, RSA or EC), `RSA PRIVATE KEY` (PKCS#1), `EC PRIVATE KEY` (RFC 5915).
fn parse_private_pem(text: &[u8]) -> Result<Vec<DecryptKey>, String> {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use x509_parser::prelude::Pem;
    let ec = |der: &[u8]| {
        [Curve::P256, Curve::P384, Curve::P521]
            .into_iter()
            .find_map(|c| agreement::PrivateKey::from_private_key_der(c.agreement(), der).ok().map(|k| Secret::Ec(c, Arc::new(k))))
    };
    let mut out = Vec::new();
    for pem in Pem::iter_from_buffer(text) {
        let pem = pem.map_err(|e| format!("PEM: {e}"))?;
        let secret = match pem.label.as_str() {
            "PRIVATE KEY" => match rsa::PrivateDecryptingKey::from_pkcs8(&pem.contents) {
                Ok(k) => Secret::Rsa(k),
                Err(_) => ec(&pem.contents).ok_or("unsupported private key (RSA, EC P-256/P-384/P-521)")?,
            },
            "RSA PRIVATE KEY" => {
                let kp = rsa::KeyPair::from_der(&pem.contents).map_err(|e| format!("RSA private key: {e}"))?;
                let der: Pkcs8V1Der = kp.as_der().map_err(|_| "RSA private key: cannot encode".to_string())?;
                Secret::Rsa(rsa::PrivateDecryptingKey::from_pkcs8(der.as_ref()).map_err(|e| format!("RSA private key: {e}"))?)
            }
            "EC PRIVATE KEY" => ec(&pem.contents).ok_or("unsupported EC private key (P-256, P-384, P-521)")?,
            _ => continue,
        };
        out.push(DecryptKey { kid: None, alg: None, secret });
    }
    Ok(out)
}

/// Decryption keys: a JWKS / single JWK with private (or `oct`) keys, or PEM private keys.
pub fn parse_decrypt_keys(text: &[u8]) -> Result<Vec<DecryptKey>, String> {
    if !text.trim_ascii_start().starts_with(b"{") {
        return parse_private_pem(text);
    }
    let v: Value = serde_json::from_slice(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let list: Vec<&Value> = match v.get("keys").and_then(Value::as_array) {
        Some(a) => a.iter().collect(),
        None => vec![&v],
    };
    let mut out = Vec::new();
    for k in list {
        if let Some(key) = parse_private_jwk(k)? {
            out.push(key);
        }
    }
    Ok(out)
}

/// Reads a key file for [`parse_decrypt_keys`]; at least one usable key.
pub fn load_decrypt_key_file(path: &str) -> Result<Vec<DecryptKey>, String> {
    let text = std::fs::read(path).map_err(|e| format!("cannot read \"{path}\": {e}"))?;
    let keys = parse_decrypt_keys(&text).map_err(|e| format!("\"{path}\": {e}"))?;
    if keys.is_empty() {
        return Err(format!("no usable decryption key in \"{path}\" (oct, RSA or EC private keys)"));
    }
    Ok(keys)
}

// --- content encryption ------------------------------------------------------------------------------------------

/// CBC-HMAC tag (RFC 7518 §5.2.2.1): the first half of HMAC(MAC_KEY, AAD || IV || ciphertext || AL).
fn cbc_tag(enc: Enc, mac_key: &[u8], aad: &[u8], iv: &[u8], ct: &[u8]) -> Vec<u8> {
    let alg = if enc == Enc::A128CbcHs256 { hmac::HMAC_SHA256 } else { hmac::HMAC_SHA512 };
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(alg, mac_key));
    ctx.update(aad);
    ctx.update(iv);
    ctx.update(ct);
    ctx.update(&((aad.len() as u64) * 8).to_be_bytes());
    ctx.sign().as_ref()[..mac_key.len()].to_vec()
}

fn aes(len: usize) -> &'static cipher::Algorithm {
    if len == 16 {
        &cipher::AES_128
    } else {
        &cipher::AES_256
    }
}

fn gcm(len: usize) -> &'static aead::Algorithm {
    if len == 16 {
        &aead::AES_128_GCM
    } else {
        &aead::AES_256_GCM
    }
}

/// Encrypts the content: (ciphertext, tag).
fn seal(enc: Enc, cek: &[u8], iv: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let fail = |_| "content encryption failed".to_string();
    match enc {
        Enc::A128Gcm | Enc::A256Gcm => {
            let key = aead::LessSafeKey::new(aead::UnboundKey::new(gcm(cek.len()), cek).map_err(fail)?);
            let mut buf = plaintext.to_vec();
            let nonce = aead::Nonce::try_assume_unique_for_key(iv).map_err(fail)?;
            let tag = key.seal_in_place_separate_tag(nonce, aead::Aad::from(aad), &mut buf).map_err(fail)?;
            Ok((buf, tag.as_ref().to_vec()))
        }
        Enc::A128CbcHs256 | Enc::A256CbcHs512 => {
            let (mac_key, enc_key) = cek.split_at(cek.len() / 2);
            let key = cipher::PaddedBlockEncryptingKey::cbc_pkcs7(cipher::UnboundCipherKey::new(aes(enc_key.len()), enc_key).map_err(fail)?).map_err(fail)?;
            let iv16: [u8; 16] = iv.try_into().map_err(|_| "invalid IV length".to_string())?;
            let mut buf = plaintext.to_vec();
            key.less_safe_encrypt(&mut buf, cipher::EncryptionContext::Iv128(iv16.into())).map_err(fail)?;
            let tag = cbc_tag(enc, mac_key, aad, iv, &buf);
            Ok((buf, tag))
        }
    }
}

/// Decrypts and authenticates the content.
fn open(enc: Enc, cek: &[u8], iv: &[u8], aad: &[u8], ct: &[u8], tag: &[u8]) -> Result<Vec<u8>, String> {
    const FAILED: &str = "decryption failed";
    if cek.len() != enc.key_len() || iv.len() != enc.iv_len() {
        return Err(FAILED.into());
    }
    match enc {
        Enc::A128Gcm | Enc::A256Gcm => {
            let key = aead::LessSafeKey::new(aead::UnboundKey::new(gcm(cek.len()), cek).map_err(|_| FAILED)?);
            let mut buf = Vec::with_capacity(ct.len() + tag.len());
            buf.extend_from_slice(ct);
            buf.extend_from_slice(tag);
            let nonce = aead::Nonce::try_assume_unique_for_key(iv).map_err(|_| FAILED)?;
            let n = key.open_in_place(nonce, aead::Aad::from(aad), &mut buf).map_err(|_| FAILED)?.len();
            buf.truncate(n);
            Ok(buf)
        }
        Enc::A128CbcHs256 | Enc::A256CbcHs512 => {
            let (mac_key, enc_key) = cek.split_at(cek.len() / 2);
            // authenticate first, in constant time: nothing is decrypted for a forged message (no padding oracle)
            constant_time::verify_slices_are_equal(&cbc_tag(enc, mac_key, aad, iv, ct), tag).map_err(|_| FAILED)?;
            let key = cipher::PaddedBlockDecryptingKey::cbc_pkcs7(cipher::UnboundCipherKey::new(aes(enc_key.len()), enc_key).map_err(|_| FAILED)?)
                .map_err(|_| FAILED)?;
            let iv16: [u8; 16] = iv.try_into().map_err(|_| FAILED)?;
            let mut buf = ct.to_vec();
            let n = key.decrypt(&mut buf, cipher::DecryptionContext::Iv128(iv16.into())).map_err(|_| FAILED)?.len();
            buf.truncate(n);
            Ok(buf)
        }
    }
}

// --- key management ----------------------------------------------------------------------------------------------

/// `n` random bytes (at most 64: the largest content encryption key, A256CBC-HS512).
fn random(n: usize) -> Result<Vec<u8>, String> {
    if n > 64 {
        return Err(format!("{n} random bytes asked, at most 64"));
    }
    let bytes: [u8; 64] = rand::generate(&rand::SystemRandom::new()).map_err(|_| "random generator failed".to_string())?.expose();
    Ok(bytes[..n].to_vec())
}

fn kw_cipher(len: usize) -> &'static key_wrap::AesBlockCipher {
    if len == 16 {
        &key_wrap::AES_128
    } else {
        &key_wrap::AES_256
    }
}

fn wrap(kek: &[u8], cek: &[u8]) -> Result<Vec<u8>, String> {
    use key_wrap::KeyWrap;
    let k = key_wrap::AesKek::new(kw_cipher(kek.len()), kek).map_err(|_| "invalid key-wrapping key".to_string())?;
    let mut out = vec![0u8; cek.len() + 8];
    Ok(k.wrap(cek, &mut out).map_err(|_| "key wrapping failed".to_string())?.to_vec())
}

fn unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    use key_wrap::KeyWrap;
    let k = key_wrap::AesKek::new(kw_cipher(kek.len()), kek).ok()?;
    let mut out = vec![0u8; wrapped.len()];
    k.unwrap(wrapped, &mut out).ok().map(|c| c.to_vec())
}

/// Concat KDF of ECDH-ES (RFC 7518 §4.6.2, NIST SP 800-56A) with SHA-256: `len` bytes for `alg_id`.
fn concat_kdf(z: &[u8], alg_id: &str, apu: &[u8], apv: &[u8], len: usize) -> Vec<u8> {
    let field = |b: &[u8]| {
        let mut v = (b.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    };
    let mut other = field(alg_id.as_bytes());
    other.extend(field(apu));
    other.extend(field(apv));
    other.extend_from_slice(&((len * 8) as u32).to_be_bytes());
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 1u32;
    while out.len() < len {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(&counter.to_be_bytes());
        ctx.update(z);
        ctx.update(&other);
        out.extend_from_slice(ctx.finish().as_ref());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// What the ECDH-ES derivation produces: the CEK (direct) or the key-wrapping key.
fn ecdh_len_and_id(alg: KeyAlg, enc: Enc) -> (usize, &'static str) {
    match alg.kw_len() {
        Some(n) => (n, alg.name()),
        None => (enc.key_len(), enc.name()),
    }
}

fn header_b64(header: &Map<String, Value>, k: &str) -> Result<Vec<u8>, String> {
    match header.get(k) {
        None => Ok(Vec::new()),
        Some(Value::String(s)) => b64(s),
        Some(_) => Err(format!("invalid \"{k}\" header")),
    }
}

/// The content encryption key of a JWE for one candidate key (None: this key does not open it).
fn content_key(alg: KeyAlg, enc: Enc, key: &DecryptKey, header: &Map<String, Value>, ek: &[u8]) -> Result<Option<Vec<u8>>, String> {
    Ok(match (&key.secret, alg) {
        (Secret::Oct(k), KeyAlg::Dir) => {
            if !ek.is_empty() {
                return Err("\"dir\" JWE with an encrypted key".into());
            }
            (k.len() == enc.key_len()).then(|| k.clone())
        }
        (Secret::Oct(k), KeyAlg::A128Kw | KeyAlg::A256Kw) => unwrap(k, ek),
        (Secret::Rsa(k), KeyAlg::RsaOaep | KeyAlg::RsaOaep256) => {
            let oaep = if alg == KeyAlg::RsaOaep { &rsa::OAEP_SHA1_MGF1SHA1 } else { &rsa::OAEP_SHA256_MGF1SHA256 };
            let k = rsa::OaepPrivateDecryptingKey::new(k.clone()).map_err(|_| "RSA key unusable for OAEP".to_string())?;
            let mut out = vec![0u8; k.min_output_size()];
            match k.decrypt(oaep, ek, &mut out, None) {
                Ok(c) if c.len() == enc.key_len() => Some(c.to_vec()),
                // a random key: the failure shows only at the tag check, like any wrong key (RFC 7516 §11.5)
                _ => Some(random(enc.key_len())?),
            }
        }
        (Secret::Ec(curve, k), KeyAlg::EcdhEs | KeyAlg::EcdhEsA128Kw | KeyAlg::EcdhEsA256Kw) => {
            let epk = header.get("epk").ok_or("ECDH-ES JWE without \"epk\"")?;
            let s = |n: &str| epk.get(n).and_then(Value::as_str);
            if s("kty") != Some("EC") || s("crv").and_then(Curve::of) != Some(*curve) {
                return Ok(None);
            }
            let (x, y) = (b64(s("x").unwrap_or(""))?, b64(s("y").unwrap_or(""))?);
            if x.len() != curve.len() || y.len() != curve.len() {
                return Err("invalid \"epk\"".into());
            }
            let mut point = vec![4u8];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            let (len, id) = ecdh_len_and_id(alg, enc);
            let (apu, apv) = (header_b64(header, "apu")?, header_b64(header, "apv")?);
            let derived = agreement::agree(k, agreement::UnparsedPublicKey::new(curve.agreement(), &point), "invalid \"epk\"".to_string(), |z| {
                Ok(concat_kdf(z, id, &apu, &apv, len))
            })?;
            match alg {
                KeyAlg::EcdhEs if ek.is_empty() => Some(derived),
                KeyAlg::EcdhEs => return Err("\"ECDH-ES\" JWE with an encrypted key".into()),
                _ => unwrap(&derived, ek),
            }
        }
        _ => None,
    })
}

// --- compact serialization ---------------------------------------------------------------------------------------

/// A decrypted JWE: its protected header and plaintext.
#[derive(Debug)]
pub struct Decrypted {
    pub header: Value,
    pub plaintext: Vec<u8>,
}

/// Whether a token has the shape of a compact JWE (five segments).
pub fn is_compact_jwe(token: &str) -> bool {
    token.bytes().filter(|b| *b == b'.').count() == 4
}

/// Decrypts a compact JWE with the first key that opens it (keys filtered by `kid` and `alg` when given).
pub fn decrypt(token: &str, keys: &[DecryptKey]) -> Result<Decrypted, String> {
    if token.len() > MAX_TOKEN {
        return Err("JWE too large".into());
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [h, ek, iv, ct, tag] = parts[..] else { return Err("not a JWE compact serialization".into()) };
    let header: Value = serde_json::from_slice(&b64(h)?).map_err(|e| format!("JWE header: {e}"))?;
    let obj = header.as_object().ok_or("JWE header is not an object")?;
    if obj.contains_key("zip") {
        return Err("compressed JWE (\"zip\") is not supported".into());
    }
    if obj.contains_key("crit") {
        return Err("unsupported crit header".into());
    }
    let alg = KeyAlg::of(obj.get("alg").and_then(Value::as_str).ok_or("JWE without \"alg\"")?)?;
    let enc = Enc::of(obj.get("enc").and_then(Value::as_str).ok_or("JWE without \"enc\"")?)?;
    let (ek, iv, ct, tag) = (b64(ek)?, b64(iv)?, b64(ct)?, b64(tag)?);
    let kid = obj.get("kid").and_then(Value::as_str);
    let mut tried = false;
    for k in keys.iter().filter(|k| k.fits(alg) && (kid.is_none() || k.kid.is_none() || k.kid.as_deref() == kid)) {
        tried = true;
        let Some(cek) = content_key(alg, enc, k, obj, &ek)? else { continue };
        if let Ok(plaintext) = open(enc, &cek, &iv, h.as_bytes(), &ct, &tag) {
            return Ok(Decrypted { header, plaintext });
        }
    }
    Err(if tried { "decryption failed".into() } else { format!("no decryption key for \"{}\"", alg.name()) })
}

/// Public key material for [`encrypt`].
pub enum Recipient<'a> {
    /// `dir` (the content encryption key) and `A*KW` (the key-wrapping key).
    Oct(&'a [u8]),
    /// `RSA-OAEP`, `RSA-OAEP-256` (the edge only encrypts with `dir`; asymmetric recipients serve the tests).
    #[cfg(test)]
    Rsa(&'a rsa::PublicEncryptingKey),
    /// `ECDH-ES*`: the recipient's uncompressed point.
    #[cfg(test)]
    Ec(Curve, &'a [u8]),
}

fn enc_b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Encrypts `plaintext` into a compact JWE; `extra` header fields (`kid`, `typ`, `cty`…) are protected too.
pub fn encrypt(alg: KeyAlg, enc: Enc, to: &Recipient, extra: &Map<String, Value>, plaintext: &[u8]) -> Result<String, String> {
    let mut header = extra.clone();
    header.insert("alg".into(), alg.name().into());
    header.insert("enc".into(), enc.name().into());
    let (cek, ek) = match (alg, to) {
        (KeyAlg::Dir, Recipient::Oct(k)) if k.len() == enc.key_len() => (k.to_vec(), Vec::new()),
        (KeyAlg::A128Kw | KeyAlg::A256Kw, Recipient::Oct(k)) if Some(k.len()) == alg.kw_len() => {
            let cek = random(enc.key_len())?;
            let ek = wrap(k, &cek)?;
            (cek, ek)
        }
        #[cfg(test)]
        (KeyAlg::RsaOaep | KeyAlg::RsaOaep256, Recipient::Rsa(k)) => {
            let oaep = if alg == KeyAlg::RsaOaep { &rsa::OAEP_SHA1_MGF1SHA1 } else { &rsa::OAEP_SHA256_MGF1SHA256 };
            let k = rsa::OaepPublicEncryptingKey::new((*k).clone()).map_err(|_| "RSA key unusable for OAEP".to_string())?;
            let cek = random(enc.key_len())?;
            let mut out = vec![0u8; k.ciphertext_size()];
            let ek = k.encrypt(oaep, &cek, &mut out, None).map_err(|_| "RSA-OAEP encryption failed".to_string())?.to_vec();
            (cek, ek)
        }
        #[cfg(test)]
        (KeyAlg::EcdhEs | KeyAlg::EcdhEsA128Kw | KeyAlg::EcdhEsA256Kw, Recipient::Ec(curve, point)) => {
            let eph = agreement::PrivateKey::generate(curve.agreement()).map_err(|_| "EC key generation failed".to_string())?;
            let public = eph.compute_public_key().map_err(|_| "EC key generation failed".to_string())?;
            let p = public.as_ref();
            let n = curve.len();
            header.insert("epk".into(), serde_json::json!({"kty": "EC", "crv": curve.name(), "x": enc_b64(&p[1..1 + n]), "y": enc_b64(&p[1 + n..])}));
            let (apu, apv) = (header_b64(&header, "apu")?, header_b64(&header, "apv")?);
            let (len, id) = ecdh_len_and_id(alg, enc);
            let derived = agreement::agree(&eph, agreement::UnparsedPublicKey::new(curve.agreement(), point), "invalid recipient key".to_string(), |z| {
                Ok(concat_kdf(z, id, &apu, &apv, len))
            })?;
            if alg == KeyAlg::EcdhEs {
                (derived, Vec::new())
            } else {
                let cek = random(enc.key_len())?;
                let ek = wrap(&derived, &cek)?;
                (cek, ek)
            }
        }
        _ => return Err(format!("key does not fit \"{}\" / \"{}\"", alg.name(), enc.name())),
    };
    let h = enc_b64(Value::Object(header).to_string().as_bytes());
    let iv = random(enc.iv_len())?;
    let (ct, tag) = seal(enc, &cek, &iv, h.as_bytes(), plaintext)?;
    Ok(format!("{h}.{}.{}.{}.{}", enc_b64(&ek), enc_b64(&iv), enc_b64(&ct), enc_b64(&tag)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("testdata/jwe_vectors.json")).unwrap()
    }

    fn key_of(v: &Value) -> DecryptKey {
        parse_decrypt_keys(v.to_string().as_bytes()).unwrap().pop().expect("a key")
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc_test_vectors() {
        let v = vectors();
        let plaintext = v["plaintext"].as_str().unwrap();
        for case in ["rsa_oaep_a256gcm", "ecdh_es_a128kw_a128gcm", "ecdh_es_a128cbc_hs256", "dir_a128gcm", "a128kw_a128gcm"] {
            let c = &v[case];
            let d = decrypt(c["jwe"].as_str().unwrap(), &[key_of(&c["key"])]).unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(String::from_utf8(d.plaintext).unwrap(), plaintext, "{case}");
        }
        // RFC 7516 A.3: A128KW + A128CBC-HS256
        let a3 = &v["rfc7516_a3"];
        let d = decrypt(a3["jwe"].as_str().unwrap(), &[key_of(&a3["key"])]).unwrap();
        assert_eq!(d.plaintext, a3["plaintext"].as_str().unwrap().as_bytes());
        // compressed content and RSA1_5 are refused explicitly
        let zip = &v["a128kw_deflate"];
        assert!(decrypt(zip["jwe"].as_str().unwrap(), &[key_of(&zip["key"])]).unwrap_err().contains("\"zip\""));
        assert!(decrypt(v["rsa1_5"]["jwe"].as_str().unwrap(), &[]).unwrap_err().contains("RSA1_5"));
    }

    #[test]
    fn rfc7518_cbc_hmac_vector() {
        // RFC 7518 B.3: AES_256_CBC_HMAC_SHA_512
        let b3 = &vectors()["rfc7518_b3"];
        let h = |k: &str| hex(b3[k].as_str().unwrap());
        let (ct, tag) = seal(Enc::A256CbcHs512, &h("k"), &h("iv"), &h("a"), &h("p")).unwrap();
        assert_eq!(ct, h("e"));
        assert_eq!(tag, h("t"));
        assert_eq!(open(Enc::A256CbcHs512, &h("k"), &h("iv"), &h("a"), &ct, &tag).unwrap(), h("p"));
        let mut bad = tag.clone();
        bad[0] ^= 1;
        assert!(open(Enc::A256CbcHs512, &h("k"), &h("iv"), &h("a"), &ct, &bad).is_err());
    }

    #[test]
    fn round_trips() {
        let msg = b"{\"sub\":\"round-trip\"}";
        let none = Map::new();
        let k16 = random(16).unwrap();
        let k32 = random(32).unwrap();
        let k64 = random(64).unwrap();
        let oct = |k: &[u8]| DecryptKey { kid: None, alg: None, secret: Secret::Oct(k.to_vec()) };
        for enc in Enc::ALL {
            let cek = random(enc.key_len()).unwrap();
            let t = encrypt(KeyAlg::Dir, enc, &Recipient::Oct(&cek), &none, msg).unwrap();
            assert_eq!(decrypt(&t, &[oct(&cek)]).unwrap().plaintext, msg, "dir {enc:?}");
            for (alg, kek) in [(KeyAlg::A128Kw, &k16), (KeyAlg::A256Kw, &k32)] {
                let t = encrypt(alg, enc, &Recipient::Oct(kek), &none, msg).unwrap();
                assert_eq!(decrypt(&t, &[oct(&k64), oct(kek)]).unwrap().plaintext, msg, "{alg:?} {enc:?}");
            }
        }
        // ECDH-ES on P-256 (direct and with key wrapping)
        let ec = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
        let point = ec.compute_public_key().unwrap().as_ref().to_vec();
        let ec_key = DecryptKey { kid: Some("e1".into()), alg: None, secret: Secret::Ec(Curve::P256, Arc::new(ec)) };
        for alg in [KeyAlg::EcdhEs, KeyAlg::EcdhEsA128Kw, KeyAlg::EcdhEsA256Kw] {
            let mut extra = Map::new();
            extra.insert("kid".into(), "e1".into());
            let t = encrypt(alg, Enc::A256Gcm, &Recipient::Ec(Curve::P256, &point), &extra, msg).unwrap();
            assert_eq!(decrypt(&t, std::slice::from_ref(&ec_key)).unwrap().plaintext, msg, "{alg:?}");
        }
        // RSA-OAEP-256 with a generated key
        let rsa_key = rsa::PrivateDecryptingKey::generate(rsa::KeySize::Rsa2048).unwrap();
        let public = rsa_key.public_key();
        let rk = DecryptKey { kid: None, alg: Some("RSA-OAEP-256".into()), secret: Secret::Rsa(rsa_key) };
        let t = encrypt(KeyAlg::RsaOaep256, Enc::A128CbcHs256, &Recipient::Rsa(&public), &none, msg).unwrap();
        assert_eq!(decrypt(&t, std::slice::from_ref(&rk)).unwrap().plaintext, msg);
        // the JWK "alg" restricts the key: an RSA-OAEP JWE is not opened with it
        let t = encrypt(KeyAlg::RsaOaep, Enc::A128Gcm, &Recipient::Rsa(&public), &none, msg).unwrap();
        assert!(decrypt(&t, &[rk]).unwrap_err().contains("no decryption key"));
    }

    #[test]
    fn tampering_is_detected() {
        let cek = random(32).unwrap();
        let none = Map::new();
        for enc in [Enc::A256Gcm, Enc::A128CbcHs256] {
            let t = encrypt(KeyAlg::Dir, enc, &Recipient::Oct(&cek), &none, b"secret").unwrap();
            let parts: Vec<&str> = t.split('.').collect();
            let key = [DecryptKey { kid: None, alg: None, secret: Secret::Oct(cek.clone()) }];
            // modified ciphertext, tag, header (AAD), IV
            for i in [0usize, 2, 3, 4] {
                let mut p: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
                let mut b = b64(&p[i]).unwrap();
                if i == 0 {
                    p[0] = enc_b64(
                        Value::Object(Map::from_iter([("alg".into(), "dir".into()), ("enc".into(), enc.name().into()), ("x".into(), 1.into())]))
                            .to_string()
                            .as_bytes(),
                    );
                } else {
                    b[0] ^= 0x80;
                    p[i] = enc_b64(&b);
                }
                assert!(decrypt(&p.join("."), &key).is_err(), "{enc:?} part {i}");
            }
        }
        // a wrong RSA key fails like any wrong key (no distinct OAEP error)
        let a = rsa::PrivateDecryptingKey::generate(rsa::KeySize::Rsa2048).unwrap();
        let b = rsa::PrivateDecryptingKey::generate(rsa::KeySize::Rsa2048).unwrap();
        let t = encrypt(KeyAlg::RsaOaep, Enc::A256Gcm, &Recipient::Rsa(&a.public_key()), &none, b"x").unwrap();
        assert_eq!(decrypt(&t, &[DecryptKey { kid: None, alg: None, secret: Secret::Rsa(b) }]).unwrap_err(), "decryption failed");
    }

    #[test]
    fn pem_private_keys() {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use base64::Engine;
        let pem =
            |label: &str, der: &[u8]| format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64::engine::general_purpose::STANDARD.encode(der));
        let rsa_key = rsa::PrivateDecryptingKey::generate(rsa::KeySize::Rsa2048).unwrap();
        let der: Pkcs8V1Der = rsa_key.as_der().unwrap();
        let keys = parse_decrypt_keys(pem("PRIVATE KEY", der.as_ref()).as_bytes()).unwrap();
        assert!(matches!(keys[0].secret, Secret::Rsa(_)));
        let ec = agreement::PrivateKey::generate(&agreement::ECDH_P384).unwrap();
        let der: Pkcs8V1Der = ec.as_der().unwrap();
        let keys = parse_decrypt_keys(pem("PRIVATE KEY", der.as_ref()).as_bytes()).unwrap();
        assert!(matches!(keys[0].secret, Secret::Ec(Curve::P384, _)));
        // public and signature keys are not decryption keys
        assert!(parse_decrypt_keys(br#"{"keys":[{"kty":"oct","use":"sig","k":"AAAA"},{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#).unwrap().is_empty());
    }
}
