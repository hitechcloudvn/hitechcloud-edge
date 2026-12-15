//! OCSP stapling (`ssl_stapling on`, RFC 6960 / RFC 6066 §8).
//!
//! For every certificate of a server with `ssl_stapling on` the responder named in the certificate (Authority
//! Information Access, or `ssl_stapling_responder`) is asked in the background; good, current answers are kept in
//! memory and sent in the handshake of clients that ask for them. A response is refreshed half-way between its
//! `thisUpdate` and `nextUpdate` (failures retry after 5 minutes; an expired one is no longer stapled).
//! `ssl_stapling_file` staples a response read from a file instead (re-read when it changes).
//! `ssl_stapling_verify on` checks the responder's signature (the issuer itself or a delegated responder
//! certificate signed by it — RFC 6960 §4.2.2.2); the issuer comes from the certificate chain or
//! `ssl_trusted_certificate`.
//!
//! Certificates without an OCSP responder (Let's Encrypt and others stopped OCSP in 2025) are skipped quietly,
//! except "must-staple" ones (TLS feature extension, RFC 7633), which get a warning.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use rustls::sign::CertifiedKey;
use rustls_pki_types::CertificateDer;

/// Retry delay after a failed fetch.
const RETRY: Duration = Duration::from_secs(300);
/// Accepted clock skew on `thisUpdate`.
const SKEW: i64 = 300;
const MAX_RESPONSE: usize = 64 * 1024;

const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
const OID_AIA_OCSP: &str = "1.3.6.1.5.5.7.48.1";
const OID_TLS_FEATURE: &str = "1.3.6.1.5.5.7.1.24";

// ---------------------------------------------------------------------------------------------------------------
// DER

/// One DER element: tag, content, the whole encoding.
#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

fn tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *input.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((Tlv { tag, content: &input[hdr..end], raw: &input[..end] }, &input[end..]))
}

/// Elements of a constructed value.
fn items(content: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (t, r) = tlv(rest)?;
        out.push(t);
        rest = r;
    }
    Some(out)
}

fn enc(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    enc(0x30, &parts.concat())
}

/// `GeneralizedTime` (`YYYYMMDDHHMMSS[.f]Z`) as Unix time.
fn gen_time(t: &Tlv<'_>) -> Option<i64> {
    if t.tag != 0x18 {
        return None;
    }
    let s = std::str::from_utf8(t.content).ok()?;
    let s = s.strip_suffix('Z')?;
    let s = s.split('.').next()?;
    chrono::NaiveDateTime::parse_from_str(s, "%Y%m%d%H%M%S").ok().map(|d| d.and_utc().timestamp())
}

fn now() -> i64 {
    crate::acme::now()
}

// ---------------------------------------------------------------------------------------------------------------
// certificates

/// What stapling needs from a certificate.
#[derive(Debug, Clone)]
pub struct CertFacts {
    pub ocsp_url: Option<String>,
    pub must_staple: bool,
    serial: Vec<u8>,
    issuer_name: Vec<u8>,
}

pub fn facts(cert: &CertificateDer<'_>) -> Result<CertFacts, String> {
    let (_, c) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|e| format!("invalid certificate: {e}"))?;
    let mut ocsp_url = None;
    let mut must_staple = false;
    for e in c.extensions() {
        let oid = e.oid.to_id_string();
        if oid == OID_TLS_FEATURE {
            // TLSFeature ::= SEQUENCE OF INTEGER; status_request = 5
            must_staple |= tlv(e.value).and_then(|(s, _)| items(s.content)).is_some_and(|v| v.iter().any(|i| i.tag == 0x02 && i.content == [5]));
        }
        if let x509_parser::extensions::ParsedExtension::AuthorityInfoAccess(aia) = e.parsed_extension() {
            for d in &aia.accessdescs {
                if d.access_method.to_id_string() == OID_AIA_OCSP {
                    if let x509_parser::extensions::GeneralName::URI(u) = d.access_location {
                        if ocsp_url.is_none() && (u.starts_with("http://") || u.starts_with("https://")) {
                            ocsp_url = Some(u.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(CertFacts { ocsp_url, must_staple, serial: c.raw_serial().to_vec(), issuer_name: c.issuer().as_raw().to_vec() })
}

/// An issuer: subject name, the public key (BIT STRING content), the SPKI algorithm (content), for CertID and
/// signature checks.
#[derive(Debug, Clone)]
struct Issuer {
    subject: Vec<u8>,
    key: Vec<u8>,
    alg: Vec<u8>,
}

fn issuer(cert: &CertificateDer<'_>) -> Result<Issuer, String> {
    let (_, c) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|e| format!("invalid certificate: {e}"))?;
    let (spki, _) = tlv(c.tbs_certificate.subject_pki.raw).ok_or("invalid key")?;
    let parts = items(spki.content).ok_or("invalid key")?;
    let (Some(alg), Some(bits)) = (parts.first(), parts.get(1)) else { return Err("invalid key".into()) };
    let key = bits.content.get(1..).ok_or("invalid key")?.to_vec();
    Ok(Issuer { subject: c.subject().as_raw().to_vec(), key, alg: alg.content.to_vec() })
}

fn sha1(data: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref().to_vec()
}

/// `OCSPRequest` for one certificate (CertID with SHA-1, as every responder supports it).
fn request(leaf: &CertFacts, iss: &Issuer) -> Vec<u8> {
    let alg = seq(&[&enc(0x06, OID_SHA1), &[0x05, 0x00]]);
    let cert_id = seq(&[&alg, &enc(0x04, &sha1(&iss.subject)), &enc(0x04, &sha1(&iss.key)), &enc(0x02, &leaf.serial)]);
    let req = seq(&[&cert_id]);
    let list = seq(&[&req]);
    let tbs = seq(&[&list]);
    seq(&[&tbs])
}

/// Signature check with the TLS provider's algorithms (`key`: BIT STRING content, `alg`s: AlgorithmIdentifier
/// contents).
fn verify_sig(key_alg: &[u8], key: &[u8], sig_alg: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let p = crate::tls::provider();
    p.signature_verification_algorithms
        .all
        .iter()
        .filter(|a| a.public_key_alg_id().as_ref() == key_alg && a.signature_alg_id().as_ref() == sig_alg)
        .any(|a| a.verify_signature(key, msg, sig).is_ok())
}

/// Certificate signed by `iss` (tbs, algorithm, signature)?
fn signed_by(cert: &[u8], iss: &Issuer) -> bool {
    let Some((c, _)) = tlv(cert) else { return false };
    let Some(parts) = items(c.content) else { return false };
    let (Some(tbs), Some(alg), Some(sig)) = (parts.first(), parts.get(1), parts.get(2)) else { return false };
    sig.tag == 0x03 && sig.content.first() == Some(&0) && verify_sig(&iss.alg, &iss.key, alg.content, tbs.raw, &sig.content[1..])
}

// ---------------------------------------------------------------------------------------------------------------
// responses

/// A checked response: DER to staple + its validity.
#[derive(Debug, Clone)]
pub struct Checked {
    pub der: Vec<u8>,
    pub this_update: i64,
    pub next_update: Option<i64>,
}

/// Checks a DER `OCSPResponse` for `leaf`: successful, basic, about this certificate (CertID), `good`, current;
/// with `verify` also signed by the issuer or a delegated responder of it.
fn check(der: &[u8], leaf: &CertFacts, iss: &Issuer, verify: bool, at: i64) -> Result<Checked, String> {
    let bad = || "malformed OCSP response".to_string();
    let (resp, _) = tlv(der).ok_or_else(bad)?;
    let parts = items(resp.content).ok_or_else(bad)?;
    let status = parts.first().filter(|t| t.tag == 0x0a).ok_or_else(bad)?;
    if status.content != [0] {
        return Err(format!("OCSP responder status {}", status.content.first().copied().unwrap_or(255)));
    }
    let rb = parts.get(1).filter(|t| t.tag == 0xa0).ok_or_else(bad)?;
    let (rb, _) = tlv(rb.content).ok_or_else(bad)?;
    let rb = items(rb.content).ok_or_else(bad)?;
    if rb.first().map(|t| t.content) != Some(OID_BASIC) {
        return Err("not a basic OCSP response".into());
    }
    let (basic, _) = tlv(rb.get(1).filter(|t| t.tag == 0x04).ok_or_else(bad)?.content).ok_or_else(bad)?;
    let basic = items(basic.content).ok_or_else(bad)?;
    let (Some(tbs), Some(sig_alg), Some(sig)) = (basic.first(), basic.get(1), basic.get(2)) else { return Err(bad()) };
    let rd = items(tbs.content).ok_or_else(bad)?;
    let mut i = 0;
    if rd.first().is_some_and(|t| t.tag == 0xa0) {
        i += 1; // version
    }
    let responder = rd.get(i).ok_or_else(bad)?;
    let responses = rd.get(i + 2).filter(|t| t.tag == 0x30).ok_or_else(bad)?;
    let mut found = None;
    for single in items(responses.content).ok_or_else(bad)? {
        let s = items(single.content).ok_or_else(bad)?;
        let id = items(s.first().ok_or_else(bad)?.content).ok_or_else(bad)?;
        let (Some(alg), Some(name_hash), Some(key_hash), Some(serial)) = (id.first(), id.get(1), id.get(2), id.get(3)) else { return Err(bad()) };
        let oid = items(alg.content).and_then(|a| a.first().map(|o| o.content)).ok_or_else(bad)?;
        let h: fn(&[u8]) -> Vec<u8> = match oid {
            OID_SHA1 => sha1,
            OID_SHA256 => sha256,
            _ => continue,
        };
        if serial.content == leaf.serial.as_slice() && name_hash.content == h(&iss.subject).as_slice() && key_hash.content == h(&iss.key).as_slice() {
            found = Some(s);
            break;
        }
    }
    let s = found.ok_or("OCSP response is not about this certificate")?;
    let status = s.get(1).ok_or_else(bad)?;
    match status.tag {
        0x80 => {}
        0xa1 => return Err("certificate is revoked".into()),
        _ => return Err("certificate status is unknown to the responder".into()),
    }
    let this_update = s.get(2).and_then(gen_time).ok_or_else(bad)?;
    let next_update = match s.get(3) {
        Some(t) if t.tag == 0xa0 => Some(tlv(t.content).and_then(|(g, _)| gen_time(&g)).ok_or_else(bad)?),
        _ => None,
    };
    if this_update > at + SKEW {
        return Err("OCSP response is not yet valid".into());
    }
    if next_update.is_some_and(|n| n <= at) {
        return Err("OCSP response has expired".into());
    }
    if verify {
        if sig.tag != 0x03 || sig.content.first() != Some(&0) {
            return Err(bad());
        }
        let sig_bytes = &sig.content[1..];
        let by_issuer = match responder.tag {
            0xa1 => tlv(responder.content).is_some_and(|(n, _)| n.raw == iss.subject.as_slice()),
            0xa2 => tlv(responder.content).is_some_and(|(k, _)| k.content == sha1(&iss.key).as_slice()),
            _ => false,
        };
        let ok = if by_issuer {
            verify_sig(&iss.alg, &iss.key, sig_alg.content, tbs.raw, sig_bytes)
        } else {
            // delegated responder: a certificate in the response, signed by the issuer, for OCSP signing
            let certs = basic.get(3).filter(|t| t.tag == 0xa0).and_then(|c| tlv(c.content)).and_then(|(s, _)| items(s.content)).unwrap_or_default();
            certs.iter().any(|c| {
                let der = CertificateDer::from(c.raw.to_vec());
                let Ok((_, x)) = x509_parser::parse_x509_certificate(c.raw) else { return false };
                let eku = x
                    .extended_key_usage()
                    .ok()
                    .flatten()
                    .is_some_and(|e| e.value.other.iter().any(|o| o.to_id_string() == OID_OCSP_SIGNING) || e.value.ocsp_signing);
                let valid = x.validity().not_before.timestamp() <= at + SKEW && at < x.validity().not_after.timestamp();
                eku && valid && signed_by(c.raw, iss) && issuer(&der).is_ok_and(|r| verify_sig(&r.alg, &r.key, sig_alg.content, tbs.raw, sig_bytes))
            })
        };
        if !ok {
            return Err("OCSP response signature does not verify".into());
        }
    }
    Ok(Checked { der: der.to_vec(), this_update, next_update })
}

// ---------------------------------------------------------------------------------------------------------------
// stapling

/// `ssl_stapling*` of one server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Policy {
    pub verify: bool,
    pub file: Option<PathBuf>,
    pub responder: Option<String>,
    /// `ssl_trusted_certificate` (issuers not sent in the chain).
    pub trusted: Vec<CertificateDer<'static>>,
}

/// One certificate to staple for.
#[derive(Debug)]
struct Target {
    leaf: CertFacts,
    issuer: Issuer,
    url: Option<String>,
    policy: Arc<Policy>,
    name: String,
    next: i64,
    failures: u32,
    file_mtime: Option<SystemTime>,
    current: Option<Checked>,
}

/// A refresh target and the key its response is stapled onto.
type TargetKey = (Target, Arc<CertifiedKey>);

struct Stapled {
    der: Vec<u8>,
    keys: Vec<Arc<CertifiedKey>>,
}

#[derive(Default)]
struct Registry {
    /// leaf DER → current response + the stapled keys made from it (servers loading the same files have their own
    /// `CertifiedKey`s).
    stapled: RwLock<HashMap<Vec<u8>, Stapled>>,
    /// leaf DER → refresh state + the key to staple onto.
    targets: Mutex<HashMap<Vec<u8>, TargetKey>>,
    /// ACME slots of servers with stapling: their certificate changes at renewal.
    slots: Mutex<Vec<(Arc<crate::acme::Slot>, Arc<Policy>)>>,
}

fn reg() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(Registry::default)
}

fn display_name(leaf: &CertificateDer<'_>) -> String {
    crate::acme::cert_info(&leaf.clone().into_owned()).ok().and_then(|i| i.names.first().cloned()).unwrap_or_else(|| "certificate".into())
}

/// Registers a certificate of a server with `ssl_stapling on`. Responses from `ssl_stapling_file` are loaded
/// now; responders are asked by [`run`].
pub fn register(key: &Arc<CertifiedKey>, policy: &Arc<Policy>) {
    let Some(leaf_der) = key.cert.first() else { return };
    let name = display_name(leaf_der);
    let leaf = match facts(leaf_der) {
        Ok(f) => f,
        Err(e) => {
            log::warn!("ssl_stapling: {name}: {e}");
            return;
        }
    };
    let url = policy.responder.clone().or_else(|| leaf.ocsp_url.clone());
    if url.is_none() && policy.file.is_none() {
        if leaf.must_staple {
            log::warn!("ssl_stapling: \"{name}\" requires OCSP stapling (must-staple) but has no OCSP responder; set \"ssl_stapling_responder\" or \"ssl_stapling_file\"");
        } else {
            log::debug!("ssl_stapling: \"{name}\" has no OCSP responder, not stapled");
        }
        return;
    }
    // issuer: next certificate of the chain whose subject is the leaf's issuer, else ssl_trusted_certificate
    let iss = key.cert.iter().skip(1).chain(policy.trusted.iter()).filter_map(|c| issuer(c).ok()).find(|i| i.subject == leaf.issuer_name);
    let Some(iss) = iss else {
        log::warn!("ssl_stapling: no issuer certificate for \"{name}\" (add it to the chain or to \"ssl_trusted_certificate\"); not stapled");
        return;
    };
    let mut t = Target { leaf, issuer: iss, url, policy: policy.clone(), name, next: 0, failures: 0, file_mtime: None, current: None };
    if policy.file.is_some() {
        load_file(&mut t, key);
    }
    let mut targets = reg().targets.lock().expect("ocsp");
    // one target per certificate; an explicit ssl_stapling_file wins over asking the responder
    match targets.get(leaf_der.as_ref()) {
        Some((old, _)) if old.policy.file.is_some() || policy.file.is_none() => {}
        _ => {
            targets.insert(leaf_der.to_vec(), (t, key.clone()));
        }
    }
}

/// Registers the ACME certificate slot of a server with `ssl_stapling on` (followed through renewals by [`run`]).
pub fn register_slot(slot: &Arc<crate::acme::Slot>, policy: &Arc<Policy>) {
    let mut s = reg().slots.lock().expect("ocsp");
    if !s.iter().any(|(x, p)| Arc::ptr_eq(x, slot) && p == policy) {
        s.push((slot.clone(), policy.clone()));
    }
}

/// Anything to staple?
pub fn active() -> bool {
    !reg().targets.lock().expect("ocsp").is_empty() || !reg().slots.lock().expect("ocsp").is_empty()
}

/// The key to serve: with its stapled OCSP response when there is a current one.
pub fn staple(key: Arc<CertifiedKey>) -> Arc<CertifiedKey> {
    let Some(leaf) = key.cert.first() else { return key };
    {
        let st = reg().stapled.read().expect("ocsp");
        let Some(s) = st.get(leaf.as_ref()) else { return key };
        if let Some(k) = s.keys.iter().find(|k| Arc::ptr_eq(&k.key, &key.key)) {
            return k.clone();
        }
    }
    let mut st = reg().stapled.write().expect("ocsp");
    let Some(s) = st.get_mut(leaf.as_ref()) else { return key };
    let mut k = (*key).clone();
    k.ocsp = Some(s.der.clone());
    let k = Arc::new(k);
    s.keys.push(k.clone());
    k
}

fn install(t: &mut Target, key: &Arc<CertifiedKey>, c: Checked) {
    let mut k = (**key).clone();
    k.ocsp = Some(c.der.clone());
    reg().stapled.write().expect("ocsp").insert(key.cert[0].to_vec(), Stapled { der: c.der.clone(), keys: vec![Arc::new(k)] });
    t.next = match c.next_update {
        Some(n) => (c.this_update + (n - c.this_update) / 2).max(now() + 60).min(n),
        None => now() + 3600,
    };
    t.failures = 0;
    t.current = Some(c);
}

fn drop_expired(t: &mut Target, key: &Arc<CertifiedKey>) {
    if t.current.as_ref().is_some_and(|c| c.next_update.is_some_and(|n| n <= now())) {
        log::warn!("ssl_stapling: OCSP response of \"{}\" expired, no longer stapled", t.name);
        t.current = None;
        reg().stapled.write().expect("ocsp").remove(key.cert[0].as_ref());
    }
}

fn load_file(t: &mut Target, key: &Arc<CertifiedKey>) {
    let Some(f) = t.policy.file.clone() else { return };
    let mtime = std::fs::metadata(&f).and_then(|m| m.modified()).ok();
    if mtime.is_some() && mtime == t.file_mtime {
        drop_expired(t, key);
        return;
    }
    t.file_mtime = mtime;
    let r = std::fs::read(&f).map_err(|e| e.to_string()).and_then(|d| check(&d, &t.leaf, &t.issuer, t.policy.verify, now()));
    match r {
        Ok(c) => {
            install(t, key, c);
            t.next = now() + 60;
        }
        Err(e) => {
            log::error!("ssl_stapling_file \"{}\" for \"{}\": {e}", f.display(), t.name);
            t.next = now() + 60;
            drop_expired(t, key);
        }
    }
}

/// Asks the responder (POST, `application/ocsp-request`).
pub async fn fetch(url: &str, req: Vec<u8>) -> Result<Vec<u8>, String> {
    let client = crate::httpc::client()?;
    let r = http::Request::post(url)
        .header("content-type", "application/ocsp-request")
        .header("accept", "application/ocsp-response")
        .body(http_body_util::Full::new(bytes::Bytes::from(req)))
        .map_err(|e| format!("{}: {e}", crate::httpc::redact(url)))?;
    let resp = crate::httpc::send(client, r, Duration::from_secs(10), MAX_RESPONSE).await?;
    if resp.status != 200 {
        return Err(format!("{}: HTTP {}", crate::httpc::redact(url), resp.status));
    }
    Ok(resp.body.to_vec())
}

/// One pass: follows ACME slots, refreshes due responses. Returns the number of stapled certificates.
pub async fn tick() -> usize {
    // ACME certificates: register the current one of each slot (renewals bring new leaves)
    let slots = reg().slots.lock().expect("ocsp").clone();
    for (slot, policy) in slots {
        let k = slot.get();
        let known = k.cert.first().is_some_and(|l| reg().targets.lock().expect("ocsp").contains_key(l.as_ref()));
        if !known {
            register(&k, &policy);
        }
    }
    let due: Vec<Vec<u8>> = {
        let t = reg().targets.lock().expect("ocsp");
        t.iter().filter(|(_, (x, _))| x.next <= now()).map(|(k, _)| k.clone()).collect()
    };
    for leaf in due {
        let Some((mut t, key)) = reg().targets.lock().expect("ocsp").remove(&leaf) else { continue };
        if t.policy.file.is_some() {
            load_file(&mut t, &key);
        } else if let Some(url) = t.url.clone() {
            let r = fetch(&url, request(&t.leaf, &t.issuer)).await.and_then(|d| check(&d, &t.leaf, &t.issuer, t.policy.verify, now()));
            match r {
                Ok(c) => {
                    log::info!("ssl_stapling: OCSP response for \"{}\" updated", t.name);
                    install(&mut t, &key, c);
                }
                Err(e) => {
                    t.failures += 1;
                    t.next = now() + RETRY.as_secs() as i64;
                    log::error!("ssl_stapling: \"{}\": {e}; next attempt in {}s", t.name, RETRY.as_secs());
                    drop_expired(&mut t, &key);
                }
            }
        }
        reg().targets.lock().expect("ocsp").insert(leaf, (t, key));
    }
    reg().stapled.read().expect("ocsp").len()
}

/// Background refresh (one per process).
pub async fn run(mut shutdown: pingora::server::ShutdownWatch) {
    loop {
        tick().await;
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = shutdown.changed() => return,
        }
    }
}

/// `hitechcloud_edge_ocsp_*` metrics.
pub fn metrics(o: &mut String) {
    use std::fmt::Write;
    let t = reg().targets.lock().expect("ocsp");
    if t.is_empty() {
        return;
    }
    let _ = writeln!(o, "# TYPE hitechcloud_edge_ocsp_response_expiry_timestamp_seconds gauge");
    for (x, _) in t.values() {
        let exp = x.current.as_ref().and_then(|c| c.next_update).unwrap_or(0);
        let _ = writeln!(o, "hitechcloud_edge_ocsp_response_expiry_timestamp_seconds{{certificate=\"{}\"}} {exp}", x.name);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// A CA (key pair + certificate) and helpers to make leaves and OCSP responses — shared with tls.rs tests.
    pub struct Pki {
        pub ca_key: EcdsaKeyPair,
        pub ca: rcgen::Certificate,
        pub ca_kp: rcgen::KeyPair,
        ca_params: rcgen::CertificateParams,
    }

    fn pkcs8() -> (EcdsaKeyPair, rcgen::KeyPair) {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let k = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
        let kp = rcgen::KeyPair::try_from(doc.as_ref()).unwrap();
        (k, kp)
    }

    /// AIA extension with an OCSP URL.
    fn aia(url: &str) -> rcgen::CustomExtension {
        let oid = enc(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
        let desc = seq(&[&oid, &enc(0x86, url.as_bytes())]);
        rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], seq(&[&desc]))
    }

    impl Pki {
        pub fn new() -> Pki {
            let (ca_key, ca_kp) = pkcs8();
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(rcgen::DnType::CommonName, "Test OCSP CA");
            p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca = p.self_signed(&ca_kp).unwrap();
            Pki { ca_key, ca, ca_kp, ca_params: p }
        }

        /// Leaf for `name` with an OCSP URL (and must-staple when asked): (chain [leaf, ca], key pair).
        pub fn leaf(&self, name: &str, url: Option<&str>, must_staple: bool, serial: u8) -> (Vec<CertificateDer<'static>>, rcgen::KeyPair) {
            let (_, kp) = pkcs8();
            let mut p = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
            p.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
            if let Some(u) = url {
                p.custom_extensions.push(aia(u));
            }
            if must_staple {
                p.custom_extensions.push(rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 24], seq(&[&enc(0x02, &[5])])));
            }
            let issuer = rcgen::Issuer::from_params(&self.ca_params, &self.ca_kp);
            let c = p.signed_by(&kp, &issuer).unwrap();
            (vec![c.der().clone(), self.ca.der().clone()], kp)
        }

        /// A basic OCSP response for `leaf` signed by the CA: status 0 good / 1 revoked, validity in seconds from now.
        pub fn response(&self, leaf: &CertificateDer<'_>, status: u8, this: i64, next: Option<i64>) -> Vec<u8> {
            let f = facts(leaf).unwrap();
            let iss = issuer(self.ca.der()).unwrap();
            let gt = |t: i64| enc(0x18, chrono::DateTime::from_timestamp(now() + t, 0).unwrap().format("%Y%m%d%H%M%SZ").to_string().as_bytes());
            let alg = seq(&[&enc(0x06, OID_SHA1), &[0x05, 0x00]]);
            let cert_id = seq(&[&alg, &enc(0x04, &sha1(&iss.subject)), &enc(0x04, &sha1(&iss.key)), &enc(0x02, &f.serial)]);
            let st = if status == 0 { vec![0x80, 0x00] } else { enc(0xa1, &gt(-3600)) };
            let next = next.map(|n| enc(0xa0, &gt(n))).unwrap_or_default();
            let single = seq(&[&cert_id, &st, &gt(this), &next]);
            let responder = enc(0xa2, &enc(0x04, &sha1(&iss.key)));
            let tbs = seq(&[&responder, &gt(0), &seq(&[&single])]);
            let sig = self.ca_key.sign(&aws_lc_rs::rand::SystemRandom::new(), &tbs).unwrap();
            let mut bits = vec![0u8];
            bits.extend_from_slice(sig.as_ref());
            // ecdsa-with-SHA256
            let sig_alg = seq(&[&enc(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
            let basic = seq(&[&tbs, &sig_alg, &enc(0x03, &bits)]);
            let rb = seq(&[&enc(0x06, OID_BASIC), &enc(0x04, &basic)]);
            seq(&[&enc(0x0a, &[0]), &enc(0xa0, &rb)])
        }

        pub fn ca_public(&self) -> Vec<u8> {
            self.ca_key.public_key().as_ref().to_vec()
        }
    }

    #[test]
    fn certificate_facts() {
        let pki = Pki::new();
        let (c, _) = pki.leaf("a.example.com", Some("http://ocsp.example.net/"), true, 7);
        let f = facts(&c[0]).unwrap();
        assert_eq!(f.ocsp_url.as_deref(), Some("http://ocsp.example.net/"));
        assert!(f.must_staple);
        assert_eq!(f.serial, vec![7]);
        let (c, _) = pki.leaf("b.example.com", None, false, 8);
        let f = facts(&c[0]).unwrap();
        assert!(f.ocsp_url.is_none() && !f.must_staple);
        assert_eq!(issuer(pki.ca.der()).unwrap().key, pki.ca_public());
    }

    #[test]
    fn request_is_der_cert_id() {
        let pki = Pki::new();
        let (c, _) = pki.leaf("a.example.com", None, false, 9);
        let r = request(&facts(&c[0]).unwrap(), &issuer(pki.ca.der()).unwrap());
        // OCSPRequest → tbsRequest → requestList → Request → CertID → serial
        let (o, rest) = tlv(&r).unwrap();
        assert!(rest.is_empty());
        let tbs = items(o.content).unwrap()[0];
        let list = items(tbs.content).unwrap()[0];
        let req = items(list.content).unwrap()[0];
        let id = items(items(req.content).unwrap()[0].content).unwrap();
        assert_eq!(id.len(), 4);
        assert_eq!(id[3].content, [9]);
    }

    #[test]
    fn responses_are_checked() {
        let pki = Pki::new();
        let (c, _) = pki.leaf("a.example.com", Some("http://ocsp.example.net/"), false, 10);
        let (other, _) = pki.leaf("b.example.com", None, false, 11);
        let f = facts(&c[0]).unwrap();
        let iss = issuer(pki.ca.der()).unwrap();
        let good = pki.response(&c[0], 0, -60, Some(3600));
        let ok = check(&good, &f, &iss, true, now()).unwrap();
        assert!(ok.next_update.unwrap() > now());
        assert_eq!(ok.der, good);
        let revoked = pki.response(&c[0], 1, -60, Some(3600));
        assert!(check(&revoked, &f, &iss, true, now()).unwrap_err().contains("revoked"));
        let expired = pki.response(&c[0], 0, -7200, Some(-60));
        assert!(check(&expired, &f, &iss, false, now()).unwrap_err().contains("expired"));
        let future = pki.response(&c[0], 0, 3600, Some(7200));
        assert!(check(&future, &f, &iss, false, now()).is_err());
        let wrong = pki.response(&other[0], 0, -60, Some(3600));
        assert!(check(&wrong, &f, &iss, false, now()).unwrap_err().contains("not about"));
        let other_ca = Pki::new();
        let foreign = other_ca.response(&c[0], 0, -60, Some(3600));
        // other CA: CertID hashes differ (issuer name/key) → not about this certificate
        assert!(check(&foreign, &f, &iss, false, now()).is_err());
        assert!(check(b"\x30\x03\x0a\x01\x01", &f, &iss, false, now()).unwrap_err().contains("status 1"));
        assert!(check(b"garbage", &f, &iss, false, now()).is_err());
    }

    #[test]
    fn signature_is_verified() {
        let pki = Pki::new();
        let (c, _) = pki.leaf("a.example.com", None, false, 12);
        let f = facts(&c[0]).unwrap();
        let iss = issuer(pki.ca.der()).unwrap();
        let good = pki.response(&c[0], 0, -60, Some(3600));
        // flip a bit of the signature (last byte of the BIT STRING = last byte of the response)
        let mut bad = good.clone();
        let n = bad.len() - 1;
        bad[n] ^= 0x01;
        assert!(check(&bad, &f, &iss, false, now()).is_ok(), "ssl_stapling_verify off: signature not checked");
        assert!(check(&bad, &f, &iss, true, now()).unwrap_err().contains("signature"));
    }
}
