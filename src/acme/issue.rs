//! The ACME worker: storage lock, renewal decisions (ARI / `acme_renew_before`), orders, challenges, events.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, CertificateIdentifier, ChallengeType, ExternalAccountKey, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};

use super::{now, Acme, Ca, Challenge, KeyType, Managed};

/// How often stored certificates are compared with the served ones and renewals are considered.
const TICK: Duration = Duration::from_secs(60);
/// Fallback interval between two ARI queries of one certificate.
const ARI_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// Delays after failed orders of one certificate (the last one repeats).
const BACKOFF: &[u64] = &[60, 300, 1800, 3600, 6 * 3600];

/// Why a certificate is (re)issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Missing,
    NamesChanged,
    Ari,
    Expiring,
}

impl Reason {
    fn name(self) -> &'static str {
        match self {
            Reason::Missing => "missing",
            Reason::NamesChanged => "names changed",
            Reason::Ari => "renewal window of the CA (ARI)",
            Reason::Expiring => "expiring",
        }
    }
}

/// Renewal decision: `ari_at` is the time chosen inside the CA's suggested window, when known.
pub fn due(info: Option<&super::CertInfo>, names: &[String], renew_before: Duration, ari_at: Option<i64>, now: i64) -> Option<Reason> {
    let Some(i) = info else { return Some(Reason::Missing) };
    if i.names != names {
        return Some(Reason::NamesChanged);
    }
    if let Some(t) = ari_at {
        if now >= t {
            return Some(Reason::Ari);
        }
        // the CA's window wins over acme_renew_before, unless the certificate is about to expire anyway
        return (now >= i.not_after - 86400).then_some(Reason::Expiring);
    }
    // short-lived certificates (acme_renew_before longer than a third of the lifetime): renew with a third left
    let life = (i.not_after - i.not_before).max(0);
    let before = (renew_before.as_secs() as i64).min(life / 3);
    (now >= i.not_after - before).then_some(Reason::Expiring)
}

/// Point inside a suggested renewal window, stable for one certificate (RFC 9773 §4.2: a random time in the window).
pub fn window_point(start: i64, end: i64, seed: &[u8]) -> i64 {
    if end <= start {
        return start;
    }
    let h = seed.iter().fold(0xcbf29ce484222325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x100000001b3));
    start + (h % ((end - start) as u64)) as i64
}

#[derive(Default)]
struct State {
    failures: u32,
    retry_at: Option<Instant>,
    ari_checked: Option<Instant>,
    ari_next: Duration,
    ari_at: Option<i64>,
}

/// Exclusive lock on the storage directory (released when the process exits).
struct Lock(#[allow(dead_code)] std::fs::File);

fn try_lock(storage: &Path) -> Option<Lock> {
    std::fs::create_dir_all(storage).ok()?;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(storage.join("lock")).ok()?;
    use std::os::fd::AsRawFd;
    // SAFETY: flock on a descriptor owned by `f`; no memory is shared with the kernel.
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    (rc == 0).then_some(Lock(f))
}

/// The worker loop of one configuration; ends with the process.
pub async fn run(acme: Arc<Acme>, mut shutdown: pingora::server::ShutdownWatch) {
    let mut lock = None;
    let mut states: HashMap<String, State> = HashMap::new();
    loop {
        let all = acme.all_managed();
        for m in &all {
            match m.slot.reload() {
                Ok(true) => log::warn!("acme: certificate \"{}\" loaded from storage", m.id),
                Ok(false) => {}
                Err(e) => log::error!("acme: cannot load stored certificate \"{}\": {e}", m.id),
            }
        }
        if lock.is_none() {
            lock = try_lock(&acme.storage);
            acme.issuer.store(lock.is_some() as u64, Ordering::Relaxed);
        }
        if lock.is_some() {
            for m in &all {
                let st = states.entry(m.id.clone()).or_default();
                if st.retry_at.is_some_and(|t| Instant::now() < t) {
                    continue;
                }
                let info = m.slot.info();
                ari(&acme, m, info.as_ref(), st).await;
                let Some(reason) = due(info.as_ref(), &m.names, acme.renew_before, st.ari_at, now()) else { continue };
                log::warn!("acme: ordering certificate \"{}\" ({}) for {}", m.id, reason.name(), m.names.join(" "));
                match order(&acme, m, info.as_ref()).await {
                    Ok(ca) => {
                        m.orders_ok.fetch_add(1, Ordering::Relaxed);
                        *st = State::default();
                        let _ = m.slot.reload();
                        let exp = m.slot.info().map(|i| i.not_after).unwrap_or(0);
                        let event = if reason == Reason::Missing { "certificate_obtained" } else { "certificate_renewed" };
                        log::warn!("acme: {event} \"{}\" from {ca} (expires {})", m.id, fmt_time(exp));
                        let kind = if reason == Reason::Missing { crate::events::Kind::CertIssued } else { crate::events::Kind::CertRenewed };
                        crate::events::emit(kind, serde_json::json!({"certificate": m.id, "names": m.names, "ca": ca, "not_after": exp}));
                        hook(&acme, event, m, &ca, "").await;
                    }
                    Err(e) => {
                        m.orders_failed.fetch_add(1, Ordering::Relaxed);
                        let delay = BACKOFF[(st.failures as usize).min(BACKOFF.len() - 1)];
                        st.failures += 1;
                        st.retry_at = Some(Instant::now() + Duration::from_secs(delay));
                        log::error!("acme: certificate_failed \"{}\": {e}; next attempt in {delay}s", m.id);
                        crate::events::emit(
                            crate::events::Kind::CertFailed,
                            serde_json::json!({"certificate": m.id, "names": m.names, "error": e, "retry_in_s": delay}),
                        );
                        hook(&acme, "certificate_failed", m, "", &e).await;
                    }
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = shutdown.changed() => return,
        }
    }
}

fn fmt_time(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0).map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default()
}

/// Refreshes the ARI window of a stored certificate (first CA that answers).
async fn ari(acme: &Acme, m: &Managed, info: Option<&super::CertInfo>, st: &mut State) {
    let Some(info) = info else { return };
    if st.ari_checked.is_some_and(|t| t.elapsed() < st.ari_next) {
        return;
    }
    st.ari_checked = Some(Instant::now());
    st.ari_next = ARI_INTERVAL;
    let Ok(id) = CertificateIdentifier::try_from(&info.leaf) else { return };
    for ca in &acme.cas {
        let Ok(account) = account(acme, ca).await else { continue };
        match account.renewal_info(&id).await {
            Ok((ri, retry)) => {
                let w = &ri.suggested_window;
                st.ari_at = Some(window_point(w.start.unix_timestamp(), w.end.unix_timestamp(), info.leaf.as_ref()));
                st.ari_next = retry.clamp(Duration::from_secs(600), Duration::from_secs(86400));
                log::debug!("acme: ARI window of \"{}\": {} .. {}", m.id, w.start, w.end);
                return;
            }
            Err(instant_acme::Error::Unsupported(_)) => continue,
            Err(e) => log::debug!("acme: ARI of \"{}\" at {}: {e}", m.id, ca.url),
        }
    }
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Account of `ca`: stored credentials, or a new account (saved for the next runs).
async fn account(acme: &Acme, ca: &Ca) -> Result<Account, String> {
    let dir = acme.storage.join("accounts");
    let path = dir.join(format!("{}.json", ca.slug()));
    let builder = || match &ca.root {
        Some(r) => Account::builder_with_root(r).map_err(|e| format!("{}: {e}", ca.url)),
        None => Account::builder().map_err(|e| format!("{}: {e}", ca.url)),
    };
    if let Ok(raw) = std::fs::read(&path) {
        let creds: AccountCredentials = serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        return builder()?.from_credentials(creds).await.map_err(|e| format!("{}: {e}", ca.url));
    }
    let contact = acme.email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let eab = match &ca.eab {
        Some((kid, key)) => {
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key.trim_end_matches('=')).map_err(|e| format!("eab_hmac_key: {e}"))?;
            Some(ExternalAccountKey::new(kid.clone(), &raw))
        }
        None => None,
    };
    let (account, creds) = builder()?
        .create(&NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false }, ca.url.clone(), eab.as_ref())
        .await
        .map_err(|e| format!("{}: account: {e}", ca.url))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    write_private(&path, &serde_json::to_vec_pretty(&creds).map_err(|e| e.to_string())?).map_err(|e| format!("{}: {e}", path.display()))?;
    log::warn!("acme: account created at {}", ca.url);
    Ok(account)
}

/// Orders from each CA in turn; Ok(CA URL) once the certificate is stored.
pub(super) async fn order(acme: &Acme, m: &Managed, old: Option<&super::CertInfo>) -> Result<String, String> {
    let mut errors = Vec::new();
    for ca in &acme.cas {
        match order_from(acme, ca, m, old).await {
            Ok(()) => return Ok(ca.url.clone()),
            Err(e) => {
                log::error!("acme: \"{}\" at {}: {e}", m.id, ca.url);
                errors.push(format!("{}: {e}", ca.url));
            }
        }
    }
    Err(errors.join("; "))
}

/// Something to undo after the order (challenge files, DNS records).
enum Cleanup {
    File(PathBuf),
    Dns(String, String, String),
}

async fn order_from(acme: &Acme, ca: &Ca, m: &Managed, old: Option<&super::CertInfo>) -> Result<(), String> {
    let account = account(acme, ca).await?;
    let ids: Vec<Identifier> = m.names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let replaces = old.and_then(|i| CertificateIdentifier::try_from(&i.leaf).ok());
    let mut order = match replaces.clone() {
        Some(r) => match account.new_order(&NewOrder::new(&ids).replaces(r)).await {
            Ok(o) => o,
            // CA without ARI, or the old certificate is not from this CA
            Err(_) => account.new_order(&NewOrder::new(&ids)).await.map_err(|e| format!("new order: {e}"))?,
        },
        None => account.new_order(&NewOrder::new(&ids)).await.map_err(|e| format!("new order: {e}"))?,
    };
    let mut cleanup = Vec::new();
    let result = challenges(acme, m, &mut order, &mut cleanup).await;
    let result = match result {
        Ok(()) => finish(acme, m, &mut order).await,
        Err(e) => Err(e),
    };
    for c in cleanup {
        match c {
            Cleanup::File(p) => {
                let _ = std::fs::remove_file(p);
            }
            Cleanup::Dns(name, value, id) => {
                if let Some(d) = &m.dns {
                    if let Err(e) = d.provider.cleanup(&name, &value, &id).await {
                        log::error!("acme: DNS provider {}: cleanup of {name}: {e}", d.name);
                    }
                }
            }
        }
    }
    result
}

async fn challenges(acme: &Acme, m: &Managed, order: &mut instant_acme::Order, cleanup: &mut Vec<Cleanup>) -> Result<(), String> {
    let mut dns_used = false;
    let mut ready = Vec::new();
    {
        let mut authzs = order.authorizations();
        while let Some(a) = authzs.next().await {
            let mut a = a.map_err(|e| format!("authorization: {e}"))?;
            match a.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                s => return Err(format!("authorization for {} is {s:?}", a.identifier())),
            }
            let name = a.identifier().to_string();
            let wildcard = name.starts_with("*.");
            let offered: Vec<ChallengeType> = a.challenges.iter().map(|c| c.r#type.clone()).collect();
            let kind = if wildcard {
                Challenge::Dns01
            } else {
                *m.challenges
                    .iter()
                    .find(|c| offered.contains(&acme_type(**c)) && (**c != Challenge::Dns01 || m.dns.is_some()))
                    .ok_or_else(|| format!("no usable challenge for {name} (offered {offered:?})"))?
            };
            let ch = a.challenge(acme_type(kind)).ok_or_else(|| format!("{} not offered for {name}", kind.name()))?;
            let ka = ch.key_authorization();
            match kind {
                Challenge::Http01 => {
                    let dir = acme.http01_dir();
                    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                    let p = dir.join(&ch.token);
                    std::fs::write(&p, ka.as_str()).map_err(|e| format!("{}: {e}", p.display()))?;
                    cleanup.push(Cleanup::File(p));
                }
                Challenge::TlsAlpn01 => {
                    let dir = acme.alpn_dir();
                    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                    let p = dir.join(format!("{name}.pem"));
                    write_private(&p, alpn_cert(&name, ka.digest().as_ref())?.as_bytes()).map_err(|e| format!("{}: {e}", p.display()))?;
                    cleanup.push(Cleanup::File(p));
                }
                Challenge::Dns01 => {
                    let d = m.dns.as_ref().ok_or("dns-01 without acme_dns")?;
                    let record = format!("_acme-challenge.{}", name.trim_start_matches("*."));
                    let value = ka.dns_value();
                    let id = d.provider.present(&record, &value).await.map_err(|e| format!("DNS provider {}: {record}: {e}", d.name))?;
                    cleanup.push(Cleanup::Dns(record, value, id));
                    dns_used = true;
                }
            }
            ready.push(ch.url.clone());
        }
    }
    if dns_used {
        let wait = m.dns.as_ref().map(|d| d.propagation.unwrap_or_else(|| d.provider.propagation())).unwrap_or_default();
        tokio::time::sleep(wait).await;
    }
    // set_ready needs the handles again: walk the authorizations once more
    let mut authzs = order.authorizations();
    while let Some(a) = authzs.next().await {
        let mut a = a.map_err(|e| format!("authorization: {e}"))?;
        if a.status != AuthorizationStatus::Pending {
            continue;
        }
        let Some(t) = a.challenges.iter().find(|c| ready.contains(&c.url)).map(|c| c.r#type.clone()) else { continue };
        if let Some(mut ch) = a.challenge(t) {
            ch.set_ready().await.map_err(|e| format!("challenge: {e}"))?;
        }
    }
    Ok(())
}

fn acme_type(c: Challenge) -> ChallengeType {
    match c {
        Challenge::Http01 => ChallengeType::Http01,
        Challenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
        Challenge::Dns01 => ChallengeType::Dns01,
    }
}

/// TLS-ALPN-01 certificate (RFC 8737 §3): the name as only SAN and the critical acmeIdentifier extension; PEM
/// certificate followed by its key.
fn alpn_cert(name: &str, digest: &[u8]) -> Result<String, String> {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut p = rcgen::CertificateParams::new(vec![name.to_string()]).map_err(|e| e.to_string())?;
    p.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let cert = p.self_signed(&kp).map_err(|e| e.to_string())?;
    Ok(format!("{}{}", cert.pem(), kp.serialize_pem()))
}

async fn finish(acme: &Acme, m: &Managed, order: &mut instant_acme::Order) -> Result<(), String> {
    let policy = RetryPolicy::new().timeout(Duration::from_secs(180));
    let status = order.poll_ready(&policy).await.map_err(|e| format!("order: {e}"))?;
    if status != OrderStatus::Ready {
        let mut why = Vec::new();
        let mut authzs = order.authorizations();
        while let Some(Ok(a)) = authzs.next().await {
            for c in &a.challenges {
                if let Some(e) = &c.error {
                    why.push(format!("{}: {}", a.identifier(), e.detail.clone().unwrap_or_default()));
                }
            }
        }
        return Err(format!("order is {status:?}{}{}", if why.is_empty() { "" } else { ": " }, why.join("; ")));
    }
    let alg = match acme.key_type {
        KeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyType::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
    };
    let kp = rcgen::KeyPair::generate_for(alg).map_err(|e| e.to_string())?;
    let mut params = rcgen::CertificateParams::new(m.names.clone()).map_err(|e| e.to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&kp).map_err(|e| e.to_string())?;
    order.finalize_csr(csr.der()).await.map_err(|e| format!("finalize: {e}"))?;
    let chain = order.poll_certificate(&policy).await.map_err(|e| format!("certificate: {e}"))?;
    store(&m.slot.dir, &chain, &kp.serialize_pem())
}

/// Writes key then certificate (the certificate's mtime tells the other processes to reload).
fn store(dir: &Path, chain: &str, key: &str) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    write_private(&dir.join("key.pem"), key.as_bytes()).map_err(|e| format!("{}: {e}", dir.display()))?;
    write_private(&dir.join("cert.pem"), chain.as_bytes()).map_err(|e| format!("{}: {e}", dir.display()))
}

/// `acme_hook`: `<hook> <event> <certificate> <names>`, plus EDGE_ACME_* variables; waited for (60 s at most).
pub(super) async fn hook(acme: &Acme, event: &str, m: &Managed, ca: &str, error: &str) {
    let Some(h) = &acme.hook else { return };
    let mut cmd = tokio::process::Command::new(h);
    cmd.arg(event)
        .arg(&m.id)
        .arg(m.names.join(","))
        .env("EDGE_ACME_EVENT", event)
        .env("EDGE_ACME_CERTIFICATE", &m.id)
        .env("EDGE_ACME_NAMES", m.names.join(","))
        .env("EDGE_ACME_DIR", &m.slot.dir)
        .env("EDGE_ACME_CA", ca)
        .env("EDGE_ACME_ERROR", error)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(60), cmd.status()).await {
        Ok(Ok(s)) if s.success() => {}
        Ok(Ok(s)) => log::error!("acme: hook {h} {event}: {s}"),
        Ok(Err(e)) => log::error!("acme: hook {h}: {e}"),
        Err(_) => log::error!("acme: hook {h} {event}: timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::CertificateDer;

    fn info(names: &[&str], not_before: i64, not_after: i64) -> super::super::CertInfo {
        super::super::CertInfo { not_after, not_before, leaf: CertificateDer::from(vec![]), names: names.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn renewal_decisions() {
        let names = vec!["a.example.com".to_string()];
        let day = 86400;
        let d30 = Duration::from_secs(30 * day as u64);
        assert_eq!(due(None, &names, d30, None, 0), Some(Reason::Missing));
        assert_eq!(due(Some(&info(&["b.example.com"], 0, 90 * day)), &names, d30, None, 0), Some(Reason::NamesChanged));
        let i = info(&["a.example.com"], 0, 90 * day);
        assert_eq!(due(Some(&i), &names, d30, None, 59 * day), None);
        assert_eq!(due(Some(&i), &names, d30, None, 60 * day), Some(Reason::Expiring));
        // ARI window wins
        assert_eq!(due(Some(&i), &names, d30, Some(70 * day), 65 * day), None);
        assert_eq!(due(Some(&i), &names, d30, Some(50 * day), 50 * day), Some(Reason::Ari));
        assert_eq!(due(Some(&i), &names, d30, Some(95 * day), 89 * day + 1), Some(Reason::Expiring));
        // short-lived certificate (6 days): renew with a third left, not immediately
        let s = info(&["a.example.com"], 0, 6 * day);
        assert_eq!(due(Some(&s), &names, d30, None, 3 * day), None);
        assert_eq!(due(Some(&s), &names, d30, None, 2 * day + 1), None);
        assert_eq!(due(Some(&s), &names, d30, None, 4 * day), Some(Reason::Expiring));
    }

    #[test]
    fn window_points_stay_inside() {
        for seed in [&b"a"[..], b"bb", b"certificate"] {
            let t = window_point(100, 200, seed);
            assert!((100..200).contains(&t));
            assert_eq!(t, window_point(100, 200, seed));
        }
        assert_eq!(window_point(5, 5, b"x"), 5);
    }

    #[test]
    fn alpn_certificate_has_acme_extension() {
        let pem = alpn_cert("a.example.com", &[7u8; 32]).unwrap();
        let der = rustls_pki_types::pem::PemObject::from_pem_slice(pem.as_bytes()).map(|c: CertificateDer| c.to_vec()).unwrap();
        let (_, c) = x509_parser::parse_x509_certificate(&der).unwrap();
        let ext = c.extensions().iter().find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31").expect("acmeIdentifier");
        assert!(ext.critical);
        assert_eq!(&ext.value[2..], &[7u8; 32]);
    }
}
