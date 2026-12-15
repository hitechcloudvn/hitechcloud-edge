//! TLS session tickets (`ssl_session_tickets on`, RFC 5077 / RFC 8446 §4.6.1) — off unless configured.
//!
//! Tickets are sealed with AES-256-GCM: `name (16) || nonce (12) || ciphertext || tag (16)`. The key behind a
//! name comes from:
//! - `ssl_session_ticket_key <file>` (48 or 80 bytes, the classic formats: the first 16 bytes are the key name,
//!   the AEAD key is derived from the rest). The first file encrypts, every file decrypts (rotation by hand);
//! - otherwise automatic keys shared by every process of the host through one 0600 file in the runtime directory
//!   (`/run/hitechcloud-edge/ticket-keys`, `HITECHCLOUD_EDGE_TICKET_KEYS` overrides it), rotated every 12 hours
//!   under an exclusive `flock`; the previous key is kept for decryption, so a hot upgrade or another worker
//!   process resumes sessions of the old one. Without a writable runtime directory keys stay in memory (per
//!   process) and a warning is logged.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

const NAME_LEN: usize = 16;
const TAG_LEN: usize = 16;
/// Key material of one automatic key (classic 80-byte format).
const MATERIAL: usize = 80;
/// One record of the shared key file: creation time (u64, big endian) + key material.
const RECORD: usize = 8 + MATERIAL;
/// Default location of the shared key file.
pub const DEFAULT_PATH: &str = "/run/hitechcloud-edge/ticket-keys";
/// Rotation interval of automatic keys.
const ROTATE: Duration = Duration::from_secs(12 * 3600);
/// How often the shared key file is looked at.
const CHECK: Duration = Duration::from_secs(10);

/// One ticket key.
struct Key {
    name: [u8; NAME_LEN],
    aead: LessSafeKey,
    created: u64,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the key itself
        f.debug_struct("Key").field("created", &self.created).finish()
    }
}

/// Key from classic key material (48 or 80 bytes): name = first 16 bytes, AES-256-GCM key = SHA-256 of the rest.
fn key(material: &[u8], created: u64) -> Result<Key, String> {
    if material.len() != 48 && material.len() != 80 {
        return Err(format!("ticket key must be 48 or 80 bytes, got {}", material.len()));
    }
    let mut name = [0u8; NAME_LEN];
    name.copy_from_slice(&material[..NAME_LEN]);
    let k = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &material[NAME_LEN..]);
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, k.as_ref()).map_err(|_| "ticket key")?);
    Ok(Key { name, aead, created })
}

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Where the keys come from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Source {
    /// `ssl_session_ticket_key` files (fixed).
    Files(Vec<PathBuf>),
    /// Shared automatic keys in this file.
    Shared(PathBuf),
}

/// Identity of a version of the shared key file: device, inode (each rotation renames a new file into place),
/// modification time and size. The time alone is not enough: two writes within its granularity look the same.
type Stamp = (u64, u64, SystemTime, u64);

fn stamp(path: &Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.modified().ok()?, m.len()))
}

#[derive(Debug, Default)]
struct Keys {
    /// Newest first: `keys[0]` encrypts.
    keys: Vec<Key>,
    /// The shared file version the keys were read from.
    stamp: Option<Stamp>,
}

/// The ticket producer of a set of servers (one per key source).
#[derive(Debug)]
pub struct Ticketer {
    source: Source,
    lifetime: u32,
    rotate: Duration,
    keys: RwLock<Keys>,
    /// Unix time of the last look at the shared file.
    checked: AtomicU64,
    /// Shared file unusable: keys are rotated in memory.
    memory: AtomicBool,
    rng: SystemRandom,
}

impl Ticketer {
    /// Ticketer for `ssl_session_ticket_key` files (read now: configuration errors surface at load time).
    pub fn from_files(files: &[PathBuf], lifetime: u32) -> Result<Ticketer, String> {
        let mut keys = Vec::new();
        for f in files {
            let m = std::fs::read(f).map_err(|e| format!("cannot read \"{}\": {e}", f.display()))?;
            keys.push(key(&m, 0).map_err(|e| format!("\"{}\": {e}", f.display()))?);
        }
        Ok(Ticketer {
            source: Source::Files(files.to_vec()),
            lifetime,
            rotate: ROTATE,
            keys: RwLock::new(Keys { keys, stamp: None }),
            checked: AtomicU64::new(0),
            memory: AtomicBool::new(false),
            rng: SystemRandom::new(),
        })
    }

    /// Ticketer with automatic keys shared through `path` (created lazily, on the first ticket).
    pub fn shared(path: PathBuf, lifetime: u32) -> Ticketer {
        let rotate = ROTATE;
        Ticketer {
            source: Source::Shared(path),
            // a ticket must stay decryptable for its whole lifetime: two keys live 2 × rotate
            lifetime: lifetime.min(rotate.as_secs().min(u32::MAX as u64) as u32),
            rotate,
            keys: RwLock::new(Keys::default()),
            checked: AtomicU64::new(0),
            memory: AtomicBool::new(false),
            rng: SystemRandom::new(),
        }
    }

    /// Keeps the automatic keys current: reloads the shared file when it changed, rotates when the newest key is
    /// older than the rotation interval. `force` skips the 10 s throttle (unknown key name on decryption).
    fn refresh(&self, force: bool) {
        let Source::Shared(path) = &self.source else { return };
        let t = now();
        let fresh = self.keys.read().map(|k| k.keys.first().is_some_and(|k| k.created + self.rotate.as_secs() > t)).unwrap_or(false);
        let last = self.checked.load(Ordering::Relaxed);
        // throttled: every 10 s, a forced look at most once a second
        if fresh && ((!force && t < last + CHECK.as_secs()) || (force && t == last)) {
            return;
        }
        self.checked.store(t, Ordering::Relaxed);
        if self.memory.load(Ordering::Relaxed) {
            if !fresh {
                self.rotate_memory(t);
            }
            return;
        }
        match self.sync_file(path, t) {
            Ok(()) => {}
            Err(e) => {
                if !self.memory.swap(true, Ordering::Relaxed) {
                    log::warn!("ssl_session_tickets: {e}; ticket keys are kept in memory (not shared with other processes)");
                }
                self.rotate_memory(t);
            }
        }
    }

    fn rotate_memory(&self, t: u64) {
        let mut m = [0u8; MATERIAL];
        if self.rng.fill(&mut m).is_err() {
            return;
        }
        let Ok(k) = key(&m, t) else { return };
        let mut keys = self.keys.write().expect("ticket keys");
        if keys.keys.first().is_some_and(|k| k.created + self.rotate.as_secs() > t) {
            return;
        }
        keys.keys.insert(0, k);
        keys.keys.truncate(2);
    }

    /// Loads the shared key file, rotating it (under its lock) when due.
    fn sync_file(&self, path: &Path, t: u64) -> Result<(), String> {
        let current = stamp(path);
        let due = |keys: &[(u64, Vec<u8>)]| keys.first().is_none_or(|(c, _)| c + self.rotate.as_secs() <= t);
        if current.is_some() && current == self.keys.read().expect("ticket keys").stamp {
            if self.keys.read().expect("ticket keys").keys.first().is_some_and(|k| k.created + self.rotate.as_secs() > t) {
                return Ok(());
            }
        } else if current.is_some() {
            let recs = read_file(path)?;
            if !due(&recs) {
                return self.install(&recs, current);
            }
        }
        // missing or due: rotate under the lock (another process may have done it meanwhile)
        let dir = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create \"{}\": {e}", dir.display()))?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(lock_path(path))
            .map_err(|e| format!("cannot open \"{}\": {e}", lock_path(path).display()))?;
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a descriptor owned by `lock`; released when it is closed at the end of this function.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!("cannot lock \"{}\"", lock_path(path).display()));
        }
        let mut recs = if path.exists() { read_file(path)? } else { Vec::new() };
        if due(&recs) {
            let mut m = vec![0u8; MATERIAL];
            self.rng.fill(&mut m).map_err(|_| "random")?;
            recs.insert(0, (t, m));
            recs.truncate(2);
            write_file(path, &recs).map_err(|e| format!("cannot write \"{}\": {e}", path.display()))?;
        }
        self.install(&recs, stamp(path))
    }

    fn install(&self, recs: &[(u64, Vec<u8>)], stamp: Option<Stamp>) -> Result<(), String> {
        let keys = recs.iter().map(|(c, m)| key(m, *c)).collect::<Result<Vec<_>, _>>()?;
        *self.keys.write().expect("ticket keys") = Keys { keys, stamp };
        Ok(())
    }

    fn open(&self, cipher: &[u8]) -> Option<Option<Vec<u8>>> {
        let name = &cipher[..NAME_LEN];
        let keys = self.keys.read().ok()?;
        let k = keys.keys.iter().find(|k| k.name == name)?;
        let nonce = Nonce::try_assume_unique_for_key(&cipher[NAME_LEN..NAME_LEN + NONCE_LEN]).ok()?;
        let mut buf = cipher[NAME_LEN + NONCE_LEN..].to_vec();
        Some(k.aead.open_in_place(nonce, Aad::from(name), &mut buf).ok().map(|p| p.to_vec()))
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".lock");
    PathBuf::from(p)
}

fn read_file(path: &Path) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let data = std::fs::read(path).map_err(|e| format!("cannot read \"{}\": {e}", path.display()))?;
    if data.is_empty() || data.len() % RECORD != 0 {
        return Err(format!("\"{}\" is not a ticket key file", path.display()));
    }
    Ok(data.chunks(RECORD).map(|r| (u64::from_be_bytes(r[..8].try_into().expect("8 bytes")), r[8..].to_vec())).collect())
}

/// Atomic replace (temporary file + rename), 0600.
fn write_file(path: &Path, recs: &[(u64, Vec<u8>)]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    {
        let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
        for (c, m) in recs {
            f.write_all(&c.to_be_bytes())?;
            f.write_all(m)?;
        }
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

impl rustls::server::ProducesTickets for Ticketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.lifetime
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.refresh(false);
        let keys = self.keys.read().ok()?;
        let k = keys.keys.first()?;
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).ok()?;
        let mut out = Vec::with_capacity(NAME_LEN + NONCE_LEN + plain.len() + TAG_LEN);
        out.extend_from_slice(&k.name);
        out.extend_from_slice(&nonce);
        let mut body = plain.to_vec();
        k.aead.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&k.name[..]), &mut body).ok()?;
        out.extend_from_slice(&body);
        Some(out)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        if cipher.len() < NAME_LEN + NONCE_LEN + TAG_LEN {
            return None;
        }
        self.refresh(false);
        match self.open(cipher) {
            Some(r) => r,
            None => {
                // key of another process not seen yet: look at the shared file once more
                self.refresh(true);
                self.open(cipher).flatten()
            }
        }
    }
}

/// Ticketer of a configuration (one per key source and lifetime, shared by the servers that use it).
pub fn ticketer(files: &[PathBuf], lifetime: u32) -> Result<Arc<Ticketer>, String> {
    type All = Mutex<HashMap<(Source, u32), Arc<Ticketer>>>;
    static ALL: OnceLock<All> = OnceLock::new();
    let source = if files.is_empty() {
        Source::Shared(std::env::var_os("HITECHCLOUD_EDGE_TICKET_KEYS").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(DEFAULT_PATH)))
    } else {
        Source::Files(files.to_vec())
    };
    let mut all = ALL.get_or_init(Mutex::default).lock().expect("ticketers");
    if let Some(t) = all.get(&(source.clone(), lifetime)) {
        return Ok(t.clone());
    }
    let t = Arc::new(match &source {
        Source::Files(f) => Ticketer::from_files(f, lifetime)?,
        Source::Shared(p) => Ticketer::shared(p.clone(), lifetime),
    });
    all.insert((source, lifetime), t.clone());
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::ProducesTickets;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hitechcloud-edge-tickets-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn file_keys_round_trip_and_reject_tampering() {
        let d = tmp("files");
        std::fs::write(d.join("a.key"), [1u8; 80]).unwrap();
        std::fs::write(d.join("b.key"), [2u8; 48]).unwrap();
        std::fs::write(d.join("bad.key"), [2u8; 47]).unwrap();
        assert!(Ticketer::from_files(&[d.join("bad.key")], 300).is_err());
        let new = Ticketer::from_files(&[d.join("a.key"), d.join("b.key")], 300).unwrap();
        let old = Ticketer::from_files(&[d.join("b.key")], 300).unwrap();
        let t = new.encrypt(b"session state").unwrap();
        assert_eq!(new.decrypt(&t).as_deref(), Some(&b"session state"[..]));
        assert_eq!(old.decrypt(&t), None, "the old key alone cannot open a ticket of the new one");
        // tickets of the old key stay valid after rotation by hand
        let t_old = old.encrypt(b"x").unwrap();
        assert_eq!(new.decrypt(&t_old).as_deref(), Some(&b"x"[..]));
        let mut bad = t.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(new.decrypt(&bad), None);
        assert_eq!(new.decrypt(&t[..10]), None);
        assert_eq!(new.lifetime(), 300);
    }

    #[test]
    fn shared_file_is_used_by_two_ticketers_and_rotates() {
        let d = tmp("shared");
        let path = d.join("run").join("ticket-keys");
        let a = Ticketer::shared(path.clone(), 7200);
        let b = Ticketer::shared(path.clone(), 7200);
        let t = a.encrypt(b"hello").unwrap();
        assert_eq!(b.decrypt(&t).as_deref(), Some(&b"hello"[..]), "second process resumes the first one's ticket");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_file(&path).unwrap().len(), 1);
        // age the key beyond the rotation interval: the next ticket uses a new key, the old one still decrypts
        let mut recs = read_file(&path).unwrap();
        recs[0].0 -= ROTATE.as_secs() + 1;
        write_file(&path, &recs).unwrap();
        a.checked.store(0, Ordering::Relaxed);
        let t2 = a.encrypt(b"again").unwrap();
        assert_ne!(t2[..NAME_LEN], t[..NAME_LEN]);
        assert_eq!(read_file(&path).unwrap().len(), 2);
        assert_eq!(a.decrypt(&t).as_deref(), Some(&b"hello"[..]));
        b.checked.store(0, Ordering::Relaxed);
        assert_eq!(b.decrypt(&t2).as_deref(), Some(&b"again"[..]));
        // lifetime never exceeds the rotation interval
        assert_eq!(Ticketer::shared(path, u32::MAX).lifetime(), ROTATE.as_secs() as u32);
    }

    #[test]
    fn unwritable_location_falls_back_to_memory() {
        let d = tmp("ro");
        std::fs::write(d.join("file"), b"x").unwrap();
        // a regular file as parent directory: cannot be created
        let t = Ticketer::shared(d.join("file").join("keys"), 300);
        let c = t.encrypt(b"m").unwrap();
        assert_eq!(t.decrypt(&c).as_deref(), Some(&b"m"[..]));
        assert!(t.memory.load(Ordering::Relaxed));
    }
}
