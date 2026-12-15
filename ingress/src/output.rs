//! Writes a [`Rendered`] to the output directory: atomic (temp file + rename), untouched when unchanged, TLS keys 0600.
//!
//! Order: TLS files first, then (optionally validated) `ingress.conf`, then stale TLS files are removed — so the edge
//! never sees a configuration that points to a missing file.

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

use crate::render::Rendered;

pub const CONF_NAME: &str = "ingress.conf";

/// What [`write`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub conf_changed: bool,
    pub tls_changed: usize,
    pub tls_removed: usize,
}

/// Writes `contents` to `path` unless it already holds exactly that. Returns true if the file was (re)written.
pub fn write_if_changed(path: &Path, contents: &[u8], mode: u32) -> anyhow::Result<bool> {
    if let Ok(old) = std::fs::read(path)
        && old == contents
    {
        let perm = std::fs::metadata(path)?.permissions();
        if perm.mode() & 0o777 != mode {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        }
        return Ok(false);
    }
    let dir = path.parent().context("output path has no parent")?;
    let name = path.file_name().context("output path has no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
        // `mode` is filtered by the umask on creation: set it explicitly.
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(contents)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", path.display()));
    }
    Ok(true)
}

/// Optional check of a candidate configuration by the edge binary (`<edge> -t -c <wrapper>`).
#[derive(Debug, Clone)]
pub struct Validator {
    pub edge_binary: PathBuf,
}

impl Validator {
    fn check(&self, dir: &Path, conf: &str) -> anyhow::Result<()> {
        let work = dir.join(format!(".validate-{}", std::process::id()));
        std::fs::create_dir_all(&work)?;
        let res = (|| {
            let candidate = work.join("candidate.conf");
            std::fs::write(&candidate, conf)?;
            let main = work.join("main.conf");
            std::fs::write(&main, format!("events {{}}\nhttp {{\n    include {};\n}}\n", candidate.display()))?;
            let out = std::process::Command::new(&self.edge_binary).arg("-t").arg("-c").arg(&main).output().context("running the edge binary")?;
            if !out.status.success() {
                bail!("configuration rejected by {}: {}", self.edge_binary.display(), String::from_utf8_lossy(&out.stderr).trim());
            }
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&work);
        res
    }
}

/// Writes everything under `dir` (`dir/ingress.conf`, `dir/tls/*`).
pub fn write(dir: &Path, r: &Rendered, validator: Option<&Validator>) -> anyhow::Result<Written> {
    let tls_dir = dir.join("tls");
    std::fs::create_dir_all(&tls_dir).with_context(|| format!("creating {}", tls_dir.display()))?;
    let mut w = Written::default();
    for (name, f) in &r.tls_files {
        if write_if_changed(&tls_dir.join(name), &f.contents, if f.private { 0o600 } else { 0o644 })? {
            w.tls_changed += 1;
        }
    }
    let conf_path = dir.join(CONF_NAME);
    let unchanged = std::fs::read(&conf_path).is_ok_and(|old| old == r.conf.as_bytes());
    if !unchanged {
        if let Some(v) = validator {
            v.check(dir, &r.conf)?;
        }
        w.conf_changed = write_if_changed(&conf_path, r.conf.as_bytes(), 0o644)?;
    }
    let keep: BTreeSet<&str> = r.tls_files.keys().map(String::as_str).collect();
    for e in std::fs::read_dir(&tls_dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let ours = name.ends_with(".crt") || name.ends_with(".key");
        if ours && !name.starts_with('.') && !keep.contains(name.as_str()) {
            std::fs::remove_file(e.path())?;
            w.tls_removed += 1;
        }
    }
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::TlsFile;

    #[test]
    fn atomic_unchanged_and_modes() {
        let d = tempfile::tempdir().unwrap();
        let mut r = Rendered { conf: "server {}\n".into(), ..Default::default() };
        r.tls_files.insert("ns_s.crt".into(), TlsFile { contents: b"C".to_vec(), private: false });
        r.tls_files.insert("ns_s.key".into(), TlsFile { contents: b"K".to_vec(), private: true });
        let w = write(d.path(), &r, None).unwrap();
        assert_eq!(w, Written { conf_changed: true, tls_changed: 2, tls_removed: 0 });
        let mode = |p: &str| std::fs::metadata(d.path().join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("tls/ns_s.key"), 0o600);
        assert_eq!(mode("tls/ns_s.crt"), 0o644);
        let before = std::fs::metadata(d.path().join(CONF_NAME)).unwrap().modified().unwrap();
        assert_eq!(write(d.path(), &r, None).unwrap(), Written::default());
        assert_eq!(std::fs::metadata(d.path().join(CONF_NAME)).unwrap().modified().unwrap(), before);
        r.tls_files.clear();
        r.conf = "server { }\n".into();
        assert_eq!(write(d.path(), &r, None).unwrap(), Written { conf_changed: true, tls_changed: 0, tls_removed: 2 });
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 2, "only ingress.conf + tls/, no temp files");
    }

    #[test]
    fn validator_failure_keeps_previous() {
        let d = tempfile::tempdir().unwrap();
        let r = Rendered { conf: "a\n".into(), ..Default::default() };
        write(d.path(), &r, None).unwrap();
        let v = Validator { edge_binary: "/bin/false".into() };
        let r2 = Rendered { conf: "b\n".into(), ..Default::default() };
        assert!(write(d.path(), &r2, Some(&v)).is_err());
        assert_eq!(std::fs::read_to_string(d.path().join(CONF_NAME)).unwrap(), "a\n");
        let ok = Validator { edge_binary: "/bin/true".into() };
        assert!(write(d.path(), &r2, Some(&ok)).unwrap().conf_changed);
    }
}
