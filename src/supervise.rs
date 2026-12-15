//! `hitechcloud-edge run`: a small supervisor for containers (PID 1) and other environments without a service
//! manager.
//!
//! It runs `serve` as a child process and polls the configuration directory (recursively, following
//! symlinks, so Kubernetes ConfigMap / Secret volume updates — an atomic `..data` symlink swap — are seen) plus
//! any `--watch PATH`. When the set of files changes and stays unchanged for one more interval, the new
//! configuration is checked (`-t`); if it is valid a new `serve -u` process takes over the listening sockets
//! and the old one drains (the same zero-downtime hand-over as `systemctl reload`). An invalid configuration
//! leaves the running server untouched. SIGHUP forces a reload. SIGTERM / SIGINT are forwarded (graceful
//! shutdown: the listeners stop accepting, `/readyz` reports 503, in-flight requests drain) and the
//! supervisor exits with the server's status.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::Duration;

use tokio::process::{Child, Command};
use tokio::signal::unix::{signal, SignalKind};

/// Directory walk limits (a configuration tree, not a file system).
const MAX_DEPTH: usize = 8;
const MAX_FILES: usize = 20_000;

/// Options of `run` (the rest goes to `serve`).
#[derive(Debug, PartialEq)]
pub struct Options {
    pub conf: PathBuf,
    pub interval: Duration,
    pub watch: Vec<PathBuf>,
    /// Arguments for `serve` (without the program name and the `serve` word).
    pub serve_args: Vec<String>,
}

pub fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut conf = PathBuf::from("/etc/hitechcloud-edge/hitechcloud-edge.conf");
    let mut interval = Duration::from_secs(2);
    let mut watch = Vec::new();
    let mut serve_args = Vec::new();
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "--watch-interval" => {
                let v = value(a)?;
                let s: f64 = v.parse().map_err(|_| format!("invalid --watch-interval \"{v}\""))?;
                if !(0.1..=3600.0).contains(&s) {
                    return Err(format!("invalid --watch-interval \"{v}\" (0.1 to 3600 seconds)"));
                }
                interval = Duration::from_secs_f64(s);
            }
            "--watch" => watch.push(PathBuf::from(value(a)?)),
            "-d" | "--daemon" | "-u" | "--upgrade" => return Err(format!("{a} cannot be used with run")),
            "-c" => {
                let v = value(a)?;
                conf = PathBuf::from(&v);
                serve_args.push("-c".into());
                serve_args.push(v);
            }
            _ => serve_args.push(a.clone()),
        }
    }
    if !serve_args.iter().any(|a| a == "-c") {
        serve_args.push("-c".into());
        serve_args.push(conf.to_string_lossy().into_owned());
    }
    // A writable place for the pid file and the hand-over socket (read-only root file systems).
    let tmp = std::env::temp_dir();
    for (flag, file) in [("--pid", "hitechcloud-edge.pid"), ("--upgrade-sock", "hitechcloud-edge-upgrade.sock")] {
        if !serve_args.iter().any(|a| a == flag) {
            serve_args.push(flag.into());
            serve_args.push(tmp.join(file).to_string_lossy().into_owned());
        }
    }
    Ok(Options { conf, interval, watch, serve_args })
}

/// Files the server itself writes (pid file, hand-over socket, logs) never count as a change.
fn ignored(p: &Path, m: &std::fs::Metadata, exclude: &[PathBuf]) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let ft = m.file_type();
    ft.is_socket() || ft.is_fifo() || exclude.iter().any(|e| e == p) || p.extension().is_some_and(|e| e == "log" || e == "pid" || e == "sock")
}

/// Fingerprint of a set of files and directories: path, size, modification time, inode of every file
/// (symlinks followed). Contents are not read, so large databases in the tree cost nothing.
pub fn fingerprint(roots: &[PathBuf], exclude: &[PathBuf]) -> u64 {
    fn walk(p: &Path, depth: usize, n: &mut usize, h: &mut DefaultHasher, exclude: &[PathBuf]) {
        if *n >= MAX_FILES {
            return;
        }
        if std::fs::symlink_metadata(p).is_ok_and(|m| ignored(p, &m, exclude)) {
            return;
        }
        let Ok(m) = std::fs::metadata(p) else {
            p.hash(h);
            0u8.hash(h);
            return;
        };
        if ignored(p, &m, exclude) {
            return;
        }
        *n += 1;
        p.hash(h);
        // a directory changes with its entries (walked below), not with its own mtime: creating an ignored file
        // (pid, socket, log) must not count
        if !m.is_dir() {
            (m.len(), m.mtime(), m.mtime_nsec(), m.ino(), m.dev()).hash(h);
        }
        if m.is_dir() && depth < MAX_DEPTH {
            let Ok(rd) = std::fs::read_dir(p) else { return };
            let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            entries.sort();
            for e in entries {
                walk(&e, depth + 1, n, h, exclude);
            }
        }
    }
    let mut h = DefaultHasher::new();
    let mut n = 0;
    for r in roots {
        walk(r, 0, &mut n, &mut h, exclude);
    }
    h.finish()
}

fn exit_code(s: ExitStatus) -> i32 {
    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(1))
}

fn kill(child: &Child, sig: libc::c_int) {
    if let Some(pid) = child.id() {
        // SAFETY: plain kill(2) on the pid of a child we own and have not reaped yet.
        unsafe {
            libc::kill(pid as libc::pid_t, sig);
        }
    }
}

struct Supervisor {
    exe: PathBuf,
    opts: Options,
}

impl Supervisor {
    fn serve(&self, upgrade: bool) -> std::io::Result<Child> {
        let mut c = Command::new(&self.exe);
        c.arg("serve").args(&self.opts.serve_args);
        // the admin API's POST /reload signals this supervisor (SIGHUP) instead of upgrading by itself
        c.env("HITECHCLOUD_EDGE_SUPERVISOR", std::process::id().to_string());
        if upgrade {
            c.arg("-u");
        }
        // If the supervisor itself dies (SIGKILL, OOM), its servers must not live on unsupervised.
        #[cfg(target_os = "linux")]
        // SAFETY: prctl is async-signal-safe; nothing else runs between fork and exec.
        unsafe {
            c.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        c.kill_on_drop(false).spawn()
    }

    async fn check(&self) -> bool {
        let mut c = Command::new(&self.exe);
        c.arg("-t").arg("-c").arg(&self.opts.conf);
        // the server's own log options apply to the check output too
        for flag in ["--log-format", "--log-timezone", "--unknown-directives"] {
            if let Some(i) = self.opts.serve_args.iter().position(|a| a == flag) {
                if let Some(v) = self.opts.serve_args.get(i + 1) {
                    c.arg(flag).arg(v);
                }
            }
        }
        matches!(c.status().await, Ok(s) if s.success())
    }

    /// Zero-downtime hand-over to a new process. Ok(new child) or Err(the old one keeps serving).
    async fn reload(&self, current: &mut Child) -> Result<Child, String> {
        if !self.check().await {
            return Err("the new configuration is invalid; the running server keeps the previous one".into());
        }
        let mut next = self.serve(true).map_err(|e| format!("cannot start the new server: {e}"))?;
        // Let the new process open the hand-over socket before the old one is asked to send its listeners.
        tokio::time::sleep(Duration::from_secs(1)).await;
        if let Ok(Some(s)) = next.try_wait() {
            return Err(format!("the new server exited ({s}) before taking over; the running server is kept"));
        }
        kill(current, libc::SIGQUIT);
        // The new process must survive the hand-over.
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(Some(s)) = next.try_wait() {
                return Err(format!("the new server exited during the hand-over ({s})"));
            }
        }
        Ok(next)
    }
}

async fn supervise(exe: PathBuf, opts: Options) -> i32 {
    let dir = opts.conf.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let mut roots = vec![dir.clone()];
    roots.extend(opts.watch.iter().cloned());
    // pid file and hand-over socket as the server sees them (relative paths are relative to the cwd)
    let exclude: Vec<PathBuf> = ["--pid", "--upgrade-sock"]
        .iter()
        .filter_map(|f| opts.serve_args.iter().position(|a| a == f).and_then(|i| opts.serve_args.get(i + 1)))
        .map(|v| {
            let p = PathBuf::from(v);
            if p.is_relative() && dir == Path::new(".") {
                Path::new(".").join(p)
            } else {
                p
            }
        })
        .collect();
    let sup = Supervisor { exe, opts };
    let (mut term, mut int, mut hup) = match (signal(SignalKind::terminate()), signal(SignalKind::interrupt()), signal(SignalKind::hangup())) {
        (Ok(t), Ok(i), Ok(h)) => (t, i, h),
        _ => {
            log::error!("cannot install signal handlers");
            return 1;
        }
    };
    let mut current = match sup.serve(false) {
        Ok(c) => c,
        Err(e) => {
            log::error!("cannot start the server: {e}");
            return 1;
        }
    };
    let mut draining: Vec<Child> = Vec::new();
    let mut seen = fingerprint(&roots, &exclude);
    let mut pending: Option<u64> = None;
    let mut tick = tokio::time::interval(sup.opts.interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    log::warn!("supervisor: watching {} every {:?}", roots.iter().map(|r| r.display().to_string()).collect::<Vec<_>>().join(", "), sup.opts.interval);
    loop {
        let mut force = false;
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = hup.recv() => force = true,
            s = current.wait() => {
                // The server ended on its own (fatal error): stop, let the orchestrator restart the container.
                let code = s.map(exit_code).unwrap_or(1);
                log::error!("supervisor: the server exited with status {code}");
                for c in &draining {
                    kill(c, libc::SIGTERM);
                }
                return if code == 0 { 1 } else { code };
            }
            _ = tick.tick() => {}
        }
        draining.retain_mut(|c| !matches!(c.try_wait(), Ok(Some(_))));
        let now = fingerprint(&roots, &exclude);
        let changed = if force {
            true
        } else if now == seen {
            pending = None;
            false
        } else if pending == Some(now) {
            true
        } else {
            // Wait until the files are stable for one interval (several files of one update).
            pending = Some(now);
            false
        };
        if !changed {
            continue;
        }
        seen = now;
        pending = None;
        log::warn!("supervisor: configuration changed, reloading");
        match sup.reload(&mut current).await {
            Ok(next) => {
                draining.push(std::mem::replace(&mut current, next));
                log::warn!("supervisor: reloaded");
            }
            Err(e) => log::error!("supervisor: {e}"),
        }
    }
    // Graceful shutdown of every process (the current one and those still draining).
    kill(&current, libc::SIGTERM);
    for c in &draining {
        kill(c, libc::SIGTERM);
    }
    let code = current.wait().await.map(exit_code).unwrap_or(1);
    for c in &mut draining {
        let _ = c.wait().await;
    }
    code
}

/// Entry point of `hitechcloud-edge run`; returns the exit status.
pub fn run(args: &[String]) -> i32 {
    let opts = match parse_options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("hitechcloud-edge: [emerg] {e}");
            return 1;
        }
    };
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("hitechcloud-edge: [emerg] cannot find the executable: {e}");
            return 1;
        }
    };
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt.block_on(supervise(exe, opts)),
        Err(e) => {
            eprintln!("hitechcloud-edge: [emerg] {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        ["hitechcloud-edge", "run"].iter().chain(v).map(|s| s.to_string()).collect()
    }

    #[test]
    fn options() {
        let o = parse_options(&args(&["-c", "/cfg/edge.conf", "--watch-interval", "0.5", "--watch", "/certs", "--threads", "2", "--pid", "/x.pid"])).unwrap();
        assert_eq!(o.conf, PathBuf::from("/cfg/edge.conf"));
        assert_eq!(o.interval, Duration::from_millis(500));
        assert_eq!(o.watch, vec![PathBuf::from("/certs")]);
        assert_eq!(&o.serve_args[..6], ["-c", "/cfg/edge.conf", "--threads", "2", "--pid", "/x.pid"]);
        // --pid given; --upgrade-sock defaults to the temporary directory
        assert_eq!(o.serve_args.iter().filter(|a| *a == "--pid").count(), 1);
        assert!(o.serve_args.iter().any(|a| a == "--upgrade-sock"));
        let d = parse_options(&args(&[])).unwrap();
        assert_eq!(&d.serve_args[..2], ["-c", "/etc/hitechcloud-edge/hitechcloud-edge.conf"]);
        assert!(parse_options(&args(&["-d"])).is_err());
        assert!(parse_options(&args(&["--watch-interval", "0"])).is_err());
        assert!(parse_options(&args(&["--watch"])).is_err());
    }

    #[test]
    fn fingerprint_follows_symlink_swaps() {
        // Same layout as a Kubernetes ConfigMap volume: files are symlinks into ..data, itself a symlink.
        let dir = std::env::temp_dir().join(format!("edge-fp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("v1")).unwrap();
        std::fs::create_dir_all(dir.join("v2")).unwrap();
        std::fs::write(dir.join("v1/edge.conf"), "a").unwrap();
        std::fs::write(dir.join("v2/edge.conf"), "b").unwrap();
        std::os::unix::fs::symlink("v1", dir.join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/edge.conf", dir.join("edge.conf")).unwrap();
        let roots = vec![dir.clone()];
        let a = fingerprint(&roots, &[]);
        assert_eq!(a, fingerprint(&roots, &[]));
        // the server's own files do not count
        std::fs::write(dir.join("edge.pid"), "1").unwrap();
        std::fs::write(dir.join("x.state"), "1").unwrap();
        assert_ne!(a, fingerprint(&roots, &[]));
        std::fs::remove_file(dir.join("x.state")).unwrap();
        assert_eq!(a, fingerprint(&roots, &[]));
        let _l = std::os::unix::net::UnixListener::bind(dir.join("up")).unwrap();
        assert_eq!(a, fingerprint(&roots, &[]));
        std::fs::write(dir.join("state"), "1").unwrap();
        assert_eq!(a, fingerprint(&roots, &[dir.join("state")]));
        std::fs::remove_file(dir.join("state")).unwrap();
        std::os::unix::fs::symlink("v2", dir.join("..data_tmp")).unwrap();
        std::fs::rename(dir.join("..data_tmp"), dir.join("..data")).unwrap();
        assert_ne!(a, fingerprint(&roots, &[]));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
