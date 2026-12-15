//! `edge-build`: builds hitechcloud-edge with extra module crates.
//!
//! ```text
//! edge-build (--version 1.5.0 | --git URL [--ref REF] | --source DIR)
//!            [--with SPEC]... [--no-default-features] [--features LIST] [--target TRIPLE]
//!            [-o FILE] [--work DIR] [--keep] [--dry-run]
//! SPEC: crate | crate@version | crate=path:DIR | crate=git:URL[#REF]
//! ```
//!
//! Steps: copy (or clone) the edge sources into a work directory, add each module crate as a dependency, build with
//! `EDGE_MODULES` naming them (the edge's build script generates the module table), copy the binary out and check
//! with `list-modules` that every module is in it.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const DEFAULT_GIT: &str = "https://github.com/hitechcloudvn/hitechcloud-edge";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    Crates(Option<String>),
    Path(PathBuf),
    Git(String, Option<String>),
}

/// One `--with` module crate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ModSpec {
    krate: String,
    source: Source,
}

impl ModSpec {
    fn parse(s: &str) -> Result<ModSpec, String> {
        let (krate, source) = if let Some((k, rest)) = s.split_once('=') {
            let src = if let Some(p) = rest.strip_prefix("path:") {
                Source::Path(PathBuf::from(p))
            } else if let Some(g) = rest.strip_prefix("git:") {
                match g.split_once('#') {
                    Some((u, r)) => Source::Git(u.to_string(), Some(r.to_string())),
                    None => Source::Git(g.to_string(), None),
                }
            } else {
                return Err(format!("--with {s}: expected crate=path:DIR or crate=git:URL[#REF]"));
            };
            (k.to_string(), src)
        } else if let Some((k, v)) = s.split_once('@') {
            (k.to_string(), Source::Crates(Some(v.to_string())))
        } else {
            (s.to_string(), Source::Crates(None))
        };
        if krate.is_empty() || !krate.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(format!("--with {s}: invalid crate name"));
        }
        Ok(ModSpec { krate, source })
    }

    /// `[dependencies.<crate>]` table appended to the edge manifest. Relative paths resolve against `base`.
    fn manifest(&self, base: &Path) -> String {
        let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
        let body = match &self.source {
            Source::Crates(v) => format!("version = {}", q(v.as_deref().unwrap_or("*"))),
            Source::Path(p) => {
                let abs = if p.is_absolute() { p.clone() } else { base.join(p) };
                format!("path = {}", q(&abs.to_string_lossy()))
            }
            Source::Git(u, r) => match r {
                Some(r) => format!("git = {}\nrev = {}", q(u), q(r)),
                None => format!("git = {}", q(u)),
            },
        };
        format!("\n[dependencies.{}]\n{body}\n", self.krate)
    }
}

#[derive(Debug, Default)]
struct Opts {
    edge: Option<Source>,
    mods: Vec<ModSpec>,
    no_default_features: bool,
    features: Option<String>,
    target: Option<String>,
    out: PathBuf,
    work: Option<PathBuf>,
    keep: bool,
    dry_run: bool,
}

const USAGE: &str = "usage: edge-build (--version X.Y.Z | --git URL [--ref REF] | --source DIR) [--with SPEC]...
       [--no-default-features] [--features LIST] [--target TRIPLE] [-o FILE] [--work DIR] [--keep] [--dry-run]
SPEC: crate | crate@version | crate=path:DIR | crate=git:URL[#REF]
";

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { out: PathBuf::from("hitechcloud-edge"), ..Default::default() };
    let (mut git, mut git_ref) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--version" => o.edge = Some(Source::Git(DEFAULT_GIT.into(), Some(format!("v{}", val()?.trim_start_matches('v'))))),
            "--git" => git = Some(val()?),
            "--ref" => git_ref = Some(val()?),
            "--source" => o.edge = Some(Source::Path(PathBuf::from(val()?))),
            "--with" => o.mods.push(ModSpec::parse(&val()?)?),
            "--no-default-features" => o.no_default_features = true,
            "--features" => o.features = Some(val()?),
            "--target" => o.target = Some(val()?),
            "-o" | "--output" => o.out = PathBuf::from(val()?),
            "--work" => o.work = Some(PathBuf::from(val()?)),
            "--keep" => o.keep = true,
            "--dry-run" => o.dry_run = true,
            "-h" | "--help" => return Err(String::new()),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if let Some(u) = git {
        o.edge = Some(Source::Git(u, git_ref));
    }
    if o.edge.is_none() {
        return Err("one of --version, --git or --source is required".into());
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(m) = o.mods.iter().find(|m| !seen.insert(m.krate.clone())) {
        return Err(format!("--with {}: given twice", m.krate));
    }
    Ok(o)
}

fn run(cmd: &mut Command) -> Result<(), String> {
    eprintln!("edge-build: {cmd:?}");
    let st = cmd.status().map_err(|e| format!("{cmd:?}: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed ({st})"))
    }
}

/// Copies the edge sources without build output and VCS data.
fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for e in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let (src, dst) = (e.path(), to.join(&name));
        let ft = e.file_type().map_err(|e| e.to_string())?;
        if ft.is_dir() {
            copy_tree(&src, &dst)?;
        } else if ft.is_file() {
            std::fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", src.display()))?;
        }
    }
    Ok(())
}

/// Whether the manifest already declares `krate` (`krate = …` or `[dependencies.krate]`).
fn declares(toml: &str, krate: &str) -> bool {
    toml.lines().map(str::trim).any(|l| l.strip_prefix(krate).is_some_and(|r| r.trim_start().starts_with('=')) || l == format!("[dependencies.{krate}]"))
}

fn build(o: &Opts) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let work = o.work.clone().unwrap_or_else(|| std::env::temp_dir().join(format!("edge-build-{}", std::process::id())));
    let src = work.join("edge");
    if src.exists() {
        std::fs::remove_dir_all(&src).map_err(|e| format!("{}: {e}", src.display()))?;
    }
    match o.edge.as_ref().expect("checked") {
        Source::Path(p) => copy_tree(&cwd.join(p), &src)?,
        Source::Git(u, r) => {
            let mut c = Command::new("git");
            c.args(["clone", "--quiet", "--depth", "1"]);
            if let Some(r) = r {
                c.args(["--branch", r]);
            }
            run(c.arg(u).arg(&src))?;
        }
        Source::Crates(_) => unreachable!("the edge is not taken from crates.io"),
    }
    let manifest = src.join("Cargo.toml");
    let mut toml = std::fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    if !toml.contains("[patch.crates-io]") || !toml.contains("edge-api") {
        return Err("these edge sources have no module support (edge 1.5 or later is required)".into());
    }
    if let Some(m) = o.mods.iter().find(|m| declares(&toml, &m.krate)) {
        return Err(format!("{} is already a dependency of the edge (a first-party module: enable its feature with --features)", m.krate));
    }
    toml.push_str("\n# Added by edge-build\n");
    for m in &o.mods {
        toml.push_str(&m.manifest(&cwd));
    }
    let names: Vec<&str> = o.mods.iter().map(|m| m.krate.as_str()).collect();
    if o.dry_run {
        println!("{toml}");
        println!("# EDGE_MODULES={}", names.join(","));
        return Ok(());
    }
    std::fs::write(&manifest, toml).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let mut c = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(&src).args(["build", "--release", "--bin", "hitechcloud-edge"]).env("EDGE_MODULES", names.join(","));
    if o.no_default_features {
        c.arg("--no-default-features");
    }
    if let Some(f) = &o.features {
        c.args(["--features", f]);
    }
    if let Some(t) = &o.target {
        c.args(["--target", t]);
    }
    run(&mut c)?;
    let bin = match &o.target {
        Some(t) => src.join("target").join(t).join("release/hitechcloud-edge"),
        None => src.join("target/release/hitechcloud-edge"),
    };
    let out = if o.out.is_absolute() { o.out.clone() } else { cwd.join(&o.out) };
    std::fs::copy(&bin, &out).map_err(|e| format!("{} → {}: {e}", bin.display(), out.display()))?;
    // the binary must list every requested module (cross builds cannot run it here)
    if o.target.is_none() {
        let list = Command::new(&out).arg("list-modules").output().map_err(|e| format!("{}: {e}", out.display()))?;
        let text = String::from_utf8_lossy(&list.stdout);
        for n in &names {
            if !text.lines().any(|l| l.contains(&format!("\tcrate {n}\t"))) {
                return Err(format!("module crate {n} is missing from list-modules:\n{text}"));
            }
        }
        print!("{text}");
    }
    if !o.keep {
        let _ = std::fs::remove_dir_all(&work);
    }
    eprintln!("edge-build: wrote {}", out.display());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let o = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("edge-build: {e}");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match build(&o) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("edge-build: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn specs() {
        assert_eq!(ModSpec::parse("edge-mod-x").unwrap().source, Source::Crates(None));
        assert_eq!(ModSpec::parse("edge-mod-x@0.3").unwrap().source, Source::Crates(Some("0.3".into())));
        assert_eq!(ModSpec::parse("m=path:mods/m").unwrap().source, Source::Path("mods/m".into()));
        assert_eq!(ModSpec::parse("m=git:https://example.com/m#v1").unwrap().source, Source::Git("https://example.com/m".into(), Some("v1".into())));
        assert!(ModSpec::parse("m=ftp:x").is_err() && ModSpec::parse("a b").is_err() && ModSpec::parse("").is_err());
    }

    #[test]
    fn manifest_tables() {
        let base = Path::new("/w");
        assert_eq!(ModSpec::parse("m@1.2").unwrap().manifest(base), "\n[dependencies.m]\nversion = \"1.2\"\n");
        assert_eq!(ModSpec::parse("m=path:x/y").unwrap().manifest(base), "\n[dependencies.m]\npath = \"/w/x/y\"\n");
        assert_eq!(ModSpec::parse("m=git:https://e.org/m").unwrap().manifest(base), "\n[dependencies.m]\ngit = \"https://e.org/m\"\n");
    }

    #[test]
    fn existing_dependency() {
        let toml = "[dependencies]\nedge-mod-hello = { path = \"x\", optional = true }\n";
        assert!(declares(toml, "edge-mod-hello") && !declares(toml, "edge-mod-hell") && !declares(toml, "edge"));
        assert!(declares("[dependencies.m]\nversion = \"1\"\n", "m"));
    }

    #[test]
    fn options() {
        let o = parse_args(&a(&["--version", "1.5.0", "--with", "m", "-o", "/tmp/e"])).unwrap();
        assert_eq!(o.edge, Some(Source::Git(DEFAULT_GIT.into(), Some("v1.5.0".into()))));
        assert_eq!(o.out, PathBuf::from("/tmp/e"));
        assert!(parse_args(&a(&["--with", "m"])).is_err(), "edge source required");
        assert!(parse_args(&a(&["--source", ".", "--with", "m", "--with", "m@2"])).is_err(), "duplicate");
        let g = parse_args(&a(&["--git", "https://e.org/edge", "--ref", "main"])).unwrap();
        assert_eq!(g.edge, Some(Source::Git("https://e.org/edge".into(), Some("main".into()))));
    }
}
