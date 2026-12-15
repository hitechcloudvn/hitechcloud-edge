use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=MODSECURITY_LIB");
    println!("cargo:rerun-if-env-changed=MODSECURITY_STATIC");
    println!("cargo:rerun-if-env-changed=MODSECURITY_STATIC_DEPS");
    if env::var_os("CARGO_FEATURE_MODSECURITY").is_some() {
        link_modsecurity();
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        build_xdp();
    }
}

/// libmodsecurity (ModSecurity v3) lives outside the default linker path.
///
/// - default: shared library from `MODSECURITY_LIB` (default `/usr/local/modsecurity/lib`), found at run time
///   through the rpath.
/// - `MODSECURITY_STATIC=1`: `libmodsecurity.a` plus the static libraries it needs
///   (`MODSECURITY_STATIC_DEPS`, space separated, default `pcre2-8 yajl`), all from `MODSECURITY_LIB`; the
///   binary then only needs the C/C++ runtime (portable release packages).
fn link_modsecurity() {
    let dir = env::var("MODSECURITY_LIB").unwrap_or_else(|_| "/usr/local/modsecurity/lib".into());
    println!("cargo:rustc-link-search=native={dir}");
    if env::var("MODSECURITY_STATIC").is_ok_and(|v| v == "1") {
        println!("cargo:rustc-link-lib=static=modsecurity");
        let deps = env::var("MODSECURITY_STATIC_DEPS").unwrap_or_else(|_| "pcre2-8 yajl".into());
        for lib in deps.split_whitespace() {
            println!("cargo:rustc-link-lib=static={lib}");
        }
        println!("cargo:rustc-link-lib=dylib=stdc++");
        return;
    }
    println!("cargo:rustc-link-lib=dylib=modsecurity");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
    // release binaries built elsewhere (CI) still find the production build of libmodsecurity
    if dir != "/usr/local/modsecurity/lib" {
        println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/local/modsecurity/lib");
    }
}

/// XDP count-only program (needs clang + libbpf headers). Linux only.
fn build_xdp() {
    println!("cargo:rerun-if-changed=xdp/hitechcloud_xdp.c");
    println!("cargo:rerun-if-env-changed=CLANG");
    println!("cargo:rerun-if-env-changed=LLVM_STRIP");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("hitechcloud_xdp.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let mut cmd = Command::new(&clang);
    cmd.args(["-O2", "-g", "-Wall", "-target", "bpf"]);
    // Debian/Ubuntu keep <asm/types.h> under the multiarch include dir, which `-target bpf` does not search.
    for dir in ["/usr/include/x86_64-linux-gnu", "/usr/include/aarch64-linux-gnu"] {
        if Path::new(dir).join("asm/types.h").exists() {
            cmd.arg(format!("-I{dir}"));
        }
    }
    let st = cmd
        .args(["-c", "xdp/hitechcloud_xdp.c", "-o"])
        .arg(&out)
        .status()
        .unwrap_or_else(|e| panic!("{clang} not found ({e}): install clang and libbpf headers to build the XDP program"));
    assert!(st.success(), "compiling xdp/hitechcloud_xdp.c failed");
    // keep BTF (map definitions) but drop DWARF: aya's ELF parser rejects newer DWARF relocations
    let strip = env::var("LLVM_STRIP").unwrap_or_else(|_| "llvm-strip".into());
    let st = Command::new(&strip).arg("-g").arg(&out).status().unwrap_or_else(|e| panic!("{strip}: {e}"));
    assert!(st.success(), "llvm-strip failed");
}
