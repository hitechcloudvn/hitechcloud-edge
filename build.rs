fn main() {
    // libmodsecurity (ModSecurity v3, built alongside the classic server's connector) lives outside the linker path.
    let dir = std::env::var("MODSECURITY_LIB").unwrap_or_else(|_| "/usr/local/modsecurity/lib".into());
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
    // release binaries built elsewhere (CI) still find the production build of libmodsecurity
    if dir != "/usr/local/modsecurity/lib" {
        println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/local/modsecurity/lib");
    }
    println!("cargo:rerun-if-env-changed=MODSECURITY_LIB");

    // XDP count-only program (needs clang + libbpf headers).
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("hitechcloud_xdp.o");
    println!("cargo:rerun-if-changed=xdp/hitechcloud_xdp.c");
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let mut cmd = std::process::Command::new(&clang);
    cmd.args(["-O2", "-g", "-Wall", "-target", "bpf"]);
    // Debian/Ubuntu keep <asm/types.h> under the multiarch include dir, which `-target bpf` does not search.
    for dir in ["/usr/include/x86_64-linux-gnu", "/usr/include/aarch64-linux-gnu"] {
        if std::path::Path::new(dir).join("asm/types.h").exists() {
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
    let strip = std::env::var("LLVM_STRIP").unwrap_or_else(|_| "llvm-strip".into());
    let st = std::process::Command::new(&strip).arg("-g").arg(&out).status().unwrap_or_else(|e| panic!("{strip}: {e}"));
    assert!(st.success(), "llvm-strip failed");
}
