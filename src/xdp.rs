//! XDP layer, COUNT ONLY: the eBPF program (xdp/hitechcloud_xdp.c) always returns XDP_PASS. It is attached in
//! generic (SKB) mode, which never resets the NIC, and detached automatically when the process exits.
//! Enabled with `serve --xdp <iface>`. Counters go to /metrics; the heaviest sources to /xdp/top on the
//! admin listener.
//!
//! XDP exists only on Linux; on other systems `--xdp` logs a warning and the counters stay empty.

#[cfg(target_os = "linux")]
mod imp {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use std::time::Duration;

    use aya::maps::{HashMap, PerCpuArray};
    use aya::programs::{Xdp, XdpFlags};
    use aya::{Ebpf, Pod};

    static OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/hitechcloud_xdp.o"));
    static STATE: Mutex<Option<(Ebpf, String)>> = Mutex::new(None);

    pub const COUNTERS: &[&str] = &["all", "ipv4", "ipv6", "tcp", "udp", "icmp", "other", "tcp_syn", "fragment"];

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Counter {
        pub packets: u64,
        pub bytes: u64,
    }
    unsafe impl Pod for Counter {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Source {
        pub packets: u64,
        pub bytes: u64,
        pub syn: u64,
    }
    unsafe impl Pod for Source {}

    fn attach(iface: &str) -> Result<Ebpf, String> {
        let mut ebpf = Ebpf::load(OBJ).map_err(|e| format!("load: {e:?}"))?;
        let prog: &mut Xdp = ebpf.program_mut("hitechcloud_xdp").ok_or("program missing")?.try_into().map_err(|e| format!("{e}"))?;
        prog.load().map_err(|e| format!("verifier: {e}"))?;
        prog.attach(iface, XdpFlags::SKB_MODE).map_err(|e| format!("attach {iface}: {e}"))?;
        Ok(ebpf)
    }

    /// Attaches in the background; retries every 10 s (during a hot upgrade the old process still holds the hook).
    pub fn start(iface: String) {
        std::thread::Builder::new()
            .name("xdp".into())
            .spawn(move || loop {
                match attach(&iface) {
                    Ok(e) => {
                        log::warn!("xdp: count-only program attached to {iface} (generic mode)");
                        *STATE.lock().unwrap() = Some((e, iface));
                        return;
                    }
                    Err(e) => {
                        log::warn!("xdp: {e}; retrying in 10 s");
                        std::thread::sleep(Duration::from_secs(10));
                    }
                }
            })
            .expect("xdp thread");
    }

    /// (counter name, packets, bytes); empty when XDP is not attached.
    pub fn counters() -> Vec<(&'static str, u64, u64)> {
        let g = STATE.lock().unwrap();
        let Some((ebpf, _)) = g.as_ref() else { return Vec::new() };
        let Some(map) = ebpf.map("HITECHCLOUD_STATS") else { return Vec::new() };
        let Ok(arr) = PerCpuArray::<_, Counter>::try_from(map) else { return Vec::new() };
        COUNTERS
            .iter()
            .enumerate()
            .filter_map(|(i, name)| {
                let v = arr.get(&(i as u32), 0).ok()?;
                Some((*name, v.iter().map(|c| c.packets).sum(), v.iter().map(|c| c.bytes).sum()))
            })
            .collect()
    }

    /// Heaviest sources by packets (IPv4 /32 and IPv6 /64), as JSON.
    pub fn top_json(n: usize) -> String {
        let g = STATE.lock().unwrap();
        let Some((ebpf, iface)) = g.as_ref() else { return "{\"attached\":false}".into() };
        let mut rows: Vec<(String, Source)> = Vec::new();
        if let Some(Ok(m)) = ebpf.map("HITECHCLOUD_SRC4").map(HashMap::<_, u32, Source>::try_from) {
            rows.extend(m.iter().flatten().map(|(k, v)| (Ipv4Addr::from(u32::from_be(k)).to_string(), v)));
        }
        if let Some(Ok(m)) = ebpf.map("HITECHCLOUD_SRC6").map(HashMap::<_, u64, Source>::try_from) {
            rows.extend(m.iter().flatten().map(|(k, v)| {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&k.to_ne_bytes());
                (format!("{}/64", Ipv6Addr::from(b)), v)
            }));
        }
        rows.sort_by_key(|r| std::cmp::Reverse(r.1.packets));
        let items: Vec<String> =
            rows.iter().take(n).map(|(ip, s)| format!("{{\"source\":\"{ip}\",\"packets\":{},\"bytes\":{},\"syn\":{}}}", s.packets, s.bytes, s.syn)).collect();
        format!("{{\"attached\":true,\"interface\":\"{iface}\",\"mode\":\"count-only\",\"sources\":[{}]}}", items.join(","))
    }

    #[cfg(test)]
    mod tests {
        use object::{Object, ObjectSection};

        /// The license section is "Dual MIT/GPL" (GPL-compatible for the kernel), and the program still passes the
        /// verifier where the test may load eBPF (root / CAP_BPF; skipped otherwise).
        #[test]
        fn license_and_load() {
            let elf = object::File::parse(super::OBJ).expect("ELF");
            let lic = elf.section_by_name("license").expect("license section").data().unwrap();
            assert_eq!(lic, b"Dual MIT/GPL\0");
            // creating the maps and loading need CAP_BPF: without it the verifier check is skipped (CI runs this
            // test once more with sudo, see .github/workflows/ci.yml)
            let denied = |e: &dyn std::fmt::Debug| format!("{e:?}").contains("PermissionDenied");
            let mut ebpf = match aya::Ebpf::load(super::OBJ) {
                Ok(e) => e,
                Err(e) if denied(&e) => return eprintln!("xdp: not allowed to load eBPF here, verifier check skipped ({e})"),
                Err(e) => panic!("load: {e:?}"),
            };
            let prog: &mut aya::programs::Xdp = ebpf.program_mut("hitechcloud_xdp").unwrap().try_into().unwrap();
            match prog.load() {
                Ok(()) => eprintln!("xdp: program loaded by the kernel verifier"),
                Err(e) if denied(&e) => eprintln!("xdp: not allowed to load eBPF here, verifier check skipped ({e})"),
                Err(e) => panic!("verifier: {e:?}"),
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub fn start(iface: String) {
        log::warn!("xdp: not available on this operating system; --xdp {iface} ignored");
    }

    pub fn counters() -> Vec<(&'static str, u64, u64)> {
        Vec::new()
    }

    pub fn top_json(_n: usize) -> String {
        "{\"attached\":false}".into()
    }
}

pub use imp::*;
