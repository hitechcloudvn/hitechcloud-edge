//! `proxy_bind` / `grpc_bind` (HTTP) and `proxy_bind` (stream): the local address of upstream connections.
//!
//! ```text
//! proxy_bind 192.0.2.10;                 # source address, any port
//! proxy_bind 192.0.2.10:40000;           # source address and port
//! proxy_bind $remote_addr transparent;   # non-local source address (IP_TRANSPARENT, needs CAP_NET_ADMIN)
//! proxy_bind off;                        # cancels an inherited proxy_bind
//! ```
//!
//! The address may contain variables; an empty value means "no bind" (the system chooses), like the classic
//! server. A value that is not an address is logged and ignored for that request. Unix socket peers never bind.

use std::net::{IpAddr, SocketAddr};

use crate::conf::parse::Directive;

/// A parsed `proxy_bind`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    /// address template (`ip`, `ip:port`, `[v6]:port` or variables).
    pub addr: String,
    pub transparent: bool,
}

/// `proxy_bind` arguments → None for `off`.
pub fn parse(d: &Directive) -> Result<Option<Bind>, String> {
    let a = d.arg(0).ok_or_else(|| format!("invalid number of arguments in \"{}\" in {}", d.name, d.at()))?;
    let transparent = match d.arg(1) {
        None => false,
        Some("transparent") => true,
        Some(x) => return Err(format!("invalid parameter \"{x}\" in \"{}\" in {}", d.name, d.at())),
    };
    if d.args.len() > 2 {
        return Err(format!("invalid number of arguments in \"{}\" in {}", d.name, d.at()));
    }
    if a == "off" {
        if transparent {
            return Err(format!("\"{} off\" takes no parameter in {}", d.name, d.at()));
        }
        return Ok(None);
    }
    if !a.contains('$') && address(a).is_none() {
        return Err(format!("invalid address \"{a}\" in \"{}\" in {}", d.name, d.at()));
    }
    Ok(Some(Bind { addr: a.to_string(), transparent }))
}

/// `ip`, `ip:port` or `[ipv6]:port` → the socket address to bind (port 0 = any).
pub fn address(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    s.trim_matches(['[', ']']).parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0))
}

/// Binds `socket` for an upstream connection (stream proxy). `transparent` sets IP_TRANSPARENT first.
pub fn bind_socket(socket: &tokio::net::TcpSocket, addr: SocketAddr, transparent: bool) -> std::io::Result<()> {
    if transparent {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let (level, name) = if addr.is_ipv6() { (libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT) } else { (libc::IPPROTO_IP, libc::IP_TRANSPARENT) };
            let one: libc::c_int = 1;
            // SAFETY: valid fd, pointer and length of a c_int option value
            let r = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    name,
                    &one as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if r != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        #[cfg(not(target_os = "linux"))]
        return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "transparent bind needs Linux"));
    }
    socket.bind(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Directive {
        crate::conf::parse::parse_text(s, "t", std::path::Path::new("/tmp")).unwrap().remove(0)
    }

    #[test]
    fn parses() {
        assert_eq!(parse(&d("proxy_bind 192.0.2.1;")).unwrap(), Some(Bind { addr: "192.0.2.1".into(), transparent: false }));
        assert_eq!(parse(&d("proxy_bind $remote_addr transparent;")).unwrap(), Some(Bind { addr: "$remote_addr".into(), transparent: true }));
        assert_eq!(parse(&d("proxy_bind off;")).unwrap(), None);
        assert!(parse(&d("proxy_bind off transparent;")).is_err());
        assert!(parse(&d("proxy_bind 192.0.2.1 x;")).is_err());
        assert!(parse(&d("proxy_bind not-an-ip;")).is_err());
        assert!(parse(&d("grpc_bind;")).is_err());
    }

    #[test]
    fn addresses() {
        assert_eq!(address("192.0.2.1"), Some("192.0.2.1:0".parse().unwrap()));
        assert_eq!(address("192.0.2.1:4000"), Some("192.0.2.1:4000".parse().unwrap()));
        assert_eq!(address("[2001:db8::1]:80"), Some("[2001:db8::1]:80".parse().unwrap()));
        assert_eq!(address("2001:db8::1"), Some("[2001:db8::1]:0".parse().unwrap()));
        assert_eq!(address("[2001:db8::1]"), Some("[2001:db8::1]:0".parse().unwrap()));
        assert_eq!(address(""), None);
    }
}
