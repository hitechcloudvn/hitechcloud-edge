//! Validation of every value that ends up in the generated configuration.
//!
//! The renderer never quotes or escapes: it only emits values that passed one of these checks, so a value can never
//! close a directive (`;`), open or close a block (`{`, `}`), start a comment (`#`), start a variable (`$`) or a
//! quoted word, or split into several arguments (whitespace).

use std::net::IpAddr;

/// RFC 1123 label: 1-63 of `[a-z0-9-]`, alphanumeric at both ends.
pub fn is_dns_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !s.starts_with('-') && !s.ends_with('-')
}

/// RFC 1123 subdomain: dot-separated labels, at most 253 characters (namespaces, Secret and Ingress names).
pub fn is_dns_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns_label)
}

/// Ingress rule host: a DNS subdomain with at least one dot, optionally with a single leading `*.` wildcard label.
/// IP addresses are not allowed (Kubernetes rejects them too).
pub fn is_ingress_host(s: &str) -> bool {
    let name = s.strip_prefix("*.").unwrap_or(s);
    is_dns_subdomain(name) && name.parse::<IpAddr>().is_err() && (name.contains('.') || !s.starts_with("*."))
}

/// Host part of an ExternalName Service (a trailing dot is allowed and kept out of the result).
pub fn external_name(s: &str) -> Option<&str> {
    let s = s.strip_suffix('.').unwrap_or(s);
    is_dns_subdomain(s).then_some(s)
}

/// URL path accepted in a `location` or as a rewrite target: starts with `/`, only unreserved / sub-delim characters
/// that are inert in the configuration language (no whitespace, quotes, `;`, `{`, `}`, `$`, `#`, `\`, `?`).
pub fn is_safe_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 1024
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~' | b'%' | b'!' | b'&' | b'*' | b'+' | b',' | b':' | b'=' | b'@' | b'(' | b')')
        })
        && !s.contains("//")
        && !s.split('/').any(|seg| seg == ".." || seg == ".")
}

/// Size for `client_max_body_size`: digits with an optional k/m/g suffix.
pub fn size(s: &str) -> Option<String> {
    let s = s.trim();
    let digits = s.strip_suffix(['k', 'K', 'm', 'M', 'g', 'G']).unwrap_or(s);
    (!digits.is_empty() && digits.len() <= 12 && digits.bytes().all(|b| b.is_ascii_digit())).then(|| s.to_ascii_lowercase())
}

/// Whole seconds (an optional `s` suffix is accepted), 1..=86400.
pub fn seconds(s: &str) -> Option<u64> {
    let s = s.trim();
    let n: u64 = s.strip_suffix('s').unwrap_or(s).parse().ok()?;
    (1..=86_400).contains(&n).then_some(n)
}

/// CIDR (or a single address) normalised to `addr/len`.
pub fn cidr(s: &str) -> Option<String> {
    let s = s.trim();
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len: u8 = match len {
        Some(l) => l.parse().ok().filter(|l| *l <= max)?,
        None => max,
    };
    Some(format!("{ip}/{len}"))
}

/// Free text for `#` comments (names of Kubernetes objects): anything outside `[A-Za-z0-9./_-]` becomes `_`.
pub fn comment(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | '-') { c } else { '_' }).collect()
}

/// Identifier usable in upstream / zone names: `[a-z0-9_]`, everything else becomes `_`.
pub fn ident(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '_' }).collect()
}

/// Output directory written into `ssl_certificate` paths: absolute, `[A-Za-z0-9/._-]` only.
pub fn is_safe_dir(s: &str) -> bool {
    s.starts_with('/') && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-')) && !s.contains("..")
}

/// Stable 32-bit FNV-1a, used to keep generated identifiers unique and short.
pub fn fnv32(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert!(is_ingress_host("demo.example.com"));
        assert!(is_ingress_host("*.example.com"));
        assert!(is_ingress_host("localhost"));
        assert!(!is_ingress_host("*.com.") && !is_ingress_host("Demo.example.com"));
        assert!(!is_ingress_host("a.example.com;") && !is_ingress_host("a b") && !is_ingress_host("a.*"));
        assert!(!is_ingress_host("192.0.2.1") && !is_ingress_host("*.*.example.com") && !is_ingress_host("-a.example.com"));
        assert!(!is_ingress_host(&format!("{}.com", "a".repeat(64))));
    }

    #[test]
    fn paths() {
        for ok in ["/", "/api", "/api/v1/", "/a-b_c.d~e", "/%41"] {
            assert!(is_safe_path(ok), "{ok}");
        }
        for bad in ["", "api", "/a;b", "/a{", "/a}", "/a b", "/$host", "/a\"", "/a'", "/a#b", "/a\\b", "/a?b", "/a\nb", "/../x", "//x", "/é"] {
            assert!(!is_safe_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn values() {
        assert_eq!(size("10m").as_deref(), Some("10m"));
        assert_eq!(size("8K").as_deref(), Some("8k"));
        assert_eq!(size("0").as_deref(), Some("0"));
        assert!(size("10mb").is_none() && size("1;").is_none() && size("m").is_none());
        assert_eq!(seconds("30"), Some(30));
        assert_eq!(seconds("30s"), Some(30));
        assert!(seconds("0").is_none() && seconds("1m").is_none() && seconds("-1").is_none());
        assert_eq!(cidr("192.0.2.0/24").as_deref(), Some("192.0.2.0/24"));
        assert_eq!(cidr(" 198.51.100.7 ").as_deref(), Some("198.51.100.7/32"));
        assert_eq!(cidr("2001:db8::/32").as_deref(), Some("2001:db8::/32"));
        assert!(cidr("192.0.2.0/33").is_none() && cidr("all").is_none() && cidr("1.2.3.4/8; allow all").is_none());
        assert_eq!(comment("a\nb}; c"), "a_b___c");
        assert_eq!(external_name("db.example.com."), Some("db.example.com"));
        assert!(external_name("db example").is_none());
        assert!(is_safe_dir("/etc/hitechcloud-edge/generated") && !is_safe_dir("/etc/x y") && !is_safe_dir("rel"));
    }
}
