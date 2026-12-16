//! IP address sets and maps keyed by network (IPv4 and IPv6), shared by the CrowdSec bouncer and the bot challenge.
//!
//! A network is stored in a hash map of its prefix length, so a lookup costs one hash probe per distinct prefix
//! length in use (at most 33 for IPv4 and 129 for IPv6), whatever the number of entries. Single addresses are /32
//! and /128 networks. IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) and networks inside `::ffff:0:0/96` are
//! stored and looked up as IPv4.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A network: address with the host bits cleared, and its prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Net {
    V4(u32, u8),
    V6(u128, u8),
}

/// An IPv4-mapped IPv6 address becomes the IPv4 address.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn mask4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

fn mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    }
}

impl Net {
    /// `192.0.2.0/24`, `2001:db8::/32` or a single address. Host bits are cleared.
    pub fn parse(s: &str) -> Option<Net> {
        let s = s.trim();
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
            None => (s, None),
        };
        match addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => {
                let len = len.unwrap_or(32);
                (len <= 32).then(|| Net::V4(u32::from(v4) & mask4(len), len))
            }
            IpAddr::V6(v6) => {
                let len = len.unwrap_or(128);
                if len > 128 {
                    return None;
                }
                let bits = u128::from(v6);
                // a network inside ::ffff:0:0/96 is an IPv4 network
                if len >= 96 && bits >> 32 == 0xffff {
                    return Some(Net::V4((bits as u32) & mask4(len - 96), len - 96));
                }
                Some(Net::V6(bits & mask6(len), len))
            }
        }
    }

    /// The /32 or /128 network of one address (IPv4-mapped addresses normalised).
    #[cfg(test)]
    pub fn host(ip: IpAddr) -> Net {
        match normalize(ip) {
            IpAddr::V4(v4) => Net::V4(u32::from(v4), 32),
            IpAddr::V6(v6) => Net::V6(u128::from(v6), 128),
        }
    }

    /// The /24 (IPv4) or /64 (IPv6) network of an address, as text (`192.0.2.0/24`).
    pub fn client_prefix(ip: IpAddr) -> String {
        match normalize(ip) {
            IpAddr::V4(v4) => format!("{}/24", Ipv4Addr::from(u32::from(v4) & mask4(24))),
            IpAddr::V6(v6) => format!("{}/64", Ipv6Addr::from(u128::from(v6) & mask6(64))),
        }
    }
}

/// Values keyed by network; a lookup returns the values of every network that contains the address.
#[derive(Debug)]
pub struct NetMap<V> {
    /// (prefix length, network → value), sorted by prefix length, longest first.
    v4: Vec<(u8, HashMap<u32, V>)>,
    v6: Vec<(u8, HashMap<u128, V>)>,
}

impl<V> Default for NetMap<V> {
    fn default() -> Self {
        NetMap { v4: Vec::new(), v6: Vec::new() }
    }
}

fn level<K, V>(levels: &mut Vec<(u8, HashMap<K, V>)>, len: u8) -> &mut HashMap<K, V> {
    let i = match levels.binary_search_by(|(l, _)| len.cmp(l)) {
        Ok(i) => i,
        Err(i) => {
            levels.insert(i, (len, HashMap::new()));
            i
        }
    };
    &mut levels[i].1
}

impl<V> NetMap<V> {
    /// The value of exactly this network, created with `make` when missing.
    pub fn entry(&mut self, net: Net, make: impl FnOnce() -> V) -> &mut V {
        match net {
            Net::V4(a, l) => level(&mut self.v4, l).entry(a).or_insert_with(make),
            Net::V6(a, l) => level(&mut self.v6, l).entry(a).or_insert_with(make),
        }
    }

    /// The value of exactly this network.
    pub fn get_mut(&mut self, net: Net) -> Option<&mut V> {
        match net {
            Net::V4(a, l) => self.v4.iter_mut().find(|(x, _)| *x == l)?.1.get_mut(&a),
            Net::V6(a, l) => self.v6.iter_mut().find(|(x, _)| *x == l)?.1.get_mut(&a),
        }
    }

    /// Removes exactly this network.
    pub fn remove(&mut self, net: Net) -> Option<V> {
        let v = match net {
            Net::V4(a, l) => self.v4.iter_mut().find(|(x, _)| *x == l)?.1.remove(&a),
            Net::V6(a, l) => self.v6.iter_mut().find(|(x, _)| *x == l)?.1.remove(&a),
        };
        self.v4.retain(|(_, m)| !m.is_empty());
        self.v6.retain(|(_, m)| !m.is_empty());
        v
    }

    /// Values of every network containing `ip`, longest prefix first.
    pub fn matches(&self, ip: IpAddr) -> Vec<&V> {
        match normalize(ip) {
            IpAddr::V4(v4) => {
                let a = u32::from(v4);
                self.v4.iter().filter_map(|(l, m)| m.get(&(a & mask4(*l)))).collect()
            }
            IpAddr::V6(v6) => {
                let a = u128::from(v6);
                self.v6.iter().filter_map(|(l, m)| m.get(&(a & mask6(*l)))).collect()
            }
        }
    }

    /// Whether a network contains `ip`.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match normalize(ip) {
            IpAddr::V4(v4) => {
                let a = u32::from(v4);
                self.v4.iter().any(|(l, m)| m.contains_key(&(a & mask4(*l))))
            }
            IpAddr::V6(v6) => {
                let a = u128::from(v6);
                self.v6.iter().any(|(l, m)| m.contains_key(&(a & mask6(*l))))
            }
        }
    }

    /// Keeps the entries for which `keep` returns true.
    pub fn retain(&mut self, mut keep: impl FnMut(&mut V) -> bool) {
        for (_, m) in &mut self.v4 {
            m.retain(|_, v| keep(v));
        }
        for (_, m) in &mut self.v6 {
            m.retain(|_, v| keep(v));
        }
        self.v4.retain(|(_, m)| !m.is_empty());
        self.v6.retain(|(_, m)| !m.is_empty());
    }

    /// Number of networks.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.v4.iter().map(|(_, m)| m.len()).sum::<usize>() + self.v6.iter().map(|(_, m)| m.len()).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parse_and_normalize() {
        assert_eq!(Net::parse("192.0.2.77/24"), Some(Net::V4(0xc000_0200, 24)));
        assert_eq!(Net::parse("192.0.2.1"), Some(Net::V4(0xc000_0201, 32)));
        assert_eq!(Net::parse("::ffff:192.0.2.0/120"), Some(Net::V4(0xc000_0200, 24)));
        assert_eq!(Net::parse("2001:db8::1/32"), Net::parse("2001:db8::/32"));
        assert!(Net::parse("192.0.2.0/33").is_none() && Net::parse("x").is_none() && Net::parse("::/129").is_none());
        assert_eq!(Net::host(ip("::ffff:198.51.100.7")), Net::V4(0xc633_6407, 32));
        assert_eq!(Net::client_prefix(ip("192.0.2.200")), "192.0.2.0/24");
        assert_eq!(Net::client_prefix(ip("2001:db8:1:2:3::4")), "2001:db8:1:2::/64");
    }

    #[test]
    fn lookup_by_prefix() {
        let mut m: NetMap<&str> = NetMap::default();
        *m.entry(Net::parse("192.0.2.0/24").unwrap(), || "") = "range";
        *m.entry(Net::parse("192.0.2.9").unwrap(), || "") = "host";
        *m.entry(Net::parse("2001:db8::/48").unwrap(), || "") = "v6";
        assert_eq!(m.matches(ip("192.0.2.9")), [&"host", &"range"]);
        assert_eq!(m.matches(ip("::ffff:192.0.2.10")), [&"range"]);
        assert!(m.contains(ip("2001:db8:0:1::5")) && !m.contains(ip("2001:db8:1::5")) && !m.contains(ip("198.51.100.1")));
        assert_eq!(m.len(), 3);
        assert_eq!(m.remove(Net::parse("192.0.2.0/24").unwrap()), Some("range"));
        assert!(!m.contains(ip("192.0.2.10")));
        m.retain(|v| *v != "v6");
        assert_eq!(m.len(), 1);
        let mut all: NetMap<()> = NetMap::default();
        m.entry(Net::parse("0.0.0.0/0").unwrap(), || "any");
        all.entry(Net::parse("::/0").unwrap(), || ());
        assert!(m.contains(ip("203.0.113.1")) && all.contains(ip("2001:db8::1")) && !all.contains(ip("203.0.113.1")));
    }
}
