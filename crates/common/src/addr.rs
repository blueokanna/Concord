use std::fmt;
use std::net::{IpAddr, SocketAddr};

use compact_str::CompactString;

pub use concord_kernel::addr::{
    IpVersion, Network, authority, bracketed, destination_for, ip4p_target, is_lan, join_host_port,
    split_host_port, split_inner_host_port, unmap, unmap_socket,
};

/// Inline up to 24 bytes, so most domain names do not touch the heap.
pub type Host = CompactString;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Socket(SocketAddr),
    Domain(Host, u16),
}

impl Address {
    /// An IP literal becomes `Socket` and an IPv4-mapped address is unmapped,
    /// so one destination has one spelling in the NAT and DNS tables.
    pub fn new(host: &str, port: u16) -> Self {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match bare.parse::<IpAddr>() {
            Ok(ip) => Address::Socket(SocketAddr::new(unmap(ip), port)),
            Err(_) => Address::Domain(CompactString::from(host), port),
        }
    }

    /// The destination a client names, without the trailing dot, as the Go inbound does (`#737`).
    pub fn requested(host: &str, port: u16) -> Self {
        Address::new(host.trim_end_matches('.'), port)
    }

    /// Reads `host:port` and `[v6]:port`.
    pub fn parse(text: &str) -> Option<Self> {
        let (host, port) = split_host_port(text)?;
        Some(Address::new(host, port))
    }

    pub fn port(&self) -> u16 {
        match self {
            Address::Socket(addr) => addr.port(),
            Address::Domain(_, port) => *port,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Address::Socket(addr) => Some(addr.ip()),
            Address::Domain(..) => None,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Address::Socket(_) => None,
            Address::Domain(host, _) => Some(host),
        }
    }

    /// The host without the port, in the spelling a user would type.
    pub fn host_string(&self) -> String {
        match self {
            Address::Socket(addr) => addr.ip().to_string(),
            Address::Domain(host, _) => host.to_string(),
        }
    }

    pub fn with_port(&self, port: u16) -> Self {
        match self {
            Address::Socket(addr) => Address::Socket(SocketAddr::new(addr.ip(), port)),
            Address::Domain(host, _) => Address::Domain(host.clone(), port),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Socket(addr) => write!(f, "{addr}"),
            Address::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Address::Socket(SocketAddr::new(unmap(addr.ip()), addr.port()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_become_socket_addresses_and_unmap() {
        assert_eq!(
            Address::new("::ffff:1.2.3.4", 80),
            Address::Socket("1.2.3.4:80".parse().unwrap())
        );
        assert_eq!(
            Address::new("[::1]", 80),
            Address::Socket("[::1]:80".parse().unwrap())
        );
        assert_eq!(
            Address::new("example.com", 80).domain(),
            Some("example.com")
        );
    }

    #[test]
    fn display_brackets_ipv6() {
        assert_eq!(Address::new("::1", 80).to_string(), "[::1]:80");
        assert_eq!(Address::new("a.b", 443).to_string(), "a.b:443");
    }
}
