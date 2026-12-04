//! Canonical non-public IP address classifier shared across all protocol, transport,
//! ceremony, network-policy, and host-proxy SSRF boundaries.
//!
//! Pure `core::net` functions with zero allocations, zero I/O, and full-domain
//! bounded symbolic proofs over $2^{32}$ IPv4 and $2^{128}$ IPv6 addresses.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Returns `true` for every non-public / IANA special-purpose IPv4 address:
/// `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16`,
/// `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
/// `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, and `240.0.0.0/4`.
pub const fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 // "this network" 0.0.0.0/8 (includes 0.0.0.0)
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmark 198.18.0.0/15
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // reserved 240.0.0.0/4
}

/// Returns `true` for every non-public IPv6 address.
///
/// Uses a strict global-unicast allowlist (`2000::/3`, excluding `2001:db8::/32` documentation
/// and `2001:0000::/32` Teredo) and inspects the embedded IPv4 address for 6to4 (`2002::/16`),
/// rejecting `::`, `::1`, IPv4-compatible (`::w.x.y.z`), IPv4-mapped (`::ffff:w.x.y.z`),
/// IPv4-translated (`::ffff:0:w.x.y.z`), NAT64 (`64:ff9b::/32`), discard (`100::/64`),
/// site-local (`fec0::/10`), ULA (`fc00::/7`), link-local (`fe80::/10`), and multicast (`ff00::/8`).
pub const fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    if s[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        );
        return is_non_public_ipv4(embedded);
    }
    let is_public_global =
        (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0000));
    !is_public_global
}

/// Returns `true` if `ip` is NOT a globally routable public address.
pub const fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their underlying `IpAddr::V4`.
pub const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

/// Canonical public network subnet prefix for routing diversity enforcement:
/// IPv4 `/24` (`[u8; 3]`) or IPv6 `/48` (`[u8; 6]`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CanonicalSubnetPrefix {
    Ipv4Slash24([u8; 3]),
    Ipv6Slash48([u8; 6]),
}

impl CanonicalSubnetPrefix {
    /// Derives a canonical public `/24` (IPv4) or `/48` (IPv6) subnet prefix from `ip`.
    /// Normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 `/24` and returns `None` for
    /// non-public, loopback, private, link-local, documentation, or special-purpose addresses.
    pub const fn from_ip(ip: IpAddr) -> Option<Self> {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                if is_non_public_ipv4(v4) {
                    return None;
                }
                let o = v4.octets();
                Some(Self::Ipv4Slash24([o[0], o[1], o[2]]))
            }
            IpAddr::V6(v6) => {
                if is_non_public_ipv6(v6) {
                    return None;
                }
                let o = v6.octets();
                Some(Self::Ipv6Slash48([o[0], o[1], o[2], o[3], o[4], o[5]]))
            }
        }
    }

    /// Parses an advertised socket address string (`"1.2.3.4:1234"` or `"[2606:4700:4700::1111]:1234"`)
    /// and returns its canonical public subnet prefix, or `None` if invalid or non-public.
    pub fn from_socket_addr_str(raw: &str) -> Option<Self> {
        extract_public_ip_from_socket_addr(raw).and_then(Self::from_ip)
    }
}

/// Extracts a normalized globally routable `IpAddr` from an advertised socket address string
/// (`"1.2.3.4:1234"` or `"[2606:4700:4700::1111]:1234"`), rejecting zero ports and non-public IPs.
pub fn extract_public_ip_from_socket_addr(raw: &str) -> Option<IpAddr> {
    let sock: SocketAddr = raw.trim().parse().ok()?;
    if sock.port() == 0 {
        return None;
    }
    let normalized = normalize_ip(sock.ip());
    (!is_non_public_ip(normalized)).then_some(normalized)
}

/// Returns the first normalized globally routable `IpAddr` found in a slice of advertised
/// transport address strings (ignoring relay URLs and non-public socket addresses).
pub fn extract_public_ip_from_addrs(addrs: &[String]) -> Option<IpAddr> {
    addrs
        .iter()
        .find_map(|raw| extract_public_ip_from_socket_addr(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_subnet_prefix_normalizes_ipv4_ipv6_mapped_and_rejects_non_public() {
        assert_eq!(
            CanonicalSubnetPrefix::from_ip("1.2.3.4".parse().expect("v4")),
            Some(CanonicalSubnetPrefix::Ipv4Slash24([1, 2, 3]))
        );
        assert_eq!(
            CanonicalSubnetPrefix::from_ip("::ffff:1.2.3.99".parse().expect("mapped v4")),
            Some(CanonicalSubnetPrefix::Ipv4Slash24([1, 2, 3]))
        );
        assert_eq!(
            CanonicalSubnetPrefix::from_ip("2606:4700:4700:1234::1".parse().expect("v6")),
            Some(CanonicalSubnetPrefix::Ipv6Slash48([
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00
            ]))
        );
        for non_public in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.5",
            "198.51.100.7",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
            "fe80::1",
            "fc00::1",
        ] {
            let ip: IpAddr = non_public.parse().expect("valid ip");
            assert_eq!(
                CanonicalSubnetPrefix::from_ip(ip),
                None,
                "non-public IP must yield None subnet prefix: {non_public}"
            );
        }

        assert_eq!(
            extract_public_ip_from_socket_addr("1.2.3.4:4433"),
            Some("1.2.3.4".parse().expect("v4"))
        );
        assert_eq!(
            extract_public_ip_from_socket_addr("[::ffff:1.2.3.4]:4433"),
            Some("1.2.3.4".parse().expect("v4"))
        );
        assert_eq!(
            extract_public_ip_from_socket_addr("[2606:4700:4700::1111]:4433"),
            Some("2606:4700:4700::1111".parse().expect("v6"))
        );
        assert_eq!(extract_public_ip_from_socket_addr("1.2.3.4:0"), None);
        assert_eq!(
            extract_public_ip_from_socket_addr("[2001:db8::1]:4433"),
            None
        );
        assert_eq!(extract_public_ip_from_socket_addr("192.168.1.1:4433"), None);
        assert_eq!(
            extract_public_ip_from_socket_addr("https://relay.example.com/"),
            None
        );
        assert_eq!(
            extract_public_ip_from_addrs(&[
                "https://relay.example.com/".to_owned(),
                "10.0.0.1:4433".to_owned(),
                "93.184.216.34:4433".to_owned(),
            ]),
            Some("93.184.216.34".parse().expect("v4"))
        );
    }

    #[test]
    fn non_public_ip_classifier_blocks_all_special_ipv4_and_ipv6_ranges() {
        for raw in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.0.0.1",
            "::ffff:0:169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:c612:0001::1",
        ] {
            let ip: IpAddr = raw.parse().expect("valid IP");
            assert!(is_non_public_ip(ip), "expected non-public IP: {raw}");
        }

        for raw in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2002:0101:0101::1",
        ] {
            let ip: IpAddr = raw.parse().expect("valid IP");
            assert!(!is_non_public_ip(ip), "expected public IP: {raw}");
        }
    }
}
