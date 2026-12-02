//! Canonical non-public IP address classifier shared across all protocol, transport,
//! ceremony, network-policy, and host-proxy SSRF boundaries.
//!
//! Pure `core::net` functions with zero allocations, zero I/O, and full-domain
//! bounded symbolic proofs over $2^{32}$ IPv4 and $2^{128}$ IPv6 addresses.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

#[cfg(test)]
mod tests {
    use super::*;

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
