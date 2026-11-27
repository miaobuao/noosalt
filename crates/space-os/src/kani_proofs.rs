//! Full-domain bit-level Kani symbolic proofs for `space-os` SSRF IP classification
//! (`is_non_public_ipv4`, `is_non_public_ipv6`) and WHATWG IPv4 part assembly.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::runtime_services::process::{
    assemble_whatwg_ipv4_parts, is_non_public_ipv4, is_non_public_ipv6,
};

/// Proves `is_non_public_ipv4` across the ENTIRE $2^{32}$ IPv4 address space:
/// every non-public IANA special-purpose block (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
/// `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
/// `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`,
/// `240.0.0.0/4`) is guaranteed to return `true`, while routable public addresses return `false`.
#[kani::proof]
fn non_public_ipv4_full_32bit_domain() {
    let raw: u32 = kani::any();
    let v4 = Ipv4Addr::from(raw);
    let [a, b, c, _d] = v4.octets();

    let must_block = a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;

    assert_eq!(is_non_public_ipv4(v4), must_block);
    assert!(!is_non_public_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    assert!(!is_non_public_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
}

/// Proves `is_non_public_ipv6` across the ENTIRE $2^{128}$ IPv6 address space:
/// blocks `::`, `::1`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `100::/64`,
/// `64:ff9b::/32`, `2001:db8::/32`, and every IPv4-mapped (`::ffff:w.x.y.z`),
/// IPv4-compatible (`::w.x.y.z`), IPv4-translated (`::ffff:0:w.x.y.z`), and 6to4
/// (`2002:wwxx:yyzz::/48`) address embedding any non-public IPv4 address.
#[kani::proof]
fn non_public_ipv6_full_128bit_domain() {
    let raw: u128 = kani::any();
    let v6 = Ipv6Addr::from(raw);
    let s = v6.segments();

    if raw == 0
        || raw == 1
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] & 0xff00) == 0xff00
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || (s[0] == 0x0064 && s[1] == 0xff9b)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
    {
        assert!(is_non_public_ipv6(v6));
    }

    // Embedded non-public IPv4 forms across all 2^32 IPv4 addresses.
    let v4_raw: u32 = kani::any();
    let v4 = Ipv4Addr::from(v4_raw);
    let hi = u16::try_from(v4_raw >> 16).unwrap_or(0);
    let lo = u16::try_from(v4_raw & 0xffff).unwrap_or(0);
    let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, hi, lo);
    let compat = Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo);
    let translated = Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, hi, lo);
    let six_to_four = Ipv6Addr::new(
        0x2002,
        hi,
        lo,
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );

    if is_non_public_ipv4(v4) {
        assert!(is_non_public_ipv6(mapped));
        assert!(is_non_public_ipv6(compat));
        assert!(is_non_public_ipv6(translated));
        assert!(is_non_public_ipv6(six_to_four));
    }

    assert!(!is_non_public_ipv6(Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111
    )));
    assert!(!is_non_public_ipv6(Ipv6Addr::new(
        0x2002, 0x0101, 0x0101, 0, 0, 0, 0, 1
    )));
}

/// Proves `assemble_whatwg_ipv4_parts` across all 0..=5 part counts and full `u32` domains:
/// zero shift overflow or panic, strict per-part bounds, and exact WHATWG IPv4 bit-packing
/// equivalence for 1-, 2-, 3-, and 4-part inputs.
#[kani::proof]
#[kani::unwind(6)]
fn whatwg_ipv4_part_assembly_full_domain_shift_safety() {
    let parts: [u32; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= parts.len());

    let res = assemble_whatwg_ipv4_parts(&parts[..len]);
    match len {
        1 => {
            assert_eq!(res, Some(Ipv4Addr::from(parts[0])));
        }
        2 => {
            if parts[0] <= 255 && parts[1] < (1u32 << 24) {
                assert_eq!(res, Some(Ipv4Addr::from((parts[0] << 24) | parts[1])));
            } else {
                assert_eq!(res, None);
            }
        }
        3 => {
            if parts[0] <= 255 && parts[1] <= 255 && parts[2] < (1u32 << 16) {
                assert_eq!(
                    res,
                    Some(Ipv4Addr::from(
                        (parts[0] << 24) | (parts[1] << 16) | parts[2]
                    ))
                );
            } else {
                assert_eq!(res, None);
            }
        }
        4 => {
            if parts[0] <= 255 && parts[1] <= 255 && parts[2] <= 255 && parts[3] <= 255 {
                let [a, b, c, d] = [
                    u8::try_from(parts[0]).unwrap_or(0),
                    u8::try_from(parts[1]).unwrap_or(0),
                    u8::try_from(parts[2]).unwrap_or(0),
                    u8::try_from(parts[3]).unwrap_or(0),
                ];
                assert_eq!(res, Some(Ipv4Addr::new(a, b, c, d)));
            } else {
                assert_eq!(res, None);
            }
        }
        _ => {
            assert_eq!(res, None);
        }
    }
}
