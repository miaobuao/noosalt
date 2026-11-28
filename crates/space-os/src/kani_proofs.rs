//! Full-domain bit-level Kani symbolic proofs for `space-os` SSRF IP classification
//! (`is_non_public_ipv4`, `is_non_public_ipv6`) and WHATWG IPv4 part assembly.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::runtime_services::media::{
    MediaError, SafeImageBounds, SafeRasterMime, detect_raster_magic, parse_gif_header,
    parse_jpeg_header, parse_png_header, parse_webp_header,
};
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

/// Proves 4D raster image dimension, frame-count, and cumulative pixel-budget validation across
/// the ENTIRE `(u64, u32, u32, u32)` domain: zero integer overflow or panic, and exact rejection
/// whenever `size == 0`, `width == 0`, `height == 0`, `frames == 0`, or
/// `(width * height * frames) > max_total_pixels` in exact `u128` arithmetic.
#[kani::proof]
fn media_bounds_4d_pixel_budget_no_overflow() {
    let bounds = SafeImageBounds {
        max_bytes: kani::any(),
        max_width: kani::any(),
        max_height: kani::any(),
        max_frames: kani::any(),
        max_total_pixels: kani::any(),
    }
    .clamped();
    let size_bytes: u64 = kani::any();
    let width: u32 = kani::any();
    let height: u32 = kani::any();
    let frames: u32 = kani::any();

    let res = bounds.validate_dimensions(size_bytes, width, height, frames);
    let exact_pixels = u128::from(width) * u128::from(height) * u128::from(frames);
    let expected_ok = size_bytes > 0
        && size_bytes <= bounds.max_bytes
        && width > 0
        && width <= bounds.max_width
        && height > 0
        && height <= bounds.max_height
        && frames > 0
        && frames <= bounds.max_frames
        && exact_pixels <= u128::from(bounds.max_total_pixels);
    assert_eq!(res.is_ok(), expected_ok);
}

/// Proves `parse_png_header` never panics or overflows on arbitrary symbolic buffers up to 64
/// bytes, never yields zero dimensions, and unconditionally rejects PNG files containing an
/// `acTL` (APNG) chunk regardless of symbolic dimensions or chunk payload.
#[kani::proof]
#[kani::unwind(10)]
fn media_png_parser_panic_free_and_rejects_apng_actl() {
    let raw: [u8; 64] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    if let Ok(hdr) = parse_png_header(&raw[..len]) {
        assert_eq!(hdr.mime, SafeRasterMime::Png);
        assert!(hdr.width > 0);
        assert!(hdr.height > 0);
        assert_eq!(hdr.frames, 1);
        assert!(!hdr.animated);
    }

    // Construct a structurally valid IHDR + acTL + IDAT + IEND APNG with symbolic dimensions
    // and symbolic acTL payload; `parse_png_header` MUST reject with `UnsupportedAnimatedPng`.
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    kani::assume(w > 0 && h > 0);
    let actl_payload: [u8; 8] = kani::any();
    let mut apng = [0u8; 8 + 25 + 20 + 13 + 12];
    apng[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    // IHDR (len = 13)
    apng[8..12].copy_from_slice(&13u32.to_be_bytes());
    apng[12..16].copy_from_slice(b"IHDR");
    apng[16..20].copy_from_slice(&w.to_be_bytes());
    apng[20..24].copy_from_slice(&h.to_be_bytes());
    // acTL (len = 8)
    apng[33..37].copy_from_slice(&8u32.to_be_bytes());
    apng[37..41].copy_from_slice(b"acTL");
    apng[41..49].copy_from_slice(&actl_payload);
    // IDAT (len = 1)
    apng[53..57].copy_from_slice(&1u32.to_be_bytes());
    apng[57..61].copy_from_slice(b"IDAT");
    // IEND (len = 0)
    apng[66..70].copy_from_slice(&0u32.to_be_bytes());
    apng[70..74].copy_from_slice(b"IEND");

    assert_eq!(
        parse_png_header(&apng),
        Err(MediaError::UnsupportedAnimatedPng)
    );
}

/// Proves `parse_gif_header` never panics or overflows on arbitrary symbolic buffers and strictly
/// enforces `1 <= frames <= max_frames` and non-zero canvas bounds.
#[kani::proof]
#[kani::unwind(15)]
fn media_gif_parser_arbitrary_bytes_panic_free() {
    let raw: [u8; 26] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let max_frames: u32 = kani::any();
    kani::assume(max_frames <= 4);

    if let Ok(hdr) = parse_gif_header(&raw[..len], max_frames) {
        assert_eq!(hdr.mime, SafeRasterMime::Gif);
        assert!(hdr.width > 0);
        assert!(hdr.height > 0);
        assert!(hdr.frames >= 1 && hdr.frames <= max_frames);
        assert_eq!(hdr.animated, hdr.frames > 1);
    }
}

/// Proves `parse_gif_header` enforces exact sub-frame canvas union (`max(lsd, left + fw)`) and
/// frame-cap rejection on a two-frame symbolic GIF across the full `u16` coordinate space.
#[kani::proof]
#[kani::unwind(8)]
fn media_gif_multiframe_union_and_frame_cap() {
    let max_frames: u32 = kani::any();
    kani::assume(max_frames <= 4);
    let lsd_w: u16 = kani::any();
    let lsd_h: u16 = kani::any();
    let f1_left: u16 = kani::any();
    let f1_top: u16 = kani::any();
    let f1_w: u16 = kani::any();
    let f1_h: u16 = kani::any();
    let f2_left: u16 = kani::any();
    let f2_top: u16 = kani::any();
    let f2_w: u16 = kani::any();
    let f2_h: u16 = kani::any();
    kani::assume(f1_w > 0 && f1_h > 0 && f2_w > 0 && f2_h > 0);

    let mut gif = [0u8; 13 + 12 + 12 + 1];
    gif[0..6].copy_from_slice(b"GIF89a");
    gif[6..8].copy_from_slice(&lsd_w.to_le_bytes());
    gif[8..10].copy_from_slice(&lsd_h.to_le_bytes());
    gif[13] = 0x2C;
    gif[14..16].copy_from_slice(&f1_left.to_le_bytes());
    gif[16..18].copy_from_slice(&f1_top.to_le_bytes());
    gif[18..20].copy_from_slice(&f1_w.to_le_bytes());
    gif[20..22].copy_from_slice(&f1_h.to_le_bytes());
    gif[23] = 2;
    gif[24] = 0;
    gif[25] = 0x2C;
    gif[26..28].copy_from_slice(&f2_left.to_le_bytes());
    gif[28..30].copy_from_slice(&f2_top.to_le_bytes());
    gif[30..32].copy_from_slice(&f2_w.to_le_bytes());
    gif[32..34].copy_from_slice(&f2_h.to_le_bytes());
    gif[35] = 2;
    gif[36] = 0;
    gif[37] = 0x3B;

    let res = parse_gif_header(&gif, max_frames);
    if max_frames < 2 {
        assert_eq!(res, Err(MediaError::FrameLimitExceeded));
    } else {
        assert!(res.is_ok());
        if let Ok(hdr) = res {
            assert_eq!(hdr.frames, 2);
            assert!(hdr.animated);
            let exp_w = u32::from(lsd_w)
                .max(u32::from(f1_left) + u32::from(f1_w))
                .max(u32::from(f2_left) + u32::from(f2_w));
            let exp_h = u32::from(lsd_h)
                .max(u32::from(f1_top) + u32::from(f1_h))
                .max(u32::from(f2_top) + u32::from(f2_h));
            assert_eq!(hdr.width, exp_w);
            assert_eq!(hdr.height, exp_h);
        }
    }
}

/// Proves `parse_webp_header` never panics or overflows on arbitrary symbolic buffers and strictly
/// enforces `1 <= frames <= max_frames` and non-zero canvas bounds.
#[kani::proof]
#[kani::unwind(6)]
fn media_webp_parser_arbitrary_bytes_panic_free() {
    let raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let max_frames: u32 = kani::any();
    kani::assume(max_frames <= 4);

    if let Ok(hdr) = parse_webp_header(&raw[..len], max_frames) {
        assert_eq!(hdr.mime, SafeRasterMime::Webp);
        assert!(hdr.width > 0);
        assert!(hdr.height > 0);
        assert!(hdr.frames >= 1 && hdr.frames <= max_frames);
        assert_eq!(hdr.animated, hdr.frames > 1);
    }
}

/// Proves `parse_webp_header` enforces exact animated `VP8X + 2x ANMF` frame caps and
/// overflow-free `fx*2 + fw` union bounds across all 24-bit WebP coordinates.
#[kani::proof]
#[kani::unwind(5)]
fn media_webp_animated_anmf_frame_cap_and_bounds() {
    let max_frames: u32 = kani::any();
    kani::assume(max_frames <= 4);
    let cw_m1: [u8; 3] = kani::any();
    let ch_m1: [u8; 3] = kani::any();
    let f1_x: [u8; 3] = kani::any();
    let f1_y: [u8; 3] = kani::any();
    let f1_w: [u8; 3] = kani::any();
    let f1_h: [u8; 3] = kani::any();
    let f2_x: [u8; 3] = kani::any();
    let f2_y: [u8; 3] = kani::any();
    let f2_w: [u8; 3] = kani::any();
    let f2_h: [u8; 3] = kani::any();

    let mut webp = [0u8; 78];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[4..8].copy_from_slice(&70u32.to_le_bytes());
    webp[8..12].copy_from_slice(b"WEBP");
    webp[12..16].copy_from_slice(b"VP8X");
    webp[16..20].copy_from_slice(&10u32.to_le_bytes());
    webp[20] = 0x02;
    webp[24..27].copy_from_slice(&cw_m1);
    webp[27..30].copy_from_slice(&ch_m1);
    webp[30..34].copy_from_slice(b"ANMF");
    webp[34..38].copy_from_slice(&16u32.to_le_bytes());
    webp[38..41].copy_from_slice(&f1_x);
    webp[41..44].copy_from_slice(&f1_y);
    webp[44..47].copy_from_slice(&f1_w);
    webp[47..50].copy_from_slice(&f1_h);
    webp[54..58].copy_from_slice(b"ANMF");
    webp[58..62].copy_from_slice(&16u32.to_le_bytes());
    webp[62..65].copy_from_slice(&f2_x);
    webp[65..68].copy_from_slice(&f2_y);
    webp[68..71].copy_from_slice(&f2_w);
    webp[71..74].copy_from_slice(&f2_h);

    let res = parse_webp_header(&webp, max_frames);
    if max_frames < 2 {
        assert_eq!(res, Err(MediaError::FrameLimitExceeded));
    } else {
        assert!(res.is_ok());
        if let Ok(hdr) = res {
            assert_eq!(hdr.frames, 2);
            assert!(hdr.animated);
            assert!(hdr.width >= 1 && hdr.height >= 1);
        }
    }
}

/// Proves `parse_jpeg_header` never panics or overflows on arbitrary symbolic buffers and never
/// yields zero bounds.
#[kani::proof]
#[kani::unwind(20)]
fn media_jpeg_parser_arbitrary_bytes_panic_free() {
    let raw: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());

    if let Ok(hdr) = parse_jpeg_header(&raw[..len]) {
        assert_eq!(hdr.mime, SafeRasterMime::Jpeg);
        assert!(hdr.width > 0);
        assert!(hdr.height > 0);
        assert_eq!(hdr.frames, 1);
        assert!(!hdr.animated);
    }
}

/// Proves `parse_jpeg_header` skips `APP1` EXIF segments cleanly so embedded EXIF thumbnails
/// never spoof primary image dimensions.
#[kani::proof]
#[kani::unwind(10)]
fn media_jpeg_app1_thumbnail_isolation() {
    let fake_w: u16 = kani::any();
    let fake_h: u16 = kani::any();
    let real_w: u16 = kani::any();
    let real_h: u16 = kani::any();
    kani::assume(real_w > 0 && real_h > 0);

    let mut jpg = [0u8; 2 + 13 + 11 + 4 + 2];
    jpg[0] = 0xFF;
    jpg[1] = 0xD8;
    jpg[2] = 0xFF;
    jpg[3] = 0xE1;
    jpg[4..6].copy_from_slice(&11u16.to_be_bytes());
    jpg[6] = 0xFF;
    jpg[7] = 0xC0;
    jpg[8..10].copy_from_slice(&7u16.to_be_bytes());
    jpg[10] = 8;
    jpg[11..13].copy_from_slice(&fake_h.to_be_bytes());
    jpg[13..15].copy_from_slice(&fake_w.to_be_bytes());
    jpg[15] = 0xFF;
    jpg[16] = 0xC0;
    jpg[17..19].copy_from_slice(&9u16.to_be_bytes());
    jpg[19] = 8;
    jpg[20..22].copy_from_slice(&real_h.to_be_bytes());
    jpg[22..24].copy_from_slice(&real_w.to_be_bytes());
    jpg[26] = 0xFF;
    jpg[27] = 0xDA;
    jpg[28..30].copy_from_slice(&2u16.to_be_bytes());
    jpg[30] = 0xFF;
    jpg[31] = 0xD9;

    let res = parse_jpeg_header(&jpg);
    assert!(res.is_ok());
    if let Ok(hdr) = res {
        assert_eq!(hdr.width, u32::from(real_w));
        assert_eq!(hdr.height, u32::from(real_h));
    }
}

/// Proves `detect_raster_magic` unconditionally rejects SVG (`<svg`, `<?xm`) and every arbitrary
/// non-raster magic header without panic or overflow.
#[kani::proof]
#[kani::unwind(10)]
fn media_magic_rejects_svg_and_non_raster_prefixes() {
    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());

    let is_svg_prefix = len >= 4 && (&raw[..4] == b"<svg" || &raw[..4] == b"<?xm");
    let has_raster_magic = (len >= 8 && &raw[..8] == b"\x89PNG\r\n\x1a\n")
        || (len >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF)
        || (len >= 6 && (&raw[..6] == b"GIF87a" || &raw[..6] == b"GIF89a"))
        || (len >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WEBP");

    let res = detect_raster_magic(&raw[..len]);
    if is_svg_prefix || !has_raster_magic {
        assert_eq!(res, Err(MediaError::UnsupportedFormat));
    } else {
        assert!(res.is_ok());
    }
}
