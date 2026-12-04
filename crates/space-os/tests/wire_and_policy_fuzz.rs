//! Deterministic wire anti-malleability, icon/SVG magic-byte, and manifest/HTTP
//! policy fuzz regression suite for `space-os`.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};

use peer_fabric::WireValue;
use proptest::prelude::*;
use space_fs::FsPath;
use space_os::runtime_services::manifest::{
    AppManifest, ContractId, ContractPattern, FsGrant, FsMountMode, GrantedCapability,
    HttpHostPattern, IoGrant, KernelContract, SrvGrant, http_host_matches_pattern,
    validate_capability_invariants, validate_http_host_pattern, validate_package_id,
    validate_semver,
};
use space_os::runtime_services::media::{validate_and_encode_icon, validate_safe_svg};
use space_os::runtime_services::model::{
    ClientLocale, ClientPreferences, ClientThemeMode, ClientUiScaleMode, UiScalePct,
};
use space_os::runtime_services::process::is_loopback_or_private_literal;
use space_os::{
    AccessDomainId, DirEntryName, DirOpV1, LogPayloadV1, NodeFlags, NodeKind, ObjectId,
    SubkeyClaimV1, UserId,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            for (d, s) in chunk.iter_mut().zip(b.iter()) {
                *d = *s;
            }
        }
    }
}

fn assert_canonical_bijection<T: WireValue>(data: &[u8]) {
    if let Ok(val) = T::from_canonical_bytes(data) {
        let reencoded = val.to_canonical_bytes();
        assert_eq!(
            reencoded.as_slice(),
            data,
            "canonical bijection violation in {}",
            std::any::type_name::<T>()
        );
        let roundtrip = T::from_canonical_bytes(&reencoded).expect("canonical re-decode");
        assert_eq!(roundtrip.to_canonical_bytes(), reencoded);
    }
}

fn mutate_and_check_canonical<T: WireValue>(valid: &T, rng: &mut SplitMix64) {
    let base = valid.to_canonical_bytes();
    assert_canonical_bijection::<T>(&base);

    for trunc in 0..base.len() {
        assert!(
            T::from_canonical_bytes(&base[..trunc]).is_err(),
            "truncated {} at {trunc}/{} must fail",
            std::any::type_name::<T>(),
            base.len()
        );
    }
    let mut with_tail = base.clone();
    with_tail.push(0x00);
    assert!(T::from_canonical_bytes(&with_tail).is_err());

    for i in 0..base.len() {
        for bit in [0x01u8, 0x80u8] {
            let mut mutated = base.clone();
            mutated[i] ^= bit;
            assert_canonical_bijection::<T>(&mutated);
        }
    }
    for _ in 0..48 {
        let mut mutated = base.clone();
        let edits = 1 + rng.next_usize(4);
        for _ in 0..edits {
            let idx = rng.next_usize(mutated.len());
            mutated[idx] ^= u8::try_from(rng.next_u64() & 0xFF).expect("u8");
        }
        assert_canonical_bijection::<T>(&mutated);
    }
}

#[test]
fn projector_and_preferences_wire_malleability_fuzz() {
    let mut rng = SplitMix64(0x5A05_C804_2026_1127);

    let check_all = |slice: &[u8]| {
        assert_canonical_bijection::<NodeKind>(slice);
        assert_canonical_bijection::<NodeFlags>(slice);
        assert_canonical_bijection::<DirOpV1>(slice);
        assert_canonical_bijection::<LogPayloadV1>(slice);
        assert_canonical_bijection::<ClientPreferences>(slice);
    };

    for b in 0u8..=255u8 {
        check_all(&[b]);
        check_all(&[0x83, 0x01, b]);
        check_all(&[0x84, 0x01, b, 0x00]);
    }
    let mut buf = [0u8; 96];
    for iter in 0..4_000usize {
        let len = rng.next_usize(buf.len() + 1);
        rng.fill_bytes(&mut buf[..len]);
        if iter % 2 == 0 && len >= 2 {
            let arity = u8::try_from((iter % 10) + 1).expect("arity");
            buf[0] = 0x80 | arity;
            buf[1] = 0x01;
        }
        check_all(&buf[..len]);
    }

    // Structure-aware mutation of every DirOpV1, LogPayloadV1, and ClientPreferences variant.
    let subkey = SubkeyClaimV1 {
        owner_user: UserId::from_bytes([0x11; 32]),
        nonce: [0x22; 32],
    };
    let dir_ops = [
        DirOpV1::CreateEntry {
            entry_subkey: subkey,
            name: DirEntryName::parse("report.pdf").expect("name"),
            target_domain: AccessDomainId::from_bytes([0x33; 32]),
            target_object: ObjectId::from_bytes([0x44; 32]),
            kind: NodeKind::File,
            flags: NodeFlags::TMP.union(NodeFlags::NO_COMPRESS),
        },
        DirOpV1::RenameEntry {
            entry_subkey: subkey,
            name: DirEntryName::parse("renamed.pdf").expect("name"),
        },
        DirOpV1::RemoveEntry {
            entry_subkey: subkey,
        },
    ];
    for op in &dir_ops {
        mutate_and_check_canonical(op, &mut rng);
    }

    let log_ops = [
        LogPayloadV1::Put(b"hello distributed log".to_vec()),
        LogPayloadV1::Put(b"edited body".to_vec()),
        LogPayloadV1::Redact,
    ];
    for op in &log_ops {
        mutate_and_check_canonical(op, &mut rng);
    }

    let prefs = ClientPreferences {
        theme_mode: ClientThemeMode::Dark,
        locale: ClientLocale::ZhCn,
        ui_scale_mode: ClientUiScaleMode::Manual,
        ui_scale_pct: UiScalePct::new_const(125),
        surface_prefs: BTreeMap::from([
            ("dockOpacityPct".to_owned(), "80".to_owned()),
            ("wallpaperFit".to_owned(), "cover".to_owned()),
        ]),
        network: space_os::runtime_services::NetworkPreferences {
            use_official_relays: true,
            custom_relay_urls: vec!["https://relay.example.com".to_owned()],
            enable_lan_discovery: true,
            assist_offline_sync: false,
            offline_sync_cache_mb: 512,
            offline_sync_per_mailbox_mb: 16,
            blind_file_cache_mb: 2048,
            per_source_file_cache_mb: 64,
            blind_custodian_whitelist_only: false,
            auto_blind_file_max_mb: 64,
            blind_dedicated_only: false,
            ..space_os::runtime_services::NetworkPreferences::default()
        },
    };
    mutate_and_check_canonical(&prefs, &mut rng);
}

#[test]
fn capability_mutual_exclusion_exhaustive_subset_matrix() {
    let cap_http = GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any));
    let cap_domain_all = GrantedCapability::kernel_srv(KernelContract::DomainsAllRead);
    let cap_root_ro = GrantedCapability::fs_space(FsPath::parse("/").unwrap(), FsMountMode::Ro);
    let cap_root_rw = GrantedCapability::fs_space(FsPath::parse("/").unwrap(), FsMountMode::Rw);
    let cap_data_ro = GrantedCapability::fs_space(FsPath::parse("/data").unwrap(), FsMountMode::Ro);
    let cap_data_rw = GrantedCapability::fs_space(FsPath::parse("/data").unwrap(), FsMountMode::Rw);
    let cap_chats_rw =
        GrantedCapability::fs_space(FsPath::parse("/data/Chats").unwrap(), FsMountMode::Rw);
    let cap_apps_rw =
        GrantedCapability::fs_space(FsPath::parse("/data/apps").unwrap(), FsMountMode::Rw);
    let cap_members_ro =
        GrantedCapability::fs_space(FsPath::parse("/.meta/members").unwrap(), FsMountMode::Ro);
    let cap_meta_rw =
        GrantedCapability::fs_space(FsPath::parse("/.meta").unwrap(), FsMountMode::Rw);
    let cap_local_read = GrantedCapability::Fs(FsGrant::LocalRead);
    let cap_wm = GrantedCapability::kernel_srv(KernelContract::Wm);
    let cap_space_gov = GrantedCapability::kernel_srv(KernelContract::DomainsGovernance);
    let cap_userland_any = GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Any));
    let cap_userland_llm = GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(
        ContractId::parse_userland("org.example.llm@1").unwrap(),
    )));

    let all_caps = [
        cap_http.clone(),
        cap_domain_all.clone(),
        cap_root_ro.clone(),
        cap_root_rw.clone(),
        cap_data_ro.clone(),
        cap_data_rw.clone(),
        cap_chats_rw.clone(),
        cap_apps_rw.clone(),
        cap_members_ro.clone(),
        cap_meta_rw.clone(),
        cap_local_read.clone(),
        cap_wm.clone(),
        cap_space_gov.clone(),
        cap_userland_any.clone(),
        cap_userland_llm.clone(),
    ];

    for cap in &all_caps {
        assert_eq!(
            GrantedCapability::parse_key(&cap.to_key()),
            Some(cap.clone()),
            "canonical key roundtrip failed for {cap:?}"
        );
    }

    for mask in 0u32..(1u32 << all_caps.len()) {
        let mut set = BTreeSet::new();
        for (bit, cap) in all_caps.iter().enumerate() {
            if (mask & (1u32 << bit)) != 0 {
                set.insert(cap.clone());
            }
        }
        let has_raw_root = set.contains(&cap_root_ro)
            || set.contains(&cap_root_rw)
            || set.contains(&cap_data_ro)
            || set.contains(&cap_data_rw)
            || set.contains(&cap_meta_rw)
            || set.contains(&cap_local_read);
        let has_control_plane = set.contains(&cap_wm) || set.contains(&cap_space_gov);
        let expected_ok = !(has_raw_root && has_control_plane);

        assert_eq!(
            validate_capability_invariants(&set).is_ok(),
            expected_ok,
            "mismatch for cap set {set:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn proptest_http_host_pattern_never_accepts_localhost_or_raw_ipv4_or_path_injection(
        raw in "[a-zA-Z0-9.*:/@\\-_ \\[\\]%]{0,96}"
    ) {
        if let Ok(pat) = validate_http_host_pattern(&raw) {
            prop_assert!(!pat.contains('/'));
            prop_assert!(!pat.contains(':'));
            prop_assert!(!pat.contains('@'));
            prop_assert!(!pat.contains(' '));
            prop_assert!(pat != "localhost" && !pat.ends_with(".localhost"));
            prop_assert!(!http_host_matches_pattern(&pat, ""));
            if let Some(base) = pat.strip_prefix("*.") {
                // Single-level wildcard must NOT match the bare apex or nested multi-level subdomains.
                let single_sub = format!("api.{base}");
                let nested_sub = format!("a.b.{base}");
                prop_assert!(!http_host_matches_pattern(&pat, base));
                prop_assert!(http_host_matches_pattern(&pat, &single_sub));
                prop_assert!(!http_host_matches_pattern(&pat, &nested_sub));
            }
        }
    }

    #[test]
    fn proptest_package_id_semver_and_icon_sniffer_never_panic(
        raw in "[a-zA-Z0-9./\\\\\\-_+* \x00\x1f]{0,80}",
        icon_bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ext in prop_oneof![Just("icon.svg"), Just("icon.png"), Just("icon.jpg"), Just("icon.webp"), Just("icon.txt")]
    ) {
        let _ = validate_package_id(&raw);
        let _ = validate_semver(&raw);

        if validate_safe_svg(&icon_bytes).is_ok() {
            let lower = String::from_utf8_lossy(&icon_bytes).to_ascii_lowercase();
            prop_assert!(!lower.contains("<script"));
            prop_assert!(!lower.contains("<foreignobject"));
            prop_assert!(!lower.contains("javascript:"));
        }
        if let Ok((detected_ext, data_url)) = validate_and_encode_icon(ext, &icon_bytes) {
            prop_assert!(matches!(detected_ext, "svg" | "png" | "jpg" | "webp" | "gif"));
            prop_assert!(data_url.starts_with("data:image/"));
        }
        let _ = AppManifest::parse_validated(&icon_bytes, "org.example.prop");
    }

    #[test]
    fn proptest_ssrf_literal_classifier_never_panics_and_catches_non_public_encodings(
        raw in "[0-9a-fA-FxXoO.:\\[\\]%_ \\-a-zA-Z]{0,64}",
        oct1 in any::<u8>(),
        oct2 in any::<u8>(),
        oct3 in any::<u8>(),
    ) {
        let _ = is_loopback_or_private_literal(&raw);

        // Alternate WHATWG encodings of 127.x.y.z, 10.x.y.z, 0.x.y.z, and 169.254.x.y MUST all block.
        let v4_127 = u32::from_be_bytes([127, oct1, oct2, oct3]);
        let v4_10 = u32::from_be_bytes([10, oct1, oct2, oct3]);
        let v4_0 = u32::from_be_bytes([0, oct1, oct2, oct3]);
        let v4_link = u32::from_be_bytes([169, 254, oct2, oct3]);
        for ip_int in [v4_127, v4_10, v4_0, v4_link] {
            let dec = ip_int.to_string();
            let hex = format!("0x{ip_int:08x}");
            let oct = format!("0{ip_int:o}");
            prop_assert!(is_loopback_or_private_literal(&dec), "missed decimal {dec}");
            prop_assert!(is_loopback_or_private_literal(&hex), "missed hex {hex}");
            prop_assert!(is_loopback_or_private_literal(&oct), "missed octal {oct}");
        }

        // IPv6-embedded non-public IPv4 forms (mapped, deprecated compat, SIIT translated, 6to4).
        let mapped = format!("[::ffff:127.{oct1}.{oct2}.{oct3}]");
        let compat = format!("::127.{oct1}.{oct2}.{oct3}");
        let translated = format!("::ffff:0:10.{oct1}.{oct2}.{oct3}");
        let six_to_four = format!("2002:7f{oct1:02x}:{oct2:02x}{oct3:02x}::1");
        for host in [mapped, compat, translated, six_to_four] {
            prop_assert!(is_loopback_or_private_literal(&host), "missed IPv6 SSRF {host}");
        }
    }
}

#[test]
fn ssrf_special_ipv4_and_ipv6_edge_cases() {
    for blocked in [
        "localhost",
        "sub.localhost.",
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "100.64.0.1",
        "169.254.169.254",
        "::",
        "::1",
        "[::1]",
        "[fe80::1%eth0]",
        "fc00::1",
        "fec0::1",
        "100::1",
        "64:ff9b::10.0.0.1",
        "64:ff9b:1::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2002:a9fe:a9fe::1",
    ] {
        assert!(
            is_loopback_or_private_literal(blocked),
            "expected non-public host to be blocked: {blocked}"
        );
    }

    for public in [
        "1.1.1.1",
        "8.8.8.8",
        "api.example.com",
        "2606:4700:4700::1111",
        "2002:0101:0101::1",
    ] {
        assert!(
            !is_loopback_or_private_literal(public),
            "expected public host to remain allowed: {public}"
        );
    }
}

#[test]
fn http_host_pattern_and_svg_validator_regression_vectors() {
    for invalid in [
        "localhost",
        "api.localhost",
        "*.localhost",
        "127.0.0.1",
        "0x7f.0.0.1",
        "0x7f.1",
        "4.4.4.localhost.4",
    ] {
        assert!(
            validate_http_host_pattern(invalid).is_err(),
            "expected invalid static HTTP host pattern to be rejected: {invalid}"
        );
    }
    assert_eq!(
        validate_http_host_pattern("localhost.example.com").expect("valid public domain"),
        "localhost.example.com"
    );
    assert!(validate_safe_svg(b"<svg><!--<script--></svg>").is_err());
    assert!(validate_safe_svg(b"<svg>javascript:alert(1)</svg>").is_err());
    assert!(
        validate_safe_svg(b"<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"4\"/></svg>")
            .is_ok()
    );
}
