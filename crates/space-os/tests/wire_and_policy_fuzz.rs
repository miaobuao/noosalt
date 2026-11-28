//! Deterministic wire anti-malleability, icon/SVG magic-byte, and manifest/HTTP/topic
//! policy fuzz regression suite for `space-os`.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;

use peer_fabric::WireValue;
use proptest::prelude::*;
use space_os::runtime_services::manifest::{
    AppManifest, DomainKind, DomainReadScope, GrantedCapability, VfsMountGrant, VfsMountMode,
    VfsMountPartition, VfsMountScope, http_host_matches_pattern, topic_pattern_matches,
    validate_app_mount_point, validate_capability_mutual_exclusion, validate_event_topic,
    validate_http_host_pattern, validate_package_id, validate_semver,
};
use space_os::runtime_services::model::{
    ClientLocale, ClientPreferences, ClientThemeMode, ClientUiScaleMode, DockBlurPx,
    DockOpacityPct, UiScalePct, WallpaperDimPct, WallpaperFit, WindowBlurPx, WindowOpacityPct,
};
use space_os::runtime_services::process::is_loopback_or_private_literal;
use space_os::runtime_services::space_meta::{
    SpaceManifest, validate_and_encode_icon, validate_safe_svg,
};
use space_os::{
    AccessDomainId, DirEntryName, DirOpV1, LogMutationOp, LogPayloadV1, NodeFlags, NodeKind,
    ObjectId, SpaceName, SubkeyClaimV1, UserId,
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
        DirOpV1::InitializeSpace {
            space_name: Some(SpaceName::parse("Design Team").expect("space name")),
        },
        DirOpV1::InitializeSpace { space_name: None },
        DirOpV1::RenameSpace {
            space_name: SpaceName::parse("Research Lab").expect("space name"),
        },
    ];
    for op in &dir_ops {
        mutate_and_check_canonical(op, &mut rng);
    }

    let log_ops = [
        LogPayloadV1::AppendEvent {
            event_subkey: subkey,
            body: b"hello distributed log".to_vec(),
        },
        LogPayloadV1::MutateEvent {
            target_subkey: subkey,
            op: LogMutationOp::Edit(b"edited body".to_vec()),
        },
        LogPayloadV1::MutateEvent {
            target_subkey: subkey,
            op: LogMutationOp::Redact,
        },
    ];
    for op in &log_ops {
        mutate_and_check_canonical(op, &mut rng);
    }

    let prefs = ClientPreferences {
        theme_mode: ClientThemeMode::Dark,
        locale: ClientLocale::ZhCn,
        ui_scale_mode: ClientUiScaleMode::Manual,
        ui_scale_pct: UiScalePct::new_const(125),
        dock_opacity_pct: DockOpacityPct::new_const(80),
        dock_blur_px: DockBlurPx::new_const(24),
        window_opacity_pct: WindowOpacityPct::new_const(90),
        window_blur_px: WindowBlurPx::new_const(16),
        wallpaper_fit: WallpaperFit::Cover,
        wallpaper_dim_pct: WallpaperDimPct::new_const(20),
    };
    mutate_and_check_canonical(&prefs, &mut rng);
}

#[test]
fn capability_mutual_exclusion_exhaustive_subset_matrix() {
    let cap_http = GrantedCapability::IoHttp;
    let cap_domain_all = GrantedCapability::DomainRead(DomainReadScope::AllSpaces);
    let cap_all_files = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::AllSpaces,
        partition: VfsMountPartition::Files,
        mode: VfsMountMode::Rw,
    });
    let cap_cur_files = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::CurrentSpace,
        partition: VfsMountPartition::Files,
        mode: VfsMountMode::Ro,
    });
    let cap_all_own_data = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::AllSpaces,
        partition: VfsMountPartition::OwnData,
        mode: VfsMountMode::Rw,
    });
    let cap_cur_own_data = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::CurrentSpace,
        partition: VfsMountPartition::OwnData,
        mode: VfsMountMode::Rw,
    });
    let cap_all_apps = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::AllSpaces,
        partition: VfsMountPartition::Apps,
        mode: VfsMountMode::Rw,
    });
    let cap_all_etc_ro = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::AllSpaces,
        partition: VfsMountPartition::EtcMembers,
        mode: VfsMountMode::Ro,
    });
    let cap_all_etc_rw = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::AllSpaces,
        partition: VfsMountPartition::EtcMembers,
        mode: VfsMountMode::Rw,
    });
    let cap_home_aliases = GrantedCapability::VfsMount(VfsMountGrant {
        scope: VfsMountScope::HomeSpace,
        partition: VfsMountPartition::EtcMemberAliases,
        mode: VfsMountMode::Ro,
    });
    let cap_sys_wm = GrantedCapability::SysWm;

    let all_caps = [
        cap_http.clone(),
        cap_domain_all.clone(),
        cap_all_files.clone(),
        cap_cur_files.clone(),
        cap_all_own_data.clone(),
        cap_cur_own_data.clone(),
        cap_all_apps.clone(),
        cap_all_etc_ro.clone(),
        cap_all_etc_rw.clone(),
        cap_home_aliases.clone(),
        cap_sys_wm.clone(),
    ];

    for cap in &all_caps {
        assert_eq!(
            GrantedCapability::parse_key(&cap.to_key()),
            Some(cap.clone()),
            "canonical key roundtrip failed for {cap:?}"
        );
    }

    for scope in [DomainKind::Home, DomainKind::Space] {
        for mask in 0u16..(1u16 << all_caps.len()) {
            let mut set = BTreeSet::new();
            for (bit, cap) in all_caps.iter().enumerate() {
                if (mask & (1u16 << bit)) != 0 {
                    set.insert(cap.clone());
                }
            }
            let has_http = set.contains(&cap_http);
            let has_domain_read_all = set.contains(&cap_domain_all);
            let has_all_files = set.contains(&cap_all_files);
            let has_any_files = has_all_files || set.contains(&cap_cur_files);
            let has_all_own_data = set.contains(&cap_all_own_data);
            let has_all_apps = set.contains(&cap_all_apps);
            let has_all_etc_ro = set.contains(&cap_all_etc_ro);
            let has_all_etc_rw = set.contains(&cap_all_etc_rw);
            let has_all_etc = has_all_etc_ro || has_all_etc_rw;
            let has_aliases = set.contains(&cap_home_aliases);

            let scope_ok = scope == DomainKind::Home || !(has_all_etc || has_aliases);
            let expected_ok = scope_ok
                && !(has_http
                    && (has_all_files
                        || has_all_own_data
                        || has_all_etc
                        || has_aliases
                        || has_domain_read_all))
                && !(has_all_files && has_all_own_data)
                && !(has_all_etc_rw && (has_any_files || has_all_apps))
                && !(has_all_apps
                    && (has_any_files || has_all_own_data || has_all_etc || has_aliases));

            assert_eq!(
                validate_capability_mutual_exclusion(&set, scope).is_ok(),
                expected_ok,
                "mismatch for scope {scope:?}, cap set {set:?}"
            );
        }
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
    fn proptest_event_topic_and_matching_invariants(
        raw in "[a-zA-Z0-9.*:\\-_/ \t\x00]{0,64}",
        topic in "[a-z0-9\\-_]{1,10}(\\.[a-z0-9\\-_]{1,10}){0,3}"
    ) {
        if validate_event_topic(&raw, false).is_ok() {
            prop_assert!(!raw.contains('*'));
            prop_assert!(validate_event_topic(&raw, true).is_ok());
            prop_assert!(topic_pattern_matches(&raw, &raw));
        }
        if validate_event_topic(&raw, true).is_ok() {
            let _ = topic_pattern_matches(&raw, &topic);
            if let Some(prefix) = raw.strip_suffix(".*") {
                let child = format!("{prefix}.child");
                let evil = format!("{prefix}evil");
                prop_assert!(topic_pattern_matches(&raw, prefix));
                prop_assert!(topic_pattern_matches(&raw, &child));
                prop_assert!(!topic_pattern_matches(&raw, &evil));
            }
        }
    }

    #[test]
    fn proptest_app_mount_point_package_id_semver_and_icon_sniffer_never_panic(
        raw in "[a-zA-Z0-9./\\\\\\-_+* \x00\x1f]{0,80}",
        icon_bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ext in prop_oneof![Just("icon.svg"), Just("icon.png"), Just("icon.jpg"), Just("icon.webp"), Just("icon.txt")]
    ) {
        if let Ok(mp) = validate_app_mount_point(&raw) {
            prop_assert!(!mp.is_root());
            for reserved in [
                "/sys", "/local", "/open", "/app", "/var", "/dev", "/data", "/spaces", "/domains",
                "/ctx", "/etc", "/home",
            ] {
                let res_path = space_vfs::VfsPath::parse(reserved).unwrap();
                prop_assert!(mp.strip_prefix(&res_path).is_none(), "reserved mount escaped: {mp}");
            }
        }
        let _ = validate_package_id(&raw);
        let _ = validate_semver(&raw);

        if let Ok((detected_ext, data_url)) = validate_and_encode_icon(ext, &icon_bytes) {
            prop_assert!(matches!(detected_ext, "png" | "jpg" | "webp" | "svg"));
            prop_assert!(data_url.starts_with("data:image/"));
            if detected_ext == "svg" {
                prop_assert!(validate_safe_svg(&icon_bytes).is_ok());
            }
        }
        let _ = SpaceManifest::parse_validated(&icon_bytes);
        let _ = AppManifest::parse_validated(&icon_bytes, "org.example.prop", false);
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
