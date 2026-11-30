#![cfg(test)]

use super::*;
use space_vfs::VfsPath;
use std::collections::BTreeSet;

#[test]
fn enforces_bcp47_keys_no_npm_fallback_and_deterministic_resolution() {
    let valid = serde_json::json!({
        "name": "org.example.i18n",
        "version": "1.0.0",
        "description": "npm english fallback that must be ignored",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Notes", "zh-cn": "笔记" },
            "description": { "en": "Collaborative notes", "zh-hans-cn": "协作笔记" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": "io:http",
                    "arguments": { "hosts": ["api.example.com"] },
                    "reason": { "en": "Sync remote API", "zh": "同步远端接口" }
                }
            ]
        }
    });
    let parsed = AppManifest::parse_validated(
        serde_json::to_vec(&valid).unwrap().as_slice(),
        "org.example.i18n",
    )
    .expect("valid i18n manifest");

    assert_eq!(parsed.name.get("zh-CN").map(String::as_str), Some("笔记"));
    assert_eq!(resolve_localized_text(&parsed.name, "zh-Hans-CN"), "Notes");
    assert_eq!(resolve_localized_text(&parsed.name, "zh-CN"), "笔记");
    let desc = parsed.description.as_ref().expect("description");
    assert_eq!(resolve_localized_text(desc, "zh-Hans-CN"), "协作笔记");
    assert_eq!(resolve_localized_text(desc, "fr-FR"), "Collaborative notes");
}

#[test]
fn rejects_plain_string_display_name_description_and_reasons() {
    let plain_name = serde_json::json!({
        "name": "org.example.bad",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": "Bad Plain String",
            "icon": "assets/icon.svg",
            "entry": "index.html"
        }
    });
    assert!(
        AppManifest::parse_validated(&serde_json::to_vec(&plain_name).unwrap(), "org.example.bad")
            .is_err()
    );

    let missing_tier2_reason = serde_json::json!({
        "name": "org.example.bad",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "No Reason" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "capabilities": [
                { "id": "io:shell" }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            &serde_json::to_vec(&missing_tier2_reason).unwrap(),
            "org.example.bad"
        )
        .is_err()
    );
}

#[test]
fn three_plane_lattice_dual_redlines_and_kernel_contract_isolation() {
    // 1. Canonical key roundtrip across all 3 planes.
    let sample_caps = vec![
        GrantedCapability::Vfs(VfsGrant::LocalRead),
        GrantedCapability::vfs_space(
            SpaceScope::Current,
            SpaceTreeNode::OwnData,
            VfsMountMode::Rw,
        ),
        GrantedCapability::vfs_space(
            SpaceScope::Current,
            SpaceTreeNode::Files {
                subpath: Some(VfsPath::parse("/docs/sub").unwrap()),
            },
            VfsMountMode::Ro,
        ),
        GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Root, VfsMountMode::Rw),
        GrantedCapability::kernel_srv(KernelContract::Wm),
        GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
        GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Any)),
        GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(
            ContractId::parse_userland("org.example.llm@1").unwrap(),
        ))),
        GrantedCapability::Io(IoGrant::Http(
            HttpHostPattern::parse("*.openai.com").unwrap(),
        )),
        GrantedCapability::Io(IoGrant::Media(MediaDeviceScope::Microphone)),
        GrantedCapability::Io(IoGrant::Shell),
    ];
    for cap in &sample_caps {
        let key = cap.to_key();
        let round = GrantedCapability::parse_key(&key).expect("bijective parse_key");
        assert_eq!(&round, cap, "key mismatch for {key}");
    }

    // 2. Wildcard userland `srv:connect:*` NEVER covers any KernelContract.
    let userland_any = GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Any));
    let userland_llm = GrantedCapability::Srv(SrvGrant::Userland(ContractPattern::Exact(
        ContractId::parse_userland("org.example.llm@1").unwrap(),
    )));
    for &kc in KernelContract::ALL {
        let kcap = GrantedCapability::kernel_srv(kc);
        assert!(
            !kcap.is_covered_by(&userland_any),
            "wildcard '*' must NEVER cover kernel contract {}",
            kc.as_str()
        );
        assert!(!kcap.is_runtime_granted_by(&userland_any));
    }
    // Manifest upper-bound coverage vs runtime grant distinction for userland `*`:
    assert!(userland_llm.is_covered_by(&userland_any));
    assert!(!userland_llm.is_runtime_granted_by(&userland_any));
    assert!(userland_llm.is_runtime_granted_by(&userland_llm));

    // 3. `provides` forbids `kernel.*` contracts.
    assert!(ContractId::parse_userland("kernel.wm@1").is_err());
    assert!(ContractId::parse_userland("kernel.custom.fake@1").is_err());
    assert!(ContractId::parse_userland("org.example.llm@1").is_ok());

    // 4. Product lattice order on SpaceMountGrant.
    let current_docs_ro = GrantedCapability::vfs_space(
        SpaceScope::Current,
        SpaceTreeNode::Files {
            subpath: Some(VfsPath::parse("/docs").unwrap()),
        },
        VfsMountMode::Ro,
    );
    let current_files_rw = GrantedCapability::vfs_space(
        SpaceScope::Current,
        SpaceTreeNode::Files { subpath: None },
        VfsMountMode::Rw,
    );
    let all_root_rw =
        GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Root, VfsMountMode::Rw);
    assert!(current_docs_ro.is_covered_by(&current_files_rw));
    assert!(!current_files_rw.is_covered_by(&current_docs_ro));
    assert!(current_files_rw.is_covered_by(&all_root_rw));
    assert!(!all_root_rw.is_covered_by(&current_files_rw));

    // 5. Dual redlines:
    // Redline 1: AMBIENT_BULK_DATA ⊥ NETWORK_EGRESS
    let http_any = GrantedCapability::Io(IoGrant::Http(HttpHostPattern::Any));
    for bulk in [
        GrantedCapability::vfs_space(
            SpaceScope::All,
            SpaceTreeNode::Files { subpath: None },
            VfsMountMode::Ro,
        ),
        GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::OwnData, VfsMountMode::Rw),
        GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Apps, VfsMountMode::Rw),
        GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Members, VfsMountMode::Ro),
        GrantedCapability::vfs_space(SpaceScope::Current, SpaceTreeNode::Root, VfsMountMode::Ro),
        GrantedCapability::Vfs(VfsGrant::LocalRead),
        GrantedCapability::kernel_srv(KernelContract::DomainsAllRead),
    ] {
        let set = BTreeSet::from([bulk.clone(), http_any.clone()]);
        assert!(
            validate_capability_invariants(&set, DomainKind::Home).is_err(),
            "air-gap redline must reject {bulk} + io:http"
        );
    }

    // Redline 2: RAW_ROOT_STORAGE ⊥ HOST_CONTROL_PLANE
    for raw_root in [
        GrantedCapability::vfs_space(SpaceScope::Current, SpaceTreeNode::Root, VfsMountMode::Ro),
        GrantedCapability::vfs_space(SpaceScope::All, SpaceTreeNode::Root, VfsMountMode::Rw),
        GrantedCapability::Vfs(VfsGrant::LocalRead),
    ] {
        for ctrl in [
            GrantedCapability::kernel_srv(KernelContract::Wm),
            GrantedCapability::kernel_srv(KernelContract::DomainsGovernance),
        ] {
            let set = BTreeSet::from([raw_root.clone(), ctrl.clone()]);
            assert!(
                validate_capability_invariants(&set, DomainKind::Home).is_err(),
                "control-plane isolation redline must reject {raw_root} + {ctrl}"
            );
        }
    }

    // Valid combination: Agent (`current_space:own_data:rw` + `io:http:*` + `srv:connect:*`).
    let agent_set = BTreeSet::from([
        GrantedCapability::vfs_space(
            SpaceScope::Current,
            SpaceTreeNode::OwnData,
            VfsMountMode::Rw,
        ),
        http_any,
        userland_any,
        GrantedCapability::kernel_srv(KernelContract::PkgRead),
        GrantedCapability::Io(IoGrant::Shell),
    ]);
    assert!(validate_capability_invariants(&agent_set, DomainKind::Home).is_ok());

    // Legacy `actions` field and legacy capability IDs are strictly rejected.
    let legacy_actions = serde_json::json!({
        "name": "org.example.legacy",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Legacy" },
            "icon": "assets/icon.svg",
            "entry": "index.html",
            "actions": []
        }
    });
    assert!(
        AppManifest::parse_validated(
            &serde_json::to_vec(&legacy_actions).unwrap(),
            "org.example.legacy"
        )
        .is_err()
    );
}
