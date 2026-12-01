//! Adversarial regression suite for directory write-policy monotonicity, read-side container
//! forgery & partial-replica fail-closed quarantine, duplicate-name alignment, and stateless
//! four-dimensional safe raster media inspection/sanitization.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AccessDomainId, AppendRecordRequest, BaseWritePolicy, BoundedCanonicalSet,
    DEFAULT_LOG_MERGEABLE_PARENTS, DagPolicy, DomainControlOp, FabricDataPlane, FabricNode,
    GrantableRole, InlinePayload, MAX_MERGEABLE_PARENTS, ObjectFlags, ObjectGenesisV1, ObjectId,
    PeerCaps, ProtocolFlags, RecordPayloadV1, RetentionRef, SpaceId, StorageClass, SubkeyClaimV1,
    TipsPageLimit, TipsQuery, TypeId, WireValue, WritePolicy,
};
use space_os::SpaceOs;
use space_os::projectors::{
    DirEntryName, DirOpV1, NodeFlags, NodeKind, TYPE_CORE_DIR, TYPE_CORE_FILE, TYPE_CORE_LOG,
};
use space_os::runtime_services::instances::LaunchOrigin;
use space_os::runtime_services::manifest::{
    CAP_SRV_CONNECT, CAP_VFS_MOUNT, CONTRACT_SURFACE_WM, KernelContract,
};
const PKG_WORKBENCH: &str = "sys.workbench";
use space_os::runtime_services::media::{
    ContentDigest, MediaError, SafeImageBounds, SafeRasterMime, read_safe_image, sanitize_raster,
};
use space_os::runtime_services::process::{ProcessManager, TargetKind};
use space_os::runtime_services::sys_tree::SysTree;
use space_os::vfs::{QuarantineReason, SpaceVfsBackend};
use space_vfs::{MemoryBackend, VfsBackend, VfsError, VfsLogFlags, VfsPath, VfsWritePolicy};

const TEST_ICON_SVG: &[u8] =
    b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"><rect width=\"16\" height=\"16\"/></svg>";
const TEST_ICON_WEBP: &[u8] = &[
    82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0, 7,
    208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
];

struct Harness {
    user: UserIdentity,
    user_ctrl: UserControlRecordV1,
    endpoint: EndpointId,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    facade: Arc<dyn FabricDataPlane>,
    os: Arc<SpaceOs>,
    pm: Arc<ProcessManager>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn make_desktop_sys_tree() -> Arc<SysTree> {
    let mem = Arc::new(MemoryBackend::new());
    mem.mkdir(&VfsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    mem.mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    mem.mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir");
    let workbench_pkg = serde_json::json!({
        "name": PKG_WORKBENCH,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Workbench" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM],
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage workspace windows" } }
                    ]
                }
            ]
        }
    });
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
        workbench_pkg.to_string().as_bytes(),
    )
    .await
    .expect("write workbench package.json");
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
        TEST_ICON_WEBP,
    )
    .await
    .expect("write workbench icon");
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
        b"<html><body>workbench</body></html>",
    )
    .await
    .expect("write workbench html");
    Arc::new(SysTree::new(mem, BTreeMap::new()))
}

async fn boot_harness(
    hub: &InMemoryNetHub,
    env: Arc<DeterministicEnv>,
    user_seed: u8,
    dev_seed: u8,
    ep_tag: u8,
) -> Harness {
    let user = UserIdentity::from_seed([user_seed; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [dev_seed; 32]);
    let endpoint = EndpointId::from_bytes([ep_tag; 32]);
    let net = hub.register_endpoint(endpoint);
    let key = Arc::new(InMemoryKey::from_seed([ep_tag.wrapping_add(50); 32]));
    let store = InMemoryRawStore::new();
    let local = LocalNode::boot_from_store(
        device.clone(),
        net,
        Arc::new(store),
        key,
        env as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local");
    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: device.device_id(),
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    local
        .apply_user_control(uc.clone())
        .await
        .expect("auth own device");
    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fabric.spawn_handlers();
    let facade: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
    let os = SpaceOs::new(Arc::clone(&facade));
    let sys = make_desktop_sys_tree().await;
    let pm = Arc::new(ProcessManager::with_sys_tree(Arc::clone(&facade), sys));

    Harness {
        user,
        user_ctrl: uc,
        endpoint,
        local,
        fabric,
        facade,
        os,
        pm,
        _tasks: tasks,
    }
}

async fn share_domain_to_peers(owner: &Harness, peers: &[&Harness], domain: AccessDomainId) {
    let mut all_nodes = Vec::with_capacity(peers.len() + 1);
    all_nodes.push(owner);
    all_nodes.extend_from_slice(peers);
    for node in &all_nodes {
        for other in &all_nodes {
            let _ = node.local.apply_user_control(other.user_ctrl.clone()).await;
        }
    }
    let dom_state = owner
        .local
        .domain_state(domain)
        .expect("dom state")
        .expect("dom exists");
    let mut secrets = Vec::new();
    for dc in dom_state.control_records_topo() {
        let cid = dc.control_id();
        if let Some(sec) = owner.local.domain_phase_secret(domain, cid).expect("sec") {
            secrets.push((cid, sec));
        }
    }
    for peer in peers {
        for dc in dom_state.control_records_topo() {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply dc");
        }
        for (cid, sec) in &secrets {
            peer.local
                .register_phase_secret(domain, *cid, sec.clone())
                .await
                .expect("reg sec");
        }
        peer.fabric.add_peer(owner.endpoint);
        owner.fabric.add_peer(peer.endpoint);
        peer.fabric
            .join_domain_topic(domain)
            .await
            .expect("join topic");
        owner
            .fabric
            .sync_with_peer(peer.endpoint, domain)
            .await
            .expect("owner sync peer");
        peer.fabric
            .sync_with_peer(owner.endpoint, domain)
            .await
            .expect("peer sync owner");
    }
}

async fn sync_pair(a: &Harness, b: &Harness, domain: AccessDomainId) {
    a.fabric
        .sync_with_peer(b.endpoint, domain)
        .await
        .expect("a sync b");
    b.fabric
        .sync_with_peer(a.endpoint, domain)
        .await
        .expect("b sync a");
}

async fn append_raw_dir_entry(
    h: &Harness,
    domain: AccessDomainId,
    dir_obj: ObjectId,
    name: &str,
    target_object: ObjectId,
    kind: NodeKind,
    nonce: [u8; 32],
) {
    let tips = h
        .facade
        .read_tips(TipsQuery {
            domain,
            object: dir_obj,
            cursor: None,
            limit: TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tips");
    let subkey = SubkeyClaimV1 {
        owner_user: h.user.user_id(),
        nonce,
    };
    let op = DirOpV1::CreateEntry {
        entry_subkey: subkey,
        name: DirEntryName::parse(name).expect("name"),
        target_domain: domain,
        target_object,
        kind,
        flags: NodeFlags::NONE,
    };
    let retained = BoundedCanonicalSet::singleton(RetentionRef::Object {
        domain,
        object: target_object,
    })
    .expect("ret");
    h.facade
        .append_record(AppendRecordRequest {
            domain,
            object: dir_obj,
            parents: BoundedCanonicalSet::try_new(
                tips.items().iter().map(|s| s.record_id).collect(),
            )
            .expect("parents"),
            subkey: Some(subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(op.to_canonical_bytes()).expect("inline"),
            ),
            retained_refs: retained,
        })
        .await
        .expect("append dir entry");
}

#[tokio::test]
async fn write_side_monotonicity_rejects_editor_tightening_and_allows_manager_even_after_demotion()
{
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(201, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 61, 161, 61).await;
    let bob = boot_harness(&hub, Arc::clone(&env), 62, 162, 62).await;
    let carol = boot_harness(&hub, Arc::clone(&env), 63, 163, 63).await;

    let space = SpaceId::from_bytes([0x61; 32]);
    let domain = space.default_domain();
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Manager);
    members.insert(carol.user.user_id(), GrantableRole::Editor);
    alice
        .os
        .create_space(domain, "Monotonic Space", "/space", members, [61; 32])
        .await
        .expect("create space");
    share_domain_to_peers(&alice, &[&bob, &carol], domain).await;

    let carol_vfs = SpaceVfsBackend::for_space(Arc::clone(&carol.facade), space);
    // 1. Ordinary Editor MUST NOT tighten subdirs or logs under DomainEditors `/files`.
    for tightened in [
        VfsWritePolicy::AuthorOnly,
        VfsWritePolicy::ManagersOnly,
        VfsWritePolicy::Group([0x99; 32]),
    ] {
        let err = carol_vfs
            .mkdir_with_policy(&VfsPath::parse("/data/carol-locked").expect("p"), tightened)
            .await
            .expect_err("editor tightening subdir must fail");
        assert_eq!(err, VfsError::PermissionDenied);
        let log_err = carol_vfs
            .create_log_with_policy(
                &VfsPath::parse("/data/carol-log-locked").expect("p"),
                VfsLogFlags::default(),
                tightened,
            )
            .await
            .expect_err("editor tightening log must fail");
        assert_eq!(log_err, VfsError::PermissionDenied);
    }

    // Ordinary Editor CAN create normal DomainEditors subdirs & logs.
    carol_vfs
        .mkdir(&VfsPath::parse("/data/carol-shared").expect("p"))
        .await
        .expect("editor normal mkdir");
    carol_vfs
        .create_log(
            &VfsPath::parse("/data/carol-shared/log").expect("p"),
            VfsLogFlags::default(),
        )
        .await
        .expect("editor normal create_log");

    // 2. Manager (Bob) CAN tighten subdirs & logs under DomainEditors `/files`.
    let bob_vfs = SpaceVfsBackend::for_space(Arc::clone(&bob.facade), space);
    bob_vfs
        .mkdir_with_policy(
            &VfsPath::parse("/data/official").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("manager tightened ManagersOnly dir");
    bob_vfs
        .mkdir_with_policy(
            &VfsPath::parse("/data/bob-owned").expect("p"),
            VfsWritePolicy::AuthorOnly,
        )
        .await
        .expect("manager tightened AuthorOnly dir");
    bob_vfs
        .create_log_with_policy(
            &VfsPath::parse("/data/official-log").expect("p"),
            VfsLogFlags::default(),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("manager tightened ManagersOnly log");

    sync_pair(&alice, &bob, domain).await;
    sync_pair(&alice, &carol, domain).await;

    // 3. Owner demotes Bob from Manager -> Editor!
    alice
        .facade
        .apply_domain_control(
            domain,
            DomainControlOp::SetMemberRole {
                user: bob.user.user_id(),
                role: GrantableRole::Editor,
            },
        )
        .await
        .expect("demote bob");
    sync_pair(&alice, &bob, domain).await;
    sync_pair(&alice, &carol, domain).await;

    // 4. Historical directories/logs created while Bob WAS Manager MUST stay visible via
    //    historical `effective_role_at_phase` (NOT live role)!
    let alice_vfs = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space);
    for vfs in [&alice_vfs, &bob_vfs, &carol_vfs] {
        let entries = vfs
            .readdir(&VfsPath::parse("/data").expect("p"))
            .await
            .expect("readdir /files");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            names.contains(&"official"),
            "historical manager subdir must survive manager demotion"
        );
        assert!(
            names.contains(&"bob-owned"),
            "historical author-only subdir created by manager must survive demotion"
        );
        assert!(
            names.contains(&"official-log"),
            "historical manager log must survive demotion"
        );
        assert!(
            vfs.stat(&VfsPath::parse("/data/official").expect("p"))
                .await
                .is_ok()
        );
        assert!(
            vfs.stat(&VfsPath::parse("/data/bob-owned").expect("p"))
                .await
                .is_ok()
        );
        assert!(
            vfs.stat(&VfsPath::parse("/data/official-log").expect("p"))
                .await
                .is_ok()
        );
    }

    // 5. After demotion to Editor, Bob can NO LONGER create new tightened containers.
    let err = bob_vfs
        .mkdir_with_policy(
            &VfsPath::parse("/data/post-demotion").expect("p"),
            VfsWritePolicy::AuthorOnly,
        )
        .await
        .expect_err("demoted manager cannot tighten new subdir");
    assert_eq!(err, VfsError::PermissionDenied);
}

#[tokio::test]
async fn read_side_quarantines_modified_client_forgeries_and_aligns_already_exists_and_manager_cleanup()
 {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 71, 171, 71).await;
    let carol = boot_harness(&hub, Arc::clone(&env), 72, 172, 72).await;

    let space = SpaceId::from_bytes([0x71; 32]);
    let domain = space.default_domain();
    let mut members = BTreeMap::new();
    members.insert(carol.user.user_id(), GrantableRole::Editor);
    let handle = alice
        .os
        .create_space(domain, "Quarantine Space", "/space", members, [71; 32])
        .await
        .expect("create space");
    let alice_vfs = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space);
    alice_vfs
        .mkdir_with_policy(
            &VfsPath::parse("/data/owner-official").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("owner official dir");
    let owner_official_ref = alice_vfs
        .resolve_object_ref(&VfsPath::parse("/data/owner-official").expect("p"))
        .await
        .expect("resolve official");
    share_domain_to_peers(&alice, &[&carol], domain).await;

    let files_dir = handle.data_dir;
    let carol_id = carol.user.user_id();

    // Attack A: Modified client creates `TYPE_CORE_DIR` with `WritePolicy::Direct(AuthorOnly)`!
    let (forged_direct_dir, _) = carol
        .facade
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_DIR).expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::AuthorOnly),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: carol_id,
                creation_nonce: [1; 32],
                initial_content_root: None,
            },
            None,
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create forged direct dir");
    append_raw_dir_entry(
        &carol,
        domain,
        files_dir,
        "squatted-direct",
        forged_direct_dir,
        NodeKind::Dir,
        [11; 32],
    )
    .await;

    // Attack B: Modified client creates `TYPE_CORE_LOG` with `WritePolicy::Direct(AuthorOnly)`!
    let (forged_direct_log, _) = carol
        .facade
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_LOG).expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::AuthorOnly),
                dag_policy: DagPolicy::mergeable(DEFAULT_LOG_MERGEABLE_PARENTS).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: carol_id,
                creation_nonce: [2; 32],
                initial_content_root: None,
            },
            None,
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create forged direct log");
    append_raw_dir_entry(
        &carol,
        domain,
        files_dir,
        "squatted-log-direct",
        forged_direct_log,
        NodeKind::AppendLog,
        [12; 32],
    )
    .await;

    // Attack C: Modified client Editor tightens container `SubkeyAuthorOnly { base: AuthorOnly }`!
    let (forged_tight_dir, _) = carol
        .facade
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_DIR).expect("t"),
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::AuthorOnly,
                },
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: carol_id,
                creation_nonce: [3; 32],
                initial_content_root: None,
            },
            None,
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create forged tight dir");
    append_raw_dir_entry(
        &carol,
        domain,
        files_dir,
        "squatted-tight",
        forged_tight_dir,
        NodeKind::Dir,
        [13; 32],
    )
    .await;

    // Attack D: Type mismatch (`NodeKind::Dir` pointing to `TYPE_CORE_FILE`).
    let (forged_type_obj, _) = carol
        .facade
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new(TYPE_CORE_FILE).expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: carol_id,
                creation_nonce: [4; 32],
                initial_content_root: None,
            },
            None,
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create forged file obj");
    append_raw_dir_entry(
        &carol,
        domain,
        files_dir,
        "squatted-type",
        forged_type_obj,
        NodeKind::Dir,
        [14; 32],
    )
    .await;

    // Attack E: Editor hard-links Owner's legitimate `ManagersOnly` subdir into `/files/stolen-official`!
    append_raw_dir_entry(
        &carol,
        domain,
        files_dir,
        "stolen-official",
        owner_official_ref.object,
        NodeKind::Dir,
        [15; 32],
    )
    .await;

    sync_pair(&alice, &carol, domain).await;

    // 1. Ordinary `readdir` and `walk` MUST quarantine all 5 malicious entries!
    let visible = alice_vfs
        .readdir(&VfsPath::parse("/data").expect("p"))
        .await
        .expect("readdir");
    let visible_names: Vec<&str> = visible.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(visible_names, vec!["owner-official"]);
    for forged in [
        "/data/squatted-direct",
        "/data/squatted-log-direct",
        "/data/squatted-tight",
        "/data/squatted-type",
        "/data/stolen-official",
    ] {
        assert_eq!(
            alice_vfs.stat(&VfsPath::parse(forged).expect("p")).await,
            Err(VfsError::NotFound),
            "quarantined entry {forged} must be hidden from walk/stat"
        );
    }

    // 2. Even if Carol is LATER promoted to Manager, entries forged while she was Editor MUST
    //    remain quarantined (historical `effective_role_at_phase`, never live role!).
    alice
        .facade
        .apply_domain_control(
            domain,
            DomainControlOp::SetMemberRole {
                user: carol_id,
                role: GrantableRole::Manager,
            },
        )
        .await
        .expect("promote carol");
    assert_eq!(
        alice_vfs
            .stat(&VfsPath::parse("/data/squatted-tight").expect("p"))
            .await,
        Err(VfsError::NotFound),
        "later promotion must not retroactively unquarantine forged tightened dir"
    );

    // 3. `AlreadyExists` alignment: creating/renaming legitimate containers at the squatted paths
    //    MUST succeed and resolve cleanly without `AlreadyExists` or `Conflict`!
    alice_vfs
        .mkdir(&VfsPath::parse("/data/squatted-tight").expect("p"))
        .await
        .expect("mkdir over quarantined tight name must succeed");
    alice_vfs
        .mkdir(&VfsPath::parse("/data/squatted-direct").expect("p"))
        .await
        .expect("mkdir over quarantined direct dir must succeed");
    alice_vfs
        .create_log(
            &VfsPath::parse("/data/squatted-log-direct").expect("p"),
            VfsLogFlags::default(),
        )
        .await
        .expect("create_log over quarantined direct log must succeed");
    alice_vfs
        .write(&VfsPath::parse("/data/tmp-src.txt").expect("p"), b"ok")
        .await
        .expect("write tmp");
    alice_vfs
        .rename(
            &VfsPath::parse("/data/tmp-src.txt").expect("p"),
            &VfsPath::parse("/data/squatted-type").expect("p"),
        )
        .await
        .expect("rename over quarantined type mismatch must succeed");
    assert_eq!(
        alice_vfs
            .read(&VfsPath::parse("/data/squatted-type").expect("p"))
            .await
            .expect("read renamed legit file"),
        b"ok"
    );
    assert!(
        alice_vfs
            .stat(&VfsPath::parse("/data/squatted-tight").expect("p"))
            .await
            .is_ok()
    );

    // 4. Governance inspection & cleanup by Owner (and rejected for ordinary Editor).
    // Demote Carol back to Editor to verify governance API RBAC.
    alice
        .facade
        .apply_domain_control(
            domain,
            DomainControlOp::SetMemberRole {
                user: carol_id,
                role: GrantableRole::Editor,
            },
        )
        .await
        .expect("demote carol");
    sync_pair(&alice, &carol, domain).await;
    let carol_vfs = SpaceVfsBackend::for_space(Arc::clone(&carol.facade), space);
    assert_eq!(
        carol_vfs
            .list_quarantined_entries(&VfsPath::parse("/data").expect("p"))
            .await,
        Err(VfsError::PermissionDenied)
    );

    let quarantined = alice_vfs
        .list_quarantined_entries(&VfsPath::parse("/data").expect("p"))
        .await
        .expect("owner lists quarantined");
    assert_eq!(quarantined.len(), 5);
    assert!(quarantined.iter().any(|q| {
        q.name == "squatted-direct" && q.reason == QuarantineReason::InvalidContainerWritePolicy
    }));
    assert!(quarantined.iter().any(|q| {
        q.name == "squatted-log-direct" && q.reason == QuarantineReason::InvalidContainerWritePolicy
    }));
    assert!(quarantined.iter().any(|q| {
        q.name == "squatted-tight" && q.reason == QuarantineReason::UnauthorizedPolicyTightening
    }));
    assert!(
        quarantined
            .iter()
            .any(|q| { q.name == "squatted-type" && q.reason == QuarantineReason::TypeMismatch })
    );
    assert!(quarantined.iter().any(|q| {
        q.name == "stolen-official" && q.reason == QuarantineReason::UnauthorizedPolicyTightening
    }));

    for q in &quarantined {
        alice_vfs
            .remove_quarantined_entry(&VfsPath::parse("/data").expect("p"), &q.entry_hex)
            .await
            .expect("owner removes quarantined entry");
    }
    assert!(
        alice_vfs
            .list_quarantined_entries(&VfsPath::parse("/data").expect("p"))
            .await
            .expect("empty quarantined")
            .is_empty()
    );
}

#[tokio::test]
async fn partial_replica_missing_genesis_fails_closed_in_walk_readdir_and_already_exists() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(203, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 81, 181, 81).await;

    let space = SpaceId::from_bytes([0x81; 32]);
    let domain = space.default_domain();
    let handle = alice
        .os
        .create_space(domain, "Partial Space", "/space", BTreeMap::new(), [81; 32])
        .await
        .expect("create space");

    // Link a directory entry targeting an ObjectId whose genesis record is absent locally!
    let ghost_obj = ObjectId::from_bytes([0xFE; 32]);
    append_raw_dir_entry(
        &alice,
        domain,
        handle.data_dir,
        "partial-dir",
        ghost_obj,
        NodeKind::Dir,
        [21; 32],
    )
    .await;

    let vfs = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space);
    // Must fail closed: hidden in readdir, NotFound on stat/walk, not blocking mkdir!
    assert!(
        vfs.readdir(&VfsPath::parse("/data").expect("p"))
            .await
            .expect("readdir")
            .is_empty()
    );
    assert_eq!(
        vfs.stat(&VfsPath::parse("/data/partial-dir").expect("p"))
            .await,
        Err(VfsError::NotFound)
    );
    let quarantined = vfs
        .list_quarantined_entries(&VfsPath::parse("/data").expect("p"))
        .await
        .expect("list quarantined");
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].reason, QuarantineReason::MissingGenesis);

    // Aligned AlreadyExists: creating a legitimate dir with the same name succeeds and resolves!
    vfs.mkdir(&VfsPath::parse("/data/partial-dir").expect("p"))
        .await
        .expect("mkdir over missing-genesis entry must succeed");
    assert!(
        vfs.stat(&VfsPath::parse("/data/partial-dir").expect("p"))
            .await
            .is_ok()
    );
}

fn png_chunk(ty: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0u8; 4]);
    out
}

fn build_png(width: u32, height: u32, extra: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    for (ty, data) in extra {
        out.extend_from_slice(&png_chunk(ty, data));
    }
    out.extend_from_slice(&png_chunk(
        b"IDAT",
        &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
    ));
    out.extend_from_slice(&png_chunk(b"IEND", &[]));
    out
}

fn build_gif(width: u16, height: u16, frames: u32) -> Vec<u8> {
    let mut out = b"GIF89a".to_vec();
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    out.extend_from_slice(&[0x21, 0xFF, 0x0B]);
    out.extend_from_slice(b"NETSCAPE2.0");
    out.extend_from_slice(&[0x03, 0x01, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&[0x21, 0xFE, 0x05]);
    out.extend_from_slice(b"PRIV!");
    out.push(0x00);
    for _ in 0..frames {
        out.extend_from_slice(&[0x21, 0xF9, 0x04, 0x00, 0x0A, 0x00, 0x00, 0x00]);
        out.push(0x2C);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.push(0x00);
        out.push(0x02);
        out.extend_from_slice(&[0x02, 0x4C, 0x01, 0x00]);
    }
    out.push(0x3B);
    out
}

#[tokio::test]
async fn stateless_media_read_safe_image_and_sanitize_raster_e2e() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(204, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 91, 191, 91).await;

    let space = SpaceId::from_bytes([0x91; 32]);
    let domain = space.default_domain();
    alice
        .os
        .create_space(domain, "Media Space", "/space", BTreeMap::new(), [91; 32])
        .await
        .expect("create space");

    // Install a minimal Space app mounting `/data` so `read_safe_image` runs through real
    // process VFS namespace permissions with ZERO hardcoded path hooks!
    let space_hex = hex::encode(space.as_bytes());
    let app_id = "org.example.mediareader";
    let backend = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space);
    backend
        .mkdir_with_policy(
            &VfsPath::parse("/data/apps").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");
    let app_root = VfsPath::parse(&format!("/data/apps/{app_id}")).expect("p");
    backend
        .mkdir_with_policy(&app_root, VfsWritePolicy::ManagersOnly)
        .await
        .expect("mkdir app");
    backend
        .mkdir_with_policy(
            &app_root.join_segment("assets").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir assets");
    let manifest = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Media Reader" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_VFS_MOUNT,
                    "arguments": {
                        "path": "/data",
                        "mode": "rw"
                    },
                    "reason": { "en": "Read media" }
                }
            ]
        }
    });
    backend
        .write(
            &app_root.join_segment("package.json").expect("p"),
            manifest.to_string().as_bytes(),
        )
        .await
        .expect("write pkg");
    backend
        .write(
            &VfsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("write icon");
    backend
        .write(
            &app_root.join_segment("index.html").expect("p"),
            b"<html>media</html>",
        )
        .await
        .expect("write html");
    alice
        .pm
        .install_from_source(
            Some(space),
            app_id,
            vec!["vfs:mount:rw:/data".to_owned()],
            vec![],
            1_000,
        )
        .await
        .expect("install");
    let wb = alice
        .pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("wb");
    let (proc_info, _) = alice
        .pm
        .spawn_instance(
            wb.pid,
            Some(&space_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn");
    let pid = proc_info.expect("launched").pid;
    let space_data = format!("/spaces/{space_hex}/data");

    // 1. Sanitize dirty GIF -> strips comment, preserves NETSCAPE2.0 loop, produces unsalted BLAKE3.
    let dirty_gif = build_gif(128, 128, 3);
    let safe_gif = sanitize_raster(&dirty_gif, SafeImageBounds::AVATAR_DEFAULT).expect("sanitize");
    assert_eq!(safe_gif.mime, SafeRasterMime::Gif);
    assert!(safe_gif.animated);
    assert!(safe_gif.bytes.windows(11).any(|w| w == b"NETSCAPE2.0"));
    assert!(!safe_gif.bytes.windows(5).any(|w| w == b"PRIV!"));
    assert_eq!(safe_gif.digest, ContentDigest::blake3_hash(&safe_gif.bytes));

    // Write valid GIF under an opaque `.bin` extension; `read_safe_image` sniffs authoritative MIME.
    backend
        .write(
            &VfsPath::parse("/data/opaque.bin").expect("p"),
            &safe_gif.bytes,
        )
        .await
        .expect("write gif");
    let loaded = read_safe_image(
        &alice.pm,
        pid,
        &format!("{space_data}/opaque.bin"),
        SafeImageBounds::AVATAR_DEFAULT,
    )
    .await
    .expect("read safe gif");
    assert_eq!(loaded.mime, SafeRasterMime::Gif);
    assert_eq!(loaded.digest, safe_gif.digest);
    assert_eq!((loaded.width, loaded.height, loaded.frames), (128, 128, 3));

    // 2. SVG disguised with `.png` extension MUST be hard-rejected.
    backend
        .write(&VfsPath::parse("/data/fake.png").expect("p"), TEST_ICON_SVG)
        .await
        .expect("write fake svg");
    assert!(
        read_safe_image(
            &alice.pm,
            pid,
            &format!("{space_data}/fake.png"),
            SafeImageBounds::AVATAR_DEFAULT,
        )
        .await
        .is_err()
    );

    // 3. APNG (`acTL`) MUST be hard-rejected.
    let apng = build_png(64, 64, &[(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0])]);
    assert_eq!(
        sanitize_raster(&apng, SafeImageBounds::AVATAR_DEFAULT),
        Err(MediaError::UnsupportedAnimatedPng)
    );
    backend
        .write(&VfsPath::parse("/data/anim.png").expect("p"), &apng)
        .await
        .expect("write apng");
    assert!(
        read_safe_image(
            &alice.pm,
            pid,
            &format!("{space_data}/anim.png"),
            SafeImageBounds::AVATAR_DEFAULT,
        )
        .await
        .is_err()
    );

    // 4. 121-frame GIF bomb and >512 KiB file MUST be hard-rejected before decoding.
    let bomb_gif = build_gif(64, 64, 121);
    backend
        .write(&VfsPath::parse("/data/bomb.gif").expect("p"), &bomb_gif)
        .await
        .expect("write bomb gif");
    assert!(
        read_safe_image(
            &alice.pm,
            pid,
            &format!("{space_data}/bomb.gif"),
            SafeImageBounds::AVATAR_DEFAULT,
        )
        .await
        .is_err()
    );

    let mut oversized_png = build_png(64, 64, &[]);
    oversized_png.resize(513 * 1024, 0);
    backend
        .write(
            &VfsPath::parse("/data/huge.png").expect("p"),
            &oversized_png,
        )
        .await
        .expect("write huge");
    assert!(
        read_safe_image(
            &alice.pm,
            pid,
            &format!("{space_data}/huge.png"),
            SafeImageBounds::AVATAR_DEFAULT,
        )
        .await
        .is_err()
    );

    // 5. VFS mount permission boundary: reading outside `/spaces/<hex>/data` (e.g. `/.meta/info.json`) fails closed.
    assert!(
        read_safe_image(
            &alice.pm,
            pid,
            &format!("/spaces/{space_hex}/.meta/info.json"),
            SafeImageBounds::AVATAR_DEFAULT,
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn mergeable_8_and_64_reduce_concurrent_tips_without_panic_or_parent_cap_error() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(209, 1_760_000_000_000));
    let alice = boot_harness(&hub, Arc::clone(&env), 91, 191, 91).await;

    let space = SpaceId::from_bytes([0x91; 32]);
    let domain = space.default_domain();
    let _handle = alice
        .os
        .create_space(domain, "Reduce Space", "/space", BTreeMap::new(), [91; 32])
        .await
        .expect("create space");
    let vfs = SpaceVfsBackend::for_space(Arc::clone(&alice.facade), space);

    // 1. Mergeable(64) file with 140 concurrent tips -> grouped tree-reduction (64 per group) to 1 tip!
    let file_path = VfsPath::parse("/data/many-tips.txt").expect("p");
    vfs.write(&file_path, b"base").await.expect("write base");
    let file_ref = vfs
        .resolve_object_ref(&file_path)
        .await
        .expect("resolve file");
    let initial_tips = alice
        .facade
        .read_tips(TipsQuery {
            domain,
            object: file_ref.object,
            cursor: None,
            limit: TipsPageLimit::DEFAULT,
        })
        .await
        .expect("init tips");
    let base_rid = initial_tips.items()[0].record_id;
    let base_parent = BoundedCanonicalSet::singleton(base_rid).expect("parent");
    let mut concurrent_hexes = Vec::new();
    for i in 0u16..140 {
        let rid = alice
            .facade
            .append_record(AppendRecordRequest {
                domain,
                object: file_ref.object,
                parents: base_parent.clone(),
                subkey: None,
                payload: RecordPayloadV1::Inline(
                    InlinePayload::new(format!("branch-{i}").into_bytes()).expect("inline"),
                ),
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .expect("append concurrent file tip");
        concurrent_hexes.push(hex::encode(rid.as_bytes()));
    }
    // Plain write must auto-reduce all 140 tips down to 1!
    vfs.write(&file_path, b"merged-via-write")
        .await
        .expect("write must reduce 140 tips cleanly");
    assert_eq!(
        vfs.read(&file_path).await.expect("read"),
        b"merged-via-write"
    );
    assert_eq!(vfs.read_tips(&file_path).await.expect("tips").len(), 1);

    // Explicit merge_write with 140 parent hexes must ALSO tree-reduce cleanly!
    let mut branch2 = Vec::new();
    let tip_after = alice
        .facade
        .read_tips(TipsQuery {
            domain,
            object: file_ref.object,
            cursor: None,
            limit: TipsPageLimit::DEFAULT,
        })
        .await
        .expect("tip after")
        .items()[0]
        .record_id;
    let p2 = BoundedCanonicalSet::singleton(tip_after).expect("p2");
    for i in 0u16..140 {
        let rid = alice
            .facade
            .append_record(AppendRecordRequest {
                domain,
                object: file_ref.object,
                parents: p2.clone(),
                subkey: None,
                payload: RecordPayloadV1::Inline(
                    InlinePayload::new(format!("b2-{i}").into_bytes()).expect("inline"),
                ),
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .expect("append b2");
        branch2.push(hex::encode(rid.as_bytes()));
    }
    let _ = vfs
        .merge_write(&file_path, &branch2, b"merged-via-merge-write")
        .await
        .expect("merge_write must reduce 140 parents cleanly");
    assert_eq!(
        vfs.read(&file_path).await.expect("read2"),
        b"merged-via-merge-write"
    );
    assert_eq!(vfs.read_tips(&file_path).await.expect("tips2").len(), 1);

    // 2. Mergeable(8) log with 20 concurrent edits on the SAME event subkey -> grouped tree-reduction (8 per group)!
    let log_path = VfsPath::parse("/data/chat.log").expect("p");
    vfs.create_log(&log_path, space_vfs::VfsLogFlags::default())
        .await
        .expect("create log");
    let first_ev = vfs
        .append_log(&log_path, b"hello")
        .await
        .expect("append log event");
    let log_ref = vfs
        .resolve_object_ref(&log_path)
        .await
        .expect("resolve log");
    let ev_owner = peer_fabric::UserId::from_hex(&first_ev.subkey_owner_hex).expect("owner");
    let ev_nonce: [u8; 32] = hex::decode(&first_ev.subkey_nonce_hex)
        .expect("nonce hex")
        .try_into()
        .expect("32B");
    let ev_subkey = SubkeyClaimV1 {
        owner_user: ev_owner,
        nonce: ev_nonce,
    };
    let ev_root = peer_fabric::RecordId::from_hex(&first_ev.latest_record_hex).expect("rid");
    let ev_root_parent = BoundedCanonicalSet::singleton(ev_root).expect("p");
    let mut edit_tips = Vec::new();
    for i in 0u8..20 {
        let payload = space_os::projectors::LogPayloadV1::MutateEvent {
            target_subkey: ev_subkey,
            op: space_os::projectors::LogMutationOp::Edit(format!("edit-{i}").into_bytes()),
        };
        let rid = alice
            .facade
            .append_record(AppendRecordRequest {
                domain,
                object: log_ref.object,
                parents: ev_root_parent.clone(),
                subkey: Some(ev_subkey),
                payload: RecordPayloadV1::Inline(
                    InlinePayload::new(payload.to_canonical_bytes()).expect("inline"),
                ),
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .expect("append concurrent edit");
        edit_tips.push(hex::encode(rid.as_bytes()));
    }
    // Mutating with 20 parents on a Mergeable(8) log MUST reduce in groups of 8 cleanly!
    let _ = vfs
        .mutate_log(
            &log_path,
            &first_ev.subkey_owner_hex,
            &first_ev.subkey_nonce_hex,
            &edit_tips,
            space_vfs::VfsLogMutationOp::Edit(b"final-reduced-edit".to_vec()),
        )
        .await
        .expect("mutate_log must reduce 20 parents in groups of 8");
    let log_page = vfs
        .read_log(
            &log_path,
            None,
            10,
            space_vfs::VfsLogReadDirection::Backward,
        )
        .await
        .expect("read log");
    assert_eq!(log_page.events.len(), 1);
    assert_eq!(log_page.events[0].active_record_hexes.len(), 1);
    assert_eq!(
        log_page.events[0].content,
        space_vfs::VfsLogEventContent::Active(b"final-reduced-edit".to_vec())
    );
    // Also verify append_log weaves concurrent tips cleanly without exceeding Mergeable(8).
    let _ = vfs
        .append_log(&log_path, b"second-msg")
        .await
        .expect("append second msg");
}
