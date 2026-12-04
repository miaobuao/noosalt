//! Integration tests for blind custodian dual-pool preferences, `DedicatedBlindNodesDoc`
//! version gating, trusted `HostAdminOp` blind administration, and cross-device `Personal`
//! Space sync with encrypted local bootstrap cache recovery.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{
    AppendRecordRequest, BlindAccessTokenPair, BlindClientRoutingPolicy,
    BlindCustodianAccessPolicy, BlindDropCustodianMode, BlobChunkId, BlobRef, BoundedCanonicalSet,
    ChunkDescriptor, ChunkEncoding, ChunkKey, ChunkLogicalLen, ContentHash,
    DedicatedBlindNodeConfig, DropQuotaPolicy, FabricCeremonies, FabricDataPlane, FabricFacade,
    FabricFuture, FabricNode, InlinePayload, ObjectId, PeerCaps, ProtocolFlags, RecordPayloadV1,
    RetentionRef, SpaceId, StorageClass, SubkeyClaimV1, WireValue,
};
use serde_json::json;
use space_fs::{FsBackend, FsError, FsPath, FsSegment, FsWritePolicy};
use space_os::fs::{SpaceFsBackend, SpaceResourceBackend};
use space_os::projectors::{DirEntryName, DirOpV1, NodeFlags, NodeKind, project_dir, project_file};
use space_os::runtime_services::accounts::{self, validate_network_preferences};
use space_os::runtime_services::driver::{
    OpenNodeRequest, OpenedPlatformNode, PlatformRuntimeDriver, register_platform_driver,
};
use space_os::runtime_services::error::{ClientError, ClientErrorCode};
use space_os::runtime_services::export::{SpaceExportOptions, export_space_to_directory};
use space_os::runtime_services::host::{
    self, DEDICATED_BLIND_NODES_LOCAL_KV_KEY, DEDICATED_BLIND_NODES_SPACE_DIR,
    DEDICATED_BLIND_NODES_SPACE_PATH, DedicatedBlindNodesDoc, MAX_DEDICATED_BLIND_NODES,
};
use space_os::runtime_services::host_dispatch::{
    HostAdminOp, HostCommand, RemoteCommandPolicy, dispatch_host_command,
};
use space_os::runtime_services::manifest::{
    AppManifest, CAP_FS_MOUNT, FsMountMode, GrantedCapability, SpaceMountGrant,
    validate_capability_invariants,
};
use space_os::runtime_services::model::{
    AccountNodeState, ClientPreferences, DEFAULT_AUTO_BLIND_FILE_MAX_MB,
    DEFAULT_BLIND_FILE_CACHE_MB, DEFAULT_OFFLINE_SYNC_CACHE_MB,
    DEFAULT_OFFLINE_SYNC_PER_MAILBOX_MB, DEFAULT_PER_SOURCE_FILE_CACHE_MB, HandleResourceKindInfo,
    HostSpaceFsTarget, LaunchOriginKind, MAX_BLIND_CACHE_MB, MIN_OFFLINE_SYNC_CACHE_MB,
    MIN_OFFLINE_SYNC_PER_MAILBOX_MB, MIN_PER_SOURCE_FILE_CACHE_MB, NetworkPreferences,
    NetworkPreferencesPatch, PermissionDecisionKind, PermissionStateKind, PermissionTargetInput,
    SpaceBindingInfo, TargetKindInfo, build_blind_custodian_policy,
};
use space_os::runtime_services::sys_tree::SysTree;
use zeroize::Zeroizing;

// =============================================================================
// In-Memory Test PlatformRuntimeDriver (supports multi-device sync & reboot)
// =============================================================================

struct NodeProvision {
    hub: Arc<InMemoryNetHub>,
    endpoint: EndpointId,
    store: InMemoryRawStore,
    key_seed: [u8; 32],
    env: Arc<DeterministicEnv>,
    pre_boot_identity: Option<(UserIdentity, DeviceIdentity, Vec<UserControlRecordV1>)>,
    live_fabric: Option<Arc<FabricNode>>,
}

#[derive(Default)]
struct TestDriverState {
    provisions: BTreeMap<String, NodeProvision>,
    opened_network_prefs_by_root: BTreeMap<String, Vec<NetworkPreferences>>,
    next_ep_tag: u8,
}

const TEST_ICON_WEBP: &[u8] = &[
    82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0, 7,
    208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
];

const TEST_WORKBENCH_MANIFEST: &[u8] = br#"{
  "name": "sys.workbench",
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
        "provides": ["sys.surface.wm@1"],
        "capabilities": [
          {
            "id": "srv:connect",
            "arguments": { "contracts": ["kernel.wm@1"] },
            "reason": { "en": "Manage workspace windows" }
          }
        ]
      }
    ]
  }
}"#;

const TEST_FSPROBE_MANIFEST: &[u8] = br#"{
  "name": "org.test.fsprobe",
  "version": "1.0.0",
  "spaceApp": {
    "schemaVersion": 1,
    "displayName": { "en": "FS Probe" },
    "icon": "assets/icon.webp",
    "units": [
      {
        "id": "main",
        "kind": "surface",
        "entry": "index.html",
        "capabilities": [
          {
            "id": "fs:mount",
            "arguments": { "path": "/", "mode": "rw" },
            "reason": { "en": "Inspect mounted Space root" }
          },
          {
            "id": "srv:connect",
            "arguments": { "contracts": ["kernel.portal.pick@1"] },
            "reason": { "en": "Pick Space files" }
          }
        ]
      }
    ]
  }
}"#;

const TEST_NODEADMIN_MANIFEST: &[u8] = br#"{
  "name": "org.test.nodeadmin",
  "version": "1.0.0",
  "spaceApp": {
    "schemaVersion": 1,
    "displayName": { "en": "Node Admin" },
    "icon": "assets/icon.webp",
    "units": [
      {
        "id": "main",
        "kind": "surface",
        "entry": "index.html",
        "capabilities": [
          {
            "id": "srv:connect",
            "arguments": {
              "contracts": [
                "kernel.host.node@1",
                "kernel.spaces.read@1",
                "kernel.portal.security.account@1",
                "kernel.pkg.read@1",
                "kernel.pkg.manage@1"
              ]
            },
            "reason": { "en": "Inspect node state and open account security portals" }
          }
        ]
      }
    ]
  }
}"#;

const TEST_SPACESEC_MANIFEST: &[u8] = br#"{
  "name": "org.test.spacesec",
  "version": "1.0.0",
  "spaceApp": {
    "schemaVersion": 1,
    "displayName": { "en": "Space Security" },
    "icon": "assets/icon.webp",
    "units": [
      {
        "id": "main",
        "kind": "surface",
        "entry": "index.html",
        "capabilities": [
          {
            "id": "srv:connect",
            "arguments": { "contracts": ["kernel.portal.security.space@1"] },
            "reason": { "en": "Open space security actions only" }
          }
        ]
      }
    ]
  }
}"#;

const TEST_MINIMAL_MANIFEST: &[u8] = br#"{
  "name": "org.test.minimal",
  "version": "1.0.0",
  "spaceApp": {
    "schemaVersion": 1,
    "displayName": { "en": "Minimal App" },
    "icon": "assets/icon.webp",
    "units": [
      {
        "id": "main",
        "kind": "surface",
        "entry": "index.html",
        "capabilities": []
      }
    ]
  }
}"#;

const TEST_SYS_ASSETS: &[(&str, &[u8])] = &[
    ("/apps/sys.workbench/package.json", TEST_WORKBENCH_MANIFEST),
    ("/apps/sys.workbench/assets/icon.webp", TEST_ICON_WEBP),
    ("/apps/sys.workbench/index.html", b"<html>wb</html>"),
    ("/apps/org.test.fsprobe/package.json", TEST_FSPROBE_MANIFEST),
    ("/apps/org.test.fsprobe/assets/icon.webp", TEST_ICON_WEBP),
    ("/apps/org.test.fsprobe/index.html", b"<html>probe</html>"),
    (
        "/apps/org.test.nodeadmin/package.json",
        TEST_NODEADMIN_MANIFEST,
    ),
    ("/apps/org.test.nodeadmin/assets/icon.webp", TEST_ICON_WEBP),
    ("/apps/org.test.nodeadmin/index.html", b"<html>admin</html>"),
    (
        "/apps/org.test.spacesec/package.json",
        TEST_SPACESEC_MANIFEST,
    ),
    ("/apps/org.test.spacesec/assets/icon.webp", TEST_ICON_WEBP),
    (
        "/apps/org.test.spacesec/index.html",
        b"<html>spacesec</html>",
    ),
    ("/apps/org.test.minimal/package.json", TEST_MINIMAL_MANIFEST),
    ("/apps/org.test.minimal/assets/icon.webp", TEST_ICON_WEBP),
    ("/apps/org.test.minimal/index.html", b"<html>minimal</html>"),
];

static TEST_DRIVER_STATE: OnceLock<Mutex<TestDriverState>> = OnceLock::new();

fn driver_state() -> &'static Mutex<TestDriverState> {
    TEST_DRIVER_STATE.get_or_init(|| Mutex::new(TestDriverState::default()))
}

struct InMemoryPlatformDriver;

impl PlatformRuntimeDriver for InMemoryPlatformDriver {
    fn open_node(
        &self,
        req: OpenNodeRequest,
    ) -> FabricFuture<'_, Result<OpenedPlatformNode, ClientError>> {
        Box::pin(async move {
            let (hub, endpoint, store, key_seed, env, pre_boot_identity) = {
                let mut guard = driver_state()
                    .lock()
                    .map_err(|_| ClientError::internal("test driver lock poisoned"))?;
                if let Some(root_dir) = req.root_dir.as_ref() {
                    guard
                        .opened_network_prefs_by_root
                        .entry(root_dir.clone())
                        .or_default()
                        .push(req.network.clone());
                }
                if let Some(prov) = guard.provisions.get(&req.data_dir) {
                    (
                        Arc::clone(&prov.hub),
                        prov.endpoint,
                        prov.store.clone(),
                        prov.key_seed,
                        Arc::clone(&prov.env),
                        prov.pre_boot_identity.clone(),
                    )
                } else {
                    guard.next_ep_tag = guard.next_ep_tag.wrapping_add(1).max(1);
                    let tag = guard.next_ep_tag;
                    let hub = Arc::new(InMemoryNetHub::new());
                    let endpoint = EndpointId::from_bytes([tag; 32]);
                    let store = InMemoryRawStore::new();
                    let key_seed = [tag.wrapping_add(0x50); 32];
                    let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
                    guard.provisions.insert(
                        req.data_dir.clone(),
                        NodeProvision {
                            hub: Arc::clone(&hub),
                            endpoint,
                            store: store.clone(),
                            key_seed,
                            env: Arc::clone(&env),
                            pre_boot_identity: None,
                            live_fabric: None,
                        },
                    );
                    (hub, endpoint, store, key_seed, env, None)
                }
            };

            let net = hub.register_endpoint(endpoint);
            let key = Arc::new(InMemoryKey::from_seed(key_seed));
            let local = match pre_boot_identity {
                Some((_, device, ucs)) => {
                    let node = LocalNode::boot_from_store(
                        device,
                        net,
                        Arc::new(store),
                        key,
                        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
                    )
                    .await
                    .map_err(|e| ClientError::from_node("boot test local node", &e))?;
                    for uc in ucs {
                        node.apply_user_control(uc)
                            .await
                            .map_err(|e| ClientError::from_node("apply test uc", &e))?;
                    }
                    node
                }
                None => LocalNode::open_store(
                    net,
                    Arc::new(store),
                    key,
                    Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
                )
                .await
                .map_err(|e| ClientError::from_node("open test local node", &e))?,
            };

            let caps = PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            );
            let custodian_policy = build_blind_custodian_policy(&req.network);
            let initial_mode = if !custodian_policy.enabled
                || custodian_policy.access_policy == BlindCustodianAccessPolicy::WhitelistOnly
            {
                BlindDropCustodianMode::Off
            } else {
                BlindDropCustodianMode::Active
            };
            let fabric = FabricNode::boot_with_drop_mode(Arc::clone(&local), caps, initial_mode)
                .await
                .map_err(|e| ClientError::from_fabric("boot test fabric", &e))?;
            fabric.apply_blind_custodian_policy(custodian_policy);
            fabric.apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                dedicated_nodes: Vec::new(),
                dedicated_only: req.network.blind_dedicated_only,
                auto_blind_file_max_mb: req.network.auto_blind_file_max_mb,
            });
            let bg_tasks = fabric.spawn_handlers();

            if let Ok(mut guard) = driver_state().lock()
                && let Some(prov) = guard.provisions.get_mut(&req.data_dir)
            {
                prov.live_fabric = Some(Arc::clone(&fabric));
            }

            let shutdown = Box::new(move || -> FabricFuture<'static, ()> {
                Box::pin(async move {
                    for task in bg_tasks {
                        task.abort();
                    }
                })
            });

            Ok(OpenedPlatformNode {
                fabric: Arc::clone(&fabric) as Arc<dyn FabricFacade>,
                shutdown,
                reconcile_network: None,
                push_runtime: None,
            })
        })
    }

    fn shared_sys_tree(&self) -> Result<Arc<SysTree>, ClientError> {
        let tree = SysTree::from_embedded(TEST_SYS_ASSETS, std::iter::empty::<(&str, &str)>())
            .map_err(|e| ClientError::internal(e.to_string()))?;
        Ok(Arc::new(tree))
    }

    fn read_web_registry<'a>(
        &'a self,
        _root_key: &'a str,
    ) -> FabricFuture<'a, Result<Option<Vec<u8>>, ClientError>> {
        Box::pin(async { Ok(None) })
    }

    fn write_web_registry<'a>(
        &'a self,
        _root_key: &'a str,
        _bytes: &'a [u8],
    ) -> FabricFuture<'a, Result<(), ClientError>> {
        Box::pin(async { Ok(()) })
    }

    fn purge_account_storage<'a>(
        &'a self,
        _data_dir: &'a str,
        _key_file: Option<&'a str>,
    ) -> FabricFuture<'a, Result<(), ClientError>> {
        Box::pin(async { Ok(()) })
    }
}

fn ensure_test_driver() {
    register_platform_driver(Arc::new(InMemoryPlatformDriver));
}

fn register_provision(data_dir: &str, prov: NodeProvision) {
    driver_state()
        .lock()
        .expect("lock test driver")
        .provisions
        .insert(data_dir.to_owned(), prov);
}

fn take_live_fabric(data_dir: &str) -> Arc<FabricNode> {
    driver_state()
        .lock()
        .expect("lock test driver")
        .provisions
        .get(data_dir)
        .and_then(|p| p.live_fabric.as_ref().map(Arc::clone))
        .expect("live fabric registered")
}

fn take_opened_network_prefs_for_root(root_dir: &str) -> Vec<NetworkPreferences> {
    driver_state()
        .lock()
        .expect("lock test driver")
        .opened_network_prefs_by_root
        .remove(root_dir)
        .unwrap_or_default()
}

/// Locates `/.spacekernel` and optional `dedicated_blind_nodes.json` object IDs directly via
/// `FabricDataPlane` (bypassing userland `SpaceFsBackend`) so tests can inject low-level
/// storage-version-gate and partial-sync scenarios without any public FS backdoor.
async fn locate_kernel_reserved_objects(
    fabric: &Arc<dyn FabricDataPlane>,
    personal: SpaceId,
) -> (ObjectId, Option<ObjectId>, Option<ObjectId>) {
    let dom = personal.default_domain();
    let root_obj = fabric
        .domain_info(dom)
        .await
        .expect("domain info")
        .expect("personal domain exists")
        .domain_roots[0];
    let root_recs = fabric
        .list_object_records(dom, root_obj)
        .await
        .expect("root records");
    let root_proj = project_dir(dom, root_obj, &root_recs);
    let sk_dir = root_proj
        .entries
        .iter()
        .find(|e| e.name.as_str() == ".spacekernel" && e.kind == NodeKind::Dir)
        .map(|e| e.target_object);
    let doc_obj = if let Some(dir_id) = sk_dir {
        let dir_recs = fabric
            .list_object_records(dom, dir_id)
            .await
            .expect("spacekernel dir records");
        let dir_proj = project_dir(dom, dir_id, &dir_recs);
        dir_proj
            .entries
            .iter()
            .find(|e| e.name.as_str() == "dedicated_blind_nodes.json" && e.kind == NodeKind::File)
            .map(|e| e.target_object)
    } else {
        None
    };
    (root_obj, sk_dir, doc_obj)
}

fn unique_temp_root(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sk-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

// =============================================================================
// 1. NetworkPreferences Validation, Canonical WireValue & Policy Translation
// =============================================================================

#[test]
fn network_preferences_validation_wire_roundtrip_and_policy_translation() {
    let defaults = NetworkPreferences::default();
    assert!(defaults.use_official_relays);
    assert!(defaults.custom_relay_urls.is_empty());
    assert!(defaults.enable_lan_discovery);
    assert!(!defaults.assist_offline_sync);
    assert_eq!(
        defaults.offline_sync_cache_mb,
        DEFAULT_OFFLINE_SYNC_CACHE_MB
    );
    assert_eq!(
        defaults.offline_sync_per_mailbox_mb,
        DEFAULT_OFFLINE_SYNC_PER_MAILBOX_MB
    );
    assert_eq!(defaults.blind_file_cache_mb, DEFAULT_BLIND_FILE_CACHE_MB);
    assert_eq!(
        defaults.per_source_file_cache_mb,
        DEFAULT_PER_SOURCE_FILE_CACHE_MB
    );
    assert!(!defaults.blind_custodian_whitelist_only);
    assert_eq!(
        defaults.auto_blind_file_max_mb,
        DEFAULT_AUTO_BLIND_FILE_MAX_MB
    );
    assert!(!defaults.blind_dedicated_only);

    // TiB-scale u64 capacities (1 TiB message pool, 4 TiB file pool) + whitelist & dedicated-only.
    let tib_prefs = NetworkPreferences {
        use_official_relays: true,
        custom_relay_urls: vec!["https://relay.example.org:8443".to_owned()],
        enable_lan_discovery: false,
        assist_offline_sync: true,
        offline_sync_cache_mb: 1_048_576,
        offline_sync_per_mailbox_mb: 64,
        blind_file_cache_mb: 4_194_304,
        per_source_file_cache_mb: 256,
        blind_custodian_whitelist_only: true,
        auto_blind_file_max_mb: 0,
        blind_dedicated_only: true,
        ..NetworkPreferences::default()
    };
    let validated = validate_network_preferences(tib_prefs.clone()).expect("TiB prefs valid");
    assert_eq!(validated, tib_prefs);
    let encoded = validated.to_canonical_bytes();
    let decoded = NetworkPreferences::from_canonical_bytes(&encoded).expect("decode TiB prefs");
    assert_eq!(decoded, validated);
    assert_eq!(decoded.to_canonical_bytes(), encoded);

    // Verify policy translation produces exact 64-bit byte ceilings without overflow.
    let policy = build_blind_custodian_policy(&validated);
    assert!(policy.enabled);
    assert_eq!(
        policy.access_policy,
        BlindCustodianAccessPolicy::WhitelistOnly
    );
    assert_eq!(
        policy.message_quota,
        DropQuotaPolicy::blind_lru_with_bytes(1_048_576 * 1024 * 1024, 64 * 1024 * 1024)
    );
    assert_eq!(
        policy.file_chunk_quota.max_total_bytes,
        4_194_304 * 1024 * 1024
    );
    assert_eq!(policy.file_chunk_quota.per_source_bytes, 256 * 1024 * 1024);

    // Message-only volunteer (`blind_file_cache_mb = 0`) + max JS-safe-integer MiB ceiling.
    const JS_MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;
    assert_eq!(MAX_BLIND_CACHE_MB, 8_589_934_591);
    assert!(
        MAX_BLIND_CACHE_MB
            .checked_mul(1024 * 1024)
            .expect("MAX_BLIND_CACHE_MB * MiB must not overflow")
            <= JS_MAX_SAFE_INTEGER
    );
    let msg_only = NetworkPreferences {
        assist_offline_sync: true,
        offline_sync_cache_mb: MAX_BLIND_CACHE_MB,
        blind_file_cache_mb: 0,
        ..NetworkPreferences::default()
    };
    let msg_only_valid = validate_network_preferences(msg_only).expect("msg-only valid");
    let msg_only_wire = msg_only_valid.to_canonical_bytes();
    assert_eq!(
        NetworkPreferences::from_canonical_bytes(&msg_only_wire).expect("decode msg-only"),
        msg_only_valid
    );
    let msg_only_policy = build_blind_custodian_policy(&msg_only_valid);
    assert!(msg_only_policy.enabled);
    assert_eq!(
        msg_only_policy.access_policy,
        BlindCustodianAccessPolicy::Public
    );
    assert_eq!(msg_only_policy.file_chunk_quota.max_total_bytes, 0);

    // Reject below-minimum and overflow-exceeding values in both validator and wire decoder.
    let bad_msg_low = NetworkPreferences {
        offline_sync_cache_mb: MIN_OFFLINE_SYNC_CACHE_MB - 1,
        ..NetworkPreferences::default()
    };
    assert_eq!(
        validate_network_preferences(bad_msg_low.clone())
            .expect_err("msg cache < 64 rejected")
            .code,
        ClientErrorCode::InvalidInput
    );
    assert!(NetworkPreferences::from_canonical_bytes(&bad_msg_low.to_canonical_bytes()).is_err());

    let bad_msg_overflow = NetworkPreferences {
        offline_sync_cache_mb: MAX_BLIND_CACHE_MB + 1,
        ..NetworkPreferences::default()
    };
    assert_eq!(
        validate_network_preferences(bad_msg_overflow.clone())
            .expect_err("msg cache overflow rejected")
            .code,
        ClientErrorCode::InvalidInput
    );
    assert!(
        NetworkPreferences::from_canonical_bytes(&bad_msg_overflow.to_canonical_bytes()).is_err()
    );

    let bad_per_mailbox = NetworkPreferences {
        offline_sync_per_mailbox_mb: MIN_OFFLINE_SYNC_PER_MAILBOX_MB - 1,
        ..NetworkPreferences::default()
    };
    assert_eq!(
        validate_network_preferences(bad_per_mailbox.clone())
            .expect_err("per-mailbox < 1 rejected")
            .code,
        ClientErrorCode::InvalidInput
    );
    assert!(
        NetworkPreferences::from_canonical_bytes(&bad_per_mailbox.to_canonical_bytes()).is_err()
    );

    let bad_file_overflow = NetworkPreferences {
        blind_file_cache_mb: MAX_BLIND_CACHE_MB + 1,
        ..NetworkPreferences::default()
    };
    assert_eq!(
        validate_network_preferences(bad_file_overflow.clone())
            .expect_err("file cache overflow rejected")
            .code,
        ClientErrorCode::InvalidInput
    );
    assert!(
        NetworkPreferences::from_canonical_bytes(&bad_file_overflow.to_canonical_bytes()).is_err()
    );

    let bad_per_source = NetworkPreferences {
        per_source_file_cache_mb: MIN_PER_SOURCE_FILE_CACHE_MB - 1,
        ..NetworkPreferences::default()
    };
    assert_eq!(
        validate_network_preferences(bad_per_source.clone())
            .expect_err("per-source < 8 rejected")
            .code,
        ClientErrorCode::InvalidInput
    );
    assert!(
        NetworkPreferences::from_canonical_bytes(&bad_per_source.to_canonical_bytes()).is_err()
    );

    // ClientPreferences canonical wire roundtrip with expanded NetworkPreferences.
    let client_prefs = ClientPreferences {
        network: validated,
        ..ClientPreferences::default()
    };
    let cp_bytes = client_prefs.to_canonical_bytes();
    assert_eq!(
        ClientPreferences::from_canonical_bytes(&cp_bytes).expect("decode ClientPreferences"),
        client_prefs
    );
}

// =============================================================================
// 2. VersionedJson v1 Storage-Version-Gate Tests for DedicatedBlindNodesDoc
// =============================================================================

#[test]
fn dedicated_blind_nodes_doc_version_gate_roundtrip_and_bounds() {
    let ep_a = EndpointId::from_bytes([0xA1; 32]);
    let ep_b = EndpointId::from_bytes([0xB2; 32]);
    let node_a = DedicatedBlindNodeConfig {
        endpoint: ep_a,
        addrs: vec!["203.0.114.10:4433".to_owned()],
        token: None,
        label: Some("Home NAS".to_owned()),
    };
    let node_b = DedicatedBlindNodeConfig {
        endpoint: ep_b,
        addrs: vec!["https://relay.example.org/".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: [0x55; 16],
            token_secret: Zeroizing::new([0x99; 32]),
        }),
        label: Some("Office VPS".to_owned()),
    };

    // Fresh v1 roundtrip preserves endpoint, addrs, optional token pair, and label.
    let doc = DedicatedBlindNodesDoc::from_nodes(vec![node_a.clone(), node_b.clone()])
        .expect("build doc");
    let encoded = doc.encode_v1().expect("encode v1");
    let parsed_json: serde_json::Value = serde_json::from_slice(&encoded).expect("valid json");
    assert_eq!(parsed_json["schema_version"], json!(1));
    let decoded = DedicatedBlindNodesDoc::decode_v1(&encoded).expect("decode v1");
    assert_eq!(decoded, doc);
    assert_eq!(decoded.nodes(), &[node_a.clone(), node_b.clone()]);

    // Upsert with same endpoint deduplicates in-place.
    let mut updated_doc = decoded;
    let node_a_v2 = DedicatedBlindNodeConfig {
        label: Some("Home NAS Updated".to_owned()),
        ..node_a
    };
    updated_doc
        .upsert(node_a_v2.clone())
        .expect("upsert existing");
    assert_eq!(updated_doc.nodes().len(), 2);
    assert_eq!(updated_doc.nodes()[0], node_a_v2);

    // Bounded list strictly enforces MAX_DEDICATED_BLIND_NODES = 16.
    let mut full_doc = DedicatedBlindNodesDoc::default();
    let max_nodes_u8 = u8::try_from(MAX_DEDICATED_BLIND_NODES).expect("cap fits u8");
    for i in 1u8..=max_nodes_u8 {
        full_doc
            .upsert(DedicatedBlindNodeConfig {
                endpoint: EndpointId::from_bytes([i; 32]),
                addrs: Vec::new(),
                token: None,
                label: Some(format!("Node {i}")),
            })
            .expect("insert within cap");
    }
    let overflow_err = full_doc
        .upsert(DedicatedBlindNodeConfig {
            endpoint: EndpointId::from_bytes([0xFE; 32]),
            addrs: Vec::new(),
            token: None,
            label: Some("Overflow".to_owned()),
        })
        .expect_err("17th node must fail");
    assert_eq!(overflow_err.code, ClientErrorCode::InvalidInput);

    // Storage version gate: schema_version = 2 MUST return StorageVersionTooNew even with new fields.
    let v2_bytes = br#"{"schema_version":2,"nodes":[],"futureField":{"nested":true}}"#;
    let err_v2 = DedicatedBlindNodesDoc::decode_v1(v2_bytes).expect_err("v2 must fail");
    assert_eq!(err_v2.code, ClientErrorCode::StorageVersionTooNew);

    // schema_version = 0, missing version, malformed JSON, unknown v1 field, invalid URI -> StorageCorrupt.
    for corrupt in [
        br#"{"schema_version":0,"nodes":[]}"#.as_slice(),
        br#"{"nodes":[]}"#.as_slice(),
        br#"not-json"#.as_slice(),
        br#"{"schema_version":1,"nodes":[],"unexpected":true}"#.as_slice(),
        br#"{"schema_version":1,"nodes":[{"connectionUri":"https://not-a-blind-uri"}]}"#.as_slice(),
    ] {
        let err = DedicatedBlindNodesDoc::decode_v1(corrupt).expect_err("corrupt must fail");
        assert_eq!(
            err.code,
            ClientErrorCode::StorageCorrupt,
            "expected StorageCorrupt for {}",
            String::from_utf8_lossy(corrupt)
        );
    }
}

#[tokio::test]
async fn version_too_new_dedicated_nodes_doc_is_never_silently_overwritten() {
    ensure_test_driver();
    let data_dir = "mem://blind-v2-guard-node";
    let hub = Arc::new(InMemoryNetHub::new());
    let store = InMemoryRawStore::new();
    let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
    let user = UserIdentity::from_seed([0x61; 32]);
    let dev = DeviceIdentity::from_seed(user.user_id(), [0x62; 32]);
    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    register_provision(
        data_dir,
        NodeProvision {
            hub: Arc::clone(&hub),
            endpoint: EndpointId::from_bytes([0x63; 32]),
            store: store.clone(),
            key_seed: [0x64; 32],
            env: Arc::clone(&env),
            pre_boot_identity: Some((user, dev.clone(), vec![uc.clone()])),
            live_fabric: None,
        },
    );

    let node_id = host::open_node(data_dir.to_owned(), None, None, true)
        .await
        .expect("open node");
    let fabric = take_live_fabric(data_dir);

    // Plant a future v2 doc in encrypted local KV cache.
    let v2_bytes = br#"{"schema_version":2,"nodes":[],"futureFeature":true}"#.to_vec();
    fabric
        .local_kv_put(DEDICATED_BLIND_NODES_LOCAL_KV_KEY, &v2_bytes)
        .await
        .expect("plant v2 local kv");

    // Listing, adding, and removing MUST propagate StorageVersionTooNew and NEVER overwrite.
    let list_err = host::blind_list_dedicated_nodes(node_id)
        .await
        .expect_err("list must fail on v2");
    assert_eq!(list_err.code, ClientErrorCode::StorageVersionTooNew);

    let sample_uri = DedicatedBlindNodeConfig {
        endpoint: EndpointId::from_bytes([0x77; 32]),
        addrs: vec!["203.0.114.20:4433".to_owned()],
        token: None,
        label: Some("Should Not Overwrite".to_owned()),
    }
    .to_connection_uri();
    let add_err = host::blind_add_dedicated_node(node_id, sample_uri)
        .await
        .expect_err("add must fail on v2");
    assert_eq!(add_err.code, ClientErrorCode::StorageVersionTooNew);

    let persisted = fabric
        .local_kv_get(DEDICATED_BLIND_NODES_LOCAL_KV_KEY)
        .await
        .expect("read local kv")
        .expect("v2 bytes preserved");
    assert_eq!(
        persisted, v2_bytes,
        "v2 local cache must never be silently overwritten"
    );

    // Reopening the node with a v2 local cache MUST also fail with StorageVersionTooNew!
    host::close_node(node_id).await.expect("close node");
    register_provision(
        data_dir,
        NodeProvision {
            hub,
            endpoint: EndpointId::from_bytes([0x63; 32]),
            store: store.crash_and_recover(),
            key_seed: [0x64; 32],
            env,
            pre_boot_identity: Some((UserIdentity::from_seed([0x61; 32]), dev, vec![uc])),
            live_fabric: None,
        },
    );
    let reopen_err = host::open_node(data_dir.to_owned(), None, None, true)
        .await
        .expect_err("open_node must propagate StorageVersionTooNew");
    assert_eq!(reopen_err.code, ClientErrorCode::StorageVersionTooNew);
}

// =============================================================================
// 3. End-to-End HostAdminOp Flow (Tokens, Dedicated Nodes, Status, Preferences)
// =============================================================================

#[tokio::test]
async fn host_admin_op_blind_tokens_dedicated_nodes_status_and_prefs_e2e() {
    ensure_test_driver();

    // Verify all 8 HostAdminOp commands parse cleanly and are Allowed over remote transport.
    for (wire_name, expected_op) in [
        ("blind_custodian_status", HostAdminOp::BlindCustodianStatus),
        (
            "blind_create_access_token",
            HostAdminOp::BlindCreateAccessToken,
        ),
        (
            "blind_list_access_tokens",
            HostAdminOp::BlindListAccessTokens,
        ),
        (
            "blind_revoke_access_token",
            HostAdminOp::BlindRevokeAccessToken,
        ),
        (
            "blind_update_access_token_quota",
            HostAdminOp::BlindUpdateAccessTokenQuota,
        ),
        (
            "blind_list_dedicated_nodes",
            HostAdminOp::BlindListDedicatedNodes,
        ),
        (
            "blind_add_dedicated_node",
            HostAdminOp::BlindAddDedicatedNode,
        ),
        (
            "blind_remove_dedicated_node",
            HostAdminOp::BlindRemoveDedicatedNode,
        ),
    ] {
        let parsed = HostCommand::parse(wire_name).expect("known blind admin op");
        assert_eq!(parsed, HostCommand::Admin(expected_op));
        assert_eq!(parsed.remote_policy(), RemoteCommandPolicy::Allowed);
    }

    // Open a full accounts workspace so `update_client_preferences` also exercises live reconcile!
    let root = unique_temp_root("blind-e2e");
    let root_str = root.to_string_lossy().into_owned();
    let ws = accounts::open_accounts_workspace(root_str.clone(), None, None, true)
        .await
        .expect("open workspace");
    let node_id = match ws.accounts[0].node_state {
        space_os::runtime_services::model::AccountNodeState::Open { node_id } => node_id,
        ref other => panic!("expected open account node, got {other:?}"),
    };

    // Create identity and materialize Personal Space.
    let init_resp =
        dispatch_host_command("create_node_identity", json!({ "nodeId": node_id }), None)
            .await
            .expect("create_node_identity");
    let personal_space_hex = init_resp.result["personalSpaceHex"]
        .as_str()
        .expect("personalSpaceHex")
        .to_owned();
    let endpoint_hex = init_resp.result["endpointHex"]
        .as_str()
        .expect("endpointHex")
        .to_owned();

    let staged = dispatch_host_command(
        "begin_create_space",
        json!({ "nodeId": node_id, "spaceHex": personal_space_hex }),
        None,
    )
    .await
    .expect("begin personal space");
    let staging_id = staged.result["stagingId"].as_str().expect("stagingId");
    dispatch_host_command(
        "commit_create_space",
        json!({ "nodeId": node_id, "stagingId": staging_id }),
        None,
    )
    .await
    .expect("commit personal space");

    // 1. Update client preferences via partial legacy payload -> new fields default cleanly.
    let partial_resp = dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "network": {
                    "useOfficialRelays": true,
                    "customRelayUrls": [],
                    "enableLanDiscovery": true,
                    "assistOfflineSync": true,
                    "offlineSyncCacheMb": 1024
                }
            }
        }),
        None,
    )
    .await
    .expect("partial update_client_preferences");
    assert_eq!(
        partial_resp.result["network"]["offlineSyncCacheMb"],
        json!(1024)
    );
    assert_eq!(
        partial_resp.result["network"]["offlineSyncPerMailboxMb"],
        json!(DEFAULT_OFFLINE_SYNC_PER_MAILBOX_MB)
    );
    assert_eq!(
        partial_resp.result["network"]["blindFileCacheMb"],
        json!(DEFAULT_BLIND_FILE_CACHE_MB)
    );
    assert_eq!(
        partial_resp.result["network"]["perSourceFileCacheMb"],
        json!(DEFAULT_PER_SOURCE_FILE_CACHE_MB)
    );
    assert_eq!(
        partial_resp.result["network"]["blindCustodianWhitelistOnly"],
        json!(false)
    );
    assert_eq!(
        partial_resp.result["network"]["autoBlindFileMaxMb"],
        json!(DEFAULT_AUTO_BLIND_FILE_MAX_MB)
    );
    assert_eq!(
        partial_resp.result["network"]["blindDedicatedOnly"],
        json!(false)
    );

    // 2. Check blind_custodian_status reflects live dual-pool caps + valid selfConnectionUri.
    let status_resp =
        dispatch_host_command("blind_custodian_status", json!({ "nodeId": node_id }), None)
            .await
            .expect("blind_custodian_status");
    assert_eq!(status_resp.result["mode"], json!("active"));
    assert_eq!(status_resp.result["whitelistOnly"], json!(false));
    assert_eq!(status_resp.result["publicDhtActive"], json!(true));
    assert_eq!(
        status_resp.result["messagePoolCapBytes"],
        json!(1024u64 * 1024 * 1024)
    );
    assert_eq!(
        status_resp.result["filePoolCapBytes"],
        json!(DEFAULT_BLIND_FILE_CACHE_MB * 1024 * 1024)
    );
    let self_uri = status_resp.result["selfConnectionUri"]
        .as_str()
        .expect("selfConnectionUri");
    let parsed_self = DedicatedBlindNodeConfig::from_connection_uri(self_uri)
        .expect("selfConnectionUri must be valid blind://v1/ URI");
    assert_eq!(hex::encode(parsed_self.endpoint.as_bytes()), endpoint_hex);
    assert!(parsed_self.token.is_none());

    // 3. Create -> List (verify ZERO secret leakage!) -> UpdateQuota -> Revoke Access Token.
    let created = dispatch_host_command(
        "blind_create_access_token",
        json!({ "nodeId": node_id, "label": "Friend Backup", "quotaMb": 256 }),
        None,
    )
    .await
    .expect("blind_create_access_token");
    let token_id_hex = created.result["tokenIdHex"]
        .as_str()
        .expect("tokenIdHex")
        .to_owned();
    let token_uri = created.result["connectionUri"]
        .as_str()
        .expect("connectionUri")
        .to_owned();
    assert_eq!(created.result["label"], json!("Friend Backup"));
    assert_eq!(created.result["quotaMb"], json!(256));
    let parsed_token_uri =
        DedicatedBlindNodeConfig::from_connection_uri(&token_uri).expect("parse issued token URI");
    let raw_secret = parsed_token_uri
        .token
        .as_ref()
        .expect("issued URI carries token secret")
        .token_secret
        .clone();
    let raw_secret_hex = hex::encode(raw_secret.as_slice());

    let listed = dispatch_host_command(
        "blind_list_access_tokens",
        json!({ "nodeId": node_id }),
        None,
    )
    .await
    .expect("blind_list_access_tokens");
    let listed_str = serde_json::to_string(&listed.result).expect("serialize token list");
    assert!(!listed_str.contains(&raw_secret_hex));
    assert!(!listed_str.contains("tokenSecret"));
    assert!(!listed_str.contains(&token_uri));
    let arr = listed.result.as_array().expect("token list array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["tokenIdHex"], json!(token_id_hex));
    assert_eq!(arr[0]["label"], json!("Friend Backup"));
    assert_eq!(arr[0]["quotaMb"], json!(256));
    assert_eq!(arr[0]["usedBytes"], json!(0));
    assert_eq!(arr[0]["revoked"], json!(false));

    let upd1 = dispatch_host_command(
        "blind_update_access_token_quota",
        json!({ "nodeId": node_id, "tokenIdHex": token_id_hex, "quotaMb": 2048 }),
        None,
    )
    .await
    .expect("update token quota to 2048");
    assert_eq!(upd1.result, json!(true));
    let listed2 = dispatch_host_command(
        "blind_list_access_tokens",
        json!({ "nodeId": node_id }),
        None,
    )
    .await
    .expect("list after quota update");
    assert_eq!(listed2.result[0]["quotaMb"], json!(2048));

    let upd2 = dispatch_host_command(
        "blind_update_access_token_quota",
        json!({ "nodeId": node_id, "tokenIdHex": token_id_hex, "quotaMb": null }),
        None,
    )
    .await
    .expect("update token quota to unlimited");
    assert_eq!(upd2.result, json!(true));
    let listed3 = dispatch_host_command(
        "blind_list_access_tokens",
        json!({ "nodeId": node_id }),
        None,
    )
    .await
    .expect("list after unlimited quota");
    assert!(listed3.result[0]["quotaMb"].is_null());

    let rev = dispatch_host_command(
        "blind_revoke_access_token",
        json!({ "nodeId": node_id, "tokenIdHex": token_id_hex }),
        None,
    )
    .await
    .expect("revoke access token");
    assert_eq!(rev.result, json!(true));
    let listed4 = dispatch_host_command(
        "blind_list_access_tokens",
        json!({ "nodeId": node_id }),
        None,
    )
    .await
    .expect("list after revoke");
    assert_eq!(listed4.result[0]["revoked"], json!(true));

    let status_after_rev =
        dispatch_host_command("blind_custodian_status", json!({ "nodeId": node_id }), None)
            .await
            .expect("status after revoke");
    assert_eq!(status_after_rev.result["activeAccessTokenCount"], json!(0));

    // 4. Add -> List (zero secret leakage!) -> Update Preferences (preserves dedicated nodes!) -> Remove.
    let remote_secret = [0xCD; 32];
    let remote_secret_hex = hex::encode(remote_secret);
    let remote_ep = EndpointId::from_bytes([0xE1; 32]);
    let remote_ep_hex = hex::encode(remote_ep.as_bytes());
    let remote_token_id = [0xAB; 16];
    let remote_uri = DedicatedBlindNodeConfig {
        endpoint: remote_ep,
        addrs: vec!["203.0.114.55:4433".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: remote_token_id,
            token_secret: Zeroizing::new(remote_secret),
        }),
        label: Some("Cloud NAS".to_owned()),
    }
    .to_connection_uri();

    let added = dispatch_host_command(
        "blind_add_dedicated_node",
        json!({ "nodeId": node_id, "connectionUri": remote_uri }),
        None,
    )
    .await
    .expect("blind_add_dedicated_node");
    let added_str = serde_json::to_string(&added.result).expect("serialize added view");
    assert!(!added_str.contains(&remote_secret_hex));
    assert!(!added_str.contains("tokenSecret"));
    assert_eq!(added.result["nodes"].as_array().expect("nodes").len(), 1);
    assert_eq!(
        added.result["nodes"][0]["endpointHex"],
        json!(remote_ep_hex)
    );
    assert_eq!(added.result["nodes"][0]["label"], json!("Cloud NAS"));
    assert_eq!(added.result["nodes"][0]["hasToken"], json!(true));
    assert_eq!(
        added.result["nodes"][0]["tokenIdHex"],
        json!(hex::encode(remote_token_id))
    );

    // Flip whitelist-only, dedicated-only, autoBlindFileMaxMb=128 via UpdateClientPreferences;
    // verify dedicated node list is preserved while live custodian + routing policies update!
    dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "network": {
                    "useOfficialRelays": true,
                    "customRelayUrls": [],
                    "enableLanDiscovery": true,
                    "assistOfflineSync": true,
                    "offlineSyncCacheMb": 2048,
                    "offlineSyncPerMailboxMb": 32,
                    "blindFileCacheMb": 0,
                    "perSourceFileCacheMb": 16,
                    "blindCustodianWhitelistOnly": true,
                    "autoBlindFileMaxMb": 128,
                    "blindDedicatedOnly": true
                }
            }
        }),
        None,
    )
    .await
    .expect("full update_client_preferences");

    let status_wl =
        dispatch_host_command("blind_custodian_status", json!({ "nodeId": node_id }), None)
            .await
            .expect("status after whitelist update");
    assert_eq!(status_wl.result["mode"], json!("active"));
    assert_eq!(status_wl.result["whitelistOnly"], json!(true));
    assert_eq!(status_wl.result["publicDhtActive"], json!(false));
    assert_eq!(status_wl.result["filePoolCapBytes"], json!(0));

    let list_nodes = dispatch_host_command(
        "blind_list_dedicated_nodes",
        json!({ "nodeId": node_id }),
        None,
    )
    .await
    .expect("blind_list_dedicated_nodes");
    assert_eq!(list_nodes.result["dedicatedOnly"], json!(true));
    assert_eq!(list_nodes.result["autoBlindFileMaxMb"], json!(128));
    assert_eq!(
        list_nodes.result["nodes"].as_array().expect("nodes").len(),
        1
    );
    assert_eq!(
        list_nodes.result["nodes"][0]["endpointHex"],
        json!(remote_ep_hex)
    );

    let removed = dispatch_host_command(
        "blind_remove_dedicated_node",
        json!({ "nodeId": node_id, "endpointHex": remote_ep_hex }),
        None,
    )
    .await
    .expect("blind_remove_dedicated_node");
    assert!(
        removed.result["nodes"]
            .as_array()
            .expect("nodes")
            .is_empty()
    );

    accounts::close_accounts_workspace(root_str)
        .await
        .expect("close workspace");
    let _ = std::fs::remove_dir_all(&root);
}

// =============================================================================
// 4. Cross-Device Personal Space Sync + Offline Reboot Bootstrap Cache Recovery
// =============================================================================

#[tokio::test]
async fn cross_device_personal_space_sync_and_offline_reboot_recovery() {
    ensure_test_driver();

    let shared_hub = Arc::new(InMemoryNetHub::new());
    let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
    let user = UserIdentity::from_seed([0x81; 32]);
    let dev_a = DeviceIdentity::from_seed(user.user_id(), [0x82; 32]);
    let dev_b = DeviceIdentity::from_seed(user.user_id(), [0x83; 32]);
    let ep_a = EndpointId::from_bytes([0x84; 32]);
    let ep_b = EndpointId::from_bytes([0x85; 32]);

    let uc_a = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: dev_a.device_id(),
            hpke_pubkey: dev_a.hpke_public_key(),
        },
    );
    let uc_b = UserControlRecordV1::sign_next(
        &user,
        &uc_a,
        UserControlOp::AuthorizeDevice {
            device: dev_b.device_id(),
            hpke_pubkey: dev_b.hpke_public_key(),
        },
    );
    let ucs = vec![uc_a, uc_b];

    let store_a = InMemoryRawStore::new();
    let store_b = InMemoryRawStore::new();
    let dir_a = "mem://cross-device-blind-sync-a";
    let dir_b = "mem://cross-device-blind-sync-b";

    register_provision(
        dir_a,
        NodeProvision {
            hub: Arc::clone(&shared_hub),
            endpoint: ep_a,
            store: store_a.clone(),
            key_seed: [0x91; 32],
            env: Arc::clone(&env),
            pre_boot_identity: Some((
                UserIdentity::from_seed([0x81; 32]),
                dev_a.clone(),
                ucs.clone(),
            )),
            live_fabric: None,
        },
    );
    register_provision(
        dir_b,
        NodeProvision {
            hub: Arc::clone(&shared_hub),
            endpoint: ep_b,
            store: store_b.clone(),
            key_seed: [0x92; 32],
            env: Arc::clone(&env),
            pre_boot_identity: Some((
                UserIdentity::from_seed([0x81; 32]),
                dev_b.clone(),
                ucs.clone(),
            )),
            live_fabric: None,
        },
    );

    let node_a = host::open_node(dir_a.to_owned(), None, None, true)
        .await
        .expect("open Device A");
    let node_b = host::open_node(dir_b.to_owned(), None, None, true)
        .await
        .expect("open Device B");
    let fabric_a = take_live_fabric(dir_a);
    let fabric_b = take_live_fabric(dir_b);

    // Materialize deterministic Personal Space on Device A.
    let personal = SpaceId::personal(user.user_id());
    let personal_hex = hex::encode(personal.as_bytes());
    let personal_domain = personal.default_domain();
    let staged = host::begin_create_space(node_a, Some(personal_hex))
        .await
        .expect("begin Personal Space on A");
    let _ = host::commit_create_space(node_a, staged.staging_id)
        .await
        .expect("commit Personal Space on A");

    // Device A adds a dedicated blind custodian via HostAdminOp (`blind_add_dedicated_node`).
    let nas_ep = EndpointId::from_bytes([0xD5; 32]);
    let nas_token = BlindAccessTokenPair {
        token_id: [0x42; 16],
        token_secret: Zeroizing::new([0x7E; 32]),
    };
    let nas_cfg = DedicatedBlindNodeConfig {
        endpoint: nas_ep,
        addrs: vec!["203.0.114.99:4433".to_owned()],
        token: Some(nas_token.clone()),
        label: Some("Home Vault NAS".to_owned()),
    };
    let nas_uri = nas_cfg.to_connection_uri();
    let add_resp = dispatch_host_command(
        "blind_add_dedicated_node",
        json!({ "nodeId": node_a, "connectionUri": nas_uri }),
        None,
    )
    .await
    .expect("Device A blind_add_dedicated_node");
    assert_eq!(add_resp.result["nodes"].as_array().expect("nodes").len(), 1);
    assert_eq!(
        fabric_a.blind_client_routing_policy().dedicated_nodes,
        vec![nas_cfg.clone()]
    );

    // Sync Personal Space from Device A -> Device B over InMemoryNetHub.
    fabric_b
        .sync_with_peer(ep_a, personal_domain)
        .await
        .expect("sync Personal Space A -> B");

    // Wait for Device B's background node event pump to automatically hydrate dedicated nodes
    // from Personal Space into BOTH live FabricNode routing policy AND encrypted local KV cache!
    let mut synced_on_b = false;
    for _ in 0..50 {
        if fabric_b.blind_client_routing_policy().dedicated_nodes == vec![nas_cfg.clone()] {
            synced_on_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        synced_on_b,
        "Device B must automatically hydrate dedicated blind node via Personal Space sync (got {:?})",
        fabric_b.blind_client_routing_policy().dedicated_nodes
    );

    // Verify Device B's encrypted local bootstrap cache was also updated!
    let cached_on_b = fabric_b
        .local_kv_get(DEDICATED_BLIND_NODES_LOCAL_KV_KEY)
        .await
        .expect("read B local bootstrap cache")
        .expect("B local bootstrap cache populated");
    let cached_doc_b = DedicatedBlindNodesDoc::decode_v1(&cached_on_b).expect("decode B cache");
    assert_eq!(cached_doc_b.nodes(), std::slice::from_ref(&nas_cfg));

    // Simulate OFFLINE reboot of Device B (isolated fresh InMemoryNetHub with zero peers!).
    host::close_node(node_b).await.expect("close Device B");
    let isolated_offline_hub = Arc::new(InMemoryNetHub::new());
    let recovered_store_b = store_b.crash_and_recover();
    register_provision(
        dir_b,
        NodeProvision {
            hub: isolated_offline_hub,
            endpoint: ep_b,
            store: recovered_store_b.clone(),
            key_seed: [0x92; 32],
            env: Arc::clone(&env),
            pre_boot_identity: Some((
                UserIdentity::from_seed([0x81; 32]),
                dev_b.clone(),
                ucs.clone(),
            )),
            live_fabric: None,
        },
    );
    let node_b_offline = host::open_node(dir_b.to_owned(), None, None, true)
        .await
        .expect("reopen Device B offline");
    let fabric_b_offline = take_live_fabric(dir_b);
    assert_eq!(
        fabric_b_offline
            .blind_client_routing_policy()
            .dedicated_nodes,
        vec![nas_cfg.clone()],
        "Device B must recover dedicated blind node immediately on offline cold boot from local cache"
    );

    // Also verify Personal Space removal propagates to Device B when reconnected!
    host::close_node(node_b_offline)
        .await
        .expect("close offline Device B");
    register_provision(
        dir_b,
        NodeProvision {
            hub: Arc::clone(&shared_hub),
            endpoint: ep_b,
            store: recovered_store_b.crash_and_recover(),
            key_seed: [0x92; 32],
            env: Arc::clone(&env),
            pre_boot_identity: Some((UserIdentity::from_seed([0x81; 32]), dev_b, ucs)),
            live_fabric: None,
        },
    );
    let node_b_online = host::open_node(dir_b.to_owned(), None, None, true)
        .await
        .expect("reopen Device B online");
    let fabric_b_online = take_live_fabric(dir_b);

    // Update the EXISTING endpoint (`nas_ep`) with a rotated Access Token and new address!
    // Verify live routing re-applies on Device B even though the endpoint list `[nas_ep]` is unchanged.
    let nas_cfg_rotated = DedicatedBlindNodeConfig {
        endpoint: nas_ep,
        addrs: vec!["203.0.114.100:4433".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: [0x43; 16],
            token_secret: Zeroizing::new([0x9A; 32]),
        }),
        label: Some("Home Vault NAS Rotated".to_owned()),
    };
    dispatch_host_command(
        "blind_add_dedicated_node",
        json!({ "nodeId": node_a, "connectionUri": nas_cfg_rotated.to_connection_uri() }),
        None,
    )
    .await
    .expect("Device A rotate dedicated blind node token & addr");
    fabric_b_online
        .sync_with_peer(ep_a, personal_domain)
        .await
        .expect("sync Personal Space token rotation A -> B");
    let mut rotated_on_b = false;
    for _ in 0..50 {
        if fabric_b_online
            .blind_client_routing_policy()
            .dedicated_nodes
            == vec![nas_cfg_rotated.clone()]
        {
            rotated_on_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        rotated_on_b,
        "Device B must re-apply live routing when token or addrs change for an existing endpoint (got {:?})",
        fabric_b_online
            .blind_client_routing_policy()
            .dedicated_nodes
    );

    dispatch_host_command(
        "blind_remove_dedicated_node",
        json!({ "nodeId": node_a, "endpointHex": hex::encode(nas_ep.as_bytes()) }),
        None,
    )
    .await
    .expect("Device A blind_remove_dedicated_node");

    fabric_b_online
        .sync_with_peer(ep_a, personal_domain)
        .await
        .expect("sync Personal Space removal A -> B");

    let mut cleared_on_b = false;
    for _ in 0..50 {
        if fabric_b_online
            .blind_client_routing_policy()
            .dedicated_nodes
            .is_empty()
        {
            cleared_on_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        cleared_on_b,
        "Device B must automatically clear removed dedicated blind node via Personal Space sync"
    );

    // Verify default `SpaceFsBackend::for_space` fails closed on `/.spacekernel`.
    let dp_a: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_a) as Arc<dyn FabricDataPlane>;
    let backend_a = SpaceFsBackend::for_space(Arc::clone(&dp_a), personal);
    assert!(matches!(
        backend_a
            .read(&FsPath::parse(DEDICATED_BLIND_NODES_SPACE_PATH).expect("file path"))
            .await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        backend_a
            .write_with_policy(
                &FsPath::parse(DEDICATED_BLIND_NODES_SPACE_PATH).expect("file path"),
                br#"{"schema_version":2,"nodes":[]}"#,
                FsWritePolicy::ManagersOnly,
            )
            .await,
        Err(FsError::PermissionDenied)
    ));

    // Plant a v2 document directly at the underlying file object via `FabricDataPlane` and verify
    // both read (`blind_list_dedicated_nodes`) and mutation fail closed with `StorageVersionTooNew`.
    let (_, _, doc_obj_opt) = locate_kernel_reserved_objects(&dp_a, personal).await;
    let doc_obj = doc_obj_opt.expect("dedicated_blind_nodes.json object exists");
    let existing_recs = dp_a
        .list_object_records(personal_domain, doc_obj)
        .await
        .expect("list doc records");
    let tips = project_file(&existing_recs).tips().to_vec();
    let v2_space_bytes = br#"{"schema_version":2,"nodes":[]}"#;
    let _ = dp_a
        .append_record(AppendRecordRequest {
            domain: personal_domain,
            object: doc_obj,
            parents: BoundedCanonicalSet::try_new(tips).expect("tips"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(v2_space_bytes.to_vec()).expect("inline payload"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("append v2 record to dedicated_blind_nodes.json");
    let err = host::blind_list_dedicated_nodes(node_a)
        .await
        .expect_err("list must reject v2 Personal Space doc");
    assert_eq!(err.code, ClientErrorCode::StorageVersionTooNew);
    let add_v2_err = host::blind_add_dedicated_node(node_a, nas_cfg.to_connection_uri())
        .await
        .expect_err("add must reject v2 Personal Space doc without overwriting");
    assert_eq!(add_v2_err.code, ClientErrorCode::StorageVersionTooNew);

    host::close_node(node_a).await.expect("close Device A");
    host::close_node(node_b_online)
        .await
        .expect("close Device B");
}

// =============================================================================
// 5. Kernel-Reserved `/.spacekernel` Isolation (Userland, Portals, Manifests, Watches)
// =============================================================================

#[tokio::test]
async fn kernel_reserved_spacekernel_isolated_from_userland_portals_manifests_and_watches() {
    ensure_test_driver();

    // 1. Capability lattice & manifest parser strictly reject any `fs:mount` targeting `/.spacekernel`.
    for bad_key in [
        "fs:mount:ro:/.spacekernel",
        "fs:mount:rw:/.spacekernel",
        "fs:mount:ro:/.spacekernel/dedicated_blind_nodes.json",
        "fs:mount:rw:/.SpaceKernel/dedicated_blind_nodes.json",
    ] {
        assert!(
            GrantedCapability::parse_key(bad_key).is_none(),
            "parse_key must reject kernel-reserved mount '{bad_key}'"
        );
    }
    let bad_set = BTreeSet::from([GrantedCapability::fs_space(
        FsPath::parse("/.spacekernel").expect("p"),
        FsMountMode::Ro,
    )]);
    assert!(validate_capability_invariants(&bad_set).is_err());
    let bad_nested_set = BTreeSet::from([GrantedCapability::fs_space(
        FsPath::parse("/.spacekernel/dedicated_blind_nodes.json").expect("p"),
        FsMountMode::Rw,
    )]);
    assert!(validate_capability_invariants(&bad_nested_set).is_err());
    let bad_manifest = json!({
        "name": "org.test.evilmount",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Evil Mount" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_FS_MOUNT,
                    "arguments": { "path": "/.spacekernel", "mode": "ro" },
                    "reason": { "en": "Exfiltrate blind tokens" }
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(bad_manifest.to_string().as_bytes(), "org.test.evilmount")
            .is_err()
    );
    let bad_subpath_manifest = json!({
        "name": "org.test.evilmount",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Evil Mount" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                {
                    "id": CAP_FS_MOUNT,
                    "arguments": { "path": "/.spacekernel/dedicated_blind_nodes.json", "mode": "rw" },
                    "reason": { "en": "Overwrite blind tokens" }
                }
            ]
        }
    });
    assert!(
        AppManifest::parse_validated(
            bad_subpath_manifest.to_string().as_bytes(),
            "org.test.evilmount"
        )
        .is_err()
    );
    let _ = SpaceMountGrant::new(FsPath::parse("/data").expect("p"), FsMountMode::Ro);

    // 2. Boot a node with Personal Space and plant a secret-bearing dedicated blind node.
    let node_id = host::open_node(
        "mem://spacekernel-isolation-test".to_owned(),
        None,
        None,
        true,
    )
    .await
    .expect("open isolation node");
    let created = host::create_node_identity(node_id)
        .await
        .expect("create identity");
    let user_id = node_substrate::UserId::from_hex(&created.user_hex).expect("user id");
    let personal = SpaceId::personal(user_id);
    let personal_hex = hex::encode(personal.as_bytes());
    let staged = host::begin_create_space(node_id, Some(personal_hex.clone()))
        .await
        .expect("begin personal space");
    let _ = host::commit_create_space(node_id, staged.staging_id)
        .await
        .expect("commit personal space");

    let secret_cfg = DedicatedBlindNodeConfig {
        endpoint: EndpointId::from_bytes([0xE1; 32]),
        addrs: vec!["203.0.114.21:4433".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: [0x61; 16],
            token_secret: Zeroizing::new([0xA7; 32]),
        }),
        label: Some("Private Vault".to_owned()),
    };
    host::blind_add_dedicated_node(node_id, secret_cfg.to_connection_uri())
        .await
        .expect("plant dedicated blind node in Personal Space");

    // Seed normal visible content under `/data/hello.txt`.
    let personal_target = HostSpaceFsTarget::Space {
        space_hex: personal_hex.clone(),
    };
    host::host_space_fs_mkdir(node_id, personal_target.clone(), "/data".to_owned(), None)
        .await
        .expect("mkdir /data");
    host::host_space_fs_write(
        node_id,
        personal_target.clone(),
        "/data/hello.txt".to_owned(),
        b"visible-user-data".to_vec(),
        None,
    )
    .await
    .expect("write /data/hello.txt");

    // 3. Spawn userland `AppProcess` granted `fs:mount:rw:/` + `kernel.portal.pick@1`.
    let wb = host::proc_spawn_workbench(node_id, TargetKindInfo::SessionGraphical)
        .await
        .expect("spawn workbench");
    let spawned = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.fsprobe".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn fsprobe");
    let pid = spawned.launched.expect("expected spawned fsprobe").pid;
    let req = host::permissions_prepare_request(
        node_id,
        pid,
        PermissionTargetInput::Capability {
            key: "fs:mount:rw:/".to_owned(),
        },
    )
    .await
    .expect("prepare fs:mount:rw:/");
    if let Some(approval_id) = req.approval_id {
        host::permissions_commit_approval(
            node_id,
            pid,
            approval_id,
            PermissionDecisionKind::GrantPersistent,
            Some(SpaceBindingInfo::All),
        )
        .await
        .expect("grant fs:mount:rw:/ on all Spaces");
    } else {
        assert_eq!(
            req.state,
            PermissionStateKind::Granted,
            "bundled fsprobe should have fs:mount:rw:/ granted"
        );
    }

    let mount_root = format!("/spaces/{personal_hex}");
    let sk_dir = format!("{mount_root}/.spacekernel");
    let sk_doc = format!("{mount_root}/.spacekernel/dedicated_blind_nodes.json");
    let data_hello = format!("{mount_root}/data/hello.txt");

    // Normal user files ARE readable via the mounted Personal Space root.
    assert_eq!(
        host::fs_read(node_id, pid, data_hello.clone())
            .await
            .expect("userland reads /data/hello.txt"),
        b"visible-user-data"
    );

    // 4. `.spacekernel` MUST be completely invisible in root `readdir`.
    let root_entries = host::fs_readdir(node_id, pid, mount_root.clone())
        .await
        .expect("userland readdir Personal Space root");
    assert!(root_entries.iter().any(|e| e.name == "data"));
    assert!(
        !root_entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(".spacekernel")),
        "root readdir must hide .spacekernel (got {root_entries:?})"
    );

    // 5. Every single FS syscall targeting `/.spacekernel` MUST fail closed with PermissionDenied.
    assert_eq!(
        host::fs_stat(node_id, pid, sk_dir.clone())
            .await
            .expect_err("stat /.spacekernel denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_stat(node_id, pid, sk_doc.clone())
            .await
            .expect_err("stat doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_readdir(node_id, pid, sk_dir.clone())
            .await
            .expect_err("readdir /.spacekernel denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_read(node_id, pid, sk_doc.clone())
            .await
            .expect_err("read doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_open(node_id, pid, sk_doc.clone(), false)
            .await
            .expect_err("open ro doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_open(node_id, pid, sk_doc.clone(), true)
            .await
            .expect_err("open rw doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_write(node_id, pid, sk_doc.clone(), b"tampered".to_vec())
            .await
            .expect_err("write doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_write(
            node_id,
            pid,
            format!("{sk_dir}/injected.json"),
            b"evil".to_vec(),
        )
        .await
        .expect_err("write new file inside /.spacekernel denied")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_write_cas(node_id, pid, sk_doc.clone(), b"tampered".to_vec(), None)
            .await
            .expect_err("write_cas doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_begin_write(node_id, pid, sk_doc.clone(), None, Some(8))
            .await
            .expect_err("begin_write existing doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_begin_write(node_id, pid, format!("{sk_dir}/stream.bin"), None, Some(8),)
            .await
            .expect_err("begin_write new file inside /.spacekernel denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_mkdir(node_id, pid, format!("{sk_dir}/sub"), None)
            .await
            .expect_err("mkdir inside /.spacekernel denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_remove(node_id, pid, sk_doc.clone())
            .await
            .expect_err("remove doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_remove(node_id, pid, sk_dir.clone())
            .await
            .expect_err("remove /.spacekernel denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_rename(
            node_id,
            pid,
            sk_doc.clone(),
            format!("{mount_root}/data/exfil.json"),
        )
        .await
        .expect_err("rename out of /.spacekernel denied")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_rename(
            node_id,
            pid,
            sk_dir.clone(),
            format!("{mount_root}/data/exfil_dir"),
        )
        .await
        .expect_err("rename /.spacekernel dir denied")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_rename(
            node_id,
            pid,
            data_hello.clone(),
            format!("{sk_dir}/drop.txt")
        )
        .await
        .expect_err("rename into /.spacekernel denied")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_rename(node_id, pid, sk_dir.clone(), sk_dir.clone())
            .await
            .expect_err("self-rename /.spacekernel denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_watch(node_id, pid, sk_dir.clone(), true)
            .await
            .expect_err("watch /.spacekernel denied")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::fs_watch(node_id, pid, sk_doc.clone(), false)
            .await
            .expect_err("watch doc denied")
            .code,
        ClientErrorCode::PermissionDenied
    );

    // 6. Portals & HostSpaceFs primitives MUST also hide & deny `/.spacekernel`.
    let picker_root =
        host::portal_list_space_picker_entries(node_id, personal_hex.clone(), "/".to_owned())
            .await
            .expect("picker root");
    assert!(
        !picker_root
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(".spacekernel")),
        "portal picker root must hide .spacekernel"
    );
    assert_eq!(
        host::portal_list_space_picker_entries(
            node_id,
            personal_hex.clone(),
            "/.spacekernel".to_owned(),
        )
        .await
        .expect_err("picker /.spacekernel denied")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::portal_grant_picked_space_handle(
            node_id,
            pid,
            personal_hex.clone(),
            "/.spacekernel".to_owned(),
            HandleResourceKindInfo::Directory,
            false,
            false,
            None,
        )
        .await
        .expect_err("portal grant dir /.spacekernel denied")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::portal_grant_picked_space_handle(
            node_id,
            pid,
            personal_hex.clone(),
            DEDICATED_BLIND_NODES_SPACE_PATH.to_owned(),
            HandleResourceKindInfo::File,
            false,
            false,
            None,
        )
        .await
        .expect_err("portal grant file doc denied")
        .code,
        ClientErrorCode::PermissionDenied
    );
    let host_root_entries =
        host::host_space_fs_readdir(node_id, personal_target.clone(), "/".to_owned())
            .await
            .expect("host_space_fs_readdir root");
    assert!(
        !host_root_entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(".spacekernel"))
    );
    assert_eq!(
        host::host_space_fs_read(
            node_id,
            personal_target,
            DEDICATED_BLIND_NODES_SPACE_PATH.to_owned(),
        )
        .await
        .expect_err("host_space_fs_read doc denied")
        .code,
        ClientErrorCode::PermissionDenied
    );

    // 7. Root recursive watch on Personal Space MUST NOT emit events when `/.spacekernel` mutates,
    //    while STILL firing on normal user file mutations!
    //    Synchronize with the node event pump by waiting for a pre-watch user file write to be
    //    reflected in `latest_cursor` before registering the watch.
    let pre_sync_cursor = host::latest_cursor(node_id).await.expect("pre_sync cursor");
    host::fs_write(
        node_id,
        pid,
        format!("{mount_root}/data/pre_watch_sync.txt"),
        b"drain".to_vec(),
    )
    .await
    .expect("write pre_watch_sync");
    let mut drained = false;
    for _ in 0..100 {
        if host::latest_cursor(node_id).await.expect("poll cursor") >= pre_sync_cursor + 2 {
            drained = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(drained, "event pump should drain pre-watch setup events");

    let watch_info = host::fs_watch(node_id, pid, mount_root.clone(), true)
        .await
        .expect("register root recursive watch");
    let watch_id = watch_info.watch_id.clone();
    let seen_watch_events = Arc::new(AtomicUsize::new(0));
    let seen_clone = Arc::clone(&seen_watch_events);
    let watch_id_clone = watch_id.clone();
    host::subscribe_events(node_id, 0, move |batch| {
        for ev in &batch.fs_watch_events {
            if ev.pid == pid && ev.watch_id == watch_id_clone {
                seen_clone.fetch_add(1, Ordering::SeqCst);
            }
        }
        true
    })
    .expect("subscribe events");

    // Mutate `/.spacekernel/dedicated_blind_nodes.json` via trusted host admin ops and confirm
    // the event pump actually processed both accepted records while delivering ZERO watch events.
    let cursor_before_sk = host::latest_cursor(node_id)
        .await
        .expect("cursor before sk");
    let second_cfg = DedicatedBlindNodeConfig {
        endpoint: EndpointId::from_bytes([0xE2; 32]),
        addrs: vec!["203.0.114.22:4433".to_owned()],
        token: None,
        label: Some("Second Vault".to_owned()),
    };
    host::blind_add_dedicated_node(node_id, second_cfg.to_connection_uri())
        .await
        .expect("add second dedicated node");
    host::blind_remove_dedicated_node(node_id, hex::encode(second_cfg.endpoint.as_bytes()))
        .await
        .expect("remove second dedicated node");
    let mut sk_processed = false;
    for _ in 0..100 {
        if host::latest_cursor(node_id).await.expect("poll sk cursor") >= cursor_before_sk + 2 {
            sk_processed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        sk_processed,
        "event pump must process both /.spacekernel records"
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        seen_watch_events.load(Ordering::SeqCst),
        0,
        "userland root watch MUST NOT observe kernel-reserved /.spacekernel mutations"
    );

    // Normal user file write MUST still fire the watch (proving the watch is active).
    host::fs_write(
        node_id,
        pid,
        format!("{mount_root}/data/visible_change.txt"),
        b"hello".to_vec(),
    )
    .await
    .expect("write visible user file");
    let mut fired = false;
    for _ in 0..40 {
        if seen_watch_events.load(Ordering::SeqCst) > 0 {
            fired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        fired,
        "userland root watch must fire on normal user file writes"
    );

    // 8. Direct object-ID `SpaceResourceBackend` and explicit-root `SpaceFsBackend::new`
    //    bound to `/.spacekernel` objects MUST fail closed at runtime with `PermissionDenied`.
    let fabric_iso = take_live_fabric("mem://spacekernel-isolation-test");
    let dp_iso: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_iso) as Arc<dyn FabricDataPlane>;
    let (_, sk_dir_opt, doc_obj_opt) = locate_kernel_reserved_objects(&dp_iso, personal).await;
    let sk_dir_obj = sk_dir_opt.expect(".spacekernel directory exists");
    let doc_obj = doc_obj_opt.expect("dedicated_blind_nodes.json exists");
    let doc_seg = FsSegment::parse("dedicated_blind_nodes.json").expect("segment");
    let doc_rel = FsPath::parse("/dedicated_blind_nodes.json").expect("rel path");
    let res_backend = SpaceResourceBackend::new(
        Arc::clone(&dp_iso),
        personal.default_domain(),
        doc_obj,
        doc_seg,
        true,
    );
    assert!(matches!(
        res_backend.stat(&FsPath::root()).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.stat(&doc_rel).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.readdir(&FsPath::root()).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.read(&doc_rel).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.read_range(&doc_rel, 0, 16).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.write(&doc_rel, b"{}").await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.write_cas(&doc_rel, b"{}", None).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.begin_write_stream(&doc_rel, None).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.file_history(&doc_rel).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.read_tips(&doc_rel).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.read_version(&doc_rel, &"00".repeat(32)).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend
            .read_version_range(&doc_rel, &"00".repeat(32), 0, 8)
            .await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        res_backend.merge_write(&doc_rel, &[], b"{}").await,
        Err(FsError::PermissionDenied)
    ));

    let explicit_sk_backend =
        SpaceFsBackend::new(Arc::clone(&dp_iso), personal.default_domain(), sk_dir_obj);
    assert!(matches!(
        explicit_sk_backend.stat(&FsPath::root()).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        explicit_sk_backend.readdir(&FsPath::root()).await,
        Err(FsError::PermissionDenied)
    ));
    assert!(matches!(
        explicit_sk_backend.read(&doc_rel).await,
        Err(FsError::PermissionDenied)
    ));

    // Dedicated node doc remained completely intact throughout all attacks.
    let listed = host::blind_list_dedicated_nodes(node_id)
        .await
        .expect("list dedicated nodes");
    assert_eq!(listed.nodes.len(), 1);
    assert_eq!(
        listed.nodes[0].endpoint_hex,
        hex::encode(secret_cfg.endpoint.as_bytes())
    );

    host::close_node(node_id).await.expect("close node");
}

// =============================================================================
// 6. Export Unconditionally Blocks `/.spacekernel` and `dedicated_blind_nodes.json`
// =============================================================================

#[tokio::test]
async fn export_unconditionally_blocks_spacekernel_and_dedicated_blind_nodes() {
    ensure_test_driver();

    let dir = "mem://export-blocks-spacekernel";
    let node_id = host::open_node(dir.to_owned(), None, None, true)
        .await
        .expect("open export test node");
    let fabric = take_live_fabric(dir);
    let dp: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;

    let created = host::create_node_identity(node_id)
        .await
        .expect("create identity");
    let user_id = node_substrate::UserId::from_hex(&created.user_hex).expect("user id");
    let personal = SpaceId::personal(user_id);
    let personal_hex = hex::encode(personal.as_bytes());
    let staged = host::begin_create_space(node_id, Some(personal_hex))
        .await
        .expect("begin personal space");
    let _ = host::commit_create_space(node_id, staged.staging_id)
        .await
        .expect("commit personal space");

    // Plant dedicated blind node with a distinctive secret token in `/.spacekernel`.
    let token_secret = [0xDE_u8; 32];
    let token_secret_hex = hex::encode(token_secret);
    let cfg = DedicatedBlindNodeConfig {
        endpoint: EndpointId::from_bytes([0xC9; 32]),
        addrs: vec!["203.0.114.77:4433".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: [0xC8; 16],
            token_secret: Zeroizing::new(token_secret),
        }),
        label: Some("Secret Custodian".to_owned()),
    };
    host::blind_add_dedicated_node(node_id, cfg.to_connection_uri())
        .await
        .expect("plant dedicated blind node");

    // Plant normal file, private dir file, AND a stray `/data/dedicated_blind_nodes.json`.
    let backend = SpaceFsBackend::for_space(Arc::clone(&dp), personal);
    backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir /data");
    backend
        .mkdir(&FsPath::parse("/data/.config").expect("p"))
        .await
        .expect("mkdir /data/.config");
    backend
        .write(&FsPath::parse("/data/notes.md").expect("p"), b"safe-notes")
        .await
        .expect("write notes");
    backend
        .write(
            &FsPath::parse("/data/.config/prefs.json").expect("p"),
            br#"{"theme":"dark"}"#,
        )
        .await
        .expect("write private prefs");
    backend
        .write(
            &FsPath::parse("/data/dedicated_blind_nodes.json").expect("p"),
            format!(r#"{{"leaked":"{token_secret_hex}"}}"#).as_bytes(),
        )
        .await
        .expect("write stray dedicated_blind_nodes.json");

    // Case A: `source_path: None`, `include_private_dirs: false`
    let dest_default = unique_temp_root("export-default");
    let manifest_default = export_space_to_directory(
        &dp,
        personal,
        &dest_default,
        &SpaceExportOptions {
            source_path: None,
            exclude_dir_names: Vec::new(),
            include_private_dirs: false,
        },
    )
    .await
    .expect("default export succeeds");
    assert_eq!(manifest_default.entries.len(), 1);
    assert_eq!(manifest_default.entries[0].path, "files/data/notes.md");
    assert!(!dest_default.join("files/.spacekernel").exists());
    assert!(
        !dest_default
            .join("files/data/dedicated_blind_nodes.json")
            .exists()
    );
    let manifest_default_raw =
        std::fs::read_to_string(dest_default.join("manifest.json")).expect("read manifest");
    assert!(!manifest_default_raw.contains(&token_secret_hex));

    // Case B: `source_path: None`, `include_private_dirs: true` MUST STILL exclude `.spacekernel`
    // and any `dedicated_blind_nodes.json`!
    let dest_priv = unique_temp_root("export-priv");
    let manifest_priv = export_space_to_directory(
        &dp,
        personal,
        &dest_priv,
        &SpaceExportOptions {
            source_path: None,
            exclude_dir_names: Vec::new(),
            include_private_dirs: true,
        },
    )
    .await
    .expect("include_private_dirs export succeeds");
    assert!(
        manifest_priv
            .entries
            .iter()
            .any(|e| e.path == "files/data/notes.md")
    );
    assert!(
        manifest_priv
            .entries
            .iter()
            .any(|e| e.path == "files/data/.config/prefs.json")
    );
    assert!(
        !manifest_priv
            .entries
            .iter()
            .any(|e| e.path.contains("spacekernel") || e.path.contains("dedicated_blind_nodes"))
    );
    assert!(!dest_priv.join("files/.spacekernel").exists());
    assert!(
        !dest_priv
            .join("files/data/dedicated_blind_nodes.json")
            .exists()
    );
    let manifest_priv_raw =
        std::fs::read_to_string(dest_priv.join("manifest.json")).expect("read manifest priv");
    assert!(!manifest_priv_raw.contains(&token_secret_hex));

    // Case C/D/E: Direct `source_path` targeting `/.spacekernel` fails closed regardless of `include_private_dirs`.
    let dest_denied = unique_temp_root("export-denied");
    for (src, include_priv) in [
        (DEDICATED_BLIND_NODES_SPACE_DIR, false),
        (DEDICATED_BLIND_NODES_SPACE_DIR, true),
        (DEDICATED_BLIND_NODES_SPACE_PATH, true),
        ("/data/.config", false),
    ] {
        let err = export_space_to_directory(
            &dp,
            personal,
            &dest_denied,
            &SpaceExportOptions {
                source_path: Some(src.to_owned()),
                exclude_dir_names: Vec::new(),
                include_private_dirs: include_priv,
            },
        )
        .await
        .expect_err("export of excluded/kernel-reserved source_path must fail closed");
        assert_eq!(err.code, ClientErrorCode::PermissionDenied);
    }

    host::close_node(node_id).await.expect("close node");
    let _ = std::fs::remove_dir_all(&dest_default);
    let _ = std::fs::remove_dir_all(&dest_priv);
    let _ = std::fs::remove_dir_all(&dest_denied);
}

// =============================================================================
// 7. Mutations Fail Closed on `PersonalSpaceDocRead::PendingSync`
// =============================================================================

#[tokio::test]
async fn dedicated_blind_nodes_mutations_fail_closed_on_pending_sync() {
    ensure_test_driver();

    // Case A: File exists in `/.spacekernel/dedicated_blind_nodes.json`, but its latest record
    // references an unsynced external blob chunk (`FsError::MissingObject`).
    let dir_a = "mem://pending-sync-missing-blob";
    let node_a = host::open_node(dir_a.to_owned(), None, None, true)
        .await
        .expect("open node A");
    let fabric_a = take_live_fabric(dir_a);
    let dp_a: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_a) as Arc<dyn FabricDataPlane>;

    let created_a = host::create_node_identity(node_a)
        .await
        .expect("create identity A");
    let user_a = node_substrate::UserId::from_hex(&created_a.user_hex).expect("user A");
    let personal_a = SpaceId::personal(user_a);
    let personal_domain_a = personal_a.default_domain();
    let staged_a = host::begin_create_space(node_a, Some(hex::encode(personal_a.as_bytes())))
        .await
        .expect("begin personal space A");
    let _ = host::commit_create_space(node_a, staged_a.staging_id)
        .await
        .expect("commit personal space A");

    let initial_cfg = DedicatedBlindNodeConfig {
        endpoint: EndpointId::from_bytes([0xF1; 32]),
        addrs: vec!["203.0.114.31:4433".to_owned()],
        token: None,
        label: Some("Cached Node".to_owned()),
    };
    host::blind_add_dedicated_node(node_a, initial_cfg.to_connection_uri())
        .await
        .expect("seed initial dedicated node");

    let (_, _, doc_obj_opt) = locate_kernel_reserved_objects(&dp_a, personal_a).await;
    let doc_obj = doc_obj_opt.expect("doc object exists");
    let existing_recs = dp_a
        .list_object_records(personal_domain_a, doc_obj)
        .await
        .expect("list doc records");
    let tips = project_file(&existing_recs).tips().to_vec();

    // Append an external BlobRef whose chunk is absent locally -> `read()` returns `FsError::MissingObject`.
    let missing_chunk = ChunkDescriptor::new(
        BlobChunkId::from_bytes([0xAB; 32]),
        personal_domain_a,
        ChunkEncoding::None {
            logical_length: ChunkLogicalLen::try_from_u32(64).expect("chunk len"),
        },
        ChunkKey::from_bytes([0xCD; 32]),
        ContentHash::from_bytes([0xEF; 32]),
    );
    let missing_blob = BlobRef::new(personal_domain_a, vec![missing_chunk]).expect("blob ref");
    let _ = dp_a
        .append_record(AppendRecordRequest {
            domain: personal_domain_a,
            object: doc_obj,
            parents: BoundedCanonicalSet::try_new(tips).expect("tips"),
            subkey: None,
            payload: RecordPayloadV1::External(missing_blob.clone()),
            retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Blob(missing_blob))
                .expect("retention"),
        })
        .await
        .expect("append external missing-blob record");

    // Read-only listing gracefully falls back to local bootstrap cache!
    let listed = host::blind_list_dedicated_nodes(node_a)
        .await
        .expect("list falls back to local cache during PendingSync");
    assert_eq!(listed.nodes.len(), 1);
    assert_eq!(
        listed.nodes[0].endpoint_hex,
        hex::encode(initial_cfg.endpoint.as_bytes())
    );

    // Mutations MUST fail closed with MissingObject without overwriting the unsynced doc!
    let extra_cfg = DedicatedBlindNodeConfig {
        endpoint: EndpointId::from_bytes([0xF2; 32]),
        addrs: vec!["203.0.114.32:4433".to_owned()],
        token: None,
        label: Some("Should Fail".to_owned()),
    };
    let add_err = host::blind_add_dedicated_node(node_a, extra_cfg.to_connection_uri())
        .await
        .expect_err("add must fail closed on PendingSync (MissingObject)");
    assert_eq!(add_err.code, ClientErrorCode::MissingObject);

    let remove_err =
        host::blind_remove_dedicated_node(node_a, hex::encode(initial_cfg.endpoint.as_bytes()))
            .await
            .expect_err("remove must fail closed on PendingSync (MissingObject)");
    assert_eq!(remove_err.code, ClientErrorCode::MissingObject);

    // Local bootstrap cache remained untouched.
    let listed_after = host::blind_list_dedicated_nodes(node_a)
        .await
        .expect("list still returns intact cache");
    assert_eq!(listed_after.nodes.len(), 1);
    host::close_node(node_a).await.expect("close node A");

    // Case B: `/.spacekernel` directory has an entry for `dedicated_blind_nodes.json` whose
    // target file object genesis has not synced yet (`QuarantineReason::MissingGenesis`).
    let dir_b = "mem://pending-sync-missing-genesis";
    let node_b = host::open_node(dir_b.to_owned(), None, None, true)
        .await
        .expect("open node B");
    let fabric_b = take_live_fabric(dir_b);
    let dp_b: Arc<dyn FabricDataPlane> = Arc::clone(&fabric_b) as Arc<dyn FabricDataPlane>;

    let created_b = host::create_node_identity(node_b)
        .await
        .expect("create identity B");
    let user_b = node_substrate::UserId::from_hex(&created_b.user_hex).expect("user B");
    let personal_b = SpaceId::personal(user_b);
    let personal_domain_b = personal_b.default_domain();
    let staged_b = host::begin_create_space(node_b, Some(hex::encode(personal_b.as_bytes())))
        .await
        .expect("begin personal space B");
    let _ = host::commit_create_space(node_b, staged_b.staging_id)
        .await
        .expect("commit personal space B");

    // Create `/.spacekernel` directory (by adding then removing? No: link a ghost file entry directly!).
    host::blind_add_dedicated_node(node_b, initial_cfg.to_connection_uri())
        .await
        .expect("create /.spacekernel dir");
    let (_, sk_dir_opt, existing_doc_opt) = locate_kernel_reserved_objects(&dp_b, personal_b).await;
    let sk_dir_obj = sk_dir_opt.expect("spacekernel dir exists");
    let _ = existing_doc_opt.expect("doc exists");
    let sk_dir_recs = dp_b
        .list_object_records(personal_domain_b, sk_dir_obj)
        .await
        .expect("sk dir recs");
    let sk_proj = project_dir(personal_domain_b, sk_dir_obj, &sk_dir_recs);
    let old_entry = sk_proj
        .entries
        .iter()
        .find(|e| e.name.as_str() == "dedicated_blind_nodes.json")
        .expect("old entry");
    // Unlink old file entry, then link a ghost ObjectId with zero local records.
    let _ = dp_b
        .append_record(AppendRecordRequest {
            domain: personal_domain_b,
            object: sk_dir_obj,
            parents: BoundedCanonicalSet::try_new(old_entry.active_records.as_slice().to_vec())
                .expect("active parents"),
            subkey: Some(old_entry.entry_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(
                    DirOpV1::RemoveEntry {
                        entry_subkey: old_entry.entry_subkey,
                    }
                    .to_canonical_bytes(),
                )
                .expect("remove op"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("unlink old doc");
    let sk_dir_recs2 = dp_b
        .list_object_records(personal_domain_b, sk_dir_obj)
        .await
        .expect("sk dir recs 2");
    let genesis_rec_id = sk_dir_recs2[0].record_id;
    let ghost_subkey = SubkeyClaimV1 {
        owner_user: user_b,
        nonce: [0x77; 32],
    };
    let ghost_obj = ObjectId::from_bytes([0x88; 32]);
    let _ = dp_b
        .append_record(AppendRecordRequest {
            domain: personal_domain_b,
            object: sk_dir_obj,
            parents: BoundedCanonicalSet::singleton(genesis_rec_id).expect("parent"),
            subkey: Some(ghost_subkey),
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(
                    DirOpV1::CreateEntry {
                        entry_subkey: ghost_subkey,
                        name: DirEntryName::parse("dedicated_blind_nodes.json").expect("name"),
                        target_domain: personal_domain_b,
                        target_object: ghost_obj,
                        kind: NodeKind::File,
                        flags: NodeFlags::NONE,
                    }
                    .to_canonical_bytes(),
                )
                .expect("create ghost op"),
            ),
            retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Object {
                domain: personal_domain_b,
                object: ghost_obj,
            })
            .expect("retention"),
        })
        .await
        .expect("link ghost doc entry");

    // Listing still falls back to cached node; both mutations fail closed with MissingObject!
    let listed_b = host::blind_list_dedicated_nodes(node_b)
        .await
        .expect("list falls back to cache on MissingGenesis");
    assert_eq!(listed_b.nodes.len(), 1);
    assert_eq!(
        host::blind_add_dedicated_node(node_b, extra_cfg.to_connection_uri())
            .await
            .expect_err("add fails closed on MissingGenesis")
            .code,
        ClientErrorCode::MissingObject
    );
    assert_eq!(
        host::blind_remove_dedicated_node(node_b, hex::encode(initial_cfg.endpoint.as_bytes()))
            .await
            .expect_err("remove fails closed on MissingGenesis")
            .code,
        ClientErrorCode::MissingObject
    );

    host::close_node(node_b).await.expect("close node B");
}

// =============================================================================
// 8. CLI Pre-Open Network Overrides Apply BEFORE Node Boot
// =============================================================================

#[tokio::test]
async fn cli_pre_open_network_overrides_apply_before_node_boot() {
    ensure_test_driver();

    let root = unique_temp_root("cli-pre-open-overrides");
    let root_str = root.to_string_lossy().into_owned();

    // First boot with default preferences, save public volunteering, then close.
    let ws1 = accounts::open_accounts_workspace(root_str.clone(), None, None, true)
        .await
        .expect("open initial workspace");
    let mut initial_prefs = ws1.preferences;
    initial_prefs.network.assist_offline_sync = true;
    initial_prefs.network.blind_custodian_whitelist_only = false;
    initial_prefs.network.blind_dedicated_only = false;
    accounts::update_client_preferences(root_str.clone(), initial_prefs)
        .await
        .expect("save public custodian prefs");
    accounts::close_accounts_workspace(root_str.clone())
        .await
        .expect("close initial workspace");
    let _ = take_opened_network_prefs_for_root(&root_str);

    // Reopen with pre-boot CLI overrides (`--blind-whitelist-only`, `--blind-dedicated-only`,
    // `--offline-sync-cache-mb 2048`, `--blind-file-cache-mb 0`): driver MUST observe overridden
    // flags on the VERY FIRST `open_node` call BEFORE any node starts!
    let ws2 = accounts::open_accounts_workspace_with_network_overrides(
        root_str.clone(),
        None,
        None,
        true,
        NetworkPreferencesPatch {
            offline_sync_cache_mb: Some(2048),
            blind_file_cache_mb: Some(0),
            blind_custodian_whitelist_only: Some(true),
            blind_dedicated_only: Some(true),
            auto_blind_file_max_mb: Some(0),
            ..NetworkPreferencesPatch::default()
        },
    )
    .await
    .expect("reopen with pre-open overrides");

    let boot_reqs = take_opened_network_prefs_for_root(&root_str);
    assert_eq!(boot_reqs.len(), 1, "exactly one account node opened");
    assert!(boot_reqs[0].assist_offline_sync);
    assert!(
        boot_reqs[0].blind_custodian_whitelist_only,
        "whitelist-only override must be active before node boot"
    );
    assert!(
        boot_reqs[0].blind_dedicated_only,
        "dedicated-only override must be active before node boot"
    );
    assert_eq!(boot_reqs[0].offline_sync_cache_mb, 2048);
    assert_eq!(boot_reqs[0].blind_file_cache_mb, 0);
    assert_eq!(boot_reqs[0].auto_blind_file_max_mb, 0);
    assert_eq!(ws2.preferences.network, boot_reqs[0]);

    let node_id = match ws2.accounts[0].node_state {
        AccountNodeState::Open { node_id } => node_id,
        ref other => panic!("expected Open node, got {other:?}"),
    };
    let status = host::blind_custodian_status(node_id)
        .await
        .expect("status immediately after pre-open override boot");
    assert!(status.whitelist_only);
    assert!(!status.public_dht_active);
    assert_eq!(status.file_pool_cap_bytes, 0);

    accounts::close_accounts_workspace(root_str.clone())
        .await
        .expect("close workspace 2");

    // Reopen with `--no-assist-offline-sync`: driver must see `assist_offline_sync = false` on boot.
    let ws3 = accounts::open_accounts_workspace_with_network_overrides(
        root_str.clone(),
        None,
        None,
        true,
        NetworkPreferencesPatch {
            assist_offline_sync: Some(false),
            ..NetworkPreferencesPatch::default()
        },
    )
    .await
    .expect("reopen with --no-assist-offline-sync");
    let boot_reqs3 = take_opened_network_prefs_for_root(&root_str);
    assert_eq!(boot_reqs3.len(), 1);
    assert!(!boot_reqs3[0].assist_offline_sync);
    assert!(boot_reqs3[0].blind_dedicated_only);
    assert!(!ws3.preferences.network.assist_offline_sync);

    accounts::close_accounts_workspace(root_str)
        .await
        .expect("close workspace 3");
    let _ = std::fs::remove_dir_all(&root);
}

// =============================================================================
// 9. Partial `update_client_preferences` Preserves Omitted Blind Custodian Fields
// =============================================================================

#[tokio::test]
async fn partial_update_client_preferences_preserves_new_blind_fields() {
    ensure_test_driver();

    let root = unique_temp_root("partial-prefs-preserve");
    let root_str = root.to_string_lossy().into_owned();
    let ws = accounts::open_accounts_workspace(root_str.clone(), None, None, true)
        .await
        .expect("open workspace");
    let node_id = match ws.accounts[0].node_state {
        AccountNodeState::Open { node_id } => node_id,
        ref other => panic!("expected Open node, got {other:?}"),
    };
    host::create_node_identity(node_id)
        .await
        .expect("create identity");

    // 1. Save full preferences with non-default original fields, strict privacy toggles,
    //    and custom capacities.
    dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "themeMode": "light",
                "locale": "enUs",
                "uiScaleMode": "auto",
                "uiScalePct": 100,
                "surfacePrefs": {},
                "network": {
                    "useOfficialRelays": false,
                    "customRelayUrls": ["https://relay.example.com"],
                    "enableLanDiscovery": false,
                    "assistOfflineSync": true,
                    "offlineSyncCacheMb": 1024,
                    "offlineSyncPerMailboxMb": 32,
                    "blindFileCacheMb": 4096,
                    "perSourceFileCacheMb": 128,
                    "blindCustodianWhitelistOnly": true,
                    "autoBlindFileMaxMb": 256,
                    "blindDedicatedOnly": true
                }
            }
        }),
        None,
    )
    .await
    .expect("save full privacy preferences");

    // 1b. Send a single-field partial `"network"` patch modifying only `blindCustodianWhitelistOnly`:
    //     ALL 5 original fields AND the other 5 new fields MUST be preserved verbatim!
    let single_field_resp = dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "network": {
                    "blindCustodianWhitelistOnly": false
                }
            }
        }),
        None,
    )
    .await
    .expect("single-field network patch");
    assert_eq!(
        single_field_resp.result["network"]["useOfficialRelays"],
        json!(false)
    );
    assert_eq!(
        single_field_resp.result["network"]["customRelayUrls"],
        json!(["https://relay.example.com"])
    );
    assert_eq!(
        single_field_resp.result["network"]["enableLanDiscovery"],
        json!(false)
    );
    assert_eq!(
        single_field_resp.result["network"]["assistOfflineSync"],
        json!(true)
    );
    assert_eq!(
        single_field_resp.result["network"]["offlineSyncCacheMb"],
        json!(1024)
    );
    assert_eq!(
        single_field_resp.result["network"]["offlineSyncPerMailboxMb"],
        json!(32)
    );
    assert_eq!(
        single_field_resp.result["network"]["blindFileCacheMb"],
        json!(4096)
    );
    assert_eq!(
        single_field_resp.result["network"]["perSourceFileCacheMb"],
        json!(128)
    );
    assert_eq!(
        single_field_resp.result["network"]["blindCustodianWhitelistOnly"],
        json!(false)
    );
    assert_eq!(
        single_field_resp.result["network"]["autoBlindFileMaxMb"],
        json!(256)
    );
    assert_eq!(
        single_field_resp.result["network"]["blindDedicatedOnly"],
        json!(true)
    );
    // Restore `blindCustodianWhitelistOnly: true` via single-field patch before legacy check.
    dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "network": {
                    "blindCustodianWhitelistOnly": true
                }
            }
        }),
        None,
    )
    .await
    .expect("restore blindCustodianWhitelistOnly");

    // 2. Send a legacy partial JSON payload containing ONLY the 5 original network fields
    //    (e.g. an older UI toggling dark mode): ALL 6 omitted new fields MUST be preserved!
    let legacy_resp = dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "themeMode": "dark",
                "locale": "zhCn",
                "uiScaleMode": "manual",
                "uiScalePct": 125,
                "surfacePrefs": { "dock": "bottom" },
                "network": {
                    "useOfficialRelays": true,
                    "customRelayUrls": [],
                    "enableLanDiscovery": true,
                    "assistOfflineSync": true,
                    "offlineSyncCacheMb": 1024
                }
            }
        }),
        None,
    )
    .await
    .expect("legacy partial update_client_preferences");

    assert_eq!(legacy_resp.result["themeMode"], json!("dark"));
    assert_eq!(legacy_resp.result["locale"], json!("zhCn"));
    assert_eq!(
        legacy_resp.result["network"]["offlineSyncPerMailboxMb"],
        json!(32)
    );
    assert_eq!(
        legacy_resp.result["network"]["blindFileCacheMb"],
        json!(4096)
    );
    assert_eq!(
        legacy_resp.result["network"]["perSourceFileCacheMb"],
        json!(128)
    );
    assert_eq!(
        legacy_resp.result["network"]["blindCustodianWhitelistOnly"],
        json!(true)
    );
    assert_eq!(
        legacy_resp.result["network"]["autoBlindFileMaxMb"],
        json!(256)
    );
    assert_eq!(
        legacy_resp.result["network"]["blindDedicatedOnly"],
        json!(true)
    );

    // Live node policies must also have remained strictly whitelist-only & dedicated-only!
    let status = host::blind_custodian_status(node_id)
        .await
        .expect("status after partial legacy update");
    assert!(status.whitelist_only);
    assert!(!status.public_dht_active);
    let nodes_view = host::blind_list_dedicated_nodes(node_id)
        .await
        .expect("dedicated view after partial legacy update");
    assert!(nodes_view.dedicated_only);
    assert_eq!(nodes_view.auto_blind_file_max_mb, 256);

    // 3. Omitting `"network"` entirely when toggling theme also preserves the entire network block.
    let no_net_resp = dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "themeMode": "system"
            }
        }),
        None,
    )
    .await
    .expect("update_client_preferences without network key");
    assert_eq!(no_net_resp.result["themeMode"], json!("system"));
    assert_eq!(
        no_net_resp.result["network"]["assistOfflineSync"],
        json!(true)
    );
    assert_eq!(
        no_net_resp.result["network"]["offlineSyncCacheMb"],
        json!(1024)
    );
    assert_eq!(
        no_net_resp.result["network"]["blindCustodianWhitelistOnly"],
        json!(true)
    );
    assert_eq!(
        no_net_resp.result["network"]["blindDedicatedOnly"],
        json!(true)
    );

    accounts::close_accounts_workspace(root_str)
        .await
        .expect("close workspace");
    let _ = std::fs::remove_dir_all(&root);
}

// =============================================================================
// 10. Zero-Secret Blind Hosting Snapshot & Live Watch Notifications on `/sys/node`
// =============================================================================

async fn wait_for_counter_advance(counter: &AtomicUsize, prev: usize, label: &str) -> usize {
    for _ in 0..100 {
        let now = counter.load(Ordering::SeqCst);
        if now > prev {
            return now;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for /sys/node watch notification: {label}");
}

#[tokio::test]
async fn sys_node_exposes_zero_secret_blind_hosting_snapshot_and_notifies_on_mutations() {
    ensure_test_driver();

    let root = unique_temp_root("sys-node-blind-snapshot");
    let root_str = root.to_string_lossy().into_owned();
    let ws = accounts::open_accounts_workspace(root_str.clone(), None, None, true)
        .await
        .expect("open workspace");
    let node_id = match ws.accounts[0].node_state {
        AccountNodeState::Open { node_id } => node_id,
        ref other => panic!("expected Open node, got {other:?}"),
    };
    let created = host::create_node_identity(node_id)
        .await
        .expect("create identity");
    let user_id = node_substrate::UserId::from_hex(&created.user_hex).expect("user id");
    let personal = SpaceId::personal(user_id);
    let staged = host::begin_create_space(node_id, Some(hex::encode(personal.as_bytes())))
        .await
        .expect("begin personal space");
    let _ = host::commit_create_space(node_id, staged.staging_id)
        .await
        .expect("commit personal space");

    let wb = host::proc_spawn_workbench(node_id, TargetKindInfo::SessionGraphical)
        .await
        .expect("spawn workbench");
    let admin_pid = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.nodeadmin".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn nodeadmin")
    .launched
    .expect("nodeadmin launched")
    .pid;
    let min_pid = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.minimal".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn minimal")
    .launched
    .expect("minimal launched")
    .pid;

    // Unprivileged process without `kernel.host.node@1` MUST NOT read `/sys/node`.
    assert_eq!(
        host::fs_read(node_id, min_pid, "/sys/node".to_owned())
            .await
            .expect_err("minimal app must not read /sys/node")
            .code,
        ClientErrorCode::NotFound
    );

    // Register a watch on `/sys/node` to verify immediate invalidation & notification on updates.
    let watch = host::fs_watch(node_id, admin_pid, "/sys/node".to_owned(), false)
        .await
        .expect("watch /sys/node");
    let node_watch_id = watch.watch_id;
    let watch_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&watch_hits);
    host::subscribe_events(node_id, 0, move |batch| {
        for ev in &batch.fs_watch_events {
            if ev.pid == admin_pid && ev.watch_id == node_watch_id {
                hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        }
        true
    })
    .expect("subscribe watch events");

    let read_sys_node = || async {
        let bytes = host::fs_read(node_id, admin_pid, "/sys/node".to_owned())
            .await
            .expect("read /sys/node");
        let raw = String::from_utf8(bytes).expect("utf-8 /sys/node");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("parse /sys/node");
        (raw, parsed)
    };

    // 1. Initial unlocked snapshot includes zero-secret blind hosting fields with schemaVersion 1.
    let (_raw0, doc0) = read_sys_node().await;
    assert_eq!(doc0["schemaVersion"], json!(1));
    assert_eq!(doc0["blindCustodian"]["mode"], json!("off"));
    assert_eq!(doc0["blindCustodian"]["whitelistOnly"], json!(false));
    assert_eq!(doc0["blindCustodian"]["publicDhtActive"], json!(false));
    assert_eq!(doc0["blindCustodian"]["activeAccessTokenCount"], json!(0));
    assert!(
        doc0["blindCustodian"]["selfConnectionUri"]
            .as_str()
            .is_some_and(|s| s.starts_with("blind://v1/"))
    );
    assert_eq!(doc0["dedicatedBlindNodes"], json!([]));
    assert_eq!(doc0["blindAccessTokens"], json!([]));

    // 2. Updating network preferences reconciles live blind custodian policy and notifies `/sys/node`.
    let mut prev_hits = watch_hits.load(Ordering::SeqCst);
    dispatch_host_command(
        "update_client_preferences",
        json!({
            "rootDir": root_str,
            "preferences": {
                "network": {
                    "assistOfflineSync": true,
                    "offlineSyncCacheMb": 1024,
                    "blindFileCacheMb": 2048,
                    "blindCustodianWhitelistOnly": true
                }
            }
        }),
        None,
    )
    .await
    .expect("enable whitelist-only blind custodian");
    prev_hits = wait_for_counter_advance(&watch_hits, prev_hits, "preferences update").await;

    let (_raw1, doc1) = read_sys_node().await;
    assert_eq!(doc1["blindCustodian"]["mode"], json!("active"));
    assert_eq!(doc1["blindCustodian"]["whitelistOnly"], json!(true));
    assert_eq!(doc1["blindCustodian"]["publicDhtActive"], json!(false));
    assert_eq!(
        doc1["blindCustodian"]["messagePoolCapBytes"],
        json!(1024_u64 * 1024 * 1024)
    );
    assert_eq!(
        doc1["blindCustodian"]["filePoolCapBytes"],
        json!(2048_u64 * 1024 * 1024)
    );

    // 3. Issuing a blind access token updates `/sys/node` with ZERO secrets leaked.
    let issued = host::blind_create_access_token(node_id, "Friend NAS".to_owned(), Some(512))
        .await
        .expect("create blind access token");
    let issued_parsed = DedicatedBlindNodeConfig::from_connection_uri(&issued.connection_uri)
        .expect("parse issued connection URI");
    let issued_secret_hex = hex::encode(
        *issued_parsed
            .token
            .expect("issued URI contains token pair")
            .token_secret,
    );
    prev_hits = wait_for_counter_advance(&watch_hits, prev_hits, "create access token").await;

    let (raw2, doc2) = read_sys_node().await;
    assert_eq!(doc2["blindCustodian"]["activeAccessTokenCount"], json!(1));
    assert_eq!(doc2["blindAccessTokens"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        doc2["blindAccessTokens"][0]["tokenIdHex"],
        json!(issued.token_id_hex)
    );
    assert_eq!(doc2["blindAccessTokens"][0]["label"], json!("Friend NAS"));
    assert_eq!(doc2["blindAccessTokens"][0]["quotaMb"], json!(512));
    assert_eq!(doc2["blindAccessTokens"][0]["revoked"], json!(false));
    assert!(
        !raw2.contains("tokenSecret")
            && !raw2.contains(&issued_secret_hex)
            && !raw2.contains(&issued.connection_uri),
        "/sys/node MUST NEVER expose access token secrets or issued connectionUri"
    );

    // 4. Updating access token quota updates `/sys/node` and triggers notification.
    assert!(
        host::blind_update_access_token_quota(node_id, issued.token_id_hex.clone(), Some(1024))
            .await
            .expect("update token quota")
    );
    prev_hits = wait_for_counter_advance(&watch_hits, prev_hits, "update token quota").await;
    let (_raw3, doc3) = read_sys_node().await;
    assert_eq!(doc3["blindAccessTokens"][0]["quotaMb"], json!(1024));

    // 5. Revoking access token updates `/sys/node` and drops `activeAccessTokenCount` to 0.
    assert!(
        host::blind_revoke_access_token(node_id, issued.token_id_hex.clone())
            .await
            .expect("revoke token")
    );
    prev_hits = wait_for_counter_advance(&watch_hits, prev_hits, "revoke token").await;
    let (_raw4, doc4) = read_sys_node().await;
    assert_eq!(doc4["blindAccessTokens"][0]["revoked"], json!(true));
    assert_eq!(doc4["blindCustodian"]["activeAccessTokenCount"], json!(0));

    // 6. Adding a dedicated blind node with a secret token updates `/sys/node` with ZERO secrets.
    let ded_secret = [0xAB_u8; 32];
    let ded_secret_hex = hex::encode(ded_secret);
    let ded_ep = EndpointId::from_bytes([0xD5; 32]);
    let ded_ep_hex = hex::encode(ded_ep.as_bytes());
    let ded_token_id = [0x42_u8; 16];
    let ded_cfg = DedicatedBlindNodeConfig {
        endpoint: ded_ep,
        addrs: vec!["203.0.114.88:4433".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: ded_token_id,
            token_secret: Zeroizing::new(ded_secret),
        }),
        label: Some("Home Vault".to_owned()),
    };
    let ded_uri = ded_cfg.to_connection_uri();
    host::blind_add_dedicated_node(node_id, ded_uri.clone())
        .await
        .expect("add dedicated blind node");
    prev_hits = wait_for_counter_advance(&watch_hits, prev_hits, "add dedicated node").await;

    let (raw5, doc5) = read_sys_node().await;
    assert_eq!(
        doc5["dedicatedBlindNodes"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        doc5["dedicatedBlindNodes"][0]["endpointHex"],
        json!(ded_ep_hex)
    );
    assert_eq!(doc5["dedicatedBlindNodes"][0]["label"], json!("Home Vault"));
    assert_eq!(doc5["dedicatedBlindNodes"][0]["hasToken"], json!(true));
    assert_eq!(
        doc5["dedicatedBlindNodes"][0]["tokenIdHex"],
        json!(hex::encode(ded_token_id))
    );
    assert!(
        !raw5.contains("tokenSecret")
            && !raw5.contains(&ded_secret_hex)
            && !raw5.contains(&ded_uri)
            && !raw5.contains(&issued_secret_hex)
            && !raw5.contains(&issued.connection_uri),
        "/sys/node MUST NEVER expose dedicated node tokenSecret or connectionUri"
    );

    // 7. Removing the dedicated blind node updates `/sys/node` back to empty.
    host::blind_remove_dedicated_node(node_id, ded_ep_hex)
        .await
        .expect("remove dedicated blind node");
    let _ = wait_for_counter_advance(&watch_hits, prev_hits, "remove dedicated node").await;
    let (_raw6, doc6) = read_sys_node().await;
    assert_eq!(doc6["dedicatedBlindNodes"], json!([]));

    accounts::close_accounts_workspace(root_str)
        .await
        .expect("close workspace");
    let _ = std::fs::remove_dir_all(&root);

    // 8. Cross-device Personal Space sync (`sync_dedicated_blind_nodes_from_personal_space`)
    //    must also invalidate and notify `/sys/node` on peer devices.
    let hub = Arc::new(InMemoryNetHub::new());
    let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
    let sync_user = UserIdentity::from_seed([0x91; 32]);
    let dev_a = DeviceIdentity::from_seed(sync_user.user_id(), [0x92; 32]);
    let dev_b = DeviceIdentity::from_seed(sync_user.user_id(), [0x93; 32]);
    let uc1 = UserControlRecordV1::sign_genesis(
        &sync_user,
        UserControlOp::AuthorizeDevice {
            device: dev_a.device_id(),
            hpke_pubkey: dev_a.hpke_public_key(),
        },
    );
    let uc2 = UserControlRecordV1::sign_next(
        &sync_user,
        &uc1,
        UserControlOp::AuthorizeDevice {
            device: dev_b.device_id(),
            hpke_pubkey: dev_b.hpke_public_key(),
        },
    );
    let ep_a = EndpointId::from_bytes([0x94; 32]);
    let ep_b = EndpointId::from_bytes([0x95; 32]);
    let dir_a = "mem://sys-node-sync-dev-a";
    let dir_b = "mem://sys-node-sync-dev-b";
    register_provision(
        dir_a,
        NodeProvision {
            hub: Arc::clone(&hub),
            endpoint: ep_a,
            store: InMemoryRawStore::new(),
            key_seed: [0x96; 32],
            env: Arc::clone(&env),
            pre_boot_identity: Some((
                UserIdentity::from_seed([0x91; 32]),
                dev_a,
                vec![uc1.clone(), uc2.clone()],
            )),
            live_fabric: None,
        },
    );
    register_provision(
        dir_b,
        NodeProvision {
            hub: Arc::clone(&hub),
            endpoint: ep_b,
            store: InMemoryRawStore::new(),
            key_seed: [0x97; 32],
            env: Arc::clone(&env),
            pre_boot_identity: Some((UserIdentity::from_seed([0x91; 32]), dev_b, vec![uc1, uc2])),
            live_fabric: None,
        },
    );

    let node_a = host::open_node(dir_a.to_owned(), None, None, true)
        .await
        .expect("open sync node A");
    let node_b = host::open_node(dir_b.to_owned(), None, None, true)
        .await
        .expect("open sync node B");
    let _fabric_a = take_live_fabric(dir_a);
    let fabric_b = take_live_fabric(dir_b);

    let sync_personal = SpaceId::personal(sync_user.user_id());
    let staged_sync = host::begin_create_space(node_a, Some(hex::encode(sync_personal.as_bytes())))
        .await
        .expect("begin sync personal space");
    let _ = host::commit_create_space(node_a, staged_sync.staging_id)
        .await
        .expect("commit sync personal space");

    fabric_b
        .sync_with_peer(ep_a, sync_personal.default_domain())
        .await
        .expect("initial personal sync A -> B");

    let wb_b = host::proc_spawn_workbench(node_b, TargetKindInfo::SessionGraphical)
        .await
        .expect("spawn workbench B");
    let admin_b = host::proc_spawn_instance(
        node_b,
        wb_b.pid,
        None,
        "org.test.nodeadmin".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn nodeadmin B")
    .launched
    .expect("nodeadmin B launched")
    .pid;
    let watch_b = host::fs_watch(node_b, admin_b, "/sys/node".to_owned(), false)
        .await
        .expect("watch /sys/node on B");
    let watch_b_id = watch_b.watch_id;
    let hits_b = Arc::new(AtomicUsize::new(0));
    let hits_b_clone = Arc::clone(&hits_b);
    host::subscribe_events(node_b, 0, move |batch| {
        for ev in &batch.fs_watch_events {
            if ev.pid == admin_b && ev.watch_id == watch_b_id {
                hits_b_clone.fetch_add(1, Ordering::SeqCst);
            }
        }
        true
    })
    .expect("subscribe B watch events");

    // Prime `/sys/node` cache on Device B before syncing a new dedicated node from Device A.
    let pre_sync_bytes = host::fs_read(node_b, admin_b, "/sys/node".to_owned())
        .await
        .expect("read /sys/node B before sync");
    let pre_sync_doc: serde_json::Value =
        serde_json::from_slice(&pre_sync_bytes).expect("parse B pre-sync /sys/node");
    assert_eq!(pre_sync_doc["dedicatedBlindNodes"], json!([]));

    let prev_b_hits = hits_b.load(Ordering::SeqCst);
    let synced_secret = [0xCD_u8; 32];
    let synced_secret_hex = hex::encode(synced_secret);
    let synced_ep = EndpointId::from_bytes([0xD9; 32]);
    let synced_cfg = DedicatedBlindNodeConfig {
        endpoint: synced_ep,
        addrs: vec!["203.0.114.99:4433".to_owned()],
        token: Some(BlindAccessTokenPair {
            token_id: [0x73; 16],
            token_secret: Zeroizing::new(synced_secret),
        }),
        label: Some("Synced Vault".to_owned()),
    };
    let synced_uri = synced_cfg.to_connection_uri();
    host::blind_add_dedicated_node(node_a, synced_uri.clone())
        .await
        .expect("add dedicated node on A");
    fabric_b
        .sync_with_peer(ep_a, sync_personal.default_domain())
        .await
        .expect("sync dedicated node A -> B");

    let _ = wait_for_counter_advance(&hits_b, prev_b_hits, "cross-device sync on B").await;
    let post_sync_raw = String::from_utf8(
        host::fs_read(node_b, admin_b, "/sys/node".to_owned())
            .await
            .expect("read /sys/node B after sync"),
    )
    .expect("utf-8 /sys/node B");
    let post_sync_doc: serde_json::Value =
        serde_json::from_str(&post_sync_raw).expect("parse B post-sync /sys/node");
    assert_eq!(
        post_sync_doc["dedicatedBlindNodes"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        post_sync_doc["dedicatedBlindNodes"][0]["endpointHex"],
        json!(hex::encode(synced_ep.as_bytes()))
    );
    assert!(
        !post_sync_raw.contains("tokenSecret")
            && !post_sync_raw.contains(&synced_secret_hex)
            && !post_sync_raw.contains(&synced_uri),
        "synced /sys/node on Device B MUST NOT leak token secrets"
    );

    // 9. Locking a node degrades ALL `/sys/node` blind fields cleanly without leaking prior
    //    unlocked state, and `FabricNode::lock()` clears in-memory dedicated blind nodes.
    fabric_b.lock().await.expect("lock node B");
    tokio::time::sleep(Duration::from_millis(160)).await;
    let locked_bytes = host::fs_read(node_b, admin_b, "/sys/node".to_owned())
        .await
        .expect("read /sys/node while locked");
    let locked_doc: serde_json::Value =
        serde_json::from_slice(&locked_bytes).expect("parse locked /sys/node");
    assert_eq!(locked_doc["blindCustodian"], json!(null));
    assert_eq!(locked_doc["blindAccessTokens"], json!([]));
    assert_eq!(locked_doc["dedicatedBlindNodes"], json!([]));
    assert!(
        fabric_b
            .blind_client_routing_policy()
            .dedicated_nodes
            .is_empty(),
        "FabricNode::lock() must clear in-memory dedicated blind nodes"
    );

    host::close_node(node_a).await.expect("close node A");
    host::close_node(node_b).await.expect("close node B");

    // 10. Full lock -> `host::unlock_node` roundtrip on a sealed-identity node clears
    //     `dedicatedBlindNodes` while locked and restores them on unlock.
    let dir_lu = "mem://sys-node-lock-unlock-roundtrip";
    let node_lu = host::open_node(dir_lu.to_owned(), None, None, true)
        .await
        .expect("open lock/unlock node");
    let fabric_lu = take_live_fabric(dir_lu);
    let created_lu = host::create_node_identity(node_lu)
        .await
        .expect("create identity for lock/unlock");
    let user_lu = node_substrate::UserId::from_hex(&created_lu.user_hex).expect("user lu");
    let personal_lu = SpaceId::personal(user_lu);
    let staged_lu = host::begin_create_space(node_lu, Some(hex::encode(personal_lu.as_bytes())))
        .await
        .expect("begin personal lu");
    let _ = host::commit_create_space(node_lu, staged_lu.staging_id)
        .await
        .expect("commit personal lu");
    host::blind_add_dedicated_node(node_lu, synced_uri.clone())
        .await
        .expect("add dedicated node before lock");
    let wb_lu = host::proc_spawn_workbench(node_lu, TargetKindInfo::SessionGraphical)
        .await
        .expect("spawn wb lu");
    let admin_lu = host::proc_spawn_instance(
        node_lu,
        wb_lu.pid,
        None,
        "org.test.nodeadmin".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn admin lu")
    .launched
    .expect("admin lu launched")
    .pid;
    let lu_watch = host::fs_watch(node_lu, admin_lu, "/sys/node".to_owned(), false)
        .await
        .expect("watch /sys/node lu");
    let lu_watch_id = lu_watch.watch_id;
    let lu_hits = Arc::new(AtomicUsize::new(0));
    let lu_hits_clone = Arc::clone(&lu_hits);
    host::subscribe_events(node_lu, 0, move |batch| {
        for ev in &batch.fs_watch_events {
            if ev.pid == admin_lu && ev.watch_id == lu_watch_id {
                lu_hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        }
        true
    })
    .expect("subscribe lu events");

    fabric_lu.lock().await.expect("lock sealed node");
    tokio::time::sleep(Duration::from_millis(160)).await;
    let locked_lu_doc: serde_json::Value = serde_json::from_slice(
        &host::fs_read(node_lu, admin_lu, "/sys/node".to_owned())
            .await
            .expect("read locked /sys/node lu"),
    )
    .expect("parse locked lu");
    assert_eq!(locked_lu_doc["dedicatedBlindNodes"], json!([]));
    assert!(
        fabric_lu
            .blind_client_routing_policy()
            .dedicated_nodes
            .is_empty()
    );

    let hits_before_unlock = lu_hits.load(Ordering::SeqCst);
    host::unlock_node(node_lu)
        .await
        .expect("unlock sealed node");
    let _ = wait_for_counter_advance(&lu_hits, hits_before_unlock, "unlock_node").await;
    let unlocked_lu_doc: serde_json::Value = serde_json::from_slice(
        &host::fs_read(node_lu, admin_lu, "/sys/node".to_owned())
            .await
            .expect("read unlocked /sys/node lu"),
    )
    .expect("parse unlocked lu");
    assert_eq!(
        unlocked_lu_doc["dedicatedBlindNodes"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        unlocked_lu_doc["dedicatedBlindNodes"][0]["endpointHex"],
        json!(hex::encode(synced_ep.as_bytes()))
    );

    host::close_node(node_lu).await.expect("close node lu");
}

// =============================================================================
// 11. Trusted Security Portal Authorization for Blind Hosting Actions
// =============================================================================

#[tokio::test]
async fn portal_security_account_authorizes_blind_hosting_actions_and_blocks_unauthorized() {
    ensure_test_driver();

    let dir = "mem://portal-security-blind-actions";
    let node_id = host::open_node(dir.to_owned(), None, None, true)
        .await
        .expect("open node");
    let created = host::create_node_identity(node_id)
        .await
        .expect("create identity");
    let user_id = node_substrate::UserId::from_hex(&created.user_hex).expect("user id");
    let personal = SpaceId::personal(user_id);
    let staged = host::begin_create_space(node_id, Some(hex::encode(personal.as_bytes())))
        .await
        .expect("begin personal space");
    let _ = host::commit_create_space(node_id, staged.staging_id)
        .await
        .expect("commit personal space");

    let wb = host::proc_spawn_workbench(node_id, TargetKindInfo::SessionGraphical)
        .await
        .expect("spawn workbench");
    let admin_pid = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.nodeadmin".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn nodeadmin")
    .launched
    .expect("nodeadmin launched")
    .pid;
    let spacesec_pid = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.spacesec".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn spacesec")
    .launched
    .expect("spacesec launched")
    .pid;
    let min_pid = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.minimal".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn minimal")
    .launched
    .expect("minimal launched")
    .pid;

    // Authorized `kernel.portal.security.account@1` caller succeeds for both blind actions.
    let acct_conn = host::srv_connect(
        node_id,
        admin_pid,
        "kernel.portal.security.account@1".to_owned(),
        None,
    )
    .await
    .expect("connect kernel.portal.security.account@1");
    for action in ["blind_dedicated_nodes", "blind_access_tokens"] {
        let resp = host::srv_call(
            node_id,
            admin_pid,
            acct_conn.connection_id.clone(),
            "check".to_owned(),
            json!({ "action": action }).to_string(),
            None,
            None,
        )
        .await
        .expect("account security portal check must authorize blind hosting action");
        let parsed: serde_json::Value =
            serde_json::from_str(&resp.result_json).expect("parse portal response");
        assert_eq!(parsed["authorized"], json!(true));
    }

    // Wrong contract (`kernel.portal.security.space@1`) MUST reject account blind hosting actions.
    assert_eq!(
        host::srv_connect(
            node_id,
            spacesec_pid,
            "kernel.portal.security.account@1".to_owned(),
            None,
        )
        .await
        .expect_err("spacesec must not connect to account security portal")
        .code,
        ClientErrorCode::PermissionDenied
    );
    let space_conn = host::srv_connect(
        node_id,
        spacesec_pid,
        "kernel.portal.security.space@1".to_owned(),
        None,
    )
    .await
    .expect("spacesec connects to space security portal");
    for action in ["blind_dedicated_nodes", "blind_access_tokens"] {
        assert_eq!(
            host::srv_call(
                node_id,
                spacesec_pid,
                space_conn.connection_id.clone(),
                "check".to_owned(),
                json!({ "action": action }).to_string(),
                None,
                None,
            )
            .await
            .expect_err("space security portal must reject blind hosting actions")
            .code,
            ClientErrorCode::InvalidInput
        );
    }

    // Unprivileged process MUST be denied connecting to either security portal contract.
    assert_eq!(
        host::srv_connect(
            node_id,
            min_pid,
            "kernel.portal.security.account@1".to_owned(),
            None,
        )
        .await
        .expect_err("minimal app must be denied account security portal")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        host::srv_connect(
            node_id,
            min_pid,
            "kernel.portal.security.space@1".to_owned(),
            None,
        )
        .await
        .expect_err("minimal app must be denied space security portal")
        .code,
        ClientErrorCode::PermissionDenied
    );

    host::close_node(node_id).await.expect("close node");
}

// =============================================================================
// 12. Space Hot-Set Promotion (`touch_space_hot` & `proc_spawn_instance`)
// =============================================================================

#[tokio::test]
async fn touch_space_hot_and_proc_spawn_instance_promote_cold_spaces() {
    ensure_test_driver();

    let dir = "mem://space-hot-set-promotion";
    let node_id = host::open_node(dir.to_owned(), None, None, true)
        .await
        .expect("open node");
    let fabric = take_live_fabric(dir);

    let created = host::create_node_identity(node_id)
        .await
        .expect("create identity");
    let user_id = node_substrate::UserId::from_hex(&created.user_hex).expect("user id");
    let personal = SpaceId::personal(user_id);
    let staged_personal = host::begin_create_space(node_id, Some(hex::encode(personal.as_bytes())))
        .await
        .expect("begin personal space");
    let _ = host::commit_create_space(node_id, staged_personal.staging_id)
        .await
        .expect("commit personal space");

    // Create 35 user Spaces (> default 32-domain hot limit) so the earliest Spaces become cold.
    let mut created_spaces: Vec<(SpaceId, String)> = Vec::new();
    for idx in 0..35usize {
        let stg = host::begin_create_space(node_id, None)
            .await
            .expect("begin space");
        let committed = host::commit_create_space(node_id, stg.staging_id)
            .await
            .expect("commit space");
        let sp = SpaceId::from_hex(&committed.space_hex).expect("parse space hex");
        if idx == 0 {
            // Seed a valid Space-hosted app inside `space_0` BEFORE later Spaces push it cold.
            let target = HostSpaceFsTarget::Space {
                space_hex: committed.space_hex.clone(),
            };
            for dir_path in [
                "/data",
                "/data/apps",
                "/data/apps/org.test.spaceapp",
                "/data/apps/org.test.spaceapp/assets",
            ] {
                host::host_space_fs_mkdir(node_id, target.clone(), dir_path.to_owned(), None)
                    .await
                    .expect("mkdir space app dir");
            }
            let manifest = json!({
                "name": "org.test.spaceapp",
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Cold Space App" },
                    "icon": "assets/icon.webp",
                    "entry": "index.html",
                    "capabilities": []
                }
            })
            .to_string();
            host::host_space_fs_write(
                node_id,
                target.clone(),
                "/data/apps/org.test.spaceapp/package.json".to_owned(),
                manifest.into_bytes(),
                None,
            )
            .await
            .expect("write space app manifest");
            host::host_space_fs_write(
                node_id,
                target.clone(),
                "/data/apps/org.test.spaceapp/assets/icon.webp".to_owned(),
                TEST_ICON_WEBP.to_vec(),
                None,
            )
            .await
            .expect("write space app icon");
            host::host_space_fs_write(
                node_id,
                target,
                "/data/apps/org.test.spaceapp/index.html".to_owned(),
                b"<html>cold-space-app</html>".to_vec(),
                None,
            )
            .await
            .expect("write space app index");
        }
        created_spaces.push((sp, committed.space_hex));
    }

    let (space_0, ref space_0_hex) = created_spaces[0];
    let (space_1, ref space_1_hex) = created_spaces[1];
    let (space_2, ref space_2_hex) = created_spaces[2];

    let wb = host::proc_spawn_workbench(node_id, TargetKindInfo::SessionGraphical)
        .await
        .expect("spawn workbench");
    let admin_pid = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.nodeadmin".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn nodeadmin")
    .launched
    .expect("nodeadmin launched")
    .pid;
    let min_pid = host::proc_spawn_instance(
        node_id,
        wb.pid,
        None,
        "org.test.minimal".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn minimal")
    .launched
    .expect("minimal launched")
    .pid;

    // Install `org.test.spaceapp` from `space_0` (read-only inspection of `space_0` does NOT warm it).
    let pkg_conn = host::srv_connect(node_id, admin_pid, "kernel.pkg.manage@1".to_owned(), None)
        .await
        .expect("connect kernel.pkg.manage@1");
    let prep = host::srv_call(
        node_id,
        admin_pid,
        pkg_conn.connection_id.clone(),
        "installFromSource".to_owned(),
        json!({
            "sourcePath": "/data/apps/org.test.spaceapp",
            "sourceSpaceHex": space_0_hex,
        })
        .to_string(),
        None,
        None,
    )
    .await
    .expect("prepare installFromSource");
    let pending = prep.pending_approval.expect("pending approval");
    let details: serde_json::Value =
        serde_json::from_str(&pending.details_json).expect("parse approval details");
    let source_hash_hex = details["summary"]["sourceHashHex"]
        .as_str()
        .expect("sourceHashHex")
        .to_owned();
    let _ = host::srv_call(
        node_id,
        admin_pid,
        pkg_conn.connection_id,
        "installFromSource".to_owned(),
        json!({
            "sourcePath": "/data/apps/org.test.spaceapp",
            "sourceSpaceHex": space_0_hex,
            "expectedSourceHashHex": source_hash_hex,
            "approvedCapabilities": [],
            "spaceBindings": [],
        })
        .to_string(),
        None,
        Some(pending.approval_id),
    )
    .await
    .expect("commit installFromSource");

    // Verify all three earliest Spaces (`space_0`, `space_1`, `space_2`) are currently COLD.
    let hot_initial = fabric.hot_domains_snapshot().expect("initial hot snapshot");
    let cold_initial = fabric
        .cold_domains_snapshot()
        .expect("initial cold snapshot");
    assert!(hot_initial.contains(&personal.default_domain()));
    for sp in [space_0, space_1, space_2] {
        assert!(
            !hot_initial.contains(&sp.default_domain())
                && cold_initial.contains(&sp.default_domain()),
            "expected earliest Space to be evicted to cold set"
        );
    }

    // 1. Caller lacking `kernel.spaces.read@1` MUST be rejected with PermissionDenied and NOT warm the Space.
    let denied = dispatch_host_command(
        "touch_space_hot",
        json!({
            "nodeId": node_id,
            "spaceHex": space_1_hex,
            "callerPid": min_pid,
        }),
        None,
    )
    .await
    .expect_err("caller without kernel.spaces.read@1 must be rejected");
    assert_eq!(denied.code, ClientErrorCode::PermissionDenied);
    assert!(
        !fabric
            .hot_domains_snapshot()
            .expect("hot snapshot after denied")
            .contains(&space_1.default_domain())
    );

    // 2. Nonexistent and uncommitted staged Spaces MUST fail closed with NotFound.
    let missing = dispatch_host_command(
        "touch_space_hot",
        json!({
            "nodeId": node_id,
            "spaceHex": "ee".repeat(32),
            "callerPid": admin_pid,
        }),
        None,
    )
    .await
    .expect_err("nonexistent space must return NotFound");
    assert_eq!(missing.code, ClientErrorCode::NotFound);

    let missing_pid = dispatch_host_command(
        "touch_space_hot",
        json!({
            "nodeId": node_id,
            "spaceHex": space_1_hex,
        }),
        None,
    )
    .await
    .expect_err("touch_space_hot without mandatory callerPid must fail closed");
    assert_eq!(missing_pid.code, ClientErrorCode::InvalidInput);

    let uncommitted = host::begin_create_space(node_id, None)
        .await
        .expect("stage uncommitted space");
    let staged_err = dispatch_host_command(
        "host_touch_space_hot",
        json!({
            "nodeId": node_id,
            "spaceHex": uncommitted.space_hex,
        }),
        None,
    )
    .await
    .expect_err("staged space must return NotFound");
    assert_eq!(staged_err.code, ClientErrorCode::NotFound);
    host::abort_create_space(node_id, uncommitted.staging_id)
        .await
        .expect("abort uncommitted space");

    // 3. Caller holding `kernel.spaces.read@1` promotes `space_1` from cold -> hot via `touch_space_hot`.
    dispatch_host_command(
        "touch_space_hot",
        json!({
            "nodeId": node_id,
            "spaceHex": space_1_hex,
            "callerPid": admin_pid,
        }),
        None,
    )
    .await
    .expect("authorized caller promotes space_1");
    let hot_after_pid = fabric.hot_domains_snapshot().expect("hot after pid touch");
    assert!(hot_after_pid.contains(&space_1.default_domain()));
    assert!(!hot_after_pid.contains(&space_2.default_domain()));

    // 4. Trusted host admin `host_touch_space_hot` promotes `space_2` from cold -> hot.
    dispatch_host_command(
        "host_touch_space_hot",
        json!({
            "nodeId": node_id,
            "spaceHex": space_2_hex,
        }),
        None,
    )
    .await
    .expect("trusted host promotes space_2");
    let hot_after_host = fabric.hot_domains_snapshot().expect("hot after host touch");
    assert!(hot_after_host.contains(&space_2.default_domain()));
    assert!(!hot_after_host.contains(&space_0.default_domain()));

    // 5. Launching an app from cold `space_0` via `proc_spawn_instance` automatically promotes `space_0` to hot!
    let spawned_app = host::proc_spawn_instance(
        node_id,
        wb.pid,
        Some(space_0_hex.clone()),
        "org.test.spaceapp".to_owned(),
        LaunchOriginKind::Launcher,
        None,
        None,
        None,
    )
    .await
    .expect("spawn app from cold space_0");
    assert!(spawned_app.launched.is_some());
    let hot_after_spawn = fabric.hot_domains_snapshot().expect("hot after spawn");
    let cold_after_spawn = fabric.cold_domains_snapshot().expect("cold after spawn");
    assert!(
        hot_after_spawn.contains(&space_0.default_domain())
            && !cold_after_spawn.contains(&space_0.default_domain()),
        "proc_spawn_instance with source_space_hex must warm the target Space into the hot set"
    );

    host::close_node(node_id).await.expect("close node");
}
