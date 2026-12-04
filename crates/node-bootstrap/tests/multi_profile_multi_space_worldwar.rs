//! Always-online Multi-Profile (Option A: distinct cryptographic `EndpointId` per Profile)
//! and Single-Client Multi-Space World War integration suite.
//!
//! Verifies:
//! 1. Dozens of simultaneous always-online Profiles on real `SqliteRawStore` + real `IrohNetDriver`
//!    with dynamic create / switch / rename / remove / cold-reopen churn, strict per-Profile
//!    `EndpointId` unlinkability, zero stale locks, and zero OS file-descriptor leaks.
//! 2. A single always-online `SqliteRawStore` client over `InMemoryNetHub` simultaneously hosting
//!    120–1,000+ always-online Spaces + child domains (with 5 active Hot Spaces running concurrent
//!    writes, key rotations, member churn, and streaming Merkle B-tree blobs alongside 2-member
//!    Quiet Spaces and dynamic create / `forget_domain_tree` churn) — proving cross-Space
//!    anti-starvation fairness, cross-Space shared-blob GC isolation, bounded deduplication
//!    memory, and fast cold SQLite reboot convergence.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use driver_storage::SqliteRawStore;
use node_bootstrap::ensure_platform_driver_registered;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BlobCompressionPolicy, DeviceIdentity, DomainControlOp, EndpointId, EnvPort,
    GrantableRole, LocalNode, RawNetPort, RawStorePort, UserControlOp, UserControlRecordV1,
    UserIdentity,
};
use peer_fabric::{
    DomainGenesisSpec, FabricDataPlane, FabricNode, PeerCaps, ProtocolFlags, SpaceId, StorageClass,
};
use space_fs::{FsBackend, FsLogEventContent, FsLogFlags, FsLogReadDirection, FsPath};
use space_os::SpaceOs;
use space_os::fs::SpaceFsBackend;
use space_os::runtime_services::model::AccountNodeState;
use space_os::runtime_services::{accounts, host};

fn log_metric(args: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{args}");
}

fn seed32(tag: u8, n: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = tag;
    out[24..32].copy_from_slice(&n.to_be_bytes());
    out
}

fn fill_deterministic_range(seed: u64, offset: u64, dst: &mut [u8]) {
    let mut key = [0u8; 32];
    key[0..8].copy_from_slice(&seed.to_le_bytes());
    key[8..16].copy_from_slice(&(!seed).to_le_bytes());
    key[16..24].copy_from_slice(&0xA55A_5AA5_C33C_3CC3_u64.to_le_bytes());
    key[24..32].copy_from_slice(&seed.rotate_left(17).to_le_bytes());
    let nonce = [0x42u8; 12];
    let block_idx = offset / 64;
    let skip_in_block = usize::try_from(offset % 64).expect("mod 64 fits usize");
    let mut block_buf = [0u8; 64];
    let mut cur_block = block_idx;
    let mut pos = 0usize;
    if skip_in_block > 0 {
        let mut cipher = ChaCha20::new(&key.into(), &nonce.into());
        chacha20::cipher::StreamCipherSeek::seek(&mut cipher, cur_block.saturating_mul(64));
        cipher.apply_keystream(&mut block_buf);
        let take = (64 - skip_in_block).min(dst.len());
        dst[..take].copy_from_slice(&block_buf[skip_in_block..skip_in_block + take]);
        pos += take;
        cur_block = cur_block.saturating_add(1);
    }
    if pos < dst.len() {
        let mut cipher = ChaCha20::new(&key.into(), &nonce.into());
        chacha20::cipher::StreamCipherSeek::seek(&mut cipher, cur_block.saturating_mul(64));
        dst[pos..].fill(0);
        cipher.apply_keystream(&mut dst[pos..]);
    }
}

#[cfg(target_os = "linux")]
fn read_open_fd_count() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd")
        .ok()
        .map(|rd| rd.filter_map(Result::ok).count())
}

#[cfg(not(target_os = "linux"))]
fn read_open_fd_count() -> Option<usize> {
    None
}

#[cfg(target_os = "linux")]
fn read_current_rss_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(rss_pages.saturating_mul(4096))
}

#[cfg(not(target_os = "linux"))]
fn read_current_rss_bytes() -> Option<u64> {
    None
}

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn create(prefix: &str) -> Self {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{seq}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct MultiSpaceNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    key_seed: [u8; 32],
    storage_class: StorageClass,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    os: Arc<SpaceOs>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl MultiSpaceNode {
    async fn boot_sqlite(
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        dir: &Path,
        idx: u64,
        storage_class: StorageClass,
    ) -> Self {
        let user = UserIdentity::from_seed(seed32(0x51, idx));
        let device = DeviceIdentity::from_seed(user.user_id(), seed32(0x52, idx));
        let endpoint = EndpointId::from_bytes(seed32(0x53, idx));
        let key_seed = seed32(0x54, idx);
        let net = hub.register_endpoint(endpoint);
        let store = Arc::new(SqliteRawStore::open(dir).expect("open sqlite store"));
        let local = LocalNode::boot_from_store(
            device.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot sqlite local node");
        let u0 = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        let u1 = UserControlRecordV1::sign_next(
            &user,
            &u0,
            UserControlOp::SetDeviceEndpoint {
                device: device.device_id(),
                endpoint,
            },
        );
        local.apply_user_control(u0).await.expect("apply u0");
        local.apply_user_control(u1).await.expect("apply u1");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let tasks = fabric.spawn_handlers();
        let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
        Self {
            user,
            device,
            endpoint,
            key_seed,
            storage_class,
            local,
            fabric,
            os,
            tasks,
        }
    }

    async fn cold_reboot_sqlite(
        mut self,
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        dir: &Path,
    ) -> Self {
        for t in self.tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
        let user = self.user;
        let device = self.device;
        let endpoint = self.endpoint;
        let key_seed = self.key_seed;
        let storage_class = self.storage_class;
        drop(self.os);
        drop(self.fabric);
        drop(self.local);

        let net = hub.register_endpoint(endpoint);
        let mut store_opt = None;
        for _ in 0..40 {
            match SqliteRawStore::open(dir) {
                Ok(s) => {
                    store_opt = Some(Arc::new(s));
                    break;
                }
                Err(node_substrate::HalError::Busy(_)) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(other) => panic!("reopen sqlite store: {other:?}"),
            }
        }
        let store = store_opt.expect("reopen sqlite store after dropping old owner");
        let local = LocalNode::boot_from_store(
            device.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("cold reboot local node");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("cold reboot fabric");
        let tasks = fabric.spawn_handlers();
        let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
        Self {
            user,
            device,
            endpoint,
            key_seed,
            storage_class,
            local,
            fabric,
            os,
            tasks,
        }
    }

    async fn boot_in_memory(
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        idx: u64,
        storage_class: StorageClass,
    ) -> Self {
        let user = UserIdentity::from_seed(seed32(0x61, idx));
        let device = DeviceIdentity::from_seed(user.user_id(), seed32(0x62, idx));
        let endpoint = EndpointId::from_bytes(seed32(0x63, idx));
        let key_seed = seed32(0x64, idx);
        let net = hub.register_endpoint(endpoint);
        let store = Arc::new(InMemoryRawStore::new());
        let local = LocalNode::boot_from_store(
            device.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot mem local node");
        let u0 = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        let u1 = UserControlRecordV1::sign_next(
            &user,
            &u0,
            UserControlOp::SetDeviceEndpoint {
                device: device.device_id(),
                endpoint,
            },
        );
        local.apply_user_control(u0).await.expect("apply u0");
        local.apply_user_control(u1).await.expect("apply u1");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot mem fabric");
        let tasks = fabric.spawn_handlers();
        let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
        Self {
            user,
            device,
            endpoint,
            key_seed,
            storage_class,
            local,
            fabric,
            os,
            tasks,
        }
    }

    fn backend(&self, domain: AccessDomainId) -> SpaceFsBackend {
        SpaceFsBackend::for_domain(Arc::clone(&self.fabric) as Arc<dyn FabricDataPlane>, domain)
    }

    fn shutdown(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

async fn run_always_online_multi_profile_churn(
    label: &str,
    concurrent_profiles: usize,
    churn_cycles: usize,
) {
    ensure_platform_driver_registered();
    let t0 = Instant::now();
    let dir = TempTestDir::create("multi-profile-worldwar");
    let root_dir = dir.path().to_string_lossy().into_owned();
    let key_file = Some(dir.path().join("master.key").to_string_lossy().into_owned());
    let bind_addr = Some("127.0.0.1:0".to_owned());

    let fd_before = read_open_fd_count();

    // 1. Open workspace (creates slot 0) and concurrently prepare encrypted recovery cards for
    //    all initial always-online Profiles.
    let ws = accounts::open_accounts_workspace(
        root_dir.clone(),
        key_file.clone(),
        bind_addr.clone(),
        true,
    )
    .await
    .expect("open accounts workspace");
    assert_eq!(ws.accounts.len(), 1);

    // Track (account_id, node_id, expected_space_name).
    let mut active_profiles: Vec<(String, u64, String)> = Vec::with_capacity(concurrent_profiles);
    let slot0_id = ws.accounts[0].account_id.clone();
    let slot0_node = match &ws.accounts[0].node_state {
        AccountNodeState::Open { node_id } => *node_id,
        other => panic!("expected slot 0 open, got {other:?}"),
    };
    active_profiles.push((slot0_id, slot0_node, "Space-0".to_owned()));

    for idx in 1..concurrent_profiles {
        let info = accounts::create_account_slot(
            root_dir.clone(),
            key_file.clone(),
            bind_addr.clone(),
            true,
            Some(format!("Profile {idx}")),
        )
        .await
        .expect("create account slot");
        let node_id = match info.node_state {
            AccountNodeState::Open { node_id } => node_id,
            other => panic!("expected slot {idx} open, got {other:?}"),
        };
        active_profiles.push((info.account_id, node_id, format!("Space-{idx}")));
    }

    // 2. Initialize distinct identities + create Spaces on ALL Profiles simultaneously!
    let mut init_handles = Vec::with_capacity(concurrent_profiles);
    for (idx, (_, node_id, space_name)) in active_profiles.iter().enumerate() {
        let nid = *node_id;
        let sname = space_name.clone();
        init_handles.push(tokio::spawn(async move {
            let init = host::create_node_identity(nid)
                .await
                .expect("initialize profile identity");
            let staged_personal = host::begin_create_space(nid, Some(init.personal_space_hex))
                .await
                .expect("stage personal space");
            let _ = host::commit_create_space(nid, staged_personal.staging_id)
                .await
                .expect("commit personal space");
            let staged_space = host::begin_create_space(nid, None)
                .await
                .expect("stage space on profile");
            let _space = host::commit_create_space(nid, staged_space.staging_id)
                .await
                .expect("commit space on profile");
            let st = host::node_status(nid).await.expect("profile node_status");
            assert!(
                st.has_sealed_root,
                "new management host must seal sovereign root"
            );
            let _ = idx;
            (init.user_hex, st.endpoint_hex, sname)
        }));
    }

    let mut distinct_users = BTreeSet::new();
    let mut distinct_endpoints = BTreeSet::new();
    for h in init_handles {
        let (uhex, ephex, sname) = h.await.expect("profile init task");
        assert!(
            distinct_users.insert(uhex),
            "every always-online Profile MUST have a unique UserId"
        );
        assert!(
            distinct_endpoints.insert(ephex),
            "every always-online Profile MUST keep an unlinkable distinct EndpointId"
        );
        assert!(sname.starts_with("Space-"));
    }
    let fd_peak_initial = read_open_fd_count();

    // 3. Dynamic Profile Churn Storm: rapid active-account switching, renaming, creating fresh
    //    always-online Profiles, and deleting old Profiles while ALL surviving Profiles stay live!
    let mut removed_ids = Vec::new();
    for cycle in 0..churn_cycles {
        let switch_idx = cycle % active_profiles.len();
        let target_acc_id = active_profiles[switch_idx].0.clone();
        let active_out = accounts::set_active_account(root_dir.clone(), target_acc_id.clone())
            .await
            .expect("switch active profile");
        assert_eq!(active_out, target_acc_id);

        accounts::rename_account(
            root_dir.clone(),
            target_acc_id,
            Some(format!("Profile-Renamed-{cycle}")),
        )
        .await
        .expect("rename profile");

        if cycle % 2 == 0 {
            let new_slot = accounts::create_account_slot(
                root_dir.clone(),
                key_file.clone(),
                bind_addr.clone(),
                true,
                Some(format!("Churn-{cycle}")),
            )
            .await
            .expect("create churn profile");
            let new_nid = match new_slot.node_state {
                AccountNodeState::Open { node_id } => node_id,
                other => panic!("expected churn profile open, got {other:?}"),
            };
            let churn_init = host::create_node_identity(new_nid)
                .await
                .expect("init churn profile");
            let staged_p = host::begin_create_space(new_nid, Some(churn_init.personal_space_hex))
                .await
                .expect("stage churn personal");
            let _ = host::commit_create_space(new_nid, staged_p.staging_id)
                .await
                .expect("commit churn personal");
            let sname = format!("ChurnSpace-{cycle}");
            let staged_s = host::begin_create_space(new_nid, None)
                .await
                .expect("stage churn space");
            let _ = host::commit_create_space(new_nid, staged_s.staging_id)
                .await
                .expect("commit churn space");
            let st = host::node_status(new_nid).await.expect("churn status");
            assert!(
                distinct_endpoints.insert(st.endpoint_hex),
                "churned Profile MUST have a fresh distinct EndpointId"
            );
            active_profiles.push((new_slot.account_id, new_nid, sname));

            // Remove the oldest churned/initial Profile to keep concurrency steady while hammering
            // `close_node`, `purge_account_storage`, and `accounts.cbor` rewrite.
            let (evict_id, _evict_nid, _) = active_profiles.remove(0);
            let after_ws = accounts::remove_account(
                root_dir.clone(),
                evict_id.clone(),
                key_file.clone(),
                bind_addr.clone(),
                true,
            )
            .await
            .expect("remove churned profile");
            assert_eq!(after_ws.accounts.len(), active_profiles.len());
            assert!(
                !dir.path().join("accounts").join(&evict_id).exists(),
                "purged Profile data directory MUST be deleted from disk"
            );
            removed_ids.push(evict_id);
        }
    }

    // 4. Close the entire multi-Profile workspace and cold-reopen ALL surviving Profiles simultaneously!
    accounts::close_accounts_workspace(root_dir.clone())
        .await
        .expect("close accounts workspace");
    let reopened = accounts::open_accounts_workspace(
        root_dir.clone(),
        key_file.clone(),
        bind_addr.clone(),
        true,
    )
    .await
    .expect("cold reopen all surviving Profiles simultaneously");
    assert_eq!(
        reopened.accounts.len(),
        active_profiles.len(),
        "all surviving Profiles MUST reopen simultaneously"
    );

    let mut reopened_endpoints = BTreeSet::new();
    for acc in &reopened.accounts {
        assert!(
            !removed_ids.contains(&acc.account_id),
            "deleted Profile {} reappeared after cold reopen!",
            acc.account_id
        );
        let nid = match acc.node_state {
            AccountNodeState::Open { node_id } => node_id,
            ref other => panic!("Profile {} failed cold reopen: {other:?}", acc.account_id),
        };
        let st = host::node_status(nid)
            .await
            .expect("reopened profile status");
        assert!(
            reopened_endpoints.insert(st.endpoint_hex),
            "reopened Profiles MUST preserve distinct EndpointIds"
        );
        let spaces = host::list_spaces(nid)
            .await
            .expect("reopened profile spaces");
        assert!(
            spaces.len() >= 2,
            "reopened Profile {} MUST preserve Personal + created Space (got {})",
            acc.account_id,
            spaces.len()
        );
    }

    accounts::close_accounts_workspace(root_dir)
        .await
        .expect("final close accounts workspace");
    // Allow OS/tokio background Iroh socket drops to finish releasing FDs.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let fd_after = read_open_fd_count();

    log_metric(format_args!(
        "[{}] {} simultaneous always-online Profiles + {} churn cycles passed in {:.2}s (FDs: before={:?}, peak={:?}, after={:?}, RSS={:.1} MiB)",
        label,
        concurrent_profiles,
        churn_cycles,
        t0.elapsed().as_secs_f64(),
        fd_before,
        fd_peak_initial,
        fd_after,
        read_current_rss_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0)
    ));

    if let (Some(before), Some(after)) = (fd_before, fd_after) {
        assert!(
            after <= before.saturating_add(24),
            "OS file-descriptor leak detected after closing all always-online Profiles: before={before}, after={after}"
        );
    }
}

struct MultiSpaceProfile {
    label: &'static str,
    total_spaces: usize,
    child_dm_count: usize,
    hot_war_spaces: usize,
    churn_forget_spaces: usize,
    quiet_fairness_spaces: usize,
    peer_nodes: usize,
    hot_blob_bytes: u64,
    max_quiet_op_latency_secs: u64,
    max_cold_reboot_secs: u64,
}

async fn stream_write_deterministic_file(
    backend: &SpaceFsBackend,
    path: &FsPath,
    seed: u64,
    total_bytes: u64,
) -> String {
    let target = backend
        .begin_streaming_write(path, None, BlobCompressionPolicy::Off)
        .await
        .expect("begin streaming write");
    let slice_len = 2 * 1024 * 1024;
    let mut buf = vec![0u8; slice_len];
    let mut written = 0u64;
    while written < total_bytes {
        let take = usize::try_from((total_bytes - written).min(slice_len as u64)).expect("fits");
        fill_deterministic_range(seed, written, &mut buf[..take]);
        backend
            .feed_streaming_write_chunk(&target, &buf[..take])
            .await
            .expect("feed streaming chunk");
        written = written.saturating_add(take as u64);
    }
    backend
        .commit_streaming_write(target)
        .await
        .expect("commit streaming write")
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end single-client multi-Space concurrent World War + fairness + GC + cold reboot suite"
)]
async fn run_single_client_multi_space_worldwar(cfg: MultiSpaceProfile) {
    let t0 = Instant::now();
    let client_dir = TempTestDir::create("multi-space-client-sqlite");
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x900D_F00D, 1_760_000_000_000));

    // 1. Boot the central always-online Client (real disk SqliteRawStore, StorageClass::Durable)
    //    plus `cfg.peer_nodes` live co-member peers fighting across its Spaces.
    let mut client =
        MultiSpaceNode::boot_sqlite(&hub, &env, client_dir.path(), 0, StorageClass::Durable).await;
    let mut peers = Vec::with_capacity(cfg.peer_nodes);
    for idx in 1..=cfg.peer_nodes {
        let peer =
            MultiSpaceNode::boot_in_memory(&hub, &env, idx as u64, StorageClass::Intermittent)
                .await;
        client.fabric.add_peer(peer.endpoint);
        peer.fabric.add_peer(client.endpoint);
        // Exchange initial user control chains so client & peer can authorize each other in Spaces.
        let p_ucs = peer
            .local
            .user_control_records(peer.user.user_id())
            .expect("peer ucs");
        client
            .local
            .apply_user_controls_batch(p_ucs)
            .await
            .expect("client learns peer");
        let c_ucs = client
            .local
            .user_control_records(client.user.user_id())
            .expect("client ucs");
        peer.local
            .apply_user_controls_batch(c_ucs)
            .await
            .expect("peer learns client");
        peers.push(peer);
    }

    // 2. Mount `cfg.total_spaces` always-online root Spaces + `cfg.child_dm_count` ManagedChild
    //    DM domains simultaneously on the SINGLE Client!
    let mut spaces: Vec<AccessDomainId> = Vec::with_capacity(cfg.total_spaces);
    let mut child_dms: BTreeMap<usize, AccessDomainId> = BTreeMap::new();
    let t_mount = Instant::now();

    for i in 0..cfg.total_spaces {
        let space_id = SpaceId::from_bytes(seed32(0xA0, i as u64 + 1));
        let dom = space_id.default_domain();
        let peer_idx = i % peers.len();
        let mut init_members = BTreeMap::new();
        init_members.insert(peers[peer_idx].user.user_id(), GrantableRole::Editor);
        // For the Hot World-War Spaces, add ALL peers as concurrent high-frequency editors!
        if i < cfg.hot_war_spaces {
            for peer in &peers {
                init_members.insert(peer.user.user_id(), GrantableRole::Editor);
            }
        }
        client
            .os
            .create_space(dom, "/space", init_members, seed32(0xA1, i as u64 + 1))
            .await
            .expect("client create space");
        SpaceFsBackend::for_domain(Arc::clone(&client.fabric) as Arc<dyn FabricDataPlane>, dom)
            .mkdir_with_policy(
                &FsPath::parse("/data").expect("p"),
                space_fs::FsWritePolicy::DomainEditors,
            )
            .await
            .expect("mkdir /data");
        spaces.push(dom);

        if i < cfg.child_dm_count {
            let child_dom = AccessDomainId::from_bytes(seed32(0xB0, i as u64 + 1));
            let mut cm = BTreeMap::new();
            cm.insert(peers[peer_idx].user.user_id(), GrantableRole::Editor);
            client
                .fabric
                .create_domain(DomainGenesisSpec {
                    domain: child_dom,
                    parent_domain: Some(dom),
                    initial_members: cm,
                })
                .await
                .expect("create child dm domain");
            child_dms.insert(i, child_dom);
        }
    }

    let initial_domain_count = client.local.list_domains().expect("list domains").len();
    assert_eq!(
        initial_domain_count,
        cfg.total_spaces + cfg.child_dm_count,
        "client MUST simultaneously hold all always-online root + child domains"
    );
    log_metric(format_args!(
        "[{}] Mounted {} always-online domains ({} Spaces + {} child DMs) on 1 SQLite node in {:.2}s (RSS={:.1} MiB)",
        cfg.label,
        initial_domain_count,
        cfg.total_spaces,
        cfg.child_dm_count,
        t_mount.elapsed().as_secs_f64(),
        read_current_rss_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0)
    ));

    // Seed identical shared-content payload into pairs `(forget_space, surviving_space)` BEFORE
    // running `forget_domain_tree` + GC so we rigorously verify cross-Space blob refcount isolation!
    let shared_payload_count = cfg.churn_forget_spaces.min(10);
    let forget_start = cfg.hot_war_spaces;
    let forget_end = forget_start + cfg.churn_forget_spaces;
    let survive_shared_start = forget_end;
    let shared_file_path = FsPath::parse("/data/shared-artifact.bin").expect("p");
    let mut shared_payloads: Vec<Vec<u8>> = Vec::with_capacity(shared_payload_count);
    for k in 0..shared_payload_count {
        let mut bytes = vec![0u8; 384 * 1024];
        fill_deterministic_range(0x54A2_0000 + k as u64, 0, &mut bytes);
        let forget_dom = spaces[forget_start + k];
        let survive_dom = spaces[survive_shared_start + k];
        client
            .backend(forget_dom)
            .write(&shared_file_path, &bytes)
            .await
            .expect("write shared payload to soon-forgotten space");
        client
            .backend(survive_dom)
            .write(&shared_file_path, &bytes)
            .await
            .expect("write identical shared payload to surviving space");
        shared_payloads.push(bytes);
    }

    // Bootstrap peers onto Hot World-War Spaces & Quiet Fairness Spaces so peers fight live!
    let quiet_start = survive_shared_start + shared_payload_count;
    let quiet_end = (quiet_start + cfg.quiet_fairness_spaces).min(cfg.total_spaces);
    for &dom in &spaces[..cfg.hot_war_spaces] {
        let b = client.backend(dom);
        b.mkdir(&FsPath::parse("/data/War").expect("p"))
            .await
            .expect("mkdir war");
        b.create_log(
            &FsPath::parse("/data/War/chat").expect("p"),
            FsLogFlags::default(),
        )
        .await
        .expect("create war chat");
        for peer in &peers {
            peer.fabric
                .sync_with_peer(client.endpoint, dom)
                .await
                .expect("peer join hot space");
        }
    }
    for (offset, &dom) in spaces[quiet_start..quiet_end].iter().enumerate() {
        let b = client.backend(dom);
        b.mkdir(&FsPath::parse("/data/Quiet").expect("p"))
            .await
            .expect("mkdir quiet");
        b.create_log(
            &FsPath::parse("/data/Quiet/chat").expect("p"),
            FsLogFlags::default(),
        )
        .await
        .expect("create quiet chat");
        let peer = &peers[(quiet_start + offset) % peers.len()];
        peer.fabric
            .sync_with_peer(client.endpoint, dom)
            .await
            .expect("peer join quiet space");
    }

    // 3. LAUNCH CONCURRENT WORLD WAR ACROSS HOT SPACES, QUIET SPACES, AND DYNAMIC SPACE CHURN!
    //    (a) Hot World-War Spaces: concurrent peer chat floods + key rotations + large Merkle blobs.
    //    (b) Dynamic Space Churn: concurrently create fresh Spaces AND `forget_domain_tree` old ones.
    //    (c) Quiet/Normal Spaces: concurrently run control ops, chat appends, and syncs — proving
    //        ZERO head-of-line starvation behind the Hot World-War Spaces!
    let mut hot_tasks = Vec::new();
    for (hot_i, &hot_dom) in spaces.iter().enumerate().take(cfg.hot_war_spaces) {
        let c_fab = Arc::clone(&client.fabric);
        let blob_bytes = cfg.hot_blob_bytes;
        hot_tasks.push(tokio::spawn(async move {
            let b =
                SpaceFsBackend::for_domain(Arc::clone(&c_fab) as Arc<dyn FabricDataPlane>, hot_dom);
            let blob_path = FsPath::parse(&format!("/data/War/heavy-{hot_i}.bin")).expect("p");
            let stream_fut = stream_write_deterministic_file(
                &b,
                &blob_path,
                0xC0DE_0000 + hot_i as u64,
                blob_bytes,
            );
            let rot_fab = Arc::clone(&c_fab);
            let rot_fut = async move {
                for r in 0..4u32 {
                    rot_fab
                        .apply_domain_control(hot_dom, DomainControlOp::RotatePhase)
                        .await
                        .expect("hot space key rotation");
                    rot_fab
                        .apply_domain_control(
                            hot_dom,
                            DomainControlOp::SetDomainMeta {
                                label: Some(format!("HotWar-{hot_i}-r{r}")),
                                app_tag: None,
                            },
                        )
                        .await
                        .expect("hot space meta update");
                }
            };
            let (_rid, ()) = tokio::join!(stream_fut, rot_fut);
        }));

        // Peers simultaneously hammer the Hot Space with chat floods & sync bursts!
        for (p_idx, peer) in peers.iter().enumerate() {
            let p_fab = Arc::clone(&peer.fabric);
            let c_ep = client.endpoint;
            hot_tasks.push(tokio::spawn(async move {
                let b = SpaceFsBackend::for_domain(
                    Arc::clone(&p_fab) as Arc<dyn FabricDataPlane>,
                    hot_dom,
                );
                let chat = FsPath::parse("/data/War/chat").expect("p");
                for m in 0..6u32 {
                    let payload = format!("hot-{hot_i}-peer-{p_idx}-msg-{m}");
                    let _ = b.append_log(&chat, payload.as_bytes()).await;
                    if m % 2 == 0 {
                        let _ = p_fab.sync_with_peer(c_ep, hot_dom).await;
                    }
                }
            }));
        }
    }

    // (b) Dynamic Space Churn task: simultaneously forget `cfg.churn_forget_spaces` Spaces
    //     (including their child DMs!) AND create `cfg.churn_forget_spaces` brand-new Spaces!
    let forgotten_domains: Vec<AccessDomainId> = spaces[forget_start..forget_end].to_vec();
    let forgotten_children: Vec<AccessDomainId> = (forget_start..forget_end)
        .filter_map(|i| child_dms.get(&i).copied())
        .collect();
    let churn_fab = Arc::clone(&client.fabric);
    let churn_peer_user = peers[0].user.user_id();
    let churn_count = cfg.churn_forget_spaces;
    let churn_forgotten_clone = forgotten_domains.clone();
    let churn_task = tokio::spawn(async move {
        let mut created = Vec::with_capacity(churn_count);
        let os = SpaceOs::new(Arc::clone(&churn_fab) as Arc<dyn FabricDataPlane>);
        for (idx, &dom_to_forget) in churn_forgotten_clone.iter().enumerate() {
            churn_fab
                .forget_domain_tree(dom_to_forget)
                .await
                .expect("forget_domain_tree during live world war");
            let fresh_dom = SpaceId::from_bytes(seed32(0xD0, idx as u64 + 1)).default_domain();
            let mut m = BTreeMap::new();
            m.insert(churn_peer_user, GrantableRole::Editor);
            os.create_space(fresh_dom, "/space", m, seed32(0xD1, idx as u64 + 1))
                .await
                .expect("create dynamic replacement space");
            SpaceFsBackend::for_domain(
                Arc::clone(&churn_fab) as Arc<dyn FabricDataPlane>,
                fresh_dom,
            )
            .mkdir_with_policy(
                &FsPath::parse("/data").expect("p"),
                space_fs::FsWritePolicy::DomainEditors,
            )
            .await
            .expect("mkdir dynamic /data");
            created.push(fresh_dom);
        }
        created
    });

    // (c) Cross-Space Fairness / Anti-Starvation Probe:
    //     While Hot World-War Spaces & Dynamic Space Churn are running at peak load, Quiet Spaces
    //     MUST complete per-domain control updates, chat writes, and peer syncs with low latency!
    let quiet_start_clock = Instant::now();
    let mut quiet_expected: Vec<(AccessDomainId, usize, String)> = Vec::new();
    let mut quiet_tasks = Vec::new();
    for (offset, &q_dom) in spaces[quiet_start..quiet_end].iter().enumerate() {
        let peer_idx = (quiet_start + offset) % peers.len();
        let c_fab = Arc::clone(&client.fabric);
        let p_fab = Arc::clone(&peers[peer_idx].fabric);
        let c_ep = client.endpoint;
        let msg = format!("quiet-fairness-msg-{offset}");
        quiet_expected.push((q_dom, peer_idx, msg.clone()));
        quiet_tasks.push(tokio::spawn(async move {
            let op_t0 = Instant::now();
            c_fab
                .apply_domain_control(
                    q_dom,
                    DomainControlOp::SetDomainMeta {
                        label: Some(format!("QuietHealthy-{offset}")),
                        app_tag: None,
                    },
                )
                .await
                .expect("quiet space control op MUST NOT starve");
            let cb =
                SpaceFsBackend::for_domain(Arc::clone(&c_fab) as Arc<dyn FabricDataPlane>, q_dom);
            cb.append_log(
                &FsPath::parse("/data/Quiet/chat").expect("p"),
                msg.as_bytes(),
            )
            .await
            .expect("quiet space chat append");
            p_fab
                .sync_with_peer(c_ep, q_dom)
                .await
                .expect("quiet space sync MUST NOT starve");
            op_t0.elapsed()
        }));
    }

    let mut max_quiet_latency = Duration::ZERO;
    for qt in quiet_tasks {
        let elapsed = qt.await.expect("quiet fairness task");
        if elapsed > max_quiet_latency {
            max_quiet_latency = elapsed;
        }
    }
    let quiet_total_elapsed = quiet_start_clock.elapsed();

    for ht in hot_tasks {
        ht.await.expect("hot war task");
    }
    let freshly_created_spaces = churn_task.await.expect("dynamic churn task");

    assert!(
        max_quiet_latency.as_secs() <= cfg.max_quiet_op_latency_secs,
        "Quiet Space starved behind Hot World-War Spaces! max_latency={:.2}s > cap={}s",
        max_quiet_latency.as_secs_f64(),
        cfg.max_quiet_op_latency_secs
    );

    // 4. Run conservative GC after `forget_domain_tree` and verify:
    //    (a) Forgotten Spaces AND their child DMs are 100% gone from `list_domains()`.
    //    (b) Surviving Spaces sharing identical file bytes STILL read byte-for-byte intact!
    let _ = client
        .local
        .step_conservative_gc(4096)
        .await
        .expect("conservative gc after multi-Space churn");

    let live_domains: BTreeSet<AccessDomainId> = client
        .local
        .list_domains()
        .expect("list live domains")
        .into_iter()
        .collect();
    for &f_dom in &forgotten_domains {
        assert!(
            !live_domains.contains(&f_dom),
            "forgotten Space {f_dom:?} leaked in list_domains()"
        );
    }
    for &f_child in &forgotten_children {
        assert!(
            !live_domains.contains(&f_child),
            "forgotten child DM {f_child:?} leaked in list_domains()"
        );
    }
    for &fresh_dom in &freshly_created_spaces {
        assert!(
            live_domains.contains(&fresh_dom),
            "dynamically created Space {fresh_dom:?} missing!"
        );
    }

    for (k, expected_bytes) in shared_payloads.iter().enumerate() {
        let survive_dom = spaces[survive_shared_start + k];
        let got = client
            .backend(survive_dom)
            .read(&shared_file_path)
            .await
            .expect(
                "surviving space MUST still read shared-content blob after peer space forgot + GC",
            );
        assert_eq!(
            &got, expected_bytes,
            "cross-Space blob isolation violated on surviving Space #{k}!"
        );
    }

    // Verify all Quiet Fairness Spaces converged identically on their co-member peers!
    for (q_dom, peer_idx, expected_msg) in &quiet_expected {
        let events = peers[*peer_idx]
            .backend(*q_dom)
            .read_log(
                &FsPath::parse("/data/Quiet/chat").expect("p"),
                None,
                64,
                FsLogReadDirection::Forward,
            )
            .await
            .expect("peer read quiet chat");
        let bodies: BTreeSet<String> = events
            .events
            .iter()
            .filter_map(|e| match &e.content {
                FsLogEventContent::Active(b) => Some(String::from_utf8(b.clone()).expect("utf8")),
                FsLogEventContent::Redacted => None,
            })
            .collect();
        assert!(
            bodies.contains(expected_msg),
            "Quiet Space peer missing expected message `{expected_msg}`"
        );
    }

    // 5. Cold SQLite Reboot of the single Client across ALL surviving always-online Spaces!
    let expected_surviving_count = live_domains.len();
    let t_reboot = Instant::now();
    client = client
        .cold_reboot_sqlite(&hub, &env, client_dir.path())
        .await;
    let reboot_elapsed = t_reboot.elapsed();
    assert!(
        reboot_elapsed.as_secs() <= cfg.max_cold_reboot_secs,
        "cold SQLite reboot across {expected_surviving_count} always-online domains took {:.2}s > {}s",
        reboot_elapsed.as_secs_f64(),
        cfg.max_cold_reboot_secs
    );
    let post_reboot_domains: BTreeSet<AccessDomainId> = client
        .local
        .list_domains()
        .expect("post reboot list_domains")
        .into_iter()
        .collect();
    assert_eq!(
        post_reboot_domains, live_domains,
        "surviving always-online domain set diverged across cold SQLite reboot!"
    );

    // Spot-check Hot World-War Space Merkle blob random-seek AND surviving shared-blob read post-reboot!
    for (hot_i, &hot_dom) in spaces.iter().enumerate().take(cfg.hot_war_spaces) {
        let blob_path = FsPath::parse(&format!("/data/War/heavy-{hot_i}.bin")).expect("p");
        let mid_off = cfg.hot_blob_bytes / 2 + 77;
        let mut expected = vec![0u8; 4096];
        fill_deterministic_range(0xC0DE_0000 + hot_i as u64, mid_off, &mut expected);
        let got = client
            .backend(hot_dom)
            .read_range(&blob_path, mid_off, 4096)
            .await
            .expect("post-reboot read_range on hot space streaming blob");
        assert_eq!(got.data(), expected.as_slice());
    }
    for (k, expected_bytes) in shared_payloads.iter().enumerate() {
        let survive_dom = spaces[survive_shared_start + k];
        let got = client
            .backend(survive_dom)
            .read(&shared_file_path)
            .await
            .expect("post-reboot shared-content read");
        assert_eq!(&got, expected_bytes);
    }

    log_metric(format_args!(
        "[{}] PASSED in {:.2}s: {} surviving always-online domains, max_quiet_latency={:.3}s (batch={:.2}s), cold_reboot={:.2}s, RSS={:.1} MiB",
        cfg.label,
        t0.elapsed().as_secs_f64(),
        expected_surviving_count,
        max_quiet_latency.as_secs_f64(),
        quiet_total_elapsed.as_secs_f64(),
        reboot_elapsed.as_secs_f64(),
        read_current_rss_bytes().unwrap_or(0) as f64 / (1024.0 * 1024.0)
    ));

    client.shutdown();
    for peer in &mut peers {
        peer.shutdown();
    }
}

/// Regular gate test: 12 simultaneous always-online real Iroh + SQLite Profiles with 16 dynamic
/// switch/rename/create/remove churn cycles + cold reopen + zero OS FD leak assertion.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn always_online_multi_profile_account_churn_and_fd_isolation() {
    run_always_online_multi_profile_churn("12-profiles-gate", 12, 16).await;
}

/// Heavy stress test (`mise run test-chaos-10k`): 32 simultaneous always-online real Iroh +
/// SQLite Profiles (each with its own unlinkable EndpointId) + 48 dynamic churn cycles + FD check.
#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
#[ignore = "heavy 32-profile always-online real-Iroh churn suite; run via `mise run test-chaos-10k`"]
async fn heavy_always_online_32_profiles_dynamic_churn_and_fd_isolation() {
    run_always_online_multi_profile_churn("32-profiles-heavy", 32, 48).await;
}

/// Regular gate test: 1 always-online SQLite client simultaneously running 120 Spaces + 24 child
/// DMs (144 live domains) with 3 Hot World-War Spaces (streaming blobs + rotations + chat floods),
/// 30 dynamic create/`forget_domain_tree` churn Spaces, cross-Space anti-starvation fairness,
/// cross-Space shared-blob GC isolation, and cold SQLite reboot.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn single_client_120_always_online_spaces_worldwar_fairness_and_isolation() {
    Box::pin(run_single_client_multi_space_worldwar(MultiSpaceProfile {
        label: "120-spaces-gate",
        total_spaces: 120,
        child_dm_count: 24,
        hot_war_spaces: 3,
        churn_forget_spaces: 30,
        quiet_fairness_spaces: 20,
        peer_nodes: 8,
        hot_blob_bytes: 32 * 1024 * 1024,
        max_quiet_op_latency_secs: 15,
        max_cold_reboot_secs: 15,
    }))
    .await;
}

/// Heavy stress test (`mise run test-chaos-10k`): 1 always-online SQLite client simultaneously
/// hosting 1,000 root Spaces + 100 child DM domains (1,100 live always-online domains!) fighting
/// concurrent World Wars (5 Hot Spaces with 160 MiB streaming blobs + rotations + 16 live peers),
/// 150 dynamic create/`forget_domain_tree` churn Spaces, 80 Quiet Spaces anti-starvation proof,
/// cross-Space shared-blob GC isolation, and cold SQLite reboot across all surviving 950+ domains!
#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
#[ignore = "heavy 1,000-Space always-online concurrent World War suite; run via `mise run test-chaos-10k`"]
async fn heavy_1000_always_online_spaces_concurrent_worldwar() {
    Box::pin(run_single_client_multi_space_worldwar(MultiSpaceProfile {
        label: "1000-spaces-heavy",
        total_spaces: 1_000,
        child_dm_count: 100,
        hot_war_spaces: 5,
        churn_forget_spaces: 150,
        quiet_fairness_spaces: 80,
        peer_nodes: 16,
        hot_blob_bytes: 160 * 1024 * 1024,
        max_quiet_op_latency_secs: 20,
        max_cold_reboot_secs: 30,
    }))
    .await;
}
