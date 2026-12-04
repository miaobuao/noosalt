use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::{AccessDomainId, DomainStorageAccounting, FabricFacade, SpaceId};
use space_fs::{FsBackend, FsNodeKind, FsPath};

use super::error::ClientError;
use super::host::{get_node, get_node_fs, run_on_runtime};
use super::model::{
    LargeFileInfo, SpaceStorageInfo, StorageItemCategory, StorageOverview, StorageReclaimResult,
};
use super::sys_views::SysWatchTopic;
use crate::fs::SpaceFsBackend;

pub const LARGE_FILE_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
const MAX_FS_NODES_PER_WALK: usize = 2_048;
const MAX_FS_DEPTH: usize = 32;
const MAX_SPACE_LARGEST_FILES: usize = 15;
const MAX_GLOBAL_LARGEST_FILES: usize = 50;
const MAX_DOMAIN_ANCESTOR_HOPS: usize = 64;

struct FsWalkSummary {
    total_file_bytes: u64,
    files: Vec<LargeFileInfo>,
    truncated: bool,
}

async fn walk_fs_files_metadata(
    backend: &SpaceFsBackend,
    root_path: &FsPath,
    space_hex: &str,
    category: StorageItemCategory,
) -> FsWalkSummary {
    let mut stack: Vec<(FsPath, usize)> = vec![(root_path.clone(), 0)];
    let mut visited_dirs: BTreeSet<String> = BTreeSet::new();
    let mut visited_nodes: usize = 0;
    let mut total_file_bytes: u64 = 0;
    let mut files: Vec<LargeFileInfo> = Vec::new();
    let mut truncated = false;

    while let Some((dir_path, depth)) = stack.pop() {
        if !visited_dirs.insert(dir_path.as_str().to_owned()) {
            continue;
        }
        let entries = match backend.readdir(&dir_path).await {
            Ok(list) => list,
            Err(_) => continue,
        };
        for entry in entries {
            visited_nodes = visited_nodes.saturating_add(1);
            if visited_nodes > MAX_FS_NODES_PER_WALK {
                truncated = true;
                break;
            }
            let child_path = match dir_path.join(entry.name.as_str()) {
                Ok(p) => p,
                Err(_) => continue,
            };
            match entry.kind {
                FsNodeKind::Directory => {
                    if depth < MAX_FS_DEPTH {
                        stack.push((child_path, depth.saturating_add(1)));
                    } else {
                        truncated = true;
                    }
                }
                FsNodeKind::File => {
                    total_file_bytes = total_file_bytes.saturating_add(entry.size);
                    if entry.size > 0 {
                        files.push(LargeFileInfo {
                            space_hex: space_hex.to_owned(),
                            path: child_path.as_str().to_owned(),
                            file_name: entry.name.as_str().to_owned(),
                            size_bytes: entry.size,
                            category,
                        });
                    }
                }
                FsNodeKind::AppendLog => {
                    // `FsDirEntry.size` for AppendLog is event count rather than byte length.
                }
            }
        }
        if truncated {
            break;
        }
    }

    FsWalkSummary {
        total_file_bytes,
        files,
        truncated,
    }
}

fn resolve_root_domain(
    domain: AccessDomainId,
    parent_map: &BTreeMap<AccessDomainId, Option<AccessDomainId>>,
) -> AccessDomainId {
    let mut cur = domain;
    for _ in 0..MAX_DOMAIN_ANCESTOR_HOPS {
        match parent_map.get(&cur).copied().flatten() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }
    cur
}

fn sort_large_files_desc(items: &mut [LargeFileInfo]) {
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.space_hex.cmp(&b.space_hex))
            .then_with(|| a.path.cmp(&b.path))
    });
}

pub(crate) async fn compute_storage_overview(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<StorageOverview, ClientError> {
    let acct = fabric
        .storage_accounting()
        .await
        .map_err(|e| ClientError::from_fabric("storage accounting", &e))?;

    let mut parent_map: BTreeMap<AccessDomainId, Option<AccessDomainId>> = BTreeMap::new();
    let mut domain_acct: BTreeMap<AccessDomainId, DomainStorageAccounting> = BTreeMap::new();
    for entry in acct.domains {
        parent_map.insert(entry.domain, entry.parent_domain);
        domain_acct.insert(entry.domain, entry);
    }

    let mut children_by_root: BTreeMap<AccessDomainId, Vec<DomainStorageAccounting>> =
        BTreeMap::new();
    for entry in domain_acct.values() {
        let root = resolve_root_domain(entry.domain, &parent_map);
        children_by_root
            .entry(root)
            .or_default()
            .push(entry.clone());
    }

    let local_user = fabric.local_user().await.ok();
    let all_domains = fabric
        .list_domains()
        .await
        .map_err(|e| ClientError::from_fabric("list spaces for storage", &e))?;

    let mut spaces_out: Vec<SpaceStorageInfo> = Vec::new();
    let mut global_files: Vec<LargeFileInfo> = Vec::new();
    let mut any_truncated = acct.truncated;
    let mut total_files_bytes: u64 = 0;
    let mut total_app_data_bytes: u64 = 0;
    let mut total_other_bytes: u64 = 0;

    for domain in all_domains {
        let Ok(Some(info)) = fabric.domain_info(domain).await else {
            continue;
        };
        if info.parent_domain.is_some() || info.domain_roots.is_empty() {
            continue;
        }
        let data_plane: Arc<dyn peer_fabric::FabricDataPlane> =
            Arc::clone(fabric) as Arc<dyn peer_fabric::FabricDataPlane>;
        let space_id = SpaceId::from_domain(domain);
        let space_hex = hex::encode(space_id.as_bytes());
        let is_personal = local_user.is_some_and(|u| SpaceId::personal(u) == space_id);
        let backend = SpaceFsBackend::for_space(Arc::clone(&data_plane), space_id);

        let mut space_files_bytes: u64 = 0;
        let mut space_app_data_bytes: u64 = 0;
        let mut space_largest_files: Vec<LargeFileInfo> = Vec::new();

        if info.crypto_ready {
            let walk = walk_fs_files_metadata(
                &backend,
                &FsPath::root(),
                &space_hex,
                StorageItemCategory::File,
            )
            .await;
            for file in walk.files {
                space_files_bytes = space_files_bytes.saturating_add(file.size_bytes);
                space_largest_files.push(file);
            }
            any_truncated |= walk.truncated;
        }

        let mut root_domain_blob_bytes: u64 = 0;
        let mut child_domain_blob_bytes: u64 = 0;
        let mut child_domain_walk_bytes: u64 = 0;
        if let Some(group) = children_by_root.get(&domain) {
            for dom in group {
                if dom.domain != domain {
                    child_domain_blob_bytes =
                        child_domain_blob_bytes.saturating_add(dom.live_blob_bytes);
                    let child_backend =
                        SpaceFsBackend::for_domain(Arc::clone(&data_plane), dom.domain);
                    let walk = walk_fs_files_metadata(
                        &child_backend,
                        &FsPath::root(),
                        &space_hex,
                        StorageItemCategory::AppData,
                    )
                    .await;
                    child_domain_walk_bytes =
                        child_domain_walk_bytes.saturating_add(walk.total_file_bytes);
                    any_truncated |= walk.truncated;
                    space_largest_files.extend(walk.files);
                } else {
                    root_domain_blob_bytes =
                        root_domain_blob_bytes.saturating_add(dom.live_blob_bytes);
                }
            }
        }
        space_app_data_bytes = space_app_data_bytes
            .saturating_add(child_domain_walk_bytes.max(child_domain_blob_bytes));

        let space_other_bytes = root_domain_blob_bytes.saturating_sub(space_files_bytes);
        let space_total_bytes = space_files_bytes
            .saturating_add(space_app_data_bytes)
            .saturating_add(space_other_bytes);

        sort_large_files_desc(&mut space_largest_files);
        global_files.extend(space_largest_files.iter().cloned());
        space_largest_files.truncate(MAX_SPACE_LARGEST_FILES);

        total_files_bytes = total_files_bytes.saturating_add(space_files_bytes);
        total_app_data_bytes = total_app_data_bytes.saturating_add(space_app_data_bytes);
        total_other_bytes = total_other_bytes.saturating_add(space_other_bytes);

        spaces_out.push(SpaceStorageInfo {
            space_hex,
            is_personal,
            can_remove: !is_personal,
            total_bytes: space_total_bytes,
            files_bytes: space_files_bytes,
            app_data_bytes: space_app_data_bytes,
            other_bytes: space_other_bytes,
            largest_files: space_largest_files,
        });
    }

    spaces_out.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.is_personal.cmp(&a.is_personal))
            .then_with(|| a.space_hex.cmp(&b.space_hex))
    });

    sort_large_files_desc(&mut global_files);
    global_files.truncate(MAX_GLOBAL_LARGEST_FILES);

    total_other_bytes = total_other_bytes.saturating_add(acct.protected_other_blob_bytes);
    let total_used_bytes = total_files_bytes
        .saturating_add(total_app_data_bytes)
        .saturating_add(acct.history_blob_bytes)
        .saturating_add(acct.reclaimable_blob_bytes)
        .saturating_add(total_other_bytes);

    Ok(StorageOverview {
        total_used_bytes,
        physical_blob_bytes: acct.total_physical_blob_bytes,
        quota_bytes: acct.quota_bytes,
        available_disk_bytes: acct.available_disk_bytes,
        files_bytes: total_files_bytes,
        app_data_bytes: total_app_data_bytes,
        history_bytes: acct.history_blob_bytes,
        reclaimable_bytes: acct.reclaimable_blob_bytes,
        other_bytes: total_other_bytes,
        reclaimable_chunk_count: acct.reclaimable_chunk_count,
        reclaim_blocked_pending_sync: acct.pending_deps_blocking_gc,
        truncated: any_truncated,
        large_file_threshold_bytes: LARGE_FILE_THRESHOLD_BYTES,
        spaces: spaces_out,
        largest_files: global_files,
    })
}

pub async fn storage_overview(node_id: u64) -> Result<StorageOverview, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        compute_storage_overview(&fabric).await
    })
    .await
}

pub async fn set_storage_quota(
    node_id: u64,
    quota_bytes: Option<u64>,
) -> Result<StorageOverview, ClientError> {
    run_on_runtime(async move {
        if quota_bytes == Some(0) {
            return Err(ClientError::invalid_input(
                "storage quota must be greater than zero",
            ));
        }
        let fabric = get_node(node_id)?;
        fabric
            .set_physical_quota_bytes(quota_bytes)
            .await
            .map_err(|e| ClientError::from_fabric("set storage quota", &e))?;
        if let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Storage);
        }
        compute_storage_overview(&fabric).await
    })
    .await
}

pub async fn set_storage_quota_for_pid(
    node_id: u64,
    caller_pid: u64,
    quota_bytes: Option<u64>,
) -> Result<StorageOverview, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let caller = pm
            .process(caller_pid)
            .map_err(|e| ClientError::from_fs("set storage quota caller", &e))?;
        if !caller
            .has_kernel_contract(crate::runtime_services::manifest::KernelContract::HostStorage)
        {
            return Err(ClientError::new(
                crate::runtime_services::error::ClientErrorCode::PermissionDenied,
                "kernel.host.storage@1 is required to modify storage quota",
            ));
        }
        set_storage_quota(node_id, quota_bytes).await
    })
    .await
}

pub async fn reclaim_storage(node_id: u64) -> Result<StorageReclaimResult, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let report = fabric
            .reclaim_storage()
            .await
            .map_err(|e| ClientError::from_fabric("reclaim storage", &e))?;
        if let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Storage);
        }
        Ok(StorageReclaimResult {
            freed_bytes: report.freed_bytes,
            freed_chunks: report.freed_chunks,
            remaining_physical_bytes: report.remaining_physical_bytes,
            aborted_pending_deps: report.aborted_pending_deps,
        })
    })
    .await
}

pub async fn reclaim_storage_for_pid(
    node_id: u64,
    caller_pid: u64,
) -> Result<StorageReclaimResult, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_fs(node_id)?;
        let caller = pm
            .process(caller_pid)
            .map_err(|e| ClientError::from_fs("reclaim storage caller", &e))?;
        if !caller
            .has_kernel_contract(crate::runtime_services::manifest::KernelContract::HostStorage)
        {
            return Err(ClientError::new(
                crate::runtime_services::error::ClientErrorCode::PermissionDenied,
                "kernel.host.storage@1 is required to reclaim local storage",
            ));
        }
        reclaim_storage(node_id).await
    })
    .await
}

pub async fn recover_node_storage(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        fabric
            .recover_from_store()
            .await
            .map_err(|e| ClientError::from_fabric("recover storage", &e))
    })
    .await
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;

    use node_substrate::hal::{EnvPort, KeyPort, RawStorePort};
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{EndpointId, LocalNode, UserIdentity};
    use peer_fabric::{FabricNode, PeerCaps, ProtocolFlags, StorageClass};

    use crate::SpaceOs;
    use space_fs::FsWritePolicy;

    #[tokio::test]
    async fn storage_overview_aggregates_files_and_reclaims_cache() {
        let hub = InMemoryNetHub::new();
        let store = Arc::new(InMemoryRawStore::new());
        let key_port = Arc::new(InMemoryKey::from_seed([0x51; 32]));
        let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
        let net = hub.register_endpoint(EndpointId::from_bytes([0x61; 32]));
        let local = LocalNode::open_store(
            net,
            store as Arc<dyn RawStorePort>,
            key_port as Arc<dyn KeyPort>,
            env as Arc<dyn EnvPort>,
        )
        .await
        .expect("open store");
        let user = UserIdentity::from_seed([0x11; 32]);
        let _dev = local
            .initialize_identity(&user, [0x22; 32])
            .await
            .expect("init identity");
        let fabric_node = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let fabric: Arc<dyn FabricFacade> = fabric_node;
        let data_plane: Arc<dyn peer_fabric::FabricDataPlane> =
            Arc::clone(&fabric) as Arc<dyn peer_fabric::FabricDataPlane>;
        let os = SpaceOs::new(Arc::clone(&data_plane));

        let personal_space = SpaceId::personal(user.user_id());
        let _ = os
            .create_space(
                personal_space.default_domain(),
                "/personal",
                BTreeMap::new(),
                [0x01; 32],
            )
            .await
            .expect("create personal");

        let studio_space = SpaceId::from_bytes([0xAA; 32]);
        let _ = os
            .create_space(
                studio_space.default_domain(),
                "/studio",
                BTreeMap::new(),
                [0x02; 32],
            )
            .await
            .expect("create studio");

        let studio_backend = SpaceFsBackend::for_space(Arc::clone(&data_plane), studio_space);
        studio_backend
            .mkdir_with_policy(
                &FsPath::parse("/data").expect("p"),
                FsWritePolicy::DomainEditors,
            )
            .await
            .expect("mkdir data");
        let v1_bytes = vec![0x42u8; 80_000];
        studio_backend
            .write(&FsPath::parse("/data/deck.pdf").expect("p"), &v1_bytes)
            .await
            .expect("write v1");
        let v2_bytes = vec![0x55u8; 96_000];
        studio_backend
            .write(&FsPath::parse("/data/deck.pdf").expect("p"), &v2_bytes)
            .await
            .expect("write v2");

        let personal_backend = SpaceFsBackend::for_space(Arc::clone(&data_plane), personal_space);
        personal_backend
            .mkdir_with_policy(
                &FsPath::parse("/data").expect("p"),
                FsWritePolicy::DomainEditors,
            )
            .await
            .expect("mkdir personal data");
        personal_backend
            .write(
                &FsPath::parse("/data/notes.md").expect("p"),
                b"# Hello\nworld",
            )
            .await
            .expect("write note");

        let child_domain = AccessDomainId::from_bytes([0xBB; 32]);
        let _ = os
            .create_child_domain(
                studio_space.default_domain(),
                child_domain,
                "private-room",
                "/child",
                BTreeMap::new(),
                [0x03; 32],
            )
            .await
            .expect("create child");
        let child_backend = SpaceFsBackend::for_domain(Arc::clone(&data_plane), child_domain);
        child_backend
            .write(
                &FsPath::parse("/voice.wav").expect("p"),
                &vec![0x77u8; 12_345],
            )
            .await
            .expect("write voice");

        fabric
            .set_physical_quota_bytes(Some(10 * 1024 * 1024 * 1024))
            .await
            .expect("set quota");
        let overview = compute_storage_overview(&fabric).await.expect("overview");

        assert_eq!(overview.quota_bytes, Some(10 * 1024 * 1024 * 1024));
        assert_eq!(overview.files_bytes, 96_000 + 13);
        assert_eq!(overview.app_data_bytes, 12_345);
        assert!(overview.reclaimable_bytes > 0);
        assert_eq!(
            overview.total_used_bytes,
            overview.files_bytes
                + overview.app_data_bytes
                + overview.history_bytes
                + overview.reclaimable_bytes
                + overview.other_bytes
        );

        assert_eq!(overview.spaces.len(), 2);
        assert_eq!(
            overview.spaces[0].space_hex,
            hex::encode(studio_space.as_bytes())
        );
        assert!(overview.spaces[0].can_remove);
        assert_eq!(overview.spaces[0].files_bytes, 96_000);
        assert_eq!(overview.spaces[0].app_data_bytes, 12_345);
        assert_eq!(
            overview.spaces[1].space_hex,
            hex::encode(personal_space.as_bytes())
        );
        assert!(!overview.spaces[1].can_remove);
        assert_eq!(overview.spaces[1].files_bytes, 13);

        assert_eq!(overview.largest_files[0].file_name, "deck.pdf");
        assert_eq!(overview.largest_files[0].path, "/data/deck.pdf");
        assert_eq!(overview.largest_files[0].size_bytes, 96_000);
        assert_eq!(overview.largest_files[1].file_name, "voice.wav");
        assert_eq!(
            overview.largest_files[1].category,
            StorageItemCategory::AppData
        );

        let report = fabric.reclaim_storage().await.expect("reclaim");
        assert_eq!(report.freed_bytes, overview.reclaimable_bytes);
        let after = compute_storage_overview(&fabric)
            .await
            .expect("overview after reclaim");
        assert_eq!(after.reclaimable_bytes, 0);
        assert_eq!(after.files_bytes, 96_000 + 13);
        assert_eq!(after.app_data_bytes, 12_345);
    }
}
