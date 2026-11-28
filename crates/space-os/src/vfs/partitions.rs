//! Plan 9 five-partition `DomainRoot` layout (`files | data | apps | etc | share`) and
//! deterministic conflict resolution for isolated per-package `/data` trees.
//!
//! Strictly isolated in `space-os::vfs`: imports only `peer_fabric`, `space_vfs`,
//! `crate::projectors`, and sibling `SpaceVfsBackend` helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DomainControlOp, FabricFacade,
    InlinePayload, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS, ObjectFlags, ObjectGenesisV1, ObjectId,
    RecordId, RecordPayloadV1, Role, SubkeyId, TypeId, UserId, WireValue, WritePolicy,
};
use space_vfs::{VfsBackend, VfsError, VfsPath, VfsWritePolicy};

use crate::projectors::{
    DirEntryName, DirEntryView, DirOpV1, NodeFlags, NodeKind, SpaceName, TYPE_CORE_DIR,
    TYPE_CORE_LOG, project_dir,
};
use crate::vfs::{SpaceVfsBackend, map_fabric_err};

pub const PARTITION_FILES: &str = "files";
pub const PARTITION_DATA: &str = "data";
pub const PARTITION_APPS: &str = "apps";
pub const PARTITION_ETC: &str = "etc";
pub const PARTITION_SHARE: &str = "share";
pub const ETC_MEMBERS_DIR_NAME: &str = "members";
pub const MEMBER_PROFILES_LOG_NAME: &str = "profiles";
pub const MEMBER_AVATARS_DIR_NAME: &str = "avatars";

pub const DOMAIN_PARTITIONS: [(&str, VfsWritePolicy); 5] = [
    (PARTITION_FILES, VfsWritePolicy::DomainEditors),
    (PARTITION_DATA, VfsWritePolicy::ManagersOnly),
    (PARTITION_APPS, VfsWritePolicy::ManagersOnly),
    (PARTITION_ETC, VfsWritePolicy::ManagersOnly),
    (PARTITION_SHARE, VfsWritePolicy::ManagersOnly),
];

/// Anchored top-level `ObjectId`s for a five-partition `ContextDomain`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainPartitions {
    pub domain_root: ObjectId,
    pub files_dir: ObjectId,
    pub data_dir: ObjectId,
    pub apps_dir: ObjectId,
    pub etc_dir: ObjectId,
    pub share_dir: ObjectId,
}

/// Result of resolving `data/<domainLocalKey>` under a domain's `data/` partition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppDataDirResolution {
    pub primary_object_id: ObjectId,
    pub secondary_objects: Vec<ObjectId>,
    pub has_conflict: bool,
}

/// Result of losslessly merging secondary conflicting `data/<domainLocalKey>` directories
/// into the deterministic primary directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppDataMergeOutcome {
    pub primary_object_id: ObjectId,
    pub merged_entries: usize,
    /// Secondary directory objects permanently retained under `data/` so concurrent
    /// running instances and offline late writes never lose `DomainRoot` GC reachability.
    pub retained_secondary_objects: Vec<ObjectId>,
}

/// Anchors a user-visible Space/context subpath (such as `/` or `/notes`) strictly inside
/// the `/files` partition so sibling partitions (`data/`, `apps/`, `etc/`, `share/`) remain
/// topologically unreachable from mounted user namespaces.
pub fn anchor_files_subpath(subpath: &VfsPath) -> Result<VfsPath, VfsError> {
    let files_root = VfsPath::parse("/files")?;
    if subpath.is_root() {
        Ok(files_root)
    } else {
        files_root.join(subpath.as_str().trim_start_matches('/'))
    }
}

fn deterministic_partition_sort_key(e: &DirEntryView) -> (u64, RecordId, SubkeyId) {
    (e.origin_causal_height, e.origin_record_id, e.subkey_id)
}

async fn resolve_partition_dir_id(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    parent_dir: ObjectId,
    name: &str,
) -> Result<Option<ObjectId>, VfsError> {
    let recs = fabric
        .list_object_records(domain, parent_dir)
        .await
        .map_err(map_fabric_err)?;
    let proj = project_dir(domain, parent_dir, &recs);
    let mut matches: Vec<DirEntryView> = proj
        .entries
        .into_iter()
        .filter(|e| e.name == name && e.kind == NodeKind::Dir && e.target_domain == domain)
        .collect();
    if matches.is_empty() {
        return Ok(None);
    }
    matches.sort_by_key(deterministic_partition_sort_key);
    Ok(Some(matches[0].target_object))
}

async fn ensure_child_dir_object(
    backend: &SpaceVfsBackend,
    domain: AccessDomainId,
    parent_dir: ObjectId,
    name: &str,
    base_policy: BaseWritePolicy,
    creator_user: UserId,
) -> Result<ObjectId, VfsError> {
    if let Some(existing) =
        resolve_partition_dir_id(backend.fabric(), domain, parent_dir, name).await?
    {
        return Ok(existing);
    }
    let dir_name = DirEntryName::parse(name).map_err(|_| VfsError::InvalidPath)?;
    let mut nonce = [0u8; 32];
    backend.fabric().fill_random(&mut nonce);
    let dir_type = TypeId::new(TYPE_CORE_DIR).map_err(|e| VfsError::Backend(e.to_string()))?;
    let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
        .map_err(|e| VfsError::Backend(e.to_string()))?;
    let spec = ObjectGenesisV1 {
        type_id: dir_type,
        write_policy: WritePolicy::SubkeyAuthorOnly { base: base_policy },
        dag_policy,
        flags: ObjectFlags::NONE,
        creator_user,
        creation_nonce: nonce,
        initial_content_root: None,
    };
    let (dir_obj, _) = backend
        .fabric()
        .create_object(domain, spec, None, BoundedCanonicalSet::empty())
        .await
        .map_err(map_fabric_err)?;
    backend
        .link_child_in_dir(
            domain,
            parent_dir,
            dir_name,
            domain,
            dir_obj,
            NodeKind::Dir,
            NodeFlags::NONE,
        )
        .await?;
    Ok(dir_obj)
}

fn domain_layout_lock(domain: AccessDomainId) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<StdMutex<BTreeMap<AccessDomainId, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let map_mutex = LOCKS.get_or_init(|| StdMutex::new(BTreeMap::new()));
    let mut guard = map_mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(
        guard
            .entry(domain)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

/// Initializes a domain's `DomainRoot` (`ManagersOnly`) and its five Plan 9 top-level
/// partitions (`files/` as `DomainEditors`; `data/`, `apps/`, `etc/`, `share/` as `ManagersOnly`),
/// plus `etc/members/{profiles, avatars}` BEFORE publishing `SetDomainRoot` so neither local
/// background mount-refresh tasks nor remote peers can ever observe a half-initialized root or
/// race to create duplicate system entries.
///
/// Idempotent when `DomainRoot` and partitions already exist.
pub async fn ensure_domain_five_partitions(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    space_name: Option<SpaceName>,
    owner: UserId,
    creation_nonce: Option<[u8; 32]>,
) -> Result<DomainPartitions, VfsError> {
    let lock = domain_layout_lock(domain);
    let _guard = lock.lock().await;

    let existing_root = fabric
        .domain_info(domain)
        .await
        .map_err(map_fabric_err)?
        .and_then(|info| info.domain_roots.first().copied());

    let (domain_root, needs_publish_root) = match existing_root {
        Some(root) => (root, false),
        None => {
            let nonce = match creation_nonce {
                Some(n) => n,
                None => {
                    let mut buf = [0u8; 32];
                    fabric.fill_random(&mut buf);
                    buf
                }
            };
            let dir_type =
                TypeId::new(TYPE_CORE_DIR).map_err(|e| VfsError::Backend(e.to_string()))?;
            let init_op = DirOpV1::InitializeSpace { space_name };
            let payload = RecordPayloadV1::Inline(
                InlinePayload::new(init_op.to_canonical_bytes())
                    .map_err(|e| VfsError::Backend(format!("init_root_dir payload: {e:?}")))?,
            );
            let spec = ObjectGenesisV1 {
                type_id: dir_type,
                write_policy: WritePolicy::SubkeyAuthorOnly {
                    base: BaseWritePolicy::ManagersOnly,
                },
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
                    .map_err(|e| VfsError::Backend(format!("dag policy: {e:?}")))?,
                flags: ObjectFlags::NONE,
                creator_user: owner,
                creation_nonce: nonce,
                initial_content_root: Some(payload.content_root()),
            };
            let (root_dir, _) = fabric
                .create_object(domain, spec, Some(payload), BoundedCanonicalSet::empty())
                .await
                .map_err(map_fabric_err)?;
            (root_dir, true)
        }
    };

    let backend = SpaceVfsBackend::new(Arc::clone(fabric), domain, domain_root);
    let files_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        PARTITION_FILES,
        BaseWritePolicy::DomainEditors,
        owner,
    )
    .await?;
    let data_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        PARTITION_DATA,
        BaseWritePolicy::ManagersOnly,
        owner,
    )
    .await?;
    let apps_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        PARTITION_APPS,
        BaseWritePolicy::ManagersOnly,
        owner,
    )
    .await?;
    let etc_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        PARTITION_ETC,
        BaseWritePolicy::ManagersOnly,
        owner,
    )
    .await?;
    let etc_members_dir = ensure_child_dir_object(
        &backend,
        domain,
        etc_dir,
        ETC_MEMBERS_DIR_NAME,
        BaseWritePolicy::ManagersOnly,
        owner,
    )
    .await?;
    let _ = ensure_child_log_object(
        &backend,
        domain,
        etc_members_dir,
        MEMBER_PROFILES_LOG_NAME,
        BaseWritePolicy::DomainEditors,
        owner,
    )
    .await?;
    let _ = ensure_child_dir_object(
        &backend,
        domain,
        etc_members_dir,
        MEMBER_AVATARS_DIR_NAME,
        BaseWritePolicy::DomainEditors,
        owner,
    )
    .await?;
    let share_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        PARTITION_SHARE,
        BaseWritePolicy::ManagersOnly,
        owner,
    )
    .await?;

    if needs_publish_root {
        fabric
            .apply_domain_control(
                domain,
                DomainControlOp::SetDomainRoot {
                    root_object: domain_root,
                },
            )
            .await
            .map_err(map_fabric_err)?;
    }

    Ok(DomainPartitions {
        domain_root,
        files_dir,
        data_dir,
        apps_dir,
        etc_dir,
        share_dir,
    })
}

async fn resolve_child_log_id(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    parent_dir: ObjectId,
    name: &str,
) -> Result<Option<ObjectId>, VfsError> {
    let recs = fabric
        .list_object_records(domain, parent_dir)
        .await
        .map_err(map_fabric_err)?;
    let proj = project_dir(domain, parent_dir, &recs);
    let mut matches: Vec<DirEntryView> = proj
        .entries
        .into_iter()
        .filter(|e| e.name == name && e.kind == NodeKind::AppendLog && e.target_domain == domain)
        .collect();
    if matches.is_empty() {
        return Ok(None);
    }
    matches.sort_by_key(deterministic_partition_sort_key);
    Ok(Some(matches[0].target_object))
}

async fn ensure_child_log_object(
    backend: &SpaceVfsBackend,
    domain: AccessDomainId,
    parent_dir: ObjectId,
    name: &str,
    base_policy: BaseWritePolicy,
    creator_user: UserId,
) -> Result<ObjectId, VfsError> {
    if let Some(existing) = resolve_child_log_id(backend.fabric(), domain, parent_dir, name).await?
    {
        return Ok(existing);
    }
    let entry_name = DirEntryName::parse(name).map_err(|_| VfsError::InvalidPath)?;
    let mut nonce = [0u8; 32];
    backend.fabric().fill_random(&mut nonce);
    let log_type = TypeId::new(TYPE_CORE_LOG).map_err(|e| VfsError::Backend(e.to_string()))?;
    let dag_policy =
        DagPolicy::author_chained(MAX_LOG_PARENTS).map_err(|e| VfsError::Backend(e.to_string()))?;
    let spec = ObjectGenesisV1 {
        type_id: log_type,
        write_policy: WritePolicy::SubkeyAuthorOnly { base: base_policy },
        dag_policy,
        flags: ObjectFlags::NONE,
        creator_user,
        creation_nonce: nonce,
        initial_content_root: None,
    };
    let (log_obj, _) = backend
        .fabric()
        .create_object(domain, spec, None, BoundedCanonicalSet::empty())
        .await
        .map_err(map_fabric_err)?;
    backend
        .link_child_in_dir(
            domain,
            parent_dir,
            entry_name,
            domain,
            log_obj,
            NodeKind::AppendLog,
            NodeFlags::NONE,
        )
        .await?;
    Ok(log_obj)
}

/// Resolves the `etc/members/` isolated directory object for `domain` if initialized.
pub async fn resolve_etc_members_dir(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(info) = fabric.domain_info(domain).await.map_err(map_fabric_err)? else {
        return Ok(None);
    };
    let Some(domain_root) = info.domain_roots.first().copied() else {
        return Ok(None);
    };
    let Some(etc_dir) =
        resolve_partition_dir_id(fabric, domain, domain_root, PARTITION_ETC).await?
    else {
        return Ok(None);
    };
    resolve_partition_dir_id(fabric, domain, etc_dir, ETC_MEMBERS_DIR_NAME).await
}

/// Resolves the `etc/members/profiles` `AppendLog` object for `domain` if initialized.
pub async fn resolve_member_profiles_log(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(members_dir) = resolve_etc_members_dir(fabric, domain).await? else {
        return Ok(None);
    };
    resolve_child_log_id(fabric, domain, members_dir, MEMBER_PROFILES_LOG_NAME).await
}

/// Resolves the `etc/members/avatars` directory object for `domain` if initialized.
pub async fn resolve_member_avatars_dir(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(members_dir) = resolve_etc_members_dir(fabric, domain).await? else {
        return Ok(None);
    };
    resolve_partition_dir_id(fabric, domain, members_dir, MEMBER_AVATARS_DIR_NAME).await
}

/// Ensures `etc/members/` (`ManagersOnly`), `etc/members/profiles` (`DomainEditors`), and
/// `etc/members/avatars/` (`DomainEditors`) exist inside `domain`.
/// Returns `(etc_members_dir, profiles_log, avatars_dir)`.
pub async fn ensure_etc_members_layout(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<(ObjectId, ObjectId, ObjectId), VfsError> {
    if let Some(members_dir) = resolve_etc_members_dir(fabric, domain).await?
        && let Some(profiles_log) =
            resolve_child_log_id(fabric, domain, members_dir, MEMBER_PROFILES_LOG_NAME).await?
        && let Some(avatars_dir) =
            resolve_partition_dir_id(fabric, domain, members_dir, MEMBER_AVATARS_DIR_NAME).await?
    {
        return Ok((members_dir, profiles_log, avatars_dir));
    }
    let lock = domain_layout_lock(domain);
    let _guard = lock.lock().await;
    if let Some(members_dir) = resolve_etc_members_dir(fabric, domain).await?
        && let Some(profiles_log) =
            resolve_child_log_id(fabric, domain, members_dir, MEMBER_PROFILES_LOG_NAME).await?
        && let Some(avatars_dir) =
            resolve_partition_dir_id(fabric, domain, members_dir, MEMBER_AVATARS_DIR_NAME).await?
    {
        return Ok((members_dir, profiles_log, avatars_dir));
    }
    let info = fabric
        .domain_info(domain)
        .await
        .map_err(map_fabric_err)?
        .ok_or(VfsError::NotFound)?;
    if !matches!(info.local_role, Some(Role::Owner | Role::Manager)) {
        return Err(VfsError::PermissionDenied);
    }
    let domain_root = info
        .domain_roots
        .first()
        .copied()
        .ok_or(VfsError::NotFound)?;
    let local_user = fabric.local_user().await.map_err(map_fabric_err)?;
    let backend = SpaceVfsBackend::new(Arc::clone(fabric), domain, domain_root);
    let etc_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        PARTITION_ETC,
        BaseWritePolicy::ManagersOnly,
        local_user,
    )
    .await?;
    let members_dir = ensure_child_dir_object(
        &backend,
        domain,
        etc_dir,
        ETC_MEMBERS_DIR_NAME,
        BaseWritePolicy::ManagersOnly,
        local_user,
    )
    .await?;
    let profiles_log = ensure_child_log_object(
        &backend,
        domain,
        members_dir,
        MEMBER_PROFILES_LOG_NAME,
        BaseWritePolicy::DomainEditors,
        local_user,
    )
    .await?;
    let avatars_dir = ensure_child_dir_object(
        &backend,
        domain,
        members_dir,
        MEMBER_AVATARS_DIR_NAME,
        BaseWritePolicy::DomainEditors,
        local_user,
    )
    .await?;
    Ok((members_dir, profiles_log, avatars_dir))
}

/// Ensures `etc/members/profiles` (`SubkeyAuthorOnly { base: DomainEditors }`) exists inside
/// `etc/members/`. Creates it lazily when missing and local user is `Owner | Manager`.
pub async fn ensure_member_profiles_log(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<ObjectId, VfsError> {
    let (_, profiles_log, _) = ensure_etc_members_layout(fabric, domain).await?;
    Ok(profiles_log)
}

/// Resolves the `data/` partition directory `ObjectId` for `domain`.
pub async fn resolve_data_partition_dir(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(info) = fabric.domain_info(domain).await.map_err(map_fabric_err)? else {
        return Ok(None);
    };
    let Some(domain_root) = info.domain_roots.first().copied() else {
        return Ok(None);
    };
    resolve_partition_dir_id(fabric, domain, domain_root, PARTITION_DATA).await
}

/// Resolves `data/<domain_local_key>` using arrival-order-independent primary election
/// `(origin_causal_height ASC, origin_record_id ASC)`.
///
/// Bypasses `SpaceVfsBackend::walk()` so concurrent offline manager initialization conflicts
/// never cause `VfsError::Conflict` lockout.
pub async fn resolve_app_data_dir(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    domain_local_key: &str,
) -> Result<Option<AppDataDirResolution>, VfsError> {
    let _ = DirEntryName::parse(domain_local_key).map_err(|_| VfsError::InvalidPath)?;
    let Some(data_dir) = resolve_data_partition_dir(fabric, domain).await? else {
        return Ok(None);
    };
    let recs = fabric
        .list_object_records(domain, data_dir)
        .await
        .map_err(map_fabric_err)?;
    let proj = project_dir(domain, data_dir, &recs);
    let mut matches: Vec<DirEntryView> = proj
        .entries
        .into_iter()
        .filter(|e| {
            e.name == domain_local_key && e.kind == NodeKind::Dir && e.target_domain == domain
        })
        .collect();
    if matches.is_empty() {
        return Ok(None);
    }
    matches.sort_by_key(deterministic_partition_sort_key);
    let primary_object_id = matches[0].target_object;
    let mut seen = BTreeSet::new();
    seen.insert(primary_object_id);
    let mut secondary_objects = Vec::new();
    for entry in matches.into_iter().skip(1) {
        if seen.insert(entry.target_object) {
            secondary_objects.push(entry.target_object);
        }
    }
    let has_conflict = !secondary_objects.is_empty();
    Ok(Some(AppDataDirResolution {
        primary_object_id,
        secondary_objects,
        has_conflict,
    }))
}

/// Resolves `data/<domain_local_key>`, creating it (with `DomainEditors` policy inside the
/// `ManagersOnly` `data/` container) when missing and the local user is an `Owner` or `Manager`.
///
/// Returns `Err(VfsError::PermissionDenied)` when missing and the local user is not a manager.
pub async fn ensure_app_data_dir(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    domain_local_key: &str,
) -> Result<AppDataDirResolution, VfsError> {
    if let Some(existing) = resolve_app_data_dir(fabric, domain, domain_local_key).await? {
        return Ok(existing);
    }
    let info = fabric
        .domain_info(domain)
        .await
        .map_err(map_fabric_err)?
        .ok_or(VfsError::NotFound)?;
    if !matches!(info.local_role, Some(Role::Owner | Role::Manager)) {
        return Err(VfsError::PermissionDenied);
    }
    let data_dir = resolve_data_partition_dir(fabric, domain)
        .await?
        .ok_or(VfsError::NotFound)?;
    let local_user = fabric.local_user().await.map_err(map_fabric_err)?;
    let dir_name = DirEntryName::parse(domain_local_key).map_err(|_| VfsError::InvalidPath)?;
    let backend = SpaceVfsBackend::new(Arc::clone(fabric), domain, data_dir);

    let mut nonce = [0u8; 32];
    fabric.fill_random(&mut nonce);
    let dir_type = TypeId::new(TYPE_CORE_DIR).map_err(|e| VfsError::Backend(e.to_string()))?;
    let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
        .map_err(|e| VfsError::Backend(e.to_string()))?;
    let spec = ObjectGenesisV1 {
        type_id: dir_type,
        write_policy: WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::DomainEditors,
        },
        dag_policy,
        flags: ObjectFlags::NONE,
        creator_user: local_user,
        creation_nonce: nonce,
        initial_content_root: None,
    };
    let (app_data_obj, _) = fabric
        .create_object(domain, spec, None, BoundedCanonicalSet::empty())
        .await
        .map_err(map_fabric_err)?;
    backend
        .link_child_in_dir(
            domain,
            data_dir,
            dir_name,
            domain,
            app_data_obj,
            NodeKind::Dir,
            NodeFlags::NONE,
        )
        .await?;

    resolve_app_data_dir(fabric, domain, domain_local_key)
        .await?
        .ok_or(VfsError::NotFound)
}

fn conflict_renamed_entry(
    original: &str,
    secondary_dir: ObjectId,
    entry_obj: ObjectId,
) -> Result<DirEntryName, VfsError> {
    let dir_tag = &hex::encode(secondary_dir.as_bytes())[..8];
    let obj_tag = &hex::encode(entry_obj.as_bytes())[..8];
    let suffix = format!(".conflict-{dir_tag}-{obj_tag}");
    let candidate = match original.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            let max_stem = DirEntryName::MAX_BYTES
                .saturating_sub(suffix.len())
                .saturating_sub(ext.len())
                .saturating_sub(1);
            let mut trunc_stem = stem;
            while trunc_stem.len() > max_stem {
                let Some((idx, _)) = trunc_stem.char_indices().last() else {
                    break;
                };
                trunc_stem = &trunc_stem[..idx];
            }
            format!("{trunc_stem}{suffix}.{ext}")
        }
        _ => {
            let max_base = DirEntryName::MAX_BYTES.saturating_sub(suffix.len());
            let mut trunc = original;
            while trunc.len() > max_base {
                let Some((idx, _)) = trunc.char_indices().last() else {
                    break;
                };
                trunc = &trunc[..idx];
            }
            format!("{trunc}{suffix}")
        }
    };
    DirEntryName::parse(candidate).map_err(|_| VfsError::InvalidPath)
}

/// Losslessly re-links all entries from secondary conflicting `data/<domain_local_key>` directories
/// into the deterministic primary directory, applying a deterministic conflict suffix on name
/// collisions with distinct target objects.
///
/// Secondary directory entries under `data/` are permanently retained (never removed via
/// `RemoveEntry`) so concurrent running instances bound to the old `explicit_root` and offline
/// late writes never lose `DomainRoot` GC reachability.
pub async fn merge_app_data_conflicts(
    fabric: &Arc<dyn FabricFacade>,
    domain: AccessDomainId,
    domain_local_key: &str,
) -> Result<AppDataMergeOutcome, VfsError> {
    let resolution = resolve_app_data_dir(fabric, domain, domain_local_key)
        .await?
        .ok_or(VfsError::NotFound)?;
    if resolution.secondary_objects.is_empty() {
        return Ok(AppDataMergeOutcome {
            primary_object_id: resolution.primary_object_id,
            merged_entries: 0,
            retained_secondary_objects: Vec::new(),
        });
    }

    let backend = SpaceVfsBackend::new(Arc::clone(fabric), domain, resolution.primary_object_id);
    let primary_recs = fabric
        .list_object_records(domain, resolution.primary_object_id)
        .await
        .map_err(map_fabric_err)?;
    let primary_proj = project_dir(domain, resolution.primary_object_id, &primary_recs);

    let mut existing_targets: BTreeSet<ObjectId> = primary_proj
        .entries
        .iter()
        .map(|e| e.target_object)
        .collect();
    let mut existing_names: BTreeSet<String> = primary_proj
        .entries
        .iter()
        .map(|e| e.name.as_str().to_owned())
        .collect();

    let mut merged_entries = 0usize;
    for &sec_dir in &resolution.secondary_objects {
        let sec_recs = fabric
            .list_object_records(domain, sec_dir)
            .await
            .map_err(map_fabric_err)?;
        let sec_proj = project_dir(domain, sec_dir, &sec_recs);
        for entry in sec_proj.entries {
            if entry.target_domain != domain {
                continue;
            }
            if existing_targets.contains(&entry.target_object) {
                continue;
            }
            let link_name = if !existing_names.contains(entry.name.as_str()) {
                entry.name.clone()
            } else {
                conflict_renamed_entry(entry.name.as_str(), sec_dir, entry.target_object)?
            };
            backend
                .link_child_in_dir(
                    domain,
                    resolution.primary_object_id,
                    link_name.clone(),
                    entry.target_domain,
                    entry.target_object,
                    entry.kind,
                    entry.flags,
                )
                .await?;
            existing_targets.insert(entry.target_object);
            existing_names.insert(link_name.into_string());
            merged_entries += 1;
        }
    }

    Ok(AppDataMergeOutcome {
        primary_object_id: resolution.primary_object_id,
        merged_entries,
        retained_secondary_objects: resolution.secondary_objects,
    })
}

/// Ensures a directory path exists inside a `SpaceVfsBackend` using `ManagersOnly` policy.
pub async fn ensure_managers_only_dir(
    backend: &SpaceVfsBackend,
    path: &VfsPath,
) -> Result<(), VfsError> {
    match backend
        .mkdir_with_policy(path, VfsWritePolicy::ManagersOnly)
        .await
    {
        Ok(()) | Err(VfsError::AlreadyExists) => Ok(()),
        Err(err) => Err(err),
    }
}
