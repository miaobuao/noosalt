//! Two-root Space volume layout (`DomainRoot(ManagersOnly)` → `data/` + `.meta/`).
//!
//! Every Space (collaborative or personal) shares one uniform physical layout:
//! - `DomainRoot` (`core.dir@1`, `SubkeyAuthorOnly { base: ManagersOnly }`): cryptographically
//!   prevents ordinary `Editor`s from modifying, deleting, or squatting top-level structural roots.
//! - `data/` (`core.dir@1`, `SubkeyAuthorOnly { base: DomainEditors }`): directly holds all user
//!   files and folders (documents, `Chats/`, `apps/`, `.config/<app>/`, etc.).
//! - `.meta/` (`core.dir@1`, `SubkeyAuthorOnly { base: ManagersOnly }`): system metadata directory
//!   created at genesis by the domain owner, holding:
//!   - `info.json` (`core.file@1`, `ManagersOnly`): Space display name, icon pointer, metadata
//!   - `icon.*` (`core.file@1`, `ManagersOnly`): optional Space icon
//!   - `members/` (`core.dir@1`, `ManagersOnly`):
//!     - `profiles` (`core.log@1`, `DomainEditors`)
//!     - `avatars/` (`core.dir@1`, `DomainEditors`)
//!
//! Strictly isolated in `space-os::vfs`: imports only `peer_fabric`, `space_vfs`,
//! `crate::projectors`, and sibling `SpaceVfsBackend` helpers.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DEFAULT_LOG_MERGEABLE_PARENTS, DagPolicy,
    DomainControlOp, FabricDataPlane, InlinePayload, MAX_MERGEABLE_PARENTS, ObjectFlags,
    ObjectGenesisV1, ObjectId, RecordId, RecordPayloadV1, Role, SubkeyId, TypeId, UserId,
    WritePolicy,
};
use serde::Serialize;
use space_vfs::{VfsBackend, VfsError, VfsPath, VfsWritePolicy};

use crate::projectors::{
    DirEntryName, DirEntryView, NodeFlags, NodeKind, SpaceName, TYPE_CORE_DIR, TYPE_CORE_FILE,
    TYPE_CORE_LOG, project_dir,
};
use crate::vfs::{SpaceVfsBackend, VersionedJson, map_fabric_err};

pub const DATA_DIR_NAME: &str = "data";
pub const META_DIR_NAME: &str = ".meta";
pub const META_INFO_FILE_NAME: &str = "info.json";
pub const META_MEMBERS_DIR_NAME: &str = "members";
pub const MEMBER_PROFILES_LOG_NAME: &str = "profiles";
pub const MEMBER_AVATARS_DIR_NAME: &str = "avatars";

/// Anchored top-level system `ObjectId`s for a two-root (`data/` + `.meta/`) Space volume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeLayout {
    pub domain_root: ObjectId,
    pub data_dir: ObjectId,
    pub meta_dir: ObjectId,
    pub members_dir: ObjectId,
    pub profiles_log: ObjectId,
    pub avatars_dir: ObjectId,
}

#[derive(Serialize)]
struct InitialSpaceInfoWire<'a> {
    name: &'a str,
}

/// Anchors a subpath relative to a Space's user-writable `/data` tree.
pub fn anchor_data_subpath(subpath: &VfsPath) -> Result<VfsPath, VfsError> {
    let data_root = VfsPath::parse("/data")?;
    if subpath.is_root() {
        Ok(data_root)
    } else {
        data_root.join(subpath.as_str().trim_start_matches('/'))
    }
}

fn deterministic_entry_sort_key(e: &DirEntryView) -> (u64, RecordId, SubkeyId) {
    (e.origin_causal_height, e.origin_record_id, e.subkey_id)
}

async fn resolve_child_dir_id(
    fabric: &Arc<dyn FabricDataPlane>,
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
    matches.sort_by_key(deterministic_entry_sort_key);
    Ok(Some(matches[0].target_object))
}

async fn resolve_child_file_id(
    fabric: &Arc<dyn FabricDataPlane>,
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
        .filter(|e| e.name == name && e.kind == NodeKind::File && e.target_domain == domain)
        .collect();
    if matches.is_empty() {
        return Ok(None);
    }
    matches.sort_by_key(deterministic_entry_sort_key);
    Ok(Some(matches[0].target_object))
}

async fn resolve_child_log_id(
    fabric: &Arc<dyn FabricDataPlane>,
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
    matches.sort_by_key(deterministic_entry_sort_key);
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
    if let Some(existing) = resolve_child_dir_id(backend.fabric(), domain, parent_dir, name).await?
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
    let dag_policy = DagPolicy::mergeable(DEFAULT_LOG_MERGEABLE_PARENTS)
        .map_err(|e| VfsError::Backend(e.to_string()))?;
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

async fn ensure_initial_meta_info_file(
    backend: &SpaceVfsBackend,
    domain: AccessDomainId,
    meta_dir: ObjectId,
    space_name: &SpaceName,
    creator_user: UserId,
) -> Result<(), VfsError> {
    if resolve_child_file_id(backend.fabric(), domain, meta_dir, META_INFO_FILE_NAME)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let bytes = VersionedJson::encode_pretty_v1(&InitialSpaceInfoWire {
        name: space_name.as_str(),
    })?;
    let inline = InlinePayload::new(bytes).map_err(|e| VfsError::Backend(format!("{e:?}")))?;
    let payload = RecordPayloadV1::Inline(inline);
    let mut nonce = [0u8; 32];
    backend.fabric().fill_random(&mut nonce);
    let file_type = TypeId::new(TYPE_CORE_FILE).map_err(|e| VfsError::Backend(e.to_string()))?;
    let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
        .map_err(|e| VfsError::Backend(e.to_string()))?;
    let spec = ObjectGenesisV1 {
        type_id: file_type,
        write_policy: WritePolicy::Direct(BaseWritePolicy::ManagersOnly),
        dag_policy,
        flags: ObjectFlags::NONE,
        creator_user,
        creation_nonce: nonce,
        initial_content_root: Some(payload.content_root()),
    };
    let (file_obj, _) = backend
        .fabric()
        .create_object(domain, spec, Some(payload), BoundedCanonicalSet::empty())
        .await
        .map_err(map_fabric_err)?;
    let file_name = DirEntryName::parse(META_INFO_FILE_NAME).map_err(|_| VfsError::InvalidPath)?;
    backend
        .link_child_in_dir(
            domain,
            meta_dir,
            file_name,
            domain,
            file_obj,
            NodeKind::File,
            NodeFlags::NONE,
        )
        .await?;
    Ok(())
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

/// Initializes a domain's `DomainRoot` (`ManagersOnly`) with its two top-level structural roots:
/// - `data/` (`DomainEditors`) for all user files and collaborative folders
/// - `.meta/` (`ManagersOnly`) for `info.json` (when `space_name` is given) and
///   `members/{profiles, avatars/}`
///
/// All system entries are linked BEFORE publishing `SetDomainRoot` so neither local background
/// mount-refresh tasks nor remote peers ever observe a half-initialized volume.
///
/// Idempotent when `DomainRoot` and its structural children already exist.
pub async fn ensure_volume_layout(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
    space_name: Option<SpaceName>,
    owner: UserId,
    creation_nonce: Option<[u8; 32]>,
) -> Result<VolumeLayout, VfsError> {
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
                initial_content_root: None,
            };
            let (root_dir, _) = fabric
                .create_object(domain, spec, None, BoundedCanonicalSet::empty())
                .await
                .map_err(map_fabric_err)?;
            (root_dir, true)
        }
    };

    let backend = SpaceVfsBackend::new(Arc::clone(fabric), domain, domain_root);
    let data_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        DATA_DIR_NAME,
        BaseWritePolicy::DomainEditors,
        owner,
    )
    .await?;
    let meta_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        META_DIR_NAME,
        BaseWritePolicy::ManagersOnly,
        owner,
    )
    .await?;
    if let Some(ref name) = space_name {
        ensure_initial_meta_info_file(&backend, domain, meta_dir, name, owner).await?;
    }
    let members_dir = ensure_child_dir_object(
        &backend,
        domain,
        meta_dir,
        META_MEMBERS_DIR_NAME,
        BaseWritePolicy::ManagersOnly,
        owner,
    )
    .await?;
    let profiles_log = ensure_child_log_object(
        &backend,
        domain,
        members_dir,
        MEMBER_PROFILES_LOG_NAME,
        BaseWritePolicy::DomainEditors,
        owner,
    )
    .await?;
    let avatars_dir = ensure_child_dir_object(
        &backend,
        domain,
        members_dir,
        MEMBER_AVATARS_DIR_NAME,
        BaseWritePolicy::DomainEditors,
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

    Ok(VolumeLayout {
        domain_root,
        data_dir,
        meta_dir,
        members_dir,
        profiles_log,
        avatars_dir,
    })
}

/// Resolves the `data/` user-data root directory object for `domain` if initialized.
pub async fn resolve_data_dir(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(info) = fabric.domain_info(domain).await.map_err(map_fabric_err)? else {
        return Ok(None);
    };
    let Some(domain_root) = info.domain_roots.first().copied() else {
        return Ok(None);
    };
    resolve_child_dir_id(fabric, domain, domain_root, DATA_DIR_NAME).await
}

/// Resolves the `.meta/` system metadata directory object for `domain` if initialized.
pub async fn resolve_meta_dir(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(info) = fabric.domain_info(domain).await.map_err(map_fabric_err)? else {
        return Ok(None);
    };
    let Some(domain_root) = info.domain_roots.first().copied() else {
        return Ok(None);
    };
    resolve_child_dir_id(fabric, domain, domain_root, META_DIR_NAME).await
}

/// Resolves the `.meta/members/` isolated directory object for `domain` if initialized.
pub async fn resolve_meta_members_dir(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(meta_dir) = resolve_meta_dir(fabric, domain).await? else {
        return Ok(None);
    };
    resolve_child_dir_id(fabric, domain, meta_dir, META_MEMBERS_DIR_NAME).await
}

/// Resolves the `.meta/members/profiles` `AppendLog` object for `domain` if initialized.
pub async fn resolve_member_profiles_log(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(members_dir) = resolve_meta_members_dir(fabric, domain).await? else {
        return Ok(None);
    };
    resolve_child_log_id(fabric, domain, members_dir, MEMBER_PROFILES_LOG_NAME).await
}

/// Resolves the `.meta/members/avatars` directory object for `domain` if initialized.
pub async fn resolve_member_avatars_dir(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<Option<ObjectId>, VfsError> {
    let Some(members_dir) = resolve_meta_members_dir(fabric, domain).await? else {
        return Ok(None);
    };
    resolve_child_dir_id(fabric, domain, members_dir, MEMBER_AVATARS_DIR_NAME).await
}

/// Ensures `.meta/` (`ManagersOnly`), `.meta/members/` (`ManagersOnly`),
/// `.meta/members/profiles` (`DomainEditors`), and `.meta/members/avatars/` (`DomainEditors`)
/// exist inside `domain`.
/// Returns `(members_dir, profiles_log, avatars_dir)`.
pub async fn ensure_meta_members_layout(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<(ObjectId, ObjectId, ObjectId), VfsError> {
    if let Some(members_dir) = resolve_meta_members_dir(fabric, domain).await?
        && let Some(profiles_log) =
            resolve_child_log_id(fabric, domain, members_dir, MEMBER_PROFILES_LOG_NAME).await?
        && let Some(avatars_dir) =
            resolve_child_dir_id(fabric, domain, members_dir, MEMBER_AVATARS_DIR_NAME).await?
    {
        return Ok((members_dir, profiles_log, avatars_dir));
    }
    let lock = domain_layout_lock(domain);
    let _guard = lock.lock().await;
    if let Some(members_dir) = resolve_meta_members_dir(fabric, domain).await?
        && let Some(profiles_log) =
            resolve_child_log_id(fabric, domain, members_dir, MEMBER_PROFILES_LOG_NAME).await?
        && let Some(avatars_dir) =
            resolve_child_dir_id(fabric, domain, members_dir, MEMBER_AVATARS_DIR_NAME).await?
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
    let meta_dir = ensure_child_dir_object(
        &backend,
        domain,
        domain_root,
        META_DIR_NAME,
        BaseWritePolicy::ManagersOnly,
        local_user,
    )
    .await?;
    let members_dir = ensure_child_dir_object(
        &backend,
        domain,
        meta_dir,
        META_MEMBERS_DIR_NAME,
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

/// Ensures `.meta/members/profiles` (`SubkeyAuthorOnly { base: DomainEditors }`) exists inside
/// `.meta/members/`. Creates it lazily when missing and local user is `Owner | Manager`.
pub async fn ensure_member_profiles_log(
    fabric: &Arc<dyn FabricDataPlane>,
    domain: AccessDomainId,
) -> Result<ObjectId, VfsError> {
    let (_, profiles_log, _) = ensure_meta_members_layout(fabric, domain).await?;
    Ok(profiles_log)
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
